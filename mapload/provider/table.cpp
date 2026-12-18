// ---------------------------------------------------------------------------
// provider/table.cpp - provider selection.
//
// One provider is compiled in: `pte-win`, the self-map PTE window. It never
// hands a page-table PFN to MmMapIoSpace, which refuses those on Windows 10
// 1803+.
//
// `pte-win` is self-sufficient: it opens the configured reader (self-map leak),
// writer (PTE writes) and oracle (physical addresses of caller pages) devices
// itself, walks the page tables in user mode, and exposes IProvider::ReadVA /
// WriteVA. All three devices must exist before its Init runs, so all three
// services are started here first.
//
// Provider filenames, SHA-256 pins, service names and optional device paths come
// from local configuration. The loader has no built-in provider identities; a
// missing or malformed role configuration fails closed before SCM work.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "../controller/controller.h"
#include "../controller/pure.h"
#include "../controller/inhouse_format.h"
#include "../controller/inhouse_file.h"
#include "../controller/inhouse_system.h"
#include "../controller/inhouse_process.h"
#include "../controller/inhouse_service.h"
#include "../controller/inhouse_sha256.h"
#include "../controller/obfuscated_literal.h"

#include "provider.h"

namespace mapload {

static void LogServiceFailed()
{
    MAPLOAD_LOGF("[-] service failed");
}
static void LogProviderHashFailed()
{
    MAPLOAD_LOGF("[-] provider hash failed");
}
static void LogServiceReady(const char* name)
{
    MAPLOAD_LOGF("[+] service %s: ready", name);
}

MAPLOAD_OBF(kProgramFilesLit, "ProgramFiles");

// Defined with the resident provider proxy below; services can load/unload
// before or after provider Init, so cache invalidation is a no-op when no
// provider is active.
static void ProxyInvalidateCache();

static ProviderConfig g_providerConfig;
static bool g_providerConfigSet = false;

static bool IsValidSha256(const std::string& value)
{
    if (value.size() != 64) return false;
    for (char c : value)
    {
        const bool hex = (c >= '0' && c <= '9') ||
                         (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

static bool IsSafeRoleToken(const std::string& value, size_t maxLen)
{
    if (value.empty() || value.size() > maxLen) return false;
    for (char c : value)
    {
        if (c == '\\' || c == '/' || c == '"' || c == '\0' ||
            c == '\r' || c == '\n' || c == '\t')
            return false;
    }
    return true;
}

static bool IsSafeDevicePath(const std::string& value)
{
    if (value.empty() || value.size() > 260) return false;
    for (char c : value)
    {
        if (c == '"' || c == '\0' || c == '\r' || c == '\n' || c == '\t')
            return false;
    }
    return true;
}

static bool IsValidRoleConfig(const ProviderRoleConfig& role)
{
    if (!IsSafeRoleToken(role.file, 120)) return false;
    if (role.file == "." || role.file == "..") return false;
    if (!IsValidSha256(role.sha256)) return false;
    if (!IsSafeRoleToken(role.service, 120)) return false;
    if (!role.device.empty() && !IsSafeDevicePath(role.device)) return false;
    return true;
}

bool ProviderSetConfig(const ProviderConfig& config)
{
    if (!config.Complete() ||
        !IsValidRoleConfig(config.reader) ||
        !IsValidRoleConfig(config.writer) ||
        !IsValidRoleConfig(config.oracle))
    {
        g_providerConfig = ProviderConfig{};
        g_providerConfigSet = false;
        return false;
    }
    g_providerConfig = config;
    g_providerConfigSet = true;
    return true;
}

const ProviderConfig& ProviderConfigState()
{
    return g_providerConfig;
}

// --------------------------------------------------------------------------
// SCM bring-up
// --------------------------------------------------------------------------

static const char* DriversFolder()
{
    MAPLOAD_OBF(kFolderLiteral, "verified_mw1_export\\drivers");
    static char folder[sizeof(kFolderLiteral.b)] = {};
    if (!folder[0]) kFolderLiteral.Decode(folder);
    return folder;
}

// Open and read one candidate provider file once, then compare the whole-file
// SHA-256 against its configured pin. 0 = absent (or directory), 1 = present
// and hash-valid, -1 = present but unreadable or hash-invalid.
static int ProviderCandidateState(const char* path, const char* expected)
{
    if (!expected || !*expected) return -1;

    inh::InhStatus openStatus = 0;
    HANDLE handle = inh::OpenReadFile(path, &openStatus);
    if (!handle)
    {
        if (openStatus == inh::kFileStatusObjectNameNotFound ||
            openStatus == inh::kFileStatusPathNotFound ||
            openStatus == inh::kFileStatusFileIsDirectory)
            return 0;
        LogProviderHashFailed();
        return -1;
    }

    std::vector<uint8_t> data;
    const bool readOk = inh::ReadAllFromHandle(handle, data);
    inh::CloseNtHandle(handle);
    if (!readOk || data.empty() || data.size() > 16 * 1024 * 1024)
    {
        if (!data.empty()) SecureZeroMemory(data.data(), data.size());
        LogProviderHashFailed();
        return -1;
    }

    uint8_t digest[32] = {};
    inh::Sha256(data.data(), data.size(), digest);
    SecureZeroMemory(data.data(), data.size());

    char actual[65] = {};
    MAPLOAD_DECODE_STR(hexByteFmt, "%02x");
    for (uint32_t i = 0; i < sizeof(digest); ++i)
        inh::FormatS(actual + 2 * i, 3, hexByteFmt, digest[i]);

    if (_stricmp(actual, expected) != 0)
    {
        LogProviderHashFailed();
        return -1;
    }
    return 1;
}

// Resolve one provider file. Order: MAPLOAD_DRIVER_DIR, then
// %ProgramFiles%\mapload\providers, then <exeDir>\verified_mw1_export\drivers.
// Non-job development builds also try <root>\mapload\resources and the
// verified_mw1_export\drivers package under <root> and cwd.
static BOOL ResolveDriverPath(const char* file, const char* sha256, char* out, size_t outlen)
{
    // Explicit operator override wins.
    MAPLOAD_OBF(kDriverDirEnv, "MAPLOAD_DRIVER_DIR");
    MAPLOAD_OBF(kProviderPath, "%s\\mapload\\providers\\%s");
    MAPLOAD_DECODE_STR(path2Fmt, "%s\\%s");
    MAPLOAD_DECODE_STR(path3Fmt, "%s\\%s\\%s");
    MAPLOAD_DECODE_STR(resourcePathFmt, "%s\\mapload\\resources\\%s");
    const std::string driverDirEnv = kDriverDirEnv.Str();
    const std::string providerPath = kProviderPath.Str();
    char override[MAX_PATH] = {};
    if (inh::GetEnvironmentVariableA(driverDirEnv.c_str(), override, sizeof(override)) > 0)
    {
        inh::FormatS(out, outlen, path2Fmt, override, file);
        const int state = ProviderCandidateState(out, sha256);
        if (state != 0) return state > 0;
    }

    // Prefer the stable, admin-only package under ProgramFiles.
    char programFiles[MAX_PATH] = {};
    char programFilesEnv[sizeof(kProgramFilesLit.b)];
    kProgramFilesLit.Decode(programFilesEnv);
    if (inh::GetEnvironmentVariableA(programFilesEnv, programFiles, sizeof(programFiles)) > 0)
    {
        inh::FormatS(out, outlen, providerPath.c_str(), programFiles, file);
        const int state = ProviderCandidateState(out, sha256);
        if (state != 0) return state > 0;
    }

    // A portable drop-in package puts the drivers next to the exe:
    //   <exeDir>\verified_mw1_export\drivers\<file>
    {
        char exe[MAX_PATH] = {};
        if (ModuleFileNameA(exe, MAX_PATH))
        {
            if (char* sep = strrchr(exe, '\\')) *sep = 0;
            inh::FormatS(out, outlen, path3Fmt, exe, DriversFolder(), file);
            const int state = ProviderCandidateState(out, sha256);
            if (state != 0) return state > 0;
        }
    }

#ifndef MAPLOAD_JOB_ONLY
    char root[MAX_PATH];
    WorkspaceRoot(root, sizeof(root));

    // Source-tree provider package: <root>\mapload\resources\<file>.
    inh::FormatS(out, outlen, resourcePathFmt, root, file);
    {
        const int state = ProviderCandidateState(out, sha256);
        if (state != 0) return state > 0;
    }

    const char* bases[] = { root, "." };
    for (const char* base : bases)
    {
        inh::FormatS(out, outlen, path3Fmt, base, DriversFolder(), file);
        const int state = ProviderCandidateState(out, sha256);
        if (state != 0) return state > 0;
    }
#endif

    // The signed provider package must exist at one of the external paths
    // above; otherwise resolution fails closed.
    return FALSE;
}

// Historical staging name shape: <staging>\mapload_<pid>_<32hex>_<resource>.sys,
// where <staging> was %TEMP% or %ProgramFiles%\mapload\providers. A service left
// by an earlier loader has the same resource suffix but a different pid/hex.
// Recognize that shape so the next run can adopt and remove it.
static const char* LoaderStagedResource(const char* path)
{
    const char* base = strrchr(path, '\\');
    if (!base) return nullptr;
    ++base;
    MAPLOAD_OBF(kStagePrefix, "mapload_");
    if (_strnicmp(base, kStagePrefix.Str().c_str(), 8) != 0) return nullptr;

    const char* p = base + 8;
    int underscores = 0;
    for (; *p; ++p)
    {
        if (*p == '_' && ++underscores == 2)
            return p + 1;               // skip pid and 32-hex fields
    }
    return nullptr;
}

static bool IsLoaderSiblingUnder(const char* candidate, const char* expected,
                                 const char* directory)
{
    const size_t n = strlen(directory);
    if (!n) return false;
    if (_strnicmp(candidate, directory, n) != 0 ||
        _strnicmp(expected, directory, n) != 0)
        return false;

    const char* a = LoaderStagedResource(candidate);
    const char* b = LoaderStagedResource(expected);
    return a && b && _stricmp(a, b) == 0;
}

static bool IsLoaderStagingSibling(const char* candidate, const char* expected)
{
    char temp[MAX_PATH] = {};
    const DWORD n = inh::GetTempPathA(temp, MAX_PATH);
    if (n && n < MAX_PATH && IsLoaderSiblingUnder(candidate, expected, temp))
        return true;

    char programFiles[MAX_PATH] = {};
    char programFilesEnv[sizeof(kProgramFilesLit.b)];
    kProgramFilesLit.Decode(programFilesEnv);
    if (inh::GetEnvironmentVariableA(programFilesEnv, programFiles,
                                sizeof(programFiles)) == 0)
        return false;

    char providers[MAX_PATH] = {};
    MAPLOAD_OBF(kProviderPrefix, "%s\\mapload\\providers\\");
    if (inh::FormatTruncate(providers, sizeof(providers),
                            kProviderPrefix.Str().c_str(), programFiles) < 0)
        return false;
    return IsLoaderSiblingUnder(candidate, expected, providers);
}

// Classify a service ImagePath against the loader-resolved provider path after
// stripping an NT/\\?\ prefix and surrounding quotes. Returns 0 (mismatch,
// logged), 1 (exact path), or 2 (stale loader staging sibling).
constexpr int kServicePathMismatch = 0;
constexpr int kServicePathExact = 1;
constexpr int kServicePathStaging = 2;
static int ServicePathMatch(const char* path, const char* binPath,
                            char* outPath = nullptr, size_t outLen = 0)
{
    if (!path || !binPath) return kServicePathMismatch;
    MAPLOAD_DECODE_STR(ntPathPrefix, "\\??\\");
    MAPLOAD_DECODE_STR(win32PathPrefix, "\\\\?\\");
    if (_strnicmp(path, ntPathPrefix, 4) == 0)
        path += 4;
    else if (_strnicmp(path, win32PathPrefix, 4) == 0)
        path += 4;

    size_t length = strlen(path);
    if (length >= 2 && path[0] == '"' && path[length - 1] == '"')
    {
        ++path;
        length -= 2;
    }

    if (outPath && outLen)
        strcpy_s(outPath, outLen, path);

    const size_t expected = strlen(binPath);
    const bool exact = length == expected &&
                       _strnicmp(path, binPath, length) == 0;
    const int result = exact ? kServicePathExact
        : (IsLoaderStagingSibling(path, binPath) ? kServicePathStaging
                                                  : kServicePathMismatch);
    if (result == kServicePathMismatch)
        MAPLOAD_LOGF("[!] service image path mismatch: '%s' != '%s'", path, binPath);
    return result;
}

// Stop + unload one provider service and delete its key. TRUE only when the
// name is gone (or was never installed). A same-named key whose ImagePath is
// not binPath belongs to someone else and is left installed: name alone is not
// an identity.
static BOOL ServiceStopAndDelete(const char* name, const char* binPath)
{
    char imagePath[MAX_PATH + 128] = {};
    inh::InhStatus openStatus = 0;
    if (!inh::QueryServiceImagePathStatus(name, imagePath, sizeof(imagePath),
                                          &openStatus))
    {
        if (openStatus == inh::kStatusObjectNameNotFound) return TRUE;
        LogServiceFailed();
        return FALSE;
    }

    char normalized[MAX_PATH + 128] = {};
    const int match = ServicePathMatch(imagePath, binPath, normalized,
                                       sizeof(normalized));
    if (match == kServicePathMismatch)
    {
        LogServiceImageMismatch(name);
        return FALSE;
    }
    const bool staleStaging = match == kServicePathStaging;

    BOOL ok = TRUE;
    const inh::InhStatus unloadStatus = inh::UnloadDriverService(name);
    ProxyInvalidateCache();
    if (unloadStatus != 0 && unloadStatus != inh::kStatusObjectNameNotFound)
    {
        LogServiceFailed();
        ok = FALSE;
    }

    // The unload is asynchronous. Wait for the driver image to leave the kernel
    // module list before deleting the key or a stale staging image: a loaded
    // driver keeps its image section open (DeleteFile -> ERROR_SHARING_VIOLATION).
    bool stopped = false;
    for (int i = 0; i < 50; ++i)                  // 5 s
    {
        if (!inh::IsDriverLoaded(normalized))
        {
            stopped = true;
            break;
        }
        inh::SleepMs(100);
    }

    if (!stopped)
    {
        // Do not delete a key whose driver is still loaded: the next
        // NtLoadDriver would collide with the resident image.
        LogServiceFailed();
        ok = FALSE;
        return ok;
    }

    // Delete the key and verify the name is really gone.
    bool gone = false;
    for (int i = 0; i < 50 && !gone; ++i)
    {
        if (inh::DeleteServiceKey(name))
        {
            gone = true;
            break;
        }
        inh::SleepMs(100);
    }
    if (!gone)
    {
        LogServiceFailed();
        ok = FALSE;
    }

    if (staleStaging && ok)
    {
        if (!(inh::DeleteFile(normalized) ||
              inh::LastErrorValue() == ERROR_FILE_NOT_FOUND))
            LogServiceFailed();
    }
    return ok;
}

struct ActiveService
{
    std::string name;
    std::string path;          // provider path resolved and hash-verified at bring-up
    bool Loaded = false;       // this run called NtLoadDriver and must unload it
    bool CreatedKey = false;   // this run created the service key and must delete it
    bool Adopted = false;      // exact-path key already present (prior run residue)

    bool Unloads() const { return Loaded || Adopted; }
    bool DeletesKey() const { return CreatedKey || Adopted; }
    bool Owned() const { return Unloads() || DeletesKey(); }
};

static bool LoadServiceWithRetry(const char* name, const char* path)
{
    for (int attempt = 0; attempt < 5; ++attempt)
    {
        const inh::InhStatus status = inh::LoadDriverService(name);
        if (status == 0 ||
            (status == inh::kStatusImageAlreadyLoaded &&
             inh::IsDriverLoaded(path)))
            return true;
        inh::SleepMs(100);
    }
    return false;
}

// Bring up one provider service with state-restoring ownership:
//   - exact path + already loaded: adopt it untouched;
//   - exact path + key exists but not loaded: load it, unload only at teardown;
//   - key missing: create key + load it, unload and delete at teardown;
//   - different image: refuse and leave untouched;
//   - stale loader staging sibling: remove it, then create a fresh service.
static BOOL ServiceEnsure(const char* name, const char* path, ActiveService* out)
{
    if (!out) return FALSE;
    *out = ActiveService{};
    out->name = name ? name : "";
    if (!path || !*path)
    {
        LogServiceFailed();
        return FALSE;
    }
    out->path = path;

    // One volatile create probe covers both cases: a clean run creates the key
    // directly without a separate failing open, while an existing key is
    // opened untouched for the exact-path adoption check.
    char imagePath[MAX_PATH + 128] = {};
    for (int pass = 0; pass < 2; ++pass)
    {
        ULONG disposition = 0;
        HANDLE existingKey = nullptr;
        if (!inh::EnsureServiceKey(name, path, &disposition, &existingKey))
        {
            MAPLOAD_LOGF("[-] CreateService(%s) failed (err %lu)", name, inh::LastErrorValue());
            return FALSE;
        }

        if (disposition == inh::kRegCreatedNewKey)
        {
            if (!LoadServiceWithRetry(name, path))
            {
                LogServiceFailed();
                inh::DeleteServiceKey(name);
                return FALSE;
            }
            ProxyInvalidateCache();
            LogServiceReady(name);
            out->Loaded = true;
            out->CreatedKey = true;
            return TRUE;
        }

        if (!existingKey)
        {
            LogServiceFailed();
            return FALSE;
        }
        const bool queried = inh::QueryServiceImagePathFromKey(
            existingKey, imagePath, sizeof(imagePath));
        inh::CloseNtHandle(existingKey);
        if (!queried)
        {
            LogServiceFailed();
            return FALSE;
        }

        char normalized[MAX_PATH + 128] = {};
        const int match = ServicePathMatch(imagePath, path, normalized,
                                           sizeof(normalized));
        if (match == kServicePathMismatch)
        {
            LogServiceImageMismatch(name);
            return FALSE;
        }

        if (match == kServicePathExact)
        {
            // Exact-path key under a loader-resolved provider path: treat any
            // already-loaded driver or leftover key as prior-run residue so
            // teardown unloads it and deletes the key.
            out->Adopted = true;
            if (inh::IsDriverLoaded(path))
            {
                LogServiceReady(name);
                return TRUE;
            }
            if (!LoadServiceWithRetry(name, path))
            {
                LogServiceFailed();
                return FALSE;
            }
            ProxyInvalidateCache();
            LogServiceReady(name);
            out->Loaded = true;
            return TRUE;
        }

        // A staging-sibling service left by an older loader layout is stale
        // loader state, not a foreign service: remove it before creating fresh.
        if (!ServiceStopAndDelete(name, path))
        {
            LogServiceFailed();
            return FALSE;
        }
    }
    LogServiceFailed();
    return FALSE;
}

// --------------------------------------------------------------------------
// the single candidate
// --------------------------------------------------------------------------

struct Candidate {
    std::string label;
    ProviderRoleConfig reader;
    ProviderRoleConfig writer;
    ProviderRoleConfig oracle;
};

static Candidate MakePteWinCandidate()
{
    return Candidate{PteWinName(), g_providerConfig.reader,
                     g_providerConfig.writer, g_providerConfig.oracle};
}

static std::vector<std::string> g_requestedList;

static std::vector<ActiveService> g_activeServices;
static HANDLE g_prearmWatchProcess = nullptr;
static uint32_t g_prearmWatchParentPid = 0;
static bool g_keepProvider = false;
static bool g_armJobCleanup = false;

// Release state for one owned service during teardown. A key opened for
// validation with DELETE access is kept open through the unload wait so the
// delete uses the same handle after the image leaves the kernel module list.
struct ServiceReleaseState
{
    const ActiveService* svc = nullptr;
    HANDLE key = nullptr;
    bool deleteAccess = false;
    bool validated = false;
    bool unloadIssued = false;
    bool stopped = false;
    bool keyAbsent = false;
    bool ok = true;
};

// Stop/delete every service this run has brought up, even on a partial bring-up.
// Unlike ProviderCleanupServices this ignores --keep-provider: a failed bring-up
// must not leave a half-owned service or staging file behind. ImagePath
// validation and unload happen for all services first; one kernel module-list
// query per wait step then covers every pending unload. Uses the path cached at
// bring-up instead of re-resolving/re-hashing the provider files.
static void ReleaseActiveServices()
{
    ServiceReleaseState states[3] = {};
    int count = 0;
    for (const ActiveService& svc : g_activeServices)
    {
        if (!svc.Owned() || count >= 3) continue;
        states[count].svc = &svc;
        ++count;
    }

    for (int i = 0; i < count; ++i)
    {
        ServiceReleaseState& st = states[i];
        const ActiveService& svc = *st.svc;
        if (svc.path.empty())
        {
            st.ok = false;
            continue;
        }
        const char* path = svc.path.c_str();

        // Open once for both ImagePath validation and deletion when DELETE
        // access is available; fall back to read-only so the driver can still
        // be unloaded if deletion is not permitted.
        HANDLE key = nullptr;
        inh::InhStatus openStatus = 0;
        if (svc.DeletesKey())
        {
            openStatus = inh::OpenServiceKeyStatus(svc.name.c_str(),
                                                   inh::kKeyReadDelete, &key);
            if (openStatus == 0 && key)
                st.deleteAccess = true;
            else if (openStatus != inh::kStatusObjectNameNotFound)
            {
                if (key) inh::CloseNtHandle(key);
                key = nullptr;
                openStatus = inh::OpenServiceKeyStatus(svc.name.c_str(),
                                                       inh::kKeyRead, &key);
            }
        }
        else
        {
            openStatus = inh::OpenServiceKeyStatus(svc.name.c_str(),
                                                   inh::kKeyRead, &key);
        }
        if (openStatus == inh::kStatusObjectNameNotFound)
        {
            st.keyAbsent = true;
            continue;
        }
        if (openStatus != 0 || !key)
        {
            st.ok = false;
            continue;
        }

        char imagePath[MAX_PATH + 128] = {};
        if (!inh::QueryServiceImagePathFromKey(key, imagePath, sizeof(imagePath)))
        {
            inh::CloseNtHandle(key);
            st.ok = false;
            continue;
        }
        char normalized[MAX_PATH + 128] = {};
        if (ServicePathMatch(imagePath, path, normalized, sizeof(normalized)) !=
            kServicePathExact)
        {
            LogServiceImageMismatch(svc.name.c_str());
            inh::CloseNtHandle(key);
            st.ok = false;
            continue;
        }

        st.key = key;
        st.validated = true;
        if (svc.Unloads())
        {
            const inh::InhStatus unloadStatus =
                inh::UnloadDriverService(svc.name.c_str());
            ProxyInvalidateCache();
            if (unloadStatus != 0 && unloadStatus != inh::kStatusObjectNameNotFound)
                st.ok = false;
            st.unloadIssued = true;
        }
    }

    bool anyPending = false;
    for (int i = 0; i < count; ++i)
        if (states[i].validated && states[i].unloadIssued)
        {
            anyPending = true;
            break;
        }
    if (anyPending)
    {
        // The unload is asynchronous: wait for every image to leave the kernel
        // module list before deleting its key. One module-list query covers
        // all pending drivers per wait step.
        for (int attempt = 0; attempt < 50; ++attempt)     // 5 s
        {
            std::vector<inh::InhRtlProcessModuleInformation> modules;
            const bool queryOk = inh::QueryKernelModules(modules);
            bool anyLoaded = false;
            for (int i = 0; i < count; ++i)
            {
                ServiceReleaseState& st = states[i];
                if (!st.validated || !st.unloadIssued) continue;
                st.stopped = !queryOk ||
                    !inh::IsDriverPathInModules(modules, st.svc->path.c_str());
                if (!st.stopped) anyLoaded = true;
            }
            if (!anyLoaded) break;
            inh::SleepMs(100);
        }
    }

    for (int i = 0; i < count; ++i)
    {
        ServiceReleaseState& st = states[i];
        const ActiveService& svc = *st.svc;
        if (!st.keyAbsent && st.validated)
        {
            if (st.unloadIssued && !st.stopped)
            {
                st.ok = false;
            }
            else if (svc.DeletesKey())
            {
                bool gone = false;
                if (st.deleteAccess && st.key)
                {
                    auto DeleteKey = inh::NtDeleteKeyFn();
                    const inh::InhStatus status =
                        DeleteKey ? DeleteKey(st.key) : (inh::InhStatus)0xC0000001;
                    inh::CloseNtHandle(st.key);
                    st.key = nullptr;
                    if (status == 0)
                        gone = !inh::ServiceKeyExists(svc.name.c_str());
                }
                else if (st.key)
                {
                    inh::CloseNtHandle(st.key);
                    st.key = nullptr;
                }
                for (int retry = 0; retry < 50 && !gone; ++retry)
                {
                    if (inh::DeleteServiceKey(svc.name.c_str()))
                    {
                        gone = true;
                        break;
                    }
                    inh::SleepMs(100);
                }
                if (!gone) st.ok = false;
            }
        }
        if (st.key) inh::CloseNtHandle(st.key);
        if (st.ok)
            MAPLOAD_LOGF("[+] provider service released: %s (unloaded=%d deleted_key=%d)",
                svc.name.c_str(), svc.Unloads() ? 1 : 0,
                svc.DeletesKey() ? 1 : 0);
        else
            LogServiceFailed();
    }
    g_activeServices.clear();
}

static IProvider* g_provider = nullptr;
MAPLOAD_OBF(kNoProviderLabelLit, "(none)");
static const std::string kNoProviderLabel = kNoProviderLabelLit.Str();
static std::string g_label = kNoProviderLabel;

static void ProxyShutdown()
{
    if (g_provider) g_provider->Shutdown();
    g_provider = nullptr;
    g_label = kNoProviderLabel;
}
static BOOL ProxyReadVA(uint64_t kva, void* dst, uint32_t len)
{ return g_provider ? g_provider->ReadVA(kva, dst, len) : FALSE; }
static BOOL ProxyReadPages(const uint64_t* kvas, uint32_t pages, void* dst)
{ return g_provider && g_provider->ReadPages
             ? g_provider->ReadPages(kvas, pages, dst) : FALSE; }
static BOOL ProxyWriteVA(uint64_t kva, const void* src, uint32_t len)
{ return g_provider ? g_provider->WriteVA(kva, src, len) : FALSE; }
#ifndef MAPLOAD_JOB_ONLY
static BOOL ProxyTranslateVA(uint64_t kva, uint64_t* pa)
{ return g_provider && g_provider->TranslateVA
             ? g_provider->TranslateVA(kva, pa) : FALSE; }
#endif
static BOOL ProxyBootPages(void** user, uint64_t pas[2])
{ return (g_provider && g_provider->BootPages)
             ? g_provider->BootPages(user, pas) : FALSE; }
static uint64_t ProxyMapKernelPages(const uint64_t* pas, uint32_t pages, const uint8_t* modes)
{ return g_provider && g_provider->MapKernelPages
             ? g_provider->MapKernelPages(pas, pages, modes) : 0; }
static BOOL ProxyUnmapKernelPages(uint64_t kva, uint32_t pages)
{ return g_provider && g_provider->UnmapKernelPages
             ? g_provider->UnmapKernelPages(kva, pages) : FALSE; }
static void* ProxyMapUserPage(uint64_t kva, uint32_t* slot)
{ return (g_provider && g_provider->MapUserPage)
             ? g_provider->MapUserPage(kva, slot) : nullptr; }
static BOOL ProxyUnmapUserPage(uint32_t slot)
{ return (g_provider && g_provider->UnmapUserPage)
             ? g_provider->UnmapUserPage(slot) : FALSE; }
static BOOL ProxyMapUserPagePair(uint64_t kva0, uint64_t kva1,
                                 void** page0, void** page1,
                                 uint32_t* slot0, uint32_t* slot1)
{ return (g_provider && g_provider->MapUserPagePair)
             ? g_provider->MapUserPagePair(kva0, kva1, page0, page1,
                                           slot0, slot1) : FALSE; }
static BOOL ProxyUnmapUserPagePair(uint32_t slot0, uint32_t slot1)
{ return (g_provider && g_provider->UnmapUserPagePair)
             ? g_provider->UnmapUserPagePair(slot0, slot1) : FALSE; }
static uint32_t ProxySlotsRemaining()
{ return (g_provider && g_provider->SlotsRemaining)
             ? g_provider->SlotsRemaining() : 0; }
static void ProxyInvalidateCache()
{ if (g_provider && g_provider->InvalidateCache)
      g_provider->InvalidateCache(); }

static IProvider g_proxy = {
    PteWinName(),
    nullptr, &ProxyShutdown, &ProxyReadVA, &ProxyReadPages,
    &ProxyWriteVA,
#ifndef MAPLOAD_JOB_ONLY
    &ProxyTranslateVA,
#endif
    &ProxyBootPages, &ProxyMapKernelPages,
    &ProxyUnmapKernelPages, &ProxyMapUserPage, &ProxyUnmapUserPage,
    &ProxyMapUserPagePair, &ProxyUnmapUserPagePair,
    &ProxySlotsRemaining, &ProxyInvalidateCache
};

static BOOL TryBringUp(const Candidate& c)
{
    MAPLOAD_LOGF("[*] provider candidate: %s", c.label.c_str());

    g_activeServices.clear();

    const ProviderRoleConfig* roles[3] = {&c.reader, &c.writer, &c.oracle};
    const char* svcs[3] = {c.reader.service.c_str(), c.writer.service.c_str(),
                           c.oracle.service.c_str()};
    char resolved[3][MAX_PATH + 128] = {};
    for (int i = 0; i < 3; ++i)
    {
        if (!ResolveDriverPath(roles[i]->file.c_str(), roles[i]->sha256.c_str(),
                               resolved[i], sizeof(resolved[i])))
        {
            LogServiceFailed();
            return FALSE;
        }
    }

    auto Ensure = [&](const char* svc, const char* path) -> bool
    {
        ActiveService state{};
        if (!ServiceEnsure(svc, path, &state)) return false;
        if (state.Owned()) g_activeServices.push_back(state);
        return true;
    };

    if (g_armJobCleanup && !ProviderStartPrearmWatch())
        MAPLOAD_LOGF("[!] prearm cleanup fallback: unavailable");

    if (!Ensure(svcs[0], resolved[0]) ||
        !Ensure(svcs[1], resolved[1]) ||
        !Ensure(svcs[2], resolved[2]))
    {
        ReleaseActiveServices();
        return FALSE;
    }

    auto* provider = ptewin::Make();
    if (!provider->Init())
    {
        LogProviderFailed();
        provider->Shutdown();
        ReleaseActiveServices();
        return FALSE;
    }

    g_provider = provider;
    g_label = c.label;
    return TRUE;
}

void ProviderRequestList(const char* csv)
{
    g_requestedList.clear();
    if (!csv) return;

    std::string token;
    for (const char* p = csv; ; ++p)
    {
        const char c = *p;
        if (c == ',' || c == ';' || c == 0)
        {
            size_t first = token.find_first_not_of(" \t\r\n");
            size_t last  = token.find_last_not_of(" \t\r\n");
            if (first != std::string::npos)
                g_requestedList.push_back(token.substr(first, last - first + 1));
            token.clear();
            if (c == 0) break;
        }
        else
        {
            token.push_back(c);
        }
    }
}

int ProviderCount(void) { return static_cast<int>(g_requestedList.size()); }
bool ProviderServicesActive(void) { return !g_activeServices.empty(); }

const char* ProviderAt(int index)
{
    if (index < 0 || index >= static_cast<int>(g_requestedList.size()))
        return nullptr;
    return g_requestedList[static_cast<size_t>(index)].c_str();
}

void ProviderSetKeep(bool keep) { g_keepProvider = keep; }
bool ProviderKeep(void) { return g_keepProvider; }
void ProviderSetJobCleanup(bool enable) { g_armJobCleanup = enable; }
bool ProviderJobCleanup(void) { return g_armJobCleanup; }
bool ProviderAdoptedResidue(void)
{
    for (const ActiveService& svc : g_activeServices)
        if (svc.Adopted) return true;
    return false;
}

IProvider* ProviderPick(void)
{
    // The provider is resident after DriverInit. Callers such as kmap::Alloc
    // resolve the proxy repeatedly; do not try to SCM-bind the services again.
    if (g_provider) return &g_proxy;

    // Only one provider exists; the requested alias does not change the
    // single configured candidate.
    if (!g_providerConfigSet) return nullptr;
    return TryBringUp(MakePteWinCandidate()) ? &g_proxy : nullptr;
}

const char* ProviderName() { return g_label.c_str(); }

void ProviderShutdown() { ProxyShutdown(); }

void ProviderCleanupServices(void)
{
    if (g_keepProvider)
    {
        // The services keep their image files open, so those files must stay in
        // place as well.
        return;
    }

    // Services first, files second: a loaded driver keeps its image section
    // open, so deleting a provider's backing .sys before its service is gone
    // fails. ReleaseActiveServices uses each service's bring-up resolved path,
    // so the stop/delete is bound to the exact path this process installed, not
    // just the name.
    ReleaseActiveServices();
}

static void PrearmWatchCleanupServices()
{
    if (!g_providerConfigSet) return;
    const ProviderRoleConfig* roles[3] = {&g_providerConfig.reader,
                                          &g_providerConfig.writer,
                                          &g_providerConfig.oracle};
    for (int i = 0; i < 3; ++i)
    {
        char path[MAX_PATH + 128] = {};
        if (!ResolveDriverPath(roles[i]->file.c_str(), roles[i]->sha256.c_str(),
                               path, sizeof(path))) continue;
        ServiceStopAndDelete(roles[i]->service.c_str(), path);
    }
}

// The watcher reads its parent PID from a copied, build-keyed environment
// entry. Keeping the role off the command line avoids exposing a watcher option
// and parent PID in process-creation argv records; the parent block itself is
// never modified.
static void PrearmWatchEnvKey(char* Key, size_t KeyChars)
{
    if (!Key || KeyChars == 0) return;
    Key[0] = 0;
    if (KeyChars < 11) return;
    Key[0] = 'K';
    Key[1] = 'f';
    for (size_t i = 0; i < 8; ++i)
    {
        const uint8_t Nibble = static_cast<uint8_t>(
            (obf::kSeed >> (28 - static_cast<unsigned>(i) * 4)) & 0xF);
        Key[2 + i] = static_cast<char>(Nibble < 10 ? '0' + Nibble
                                                   : 'a' + (Nibble - 10));
    }
    Key[10] = 0;
}

bool ProviderPrearmWatchInvocation()
{
    char key[11] = {};
    PrearmWatchEnvKey(key, sizeof(key));
    if (!key[0]) return false;
    char value[24] = {};
    const size_t length = inh::GetEnvironmentVariableA(key, value, sizeof(value));
    if (!length || length >= sizeof(value)) return false;

    uint64_t pid = 0;
    for (size_t i = 0; i < length; ++i)
    {
        unsigned digit = 0;
        const char c = value[i];
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
        else return false;
        pid = (pid << 4) | digit;
        if (pid > 0xFFFFFFFFull) return false;
    }
    if (!pid) return false;

    auto Query = inh::NtQueryInformationProcessFn();
    if (!Query) return false;
    inh::InhProcessBasicInformation info{};
    ULONG returned = 0;
    if (Query(inh::CurrentProcessHandle(), 0 /* ProcessBasicInformation */,
              &info, sizeof(info), &returned) != 0)
        return false;
    if (info.InheritedFromUniqueProcessId != static_cast<ULONG_PTR>(pid))
        return false;
    g_prearmWatchParentPid = static_cast<uint32_t>(pid);
    return true;
}

bool ProviderStartPrearmWatch(void)
{
    if (g_prearmWatchProcess) return true;
    char exe[MAX_PATH] = {};
    if (!ModuleFileNameA(exe, sizeof(exe)) || !exe[0]) return false;
    MAPLOAD_OBF(kWatchCmdFmt, "\"%s\"");
    char cmd[sizeof(exe) + 16] = {};
    const std::string cmdFmt = kWatchCmdFmt.Str();
    if (inh::FormatTruncate(cmd, sizeof(cmd), cmdFmt.c_str(), exe) < 0)
        return false;

    char key[11] = {};
    PrearmWatchEnvKey(key, sizeof(key));
    if (!key[0]) return false;
    char pidHex[16] = {};
    uint32_t pid = inh::CurrentProcessId();
    size_t pidDigits = 0;
    for (uint32_t v = pid; v && pidDigits < sizeof(pidHex) - 1; v >>= 4)
    {
        const uint8_t nibble = static_cast<uint8_t>(v & 0xF);
        pidHex[pidDigits++] = static_cast<char>(
            nibble < 10 ? '0' + nibble : 'a' + (nibble - 10));
    }
    if (!pidDigits) return false;
    for (size_t i = 0; i < pidDigits / 2; ++i)
    {
        const char t = pidHex[i];
        pidHex[i] = pidHex[pidDigits - 1 - i];
        pidHex[pidDigits - 1 - i] = t;
    }

    wchar_t entry[48] = {};
    size_t entryPos = 0;
    for (size_t i = 0; key[i] && entryPos + 1 < sizeof(entry) / sizeof(entry[0]); ++i)
        entry[entryPos++] = static_cast<wchar_t>(static_cast<unsigned char>(key[i]));
    if (entryPos + 1 >= sizeof(entry) / sizeof(entry[0])) return false;
    entry[entryPos++] = L'=';
    for (size_t i = 0; pidHex[i] && entryPos + 1 < sizeof(entry) / sizeof(entry[0]); ++i)
        entry[entryPos++] = static_cast<wchar_t>(static_cast<unsigned char>(pidHex[i]));
    entry[entryPos] = 0;

    HANDLE process = nullptr;
    HANDLE thread = nullptr;
    inh::InhStatus status = 0;
    if (!inh::CreateProcessInHouse(exe, cmd, false, &process, &thread, nullptr,
                                   &status, entry) || !process)
        return false;
    if (thread) inh::CloseNtHandle(thread);
    g_prearmWatchProcess = process;
    MAPLOAD_LOGF("[+] prearm cleanup fallback: active");
    return true;
}

void ProviderStopPrearmWatch(void)
{
    HANDLE process = g_prearmWatchProcess;
    g_prearmWatchProcess = nullptr;
    if (!process) return;
    auto Terminate = inh::NtTerminateProcessFn();
    if (Terminate) Terminate(process, 0);
    inh::CloseNtHandle(process);
    MAPLOAD_LOGF("[+] prearm cleanup fallback: disarmed");
}

int ProviderRunPrearmWatch()
{
    LogSetQuiet(true);

    // ProviderPrearmWatchInvocation validated and cached the creating loader
    // PID from InheritedFromUniqueProcessId, keeping it out of the child argv.
    const uint64_t pid = g_prearmWatchParentPid;
    if (!pid) return 1;

    const char* loadPriv = PrivilegeName(false);
    auto CleanupServices = [&]()
    {
        // Service stop/delete needs SeLoadDriverPrivilege; enable it only for
        // the cleanup attempt, not while waiting on the parent process.
        const bool enabled = EnablePrivilege(loadPriv);
        PrearmWatchCleanupServices();
        if (enabled) RestorePrivilege(loadPriv);
    };

    HANDLE parent = inh::OpenProcessById(static_cast<uint32_t>(pid), SYNCHRONIZE);
    if (!parent)
    {
        if (inh::LastErrorValue() != ERROR_ACCESS_DENIED)
            CleanupServices();
        return 0;
    }

    const inh::InhStatus waitStatus = inh::WaitForObject(parent, 30000);
    inh::CloseNtHandle(parent);
    if (waitStatus == 0)
        CleanupServices();
    return 0;
}

} // namespace mapload
