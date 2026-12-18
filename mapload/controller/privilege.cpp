// ---------------------------------------------------------------------------
// mapload/controller/privilege.cpp - token privilege enablement and restore.
//
// Two privileges matter here:
//   SeLoadDriverPrivilege  service creation/start and cleanup for the provider
//                          drivers, and the configured writer physical copy
//   SeDebugPrivilege       configured reader device open (IRP_MJ_CREATE),
//                          enabled and restored by the provider around the
//                          Init leak phase
//
// An elevated token normally holds them disabled; enabling is a separate step.
// NtAdjustPrivilegesToken reports STATUS_NOT_ALL_ASSIGNED when the token does
// not hold a privilege, so that status is checked before the enable is logged.
//
// Every successful enable is tracked and disabled again by RestorePrivileges()
// when the loader returns. A process exit would drop the token anyway, but
// restoring keeps the loader's own token footprint consistent while it runs.
// Enabling a privilege that is already tracked is a no-op (no duplicate token
// adjust and no duplicate enabled log).
// ---------------------------------------------------------------------------
#include <windows.h>
#include "controller.h"
#include "pure.h"
#include "inhouse_ntdll.h"

namespace mapload {

static void LogPrivilegeFailed()
{
    MAPLOAD_LOGF("[-] privilege failed");
}

void LogLoaderMessage(uint32_t kind, const char* text)
{
    switch (kind)
    {
    case kLoaderLogProviderFailed: MAPLOAD_LOGF("[-] provider failed"); break;
    case kLoaderLogHvciRefused: MAPLOAD_LOGF("[-] HVCI gate: refused"); break;
    case kLoaderLogPrivilegeUnavailable:
        MAPLOAD_LOGF("[!] privilege unavailable");
        break;
    case kLoaderLogServiceImageMismatch:
        MAPLOAD_LOGF("[!] service %s: image mismatch; left untouched", text);
        break;
    case kLoaderLogApcEntryFailed: MAPLOAD_LOGF("[-] APC entry: failed"); break;
    default: break;
    }
}

const char* LoaderName(uint32_t kind)
{
    static constexpr auto kLoadLit = obf::Make("SeLoadDriverPrivilege");
    static constexpr auto kDebugLit = obf::Make("SeDebugPrivilege");
    static constexpr auto kPteWinLit = obf::Make("pte-win");
    static char loadName[sizeof(kLoadLit.b)] = {};
    static char debugName[sizeof(kDebugLit.b)] = {};
    static char pteWinName[sizeof(kPteWinLit.b)] = {};
    switch (kind)
    {
    case kLoaderNameLoadDriverPrivilege:
        if (!loadName[0]) kLoadLit.Decode(loadName);
        return loadName;
    case kLoaderNameDebugPrivilege:
        if (!debugName[0]) kDebugLit.Decode(debugName);
        return debugName;
    case kLoaderNamePteWin:
        if (!pteWinName[0]) kPteWinLit.Decode(pteWinName);
        return pteWinName;
    default:
        return "";
    }
}

static constexpr int kMaxEnabledPrivileges = 8;
static constexpr size_t kPrivilegeNameCapacity = 48;
static char g_enabled[kMaxEnabledPrivileges][kPrivilegeNameCapacity] = {};
static int g_enabledCount = 0;

static int FindEnabled(const char* name)
{
    for (int i = 0; i < g_enabledCount; ++i)
        if (StrCmpIA(g_enabled[i], name) == 0) return i;
    return -1;
}

static bool AdjustPrivilege(const char* name, DWORD attributes, bool enabling)
{
    HANDLE token = inh::OpenProcessToken(
        inh::CurrentProcessHandle(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY);
    if (!token)
    {
        LogPrivilegeFailed();
        return false;
    }

    uint32_t luidLow = 0;
    bool ok = false;

    if (inh::LookupPrivilegeLuid(name, &luidLow))
    {
        const inh::InhStatus status = inh::AdjustTokenPrivilege(
            token, luidLow, (attributes & SE_PRIVILEGE_ENABLED) != 0);
        if (status == 0)
        {
            ok = true;
        }
        else if (status == inh::kStatusNotAllAssigned)
        {
            LogPrivilegeFailed();
        }
        else
        {
            LogPrivilegeFailed();
        }
    }
    else
    {
        inh::SetLastErrorValue(ERROR_NO_SUCH_PRIVILEGE);
        LogPrivilegeFailed();
    }

    inh::CloseNtHandle(token);
    if (ok)
    {
        if (enabling)
            MAPLOAD_LOGF("[+] privilege enabled: %s", name);
        else
            MAPLOAD_LOGF("[+] privilege restored: %s", name);
    }
    return ok;
}

bool EnablePrivilege(const char* name)
{
    if (!name) return false;
    // Already enabled by this process: keep the existing enable/tracking
    // instead of issuing a duplicate token adjust and enabled log.
    if (FindEnabled(name) >= 0) return true;
    if (!AdjustPrivilege(name, SE_PRIVILEGE_ENABLED, true))
        return false;

    if (g_enabledCount < kMaxEnabledPrivileges)
    {
        char* slot = g_enabled[g_enabledCount];
        size_t i = 0;
        while (name[i] && i + 1 < kPrivilegeNameCapacity)
        {
            slot[i] = name[i];
            ++i;
        }
        slot[i] = 0;
        ++g_enabledCount;
    }
    return true;
}

void RestorePrivileges()
{
    for (int i = 0; i < g_enabledCount; ++i)
        AdjustPrivilege(g_enabled[i], 0, false);
    for (int i = 0; i < g_enabledCount; ++i)
        g_enabled[i][0] = 0;
    g_enabledCount = 0;
}

void RestorePrivilege(const char* name)
{
    if (!name) return;
    const int index = FindEnabled(name);
    if (index < 0) return;
    if (!AdjustPrivilege(name, 0, false))
        return;
    for (int j = index; j + 1 < g_enabledCount; ++j)
    {
        size_t k = 0;
        do
        {
            g_enabled[j][k] = g_enabled[j + 1][k];
        } while (g_enabled[j + 1][k++]);
    }
    --g_enabledCount;
    g_enabled[g_enabledCount][0] = 0;
}

} // namespace mapload
