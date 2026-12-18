#pragma once
// ---------------------------------------------------------------------------
// mapload/controller - orchestration umbrella (controller.h).
// ---------------------------------------------------------------------------
#include <cstdio>
#include "obfuscated_literal.h"

namespace mapload {

// Non-HVCI gate: reads the DeviceGuard scenario state. Mirrors README section 8
// (msinfo32 crosscheck is the VM-side manual step; this is the hard fail-fast).
bool IsHvciAllowed();

// Shared log/name helpers so identical encoded literals live once across the
// loader's translation units.
enum LoaderLogKind : uint32_t
{
    kLoaderLogProviderFailed = 0,
    kLoaderLogHvciRefused = 1,
    kLoaderLogPrivilegeUnavailable = 2,
    kLoaderLogServiceImageMismatch = 3,
    kLoaderLogApcEntryFailed = 4,
};
void LogLoaderMessage(uint32_t kind, const char* text);
inline void LogProviderFailed()
{
    LogLoaderMessage(kLoaderLogProviderFailed, nullptr);
}
inline void LogHvciRefused()
{
    LogLoaderMessage(kLoaderLogHvciRefused, nullptr);
}
inline void LogPrivilegeUnavailable()
{
    LogLoaderMessage(kLoaderLogPrivilegeUnavailable, nullptr);
}
inline void LogServiceImageMismatch(const char* name)
{
    LogLoaderMessage(kLoaderLogServiceImageMismatch, name);
}
inline void LogApcEntryFailed()
{
    LogLoaderMessage(kLoaderLogApcEntryFailed, nullptr);
}

enum LoaderNameKind : uint32_t
{
    kLoaderNameLoadDriverPrivilege = 0,
    kLoaderNameDebugPrivilege = 1,
    kLoaderNamePteWin = 2,
};
const char* LoaderName(uint32_t kind);
inline const char* PrivilegeName(bool debug)
{
    return LoaderName(debug ? kLoaderNameDebugPrivilege
                            : kLoaderNameLoadDriverPrivilege);
}
inline const char* PteWinName() { return LoaderName(kLoaderNamePteWin); }

// Provider lifecycle. DriverInit (provider/forge_stub.cpp) owns the SCM load
// and device opens; the loader calls it before KfInit, and KfInit calls it
// again. ShutdownProvider tears the resident provider down and stops/deletes
// the services unless keep-provider was requested.
void    ShutdownProvider();

// Logging is stdout only: every Log() line goes to stdout. There is no file
// tee and therefore no loader-side create/write record for a log.
void LogSetQuiet(bool quiet);
void Log(const char* fmt, ...);
void DecodeLogFmt(char* out, const uint8_t* in, size_t n);

// Decode a build-keyed format string into a stack buffer and log it, so the
// plaintext line is not present in the image. The decode loop is shared to
// keep repeat call sites small.
#define MAPLOAD_LOGF(s, ...) do { \
    static constexpr auto kObfLogFmt = mapload::obf::Make(s); \
    char kObfLogBuf[sizeof(s)]; \
    mapload::DecodeLogFmt(kObfLogBuf, kObfLogFmt.b, sizeof(kObfLogBuf)); \
    mapload::Log(kObfLogBuf, ##__VA_ARGS__); \
} while (0)

// Enable one token privilege (e.g. "SeLoadDriverPrivilege"). Returns false when
// the token does not hold the privilege (ERROR_NOT_ALL_ASSIGNED) or the adjust
// failed; logs the reason. Called before SCM bring-up and scratch allocation.
bool EnablePrivilege(const char* name);

// Disable every privilege enabled by EnablePrivilege(). Called when the loader
// returns, so the process token does not keep SeLoadDriver/SeDebug enabled after
// the provider work is done.
void RestorePrivileges();

// Disable one previously enabled privilege and drop it from the tracked set.
// No-op when the privilege is not tracked. Used by the provider for
// SeDebugPrivilege and by ShutdownProvider after service cleanup for
// SeLoadDriverPrivilege.
void RestorePrivilege(const char* name);

// Absolute path of the workspace root (the folder that owns out\build\<preset>).
// Shared by log.cpp and the provider path resolver.
void WorkspaceRoot(char* out, size_t outlen);

} // namespace mapload
