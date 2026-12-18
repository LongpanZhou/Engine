// ---------------------------------------------------------------------------
// mapload/controller/hvci_check.cpp - runtime non-HVCI gate + provider shim.
//
// The authoritative check is NtQuerySystemInformation(SystemCodeIntegrity-
// Information): CodeIntegrityOptions carries the KMCI/HVCI state that the
// hypervisor is actually enforcing. The registry values under DeviceGuard are
// configuration and can be absent or stale, so they are only a fallback.
//
// Refuse when HVCI is enforced (0x400 / 0x1000). Audit mode (0x800)
// does not block execution; log it and continue.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <winreg.h>
#include <winternl.h>
#include "controller.h"
#include "../mapper/kmap.h"
#include "inhouse_ntdll.h"
#include "inhouse_system.h"
#include "obfuscated_literal.h"
#include "../provider/provider.h"
#include "kforge_driver.h"

namespace mapload {

// SYSTEM_CODEINTEGRITY_INFORMATION (class 103). winternl.h does not expose the
// structure or the enum member, so keep the local definition and cast the class.
struct SYSTEM_CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

constexpr ULONG kCodeIntegrityHvciKmci       = 0x00000400;
constexpr ULONG kCodeIntegrityHvciAudit      = 0x00000800;
constexpr ULONG kCodeIntegrityHvciStrict     = 0x00001000;
constexpr ULONG kCodeIntegrityHvciIum        = 0x00002000;

using PNtQuerySystemInformation = NTSTATUS (NTAPI *)(
    SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

static bool QueryCodeIntegrityOptions(ULONG* options)
{
    static constexpr auto kQueryEnc = MiniMakeEnc("NtQuerySystemInformation");
    char queryName[sizeof(kQueryEnc.b)];
    kQueryEnc.Decode(queryName);
    auto query = reinterpret_cast<PNtQuerySystemInformation>(
        inh::ResolveNtdll(queryName));
    if (!query) return false;

    SYSTEM_CODEINTEGRITY_INFORMATION info = {};
    info.Length = sizeof(info);
    ULONG returned = 0;
    const NTSTATUS status = query(
        static_cast<SYSTEM_INFORMATION_CLASS>(103), &info, sizeof(info), &returned);
    if (status < 0) return false;

    *options = info.CodeIntegrityOptions;
    return true;
}

static bool RegDword(const wchar_t* sub, const wchar_t* val, DWORD* out)
{
    uint32_t value = 0;
    if (!inh::QueryRegistryDword(sub, val, &value)) return false;
    *out = value;
    return true;
}

static bool RegistryFallback()
{
    DWORD vbs = 0, hvci = 0;
    MAPLOAD_OBF_W(kGuardKey, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard");
    MAPLOAD_OBF_W(kGuardValue, L"EnableVirtualizationBasedSecurity");
    MAPLOAD_OBF_W(kScenarioKey,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios"
        L"\\HypervisorEnforcedCodeIntegrity");
    MAPLOAD_OBF_W(kEnabledValue, L"Enabled");
    const bool vbsOk = RegDword(kGuardKey.WStr().c_str(),
                                kGuardValue.WStr().c_str(), &vbs);
    const bool hvciOk = RegDword(kScenarioKey.WStr().c_str(),
                                 kEnabledValue.WStr().c_str(), &hvci);

    // Fail closed. The registry is configuration, not proof: an absent value is
    // "unknown", and unknown must refuse rather than print a positive verdict.
    if (hvciOk && hvci <= 1)
    {
        if (hvci == 0)
        {
                return true;
        }
        LogHvciRefused();
        return false;
    }
    if (vbsOk && vbs <= 1)
    {
        if (vbs == 0)
        {
                return true;
        }
        LogHvciRefused();
        return false;
    }
    LogHvciRefused();
    return false;
}

bool IsHvciAllowed()
{
    ULONG options = 0;
    if (QueryCodeIntegrityOptions(&options))
    {
        // Enforcement is KMCI (0x400) or strict mode (0x1000). 0x2000 is
        // IUM availability - the secure kernel exists because VBS/Hyper-V is
        // on, which does not imply kernel-mode code integrity is enforced.
        const bool enforced =
            (options & (kCodeIntegrityHvciKmci | kCodeIntegrityHvciStrict)) != 0;
        MAPLOAD_LOGF("[*] HVCI gate: options 0x%08X", options);
        if (enforced)
        {
            LogHvciRefused();
            return false;
        }
        return true;
    }

    if (!RegistryFallback())
    {
        LogHvciRefused();
        return false;
    }
    return true;
}

// Provider lifecycle is owned by DriverInit (forge_stub.cpp): the SCM load,
// device opens and VA layer happen there. The loader calls DriverInit before
// KfInit, and KfInit calls it again; shutdown is idempotent. The provider
// services are stopped/deleted here unless keep-provider is set.
void ShutdownProvider()
{
    // Release the system image view and clear its boot window while the
    // provider devices are still open, then unload services and close the
    // provider.
    kmap::ShutdownPool();

    // Provider cleanup needs SeLoadDriverPrivilege (stop/delete the SCM
    // services). Ensure it only when provider state exists; on an early-failure
    // shutdown there is nothing to clean.
    const char* loadPrivName = PrivilegeName(false);
    if (ProviderServicesActive())
        EnablePrivilege(loadPrivName);
    DriverUninit();
    if (!ProviderKeep())
        ProviderCleanupServices();
    RestorePrivilege(loadPrivName);
    ProviderStopPrearmWatch();
}

} // namespace mapload
