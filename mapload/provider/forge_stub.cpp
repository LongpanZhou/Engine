// ---------------------------------------------------------------------------
// forge_stub.cpp - the four kforge_driver.h functions implemented over the
// verified provider adapter + the pa_rtl VA router.
//
//   DriverInit / DriverUninit / DriverMemRead / DriverMemWrite
//
// These must live at global scope with C linkage: KernelForge's KfInit()
// calls DriverInit()/DriverUninit() and MemReadPtr/MemWritePtr hit
// DriverMemRead/DriverMemWrite directly (kforge_library.cpp).
//
// The provider must be a VENDOR-SIGNED driver that the target already trusts.
// This step can only be done with a signed driver: anything self-signed or
// test-signed is refused by driver signature enforcement before DriverEntry on
// any machine without test signing, and by HVCI's image validation on the ones
// with it. There is no self-signed fallback in this loader.
//
// DriverInit is idempotent: mapload brings the provider + VA layer up before
// KfInit so the pure VA read gate can run without the ROP engine. KfInit then
// calls DriverInit again and gets the already-resident provider.
// ---------------------------------------------------------------------------
#include <windows.h>
#include "../controller/controller.h"
#include "kforge_driver.h"
#include "provider.h"
#include "pa_rtl.h"
#include "../controller/inhouse_ntdll.h"
#include "../mapper/kmap.h"

static bool g_providerUp = false;

using mapload::LogProviderFailed;

BOOL DriverInit(void)
{
    if (g_providerUp)
        return TRUE;

    // SCM start of a kernel driver requires SeLoadDriverPrivilege to be enabled
    // on the caller's token; the original kforge_driver did this internally.
    // SeDebugPrivilege is needed only when the configured reader is opened, so
    // the provider enables/restores it instead of holding it during SCM bring-up.
    if (!mapload::EnablePrivilege(mapload::PrivilegeName(false)))
        mapload::LogPrivilegeUnavailable();

    // Ordered failover across the vendor drivers in the provider table. Every
    // candidate is signed by its vendor; the loader never falls back to a
    // self-signed image.
    const int count = mapload::ProviderCount();
    if (count == 0)
    {
        LogProviderFailed();
        return FALSE;
    }

    for (int i = 0; i < count; ++i)
    {
        const char* name = mapload::ProviderAt(i);
        if (!name) continue;

        auto* provider = mapload::ProviderPick();
        if (!provider)
        {
            LogProviderFailed();
            continue;
        }

        if (!mapload::PaRtlInit(provider))
        {
            LogProviderFailed();
            mapload::ProviderShutdown();
            continue;
        }

#ifdef MAPLOAD_PREARM_TEST
        MAPLOAD_LOGF("[*] prearm test: holding");
        for (;;) mapload::inh::SleepMs(100);
#endif

        g_providerUp = true;
        if (mapload::ProviderJobCleanup())
        {
            if (!mapload::kmap::InitKernelPool(0))
            {
                g_providerUp = false;
                LogProviderFailed();
                mapload::ProviderShutdown();
                continue;
            }
            mapload::ProviderStopPrearmWatch();
        }

        
        MAPLOAD_LOGF("[+] provider resident: %s", mapload::ProviderName());
        MAPLOAD_LOGF("[+] PA layer up");
        return TRUE;
    }

    LogProviderFailed();
    return FALSE;
}

BOOL DriverUninit(void)
{
    if (g_providerUp)
    {
        mapload::ProviderShutdown();
        g_providerUp = false;
    }
    return TRUE;
}

BOOL DriverMemRead(PVOID Addr, PVOID Data, DWORD_PTR DataSize)
{
    if (!g_providerUp) return FALSE;
    if (DataSize == 0 || DataSize > 0xFFFFFFFFull) return FALSE;
    return mapload::PaKernelRead((uint64_t)(uintptr_t)Addr, Data,
                                 (uint32_t)DataSize) ? TRUE : FALSE;
}

BOOL DriverMemWrite(PVOID Addr, PVOID Data, DWORD_PTR DataSize)
{
    if (!g_providerUp) return FALSE;
    if (DataSize == 0 || DataSize > 0xFFFFFFFFull) return FALSE;
    return mapload::PaKernelWrite((uint64_t)(uintptr_t)Addr, Data,
                                  (uint32_t)DataSize) ? TRUE : FALSE;
}
