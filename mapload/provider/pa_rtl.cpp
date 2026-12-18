// ---------------------------------------------------------------------------
// mapload/provider - VA access layer (router only).
//
// This file routes VA reads/writes to the active provider; it does not
// implement a PA path. MmMapIoSpace refuses page-table PFNs on Windows 10
// 1803+, so a PA-based reader cannot translate a kernel VA. The provider walks
// the page tables itself through a self-map PTE window and exposes
// IProvider::ReadVA / WriteVA.
// ---------------------------------------------------------------------------
#include <windows.h>
#include "../controller/controller.h"
#include "pa_rtl.h"

namespace mapload {

static IProvider* g_provider = nullptr;

BOOL PaRtlInit(IProvider* provider)
{
    g_provider = provider;

    if (!g_provider)
    {
        MAPLOAD_LOGF("[-] PA layer: no provider");
        return FALSE;
    }
    if (!g_provider->ReadVA || !g_provider->WriteVA)
    {
        MAPLOAD_LOGF("[-] PA layer: provider '%s' has no VA access (ReadVA/WriteVA missing)",
            g_provider->name);
        g_provider = nullptr;
        return FALSE;
    }

    MAPLOAD_LOGF("[+] PA layer: VA provider '%s'", g_provider->name);
    return TRUE;
}

BOOL PaKernelRead(uint64_t kva, void* dst, uint32_t len)
{
    if (!g_provider || !dst) return FALSE;
    return g_provider->ReadVA(kva, dst, len);
}

BOOL PaKernelWrite(uint64_t kva, const void* data, uint32_t len)
{
    if (!g_provider || !data) return FALSE;
    return g_provider->WriteVA(kva, data, len);
}


} // namespace mapload
