#pragma once
// ---------------------------------------------------------------------------
// mapload/provider - VA access layer.
//
// Routes VA reads/writes to the active provider. MmMapIoSpace refuses page-table
// PFNs on Windows 10 1803+, so no PA-based translation is available. The pte-win
// provider walks the page tables itself and exposes ReadVA/WriteVA.
// ---------------------------------------------------------------------------
#include <cstdint>
#include "provider.h"

namespace mapload {

// Wire the active provider in. Fails if it cannot do VA access.
BOOL PaRtlInit(IProvider* provider);

BOOL PaKernelRead(uint64_t kva, void* dst, uint32_t len);
BOOL PaKernelWrite(uint64_t kva, const void* data, uint32_t len);


} // namespace mapload
