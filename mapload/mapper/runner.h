#pragma once
// ---------------------------------------------------------------------------
// runner.h - the entry-invocation shot over KfCallAddr (single attempt).
// ---------------------------------------------------------------------------
#include <cstdint>

namespace mapload { namespace runner {

// Calls (entryRva + imageBase) with the Engine-ci manual-map contract for arg 1
// (NULL DriverObject) and an optional raw kernel VA in arg 2. Canary payloads
// use arg 2 as the canary page; Postbox/job payloads receive their config page
// there.
bool CallEntry(uint64_t imageBase, uint64_t entryRva, uint64_t arg2,
               unsigned long long* entryStatus);

// Entry shot handoff: after slow thread discovery and checks, CallEntryApc
// validates UserBlockVa (the completed 0x240-byte config/API v3 block already
// in loader memory), writes the 16-byte bootstrap to the view control anchor,
// and links the KAPC. The normal routine copies the config/API block from
// UserBlockVa into the kernel stack entry block via the bootstrap thunks and
// zeroes UserBlockVa through the reverse copy. Boot-thunk callers leave
// entryConfig null.
struct EntryApcConfig
{
    uint64_t UserBlockVa = 0;
    uint64_t FnCopyVirtualMemory = 0;
    uint64_t FnGetCurrentProcess = 0;
};

// Insert a bootstrap KAPC into the loader's own thread and trigger delivery
// with one syscall. kernelRoutine runs at APC_LEVEL; normalRoutine, when
// non-zero, runs at PASSIVE_LEVEL. Without entryConfig the arguments are
// (NormalContext, SystemArgument1, SystemArgument2) = (nullptr, configVa,
// configVa + status offset) for boot thunks. With entryConfig the view anchor
// is written after slow preparation and the arguments are (configVa,
// UserBlockVa, configVa + status offset). configVa is the kernel control page
// anchor; userConfig is an optional user-window alias of that page.
bool CallEntryApc(uint64_t kernelRoutine, uint64_t normalRoutine,
                  uint64_t configVa, uint64_t ntoskrnlBase,
                  unsigned long long* entryStatus, void* userConfig = nullptr,
                  const EntryApcConfig* entryConfig = nullptr);

// Resolve an exported ntoskrnl symbol from the live image through the VA provider.
bool ResolveNtosExport(uint64_t ntBase, const char* name, uint64_t* outVa);

} } // namespace mapload::runner
