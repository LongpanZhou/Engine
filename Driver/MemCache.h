#pragma once
#include <cstdint>

// Debug-only bootstrap: ProtectImageSectionsLayout (DEBUG builds) seeds the
// loader-supplied ntoskrnl base so the debug verifiers can read it through
// GetNtoskrnl(). The release layout walk takes its base directly.
void MemSetPreStartNtoskrnl(uint64_t Base);

// Debug-only bootstrap for the loader-resolved PTE_BASE self-map base and the
// PfnDatabase PteAddress column base (entry 0). The loader derives both from
// the live MmGetVirtualForPhysical and the layout validator checks their
// canonical form; release builds pass the layout PTE base explicitly.
void MemSetPreStartKernelBases(uint64_t PteBase, uint64_t PfnPteAddressBase);

// Address of the ntoskrnl PsInitialSystemProcess data export (the pointer
// variable, not the EPROCESS).
uint64_t MemPsInitialSystemProcess();
