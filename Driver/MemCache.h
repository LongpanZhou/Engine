#pragma once
#include <cstdint>

// Job-only pre-start bootstrap: the loader supplies the ntoskrnl base before
// the driver walks the image.
void MemSetPreStartNtoskrnl(uint64_t Base);

// Loader-resolved kernel page-table bases: PTE_BASE self-map base and the base
// of the PfnDatabase PteAddress column (entry 0). The loader derives both from
// the live MmGetVirtualForPhysical and the driver validates them.
void MemSetPreStartKernelBases(uint64_t PteBase, uint64_t PfnPteAddressBase);

// Address of the ntoskrnl PsInitialSystemProcess data export (the pointer
// variable, not the EPROCESS).
uint64_t MemPsInitialSystemProcess();
