#pragma once
#include <cstdint>

// Job-only pre-start bootstrap: the loader supplies the ntoskrnl base before
// the driver walks the image.
void MemSetPreStartNtoskrnl(uint64_t Base);

// Address of the ntoskrnl PsInitialSystemProcess data export (the pointer
// variable, not the EPROCESS).
uint64_t MemPsInitialSystemProcess();
