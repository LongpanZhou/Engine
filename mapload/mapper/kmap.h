#pragma once
// Kernel-side executable backing and bootstrap calls.
//
// A transient two-page KUSER_SHARED_DATA supervisor window hosts position-
// independent PASSIVE call thunks during setup and teardown. The window is
// mapped on demand when a thunk call is required and removed by SealSetup
// before the job batch runs. The job image is mapped as a SEC_IMAGE view in
// system space through MmMapViewInSystemSpace, and its private writable section
// page carries the entry bootstrap, KAPC and status state. Normal teardown
// unmaps the section view synchronously; hard-kill leaves the view until a
// next-run sweep or reboot. Pool-backed mappings exist only in non-job builds.
#include <cstddef>
#include <cstdint>

namespace mapload { namespace kmap {

// Set the ntoskrnl base for export resolution and prepare the transient
// bootstrap trampoline (locked loader user pages with thunks). The KUSER
// supervisor window stays unmapped until a kernel thunk call is required.
void SetKernelBase(uint64_t ntoskrnlBase);
bool InitKernelPool(uint64_t ntoskrnlBase);
void SealSetup();

// Synchronous teardown: unmaps any SEC_IMAGE view; non-job builds also wipe
// and queue active pool mapping entries and free deferred pool blocks using one
// boot-window acquisition. Then unmaps the boot window and wipes its boot pages;
// the provider releases the locked page group at provider shutdown. On false,
// remaining state is preserved for a later retry; outViewReleased reports
// whether the section view is no longer mapped.
bool ShutdownPool(bool* outViewReleased = nullptr);

bool MapSectionInSystemSpace(void* sectionHandle, uint64_t* outBase,
                             uint64_t* outSize);
bool ReleaseSectionView();
bool UnmapOrphanSystemView(uint64_t base, uint64_t* outStatus);
bool IsSystemView(uint64_t kva);
bool WriteView(uint64_t kva, const void* data, size_t size);
bool TouchKernelPages(uint64_t base, uint32_t pages, bool write);
bool Free(uint64_t kva);
#ifndef MAPLOAD_JOB_ONLY
void EmergencyCleanup();
bool Alloc(size_t size, void** user, uint64_t* kva, const uint8_t* modes = nullptr);
bool Write(uint64_t kva, const void* data, size_t size);
bool SealUserAlias(uint64_t kva);
bool IsMapped(uint64_t kva);
#endif
#ifdef MAPLOAD_KILL_TEST
void TestDumpState();
#endif

} } // namespace mapload::kmap
