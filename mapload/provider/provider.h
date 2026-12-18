#pragma once
// ---------------------------------------------------------------------------
// mapload/provider - provider adapter interface.
//
// One provider: `pte-win`. It leaks the self-map base through the configured
// reader driver, writes a user PTE through the configured writer driver, and
// gets locked-page physical addresses from the configured oracle driver. No
// page-table PFN is handed to MmMapIoSpace.
// ---------------------------------------------------------------------------
#include <cstdint>
#include <windows.h>
#include "../controller/config.h"

namespace mapload {

// Maximum pages accepted by IProvider::ReadPages. A request is split at 2 MiB
// window-region boundaries, and each part's PTEs are written with one bulk
// copy that stays inside one page-table page.
inline constexpr uint32_t kReadPagesMax = 256;

// A provider exposes kernel VA access. PA helpers (MapPA, CopyPAtoKVA, ReadPA32)
// are not part of the contract; a provider walks the page tables itself and
// implements these calls.
struct IProvider {
    const char* name;

    BOOL (*Init)();
    void (*Shutdown)();

    BOOL (*ReadVA)(uint64_t kva, void* dst, uint32_t len);
    // Read up to kReadPagesMax page-aligned kernel VAs into contiguous 4 KiB
    // output pages. Returns FALSE if any page cannot be resolved or mapped;
    // the output buffer is valid only when TRUE is returned.
    BOOL (*ReadPages)(const uint64_t* kvas, uint32_t pages, void* dst);
    BOOL (*WriteVA)(uint64_t kva, const void* src, uint32_t len);
#ifndef MAPLOAD_JOB_ONLY
    BOOL (*TranslateVA)(uint64_t kva, uint64_t* pa);
#endif

    // Two provider-owned locked boot pages (valid until provider Shutdown) and
    // their physical addresses. The provider keeps them in the same PAGE_LOCK
    // as its PTE source page so the group takes one LOCK and one UNLOCK.
    BOOL (*BootPages)(void** user, uint64_t pas[2]);
    // Map locked caller pages into a global kernel PT window with final PTE
    // permissions in one write. modes is one byte per page (0 = RX, 1 = RW/NX,
    // 2 = R/NX); null selects RW/NX.
    uint64_t (*MapKernelPages)(const uint64_t* pas, uint32_t pages, const uint8_t* modes);
    BOOL (*UnmapKernelPages)(uint64_t kva, uint32_t pages);

    // Map one kernel page into the process's user window for atomic lock/list
    // operations (the KAPC insertion uses the real KTHREAD.ThreadLock). The
    // caller must UnmapUserPage(slot) promptly.
    void* (*MapUserPage)(uint64_t kva, uint32_t* slot);
    BOOL (*UnmapUserPage)(uint32_t slot);

    // Map two kernel pages with one bulk PTE write when both fresh window
    // slots are adjacent in the same window region. Returns FALSE without
    // leaving a mapping when the pair does not fit, so the caller falls back
    // to two single maps. The caller releases a pair with UnmapUserPagePair.
    BOOL (*MapUserPagePair)(uint64_t kva0, uint64_t kva1,
                            void** page0, void** page1,
                            uint32_t* slot0, uint32_t* slot1);
    BOOL (*UnmapUserPagePair)(uint32_t slot0, uint32_t slot1);

    // One-shot self-map window slots left before the provider cannot map more
    // pages. Callers that walk page tables must leave headroom for the job run.
    uint32_t (*SlotsRemaining)();

    // Drop cached page-table/VA translations. Call after kernel page-table
    // mappings change (system view map/unmap, driver load/unload, page faults).
    void (*InvalidateCache)();
};

// Adapter constructor (state is per-.cpp static; one resident instance).
//   ptewin::Make()  - self-map PTE window; opens the configured reader, writer
//                     and oracle devices itself
namespace ptewin {
IProvider* Make();
// Live kernel bases resolved at provider init and handed to the job config:
// PTE_BASE self-map base and the PfnDatabase PteAddress column base.
uint64_t PteBase();
uint64_t PfnPteAddressBase();
// Loader-resolved ntoskrnl base; when non-zero Init reuses it instead of
// querying the kernel module list again.
void SetKernelBase(uint64_t base);
}

// Provider selection (provider/table.cpp). BringUp does the SCM load (stale
// service recovery, create/start) and opens all three devices; on success the
// selection stays resident until ProviderShutdown.
//
// Resident provider:
//   pte-win   - self-sufficient VA read/write via the self-map window
void        ProviderRequestList(const char* csv);      // ordered list
// Install the local provider role identities (filenames, SHA-256 pins, service
// names, optional device paths). Fails closed when any required field is
// missing or malformed; no identities are compiled into the loader.
bool        ProviderSetConfig(const ProviderConfig& config);
const ProviderConfig& ProviderConfigState();
int         ProviderCount(void);
bool        ProviderServicesActive(void);
const char* ProviderAt(int index);
IProvider*  ProviderPick(void);
void        ProviderShutdown(void);
void        ProviderCleanupServices(void);
const char* ProviderName(void);
void        ProviderSetKeep(bool keep);
bool        ProviderKeep(void);
void        ProviderSetJobCleanup(bool enable);
bool        ProviderJobCleanup(void);
// True when any active provider service was adopted from an exact-path key
// left by a prior run; such residue can accompany a leaked system-space view.
bool        ProviderAdoptedResidue(void);
// Bounded pre-arm cleanup fallback: a short-lived same-image child watches the
// loader process during provider bring-up and removes exact-path services if
// the parent dies before setup completes. The parent terminates the child as
// soon as the pre-map view setup is ready. The child carries its role in a
// copied environment entry (no watcher argument on the command line) and
// confirms that entry names its actual parent process.
bool        ProviderStartPrearmWatch(void);
void        ProviderStopPrearmWatch(void);
bool        ProviderPrearmWatchInvocation();
// Requires ProviderPrearmWatchInvocation to have accepted this process; the
// validated parent PID is reused for the wait.
int         ProviderRunPrearmWatch();

} // namespace mapload
