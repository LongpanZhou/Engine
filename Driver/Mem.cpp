#include "MemCache.h"

#if defined(_MSC_VER)
#include <intrin.h>
// MSVC lacks GCC atomic builtins. These debug-only helpers access single
// aligned 64-bit words; volatile accesses and the interlocked compare-exchange
// keep the same ordering contract as the GNU builtins.
#define __ATOMIC_SEQ_CST 0
static inline uint64_t __atomic_load_n(const uint64_t* Ptr, int)
{
    return *static_cast<const volatile uint64_t*>(Ptr);
}
static inline void __atomic_store_n(uint64_t* Ptr, uint64_t Value, int)
{
    *static_cast<volatile uint64_t*>(Ptr) = Value;
}
static inline bool __atomic_compare_exchange_n(uint64_t* Ptr, uint64_t* Expected,
                                                uint64_t Desired, bool, int, int)
{
    const uint64_t Old = static_cast<uint64_t>(_InterlockedCompareExchange64(
        reinterpret_cast<volatile __int64*>(Ptr), static_cast<__int64>(Desired),
        static_cast<__int64>(*Expected)));
    if (Old == *Expected) return true;
    *Expected = Old;
    return false;
}
#endif

enum pagesize : uint32_t
{
    Page_4KB,
    Page_2MB,
    Page_1GB
};

// CR3 of the System process: maps all kernel memory and is fixed for the rest of the boot. Filled lazily
// (the value only exists after boot); every later caller reuses the runtime global
static uint64_t SystemCr3Value = 0;
static uint64_t PreStartNtoskrnl = 0;
cr3 GetSystemCr3()
{
    uint64_t Value = __atomic_load_n(&SystemCr3Value, __ATOMIC_SEQ_CST);
    if (!Value)
    {
        _KPROCESS* SystemProcess =
            (_KPROCESS *) *__imp_PsInitialSystemProcess;
        Value = SystemProcess->DirectoryTableBase;
        __atomic_store_n(&SystemCr3Value, Value, __ATOMIC_SEQ_CST);
    }
    return cr3{Value};
}

// Claims an empty entry (all-zero) for a mapping, atomically, so a live mapping's entry is never taken
template<typename T>
bool ClaimEntry(T *Entry, T Value)
{
    uint64_t Expected = 0;
    uint64_t Desired;
    memcpy(&Desired, &Value, sizeof(Desired));
    return __atomic_compare_exchange_n((uint64_t *) Entry, &Expected, Desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

// Empties an entry again, so the next mapping can claim it
template<typename T>
void ReleaseEntry(T *Entry)
{
    __atomic_store_n((uint64_t *) Entry, 0, __ATOMIC_SEQ_CST);
}

// Scope guard for one claimed mapping slot. ReleaseEntry runs exactly once, on every
// exit path between the claim and the callback's return, so a failed lookup or an early
// return cannot leave a present PTE pointing at arbitrary physical memory. A bugcheck
// bypasses destructors, so the crash window stays open: the guard closes early returns,
// not crashes
template<typename T>
struct ClaimGuard
{
    T *Slot;
    explicit ClaimGuard(T *Raw) : Slot(Raw) {}
    ClaimGuard(const ClaimGuard &) = delete;
    ClaimGuard &operator=(const ClaimGuard &) = delete;
    ~ClaimGuard() { ReleaseEntry(Slot); }
};

// Most page tables one mapping may open while searching for an empty entry (each open reads a whole table)
constexpr int MaxTablesPerMapping = 16;

// Forward declarations: the walk's table lookups go through GetVirtualAddress, whose extractor chain sits
// on the accessors defined below - the dependency cycle cannot be ordered away in the unity build
template<typename T>
bool MapPhysicalToVirtual(address PhysicalAddress, T &&Callback, pagesize PageSize);

address GetVirtualAddress(address PhysicalAddress);

// AccessPhysicalMemory. On failure Value is left untouched, so a failed read is never mistaken for zero
template<typename T>
bool AccessPhysicalMemory(address PhysicalAddress, pagesize PageSize, T &Value)
{
    return MapPhysicalToVirtual(PhysicalAddress,
        [&Value](address VirtualAddress)
        {
            invlpg(VirtualAddress);
            memcpy(&Value, VirtualAddress, sizeof(T));
        },
        PageSize
        );
}

// Buffer form: copies Size bytes between pBuffer and the mapped page (read by default, write=true)
// Size must not cross the page boundary; AccessVirtualMemory guarantees that. False when unmapped
bool AccessPhysicalMemory(address PhysicalAddress, address pBuffer, size_t Size, pagesize PageSize, bool write = false)
{
    return MapPhysicalToVirtual(PhysicalAddress,
            [pBuffer, Size, write](address VirtualAddress)
            {
                invlpg(VirtualAddress);
                write ? memcpy(VirtualAddress, pBuffer, Size)
                      : memcpy(pBuffer, VirtualAddress, Size);
            },
            PageSize
    );
}

// Reads one page-table entry through the physical-mapping path. The job path
// translates table pages directly; the self-map shortcut is unreliable there.
template<typename E>
bool ReadTableEntry(address EntryPA, E &Entry)
{
    // The job path translates another process's page tables. The self-map
    // shortcut (PFN.PteAddress -> PTE_BASE) is unreliable for those table
    // pages, so read every table page through the physical mapping path.
    return AccessPhysicalMemory(EntryPA, Page_4KB, Entry);
}

// VA to PA walk down the page tables. False when a level is not present or a table read fails.
// PageSize: Page_4KB / Page_2MB / Page_1GB according to the entry that resolved the address
bool GetPhysicalAddress(address VirtualAddress, cr3 CR3, address &Physical, pagesize &PageSize)
{
    pml4e PML4E{};
    if (!ReadTableEntry({(CR3.pml4_frame_number << 12) + VirtualAddress.p4_index * 8}, PML4E)) return false;
    if (!PML4E.present) return false;

    pdpe PDPTE{};
    if (!ReadTableEntry({(PML4E.page_frame_number << 12) + VirtualAddress.p3_index * 8}, PDPTE)) return false;
    if (!PDPTE.present) return false;
    if (((pdpe_1gb)PDPTE).page_size)
    {
        Physical = address(((pdpe_1gb)PDPTE).page_frame_number << 30 | VirtualAddress.offset_1gb());
        PageSize = Page_1GB;
        return true;
    }

    pde PDE{};
    if (!ReadTableEntry({(PDPTE.page_frame_number << 12) + VirtualAddress.p2_index * 8}, PDE)) return false;
    if (!PDE.present) return false;
    if (((pde_2mb)PDE).page_size)
    {
        Physical = address(((pde_2mb)PDE).page_frame_number << 21 | VirtualAddress.offset_2mb());
        PageSize = Page_2MB;
        return true;
    }

    pte PT{};
    if (!ReadTableEntry({(PDE.page_frame_number << 12) + VirtualAddress.p1_index * 8}, PT)) return false;
    if (!PT.present) return false;
    Physical = address(PT.page_frame_number << 12 | VirtualAddress.offset);
    PageSize = Page_4KB;
    return true;
}

// VirtualMemory, buffer form: copies Size bytes between pBuffer and VirtualAddress's address space
// (read by default, write with write=true). Returns false if a page is not present or the access failed
bool AccessVirtualMemory(address VirtualAddress, cr3 CR3, address pBuffer, size_t Size, bool write = false)
{
    // Copy one page at a time: the next virtual page can map to an unrelated physical frame
    while (Size)
    {
        size_t Chunk = 0x1000 - VirtualAddress.offset;
        if (Chunk > Size) Chunk = Size;

        address Physical{};
        pagesize PageSize{};
        if (!GetPhysicalAddress(VirtualAddress, CR3, Physical, PageSize)) return false;
        if (!AccessPhysicalMemory(Physical, pBuffer, Chunk, PageSize, write)) return false;

        VirtualAddress = address((uint64_t) VirtualAddress + Chunk);
        pBuffer = address((uint64_t) pBuffer + Chunk);
        Size -= Chunk;
    }
    return true;
}

// Copies Size bytes between two address spaces through a fixed-size stack buffer, so the kernel stack
// never depends on the Size the caller sent
bool CopyVirtualMemory(address SrcAddress, cr3 SrcCR3, address DestAddress, cr3 DestCR3, uint32_t Size)
{
    // One page per iteration: AccessVirtualMemory walks and maps once per call, so a 4 KB chunk costs one
    // walk+map per side instead of four. Costs 4 KB of the ~24 KB x64 kernel stack
    char buffer[0x1000];
    bool ok = true;
    while (Size)
    {
        uint32_t Chunk = Size < sizeof(buffer) ? Size : (uint32_t) sizeof(buffer);
        if (!AccessVirtualMemory(SrcAddress, SrcCR3, (void *) buffer, Chunk, false) ||
            !AccessVirtualMemory(DestAddress, DestCR3, (void *) buffer, Chunk, true))
        {
            ok = false;
            break;
        }

        SrcAddress = address((uint64_t) SrcAddress + Chunk);
        DestAddress = address((uint64_t) DestAddress + Chunk);
        Size -= Chunk;
    }

    // The buffer holds the last copied chunk; wipe it before return so job data
    // does not remain on the kernel stack. The volatile store keeps the wipe.
    volatile char* Wipe = buffer;
    for (size_t i = 0; i < sizeof(buffer); ++i) Wipe[i] = 0;
    return ok;
}

// MmIsAddressValid equivalent: the walk succeeds only when every level is present
inline bool IsAddressValid(address VirtualAddress, cr3 CR3)
{
    address Physical{};
    pagesize PageSize{};
    return GetPhysicalAddress(VirtualAddress, CR3, Physical, PageSize);
}

// ---------------------------------------------------------------------------
// Kernel image lookup and PTE translation. GetNtoskrnl returns the debug-seeded ntoskrnl base;
// GetPteBase and GetPfnPteAddressBase return the debug-seeded PTE_BASE and PfnDatabase PteAddress
// column bases after re-validating their canonical form; GetVirtualAddress combines them into the
// PA -> VA translator that MapPhysicalToVirtual (defined right below it) uses for its table lookups.
// The release job path passes the layout PTE base directly, so LTO drops these helpers and caches.
// ---------------------------------------------------------------------------

// Cached-result marker shared by GetNtoskrnl, GetPteBase and GetPfnPteAddressBase: 0 = not computed
// yet, Failed = computed and missed (a miss is deterministic per boot, so never retried). Real kernel
// pointers are >= 0xFFFF800000000000, so 1 is unambiguous
constexpr uint64_t Failed = 1;

// Boot-stable kernel bases used by the memory layer.
static uint64_t CachedNtoskrnl = 0;
static uint64_t CachedPteBase = 0;
static uint64_t CachedPfnPteAddressBase = 0;
static uint64_t LoaderPteBase = 0;
static uint64_t LoaderPfnPteAddressBase = 0;

// SEED-XOR decode a debug/test name into a stack buffer. The encoded bytes carry
// no plaintext name, and Decode is the same XOR.
[[maybe_unused]] static void MemDecodeName(const char* Encoded, char* Out, uint32_t OutSize)
{
    uint32_t i = 0;
    for (; i + 1 < OutSize && Encoded[i]; ++i)
        Out[i] = (char) ((unsigned char) Encoded[i] ^ SEED);
    Out[i] = 0;
}

// The loader supplies the ntoskrnl base before the image is verified.
void MemSetPreStartNtoskrnl(uint64_t Base)
{
    __atomic_store_n(&PreStartNtoskrnl, Base, __ATOMIC_SEQ_CST);
    if (!Base) return;
    __atomic_store_n(&CachedNtoskrnl, Base, __ATOMIC_SEQ_CST);
}

// The loader resolves PTE_BASE and the PfnDatabase PteAddress column from the
// live MmGetVirtualForPhysical and passes them in the verified job layout.
void MemSetPreStartKernelBases(uint64_t PteBase, uint64_t PfnPteAddressBase)
{
    __atomic_store_n(&LoaderPteBase, PteBase, __ATOMIC_SEQ_CST);
    __atomic_store_n(&LoaderPfnPteAddressBase, PfnPteAddressBase, __ATOMIC_SEQ_CST);
    __atomic_store_n(&CachedPteBase, PteBase, __ATOMIC_SEQ_CST);
    __atomic_store_n(&CachedPfnPteAddressBase, PfnPteAddressBase, __ATOMIC_SEQ_CST);
}

uint64_t MemPsInitialSystemProcess()
{
    return (uint64_t) (uintptr_t) __imp_PsInitialSystemProcess;
}

#ifdef DEBUG
// Debug-only self-test (DriverEntry step 0.7): the loader-supplied ntoskrnl
// base must be cached, and the SEED-XOR name decode must recover the plaintext.
bool VerifyMemSetPreStartNtoskrnl(uint64_t NtoskrnlBase)
{
    if (!NtoskrnlBase)
    {
        print(ERROR("VerifyMemSetPreStartNtoskrnl: no ntoskrnl base"));
        return false;
    }
    MemSetPreStartNtoskrnl(NtoskrnlBase);

    bool Ok = true;
    const uint64_t Got = __atomic_load_n(&CachedNtoskrnl, __ATOMIC_SEQ_CST);
    if (Got != NtoskrnlBase)
    {
        print(ERROR("VerifyMemSetPreStartNtoskrnl: cached base %p != %p"),
              (void*) (uintptr_t) Got, (void*) (uintptr_t) NtoskrnlBase);
        Ok = false;
    }

    static constexpr EncodedName TestName = EncodeName("PsLoadedModuleList");
    char Decoded[32];
    MemDecodeName(TestName.Bytes, Decoded, sizeof(Decoded));
    if (!StringEquals(Decoded, "PsLoadedModuleList"))
    {
        print(ERROR("VerifyMemSetPreStartNtoskrnl: name decode mismatch"));
        Ok = false;
    }
    for (uint32_t i = 0; i < sizeof(Decoded); ++i)
        ((volatile char*) Decoded)[i] = 0;

    return Ok;
}
#endif

// ntoskrnl base. The job-only loader supplies it before entry; cache it for
// the rest of the boot.
address GetNtoskrnl()
{
    uint64_t Cached = __atomic_load_n(&CachedNtoskrnl, __ATOMIC_SEQ_CST);
    if (Cached) return Cached == Failed ? nullptr : (address) Cached;

    const uint64_t Pre = __atomic_load_n(&PreStartNtoskrnl, __ATOMIC_SEQ_CST);
    if (Pre)
    {
        __atomic_store_n(&CachedNtoskrnl, Pre, __ATOMIC_SEQ_CST);
        return (address) Pre;
    }
    return nullptr;
}

// PTE_BASE, the base of the page-table self-map the kernel uses for MiGetPteAddress. The loader
// resolves it from the live MmGetVirtualForPhysical code and passes it in the verified job layout;
// the driver only re-validates the canonical form and caches it.
address GetPteBase()
{
    uint64_t Cached = __atomic_load_n(&CachedPteBase, __ATOMIC_SEQ_CST);
    if (Cached) return Cached == Failed ? nullptr : (address) Cached;

    uint64_t Base = __atomic_load_n(&LoaderPteBase, __ATOMIC_SEQ_CST);
    if ((Base >> 47) != 0x1FFFF || (Base & 0xFFF) || (((Base >> 39) & 0x1FF) < 0x100))
        return nullptr;
    __atomic_store_n(&CachedPteBase, Base, __ATOMIC_SEQ_CST);
    return (address) Base;
}

// Base of the PfnDatabase PteAddress column (entry 0's PteAddress field; PFN n is at
// Base + n * 0x30). Loader-supplied alongside PTE_BASE; the driver validates it here.
address GetPfnPteAddressBase()
{
    uint64_t Cached = __atomic_load_n(&CachedPfnPteAddressBase, __ATOMIC_SEQ_CST);
    if (Cached) return Cached == Failed ? nullptr : (address) Cached;

    uint64_t Base = __atomic_load_n(&LoaderPfnPteAddressBase, __ATOMIC_SEQ_CST);
    if ((Base >> 48) != 0xFFFF || (Base & 7))
        return nullptr;
    __atomic_store_n(&CachedPfnPteAddressBase, Base, __ATOMIC_SEQ_CST);
    return (address) Base;
}

// PA -> VA through the self-map: read PfnDatabase[PA >> 12].PteAddress, then the PTE's index in the
// self-map gives the VA (sign-extended from bit 47), plus the page offset. Null when a table is
// missing/unreadable or the PteAddress is outside the self-map.
//
// 4 KB mappings only: for a 2 MB/1 GB mapping PteAddress is the large-page PDE/PDPTE, not a PTE, so the
// shift below derives an unrelated VA. Production callers pass page-table pages, which are always 4 KB;
// the debug verifiers skip the PA -> VA comparison for large pages
address GetVirtualAddress(address PhysicalAddress)
{
    uint64_t PteBase = (uint64_t) GetPteBase();
    uint64_t PfnPteAddressBase = (uint64_t) GetPfnPteAddressBase();
    if (!PteBase || !PfnPteAddressBase) return nullptr;

    uint64_t Pa = (uint64_t) PhysicalAddress;
    uint64_t Entry = PfnPteAddressBase + (Pa >> 12) * 0x30;

    // The PfnDatabase entry is read directly: this function's own translations are on the validity-walk
    // path, so a check would recurse. The base itself is validated by GetPfnPteAddressBase.
    uint64_t PteAddress = *(uint64_t *) Entry;
    if (!PteAddress) return nullptr;

    // The PTE must lie inside the self-map, which is 512 GB (2^39 bytes) of 8-byte entries; the subtraction wraps for
    // anything below PTE_BASE, so the unsigned compare rejects both sides
    uint64_t Offset = PteAddress - PteBase;
    if (Offset >= (1ULL << 39)) return nullptr;

    uint64_t Va = (Offset << 9);
    Va = (uint64_t) ((int64_t) (Va << 16) >> 16); // canonical form: sign-extend from bit 47
    return (address) (Va + (Pa & 0xFFF));
}

// MapPhysicalToVirtual: scans the page tables for an empty entry at any level (a full table is
// skipped), giving up after MaxTablesPerMapping opens. A dedicated-table hit short-circuits the search
template<typename T>
bool MapPhysicalToVirtual(address PhysicalAddress, T &&Callback, pagesize PageSize)
{
    // Per-call state, so concurrent mappings never share anything
    int Opened = 0;
    cr3 CR3 = read_cr3();
    address VA{};

    // PML4: every present entry leads to a PDPT. A null translation (extractors not resolvable)
    // aborts the search instead of dereferencing a null table
    address PML4Table = GetVirtualAddress({CR3.pml4_frame_number << 12});
    if (!PML4Table) return false;
    for (int PML4_IDX = 0; PML4_IDX < 512; ++PML4_IDX)
    {
        pml4e *PML4E = &((pml4e *) PML4Table)[PML4_IDX];
        if (!PML4E->present) continue;
        if (++Opened > MaxTablesPerMapping) return false;

        // PDPT
        address PDPTTable = GetVirtualAddress({PML4E->page_frame_number << 12});
        if (!PDPTTable) return false;
        for (int PDPT_IDX = 0; PDPT_IDX < 512; ++PDPT_IDX)
        {
            pdpe *PDPTE = &((pdpe *) PDPTTable)[PDPT_IDX];
            if (PageSize == Page_1GB)
            {
                if (PDPTE->present) continue;

                pdpe_1gb Value{};
                Value.present = 1;
                Value.write = 1;
                Value.execute_disable = 1;
                Value.page_size = 1;
                Value.page_frame_number = PhysicalAddress >> 30;
                if (!ClaimEntry((pdpe_1gb *) PDPTE, Value)) continue;
                ClaimGuard<pdpe_1gb> Holder((pdpe_1gb *) PDPTE);   // releases on every exit path

                VA.offset = PhysicalAddress.offset;
                VA.p1_index = PhysicalAddress.p1_index;
                VA.p2_index = PhysicalAddress.p2_index;
                VA.p3_index = PDPT_IDX;
                VA.p4_index = PML4_IDX;
                VA.sign = (PML4_IDX >= 256) ? 0xFFFF : 0;   // kernel-half VAs sign-extend bit 47

                Callback(VA);
                return true;
            }

            // A 1GB entry maps memory directly and is not a table, so only a present, non-large entry leads to a PD
            if (!PDPTE->present || ((pdpe_1gb *) PDPTE)->page_size) continue;
            if (++Opened > MaxTablesPerMapping) return false;

            // PD
            address PDTable = GetVirtualAddress({PDPTE->page_frame_number << 12});
            if (!PDTable) return false;
            for (int PD_IDX = 0; PD_IDX < 512; ++PD_IDX)
            {
                pde *PDE = &((pde *) PDTable)[PD_IDX];
                if (PageSize == Page_2MB)
                {
                    if (PDE->present) continue;

                    pde_2mb Value{};
                    Value.present = 1;
                    Value.write = 1;
                    Value.execute_disable = 1;
                    Value.page_size = 1;
                    Value.page_frame_number = PhysicalAddress >> 21;
                    if (!ClaimEntry((pde_2mb *) PDE, Value)) continue;
                    ClaimGuard<pde_2mb> Holder((pde_2mb *) PDE);   // releases on every exit path

                    VA.offset = PhysicalAddress.offset;
                    VA.p1_index = PhysicalAddress.p1_index;
                    VA.p2_index = PD_IDX;
                    VA.p3_index = PDPT_IDX;
                    VA.p4_index = PML4_IDX;
                    VA.sign = (PML4_IDX >= 256) ? 0xFFFF : 0;   // kernel-half VAs sign-extend bit 47

                    Callback(VA);
                    return true;
                }

                // Same rule as the PDPT: a 2MB entry is a mapping, not a page table
                if (!PDE->present || ((pde_2mb *) PDE)->page_size) continue;
                if (++Opened > MaxTablesPerMapping) return false;

                // PT
                address PTTable = GetVirtualAddress({PDE->page_frame_number << 12});
                if (!PTTable) return false;
                for (int PT_IDX = 0; PT_IDX < 512; ++PT_IDX)
                {
                    pte *PTE_4KB = &((pte *) PTTable)[PT_IDX];
                    if (PTE_4KB->present) continue;

                    pte Value{};
                    Value.present = 1;
                    Value.write = 1;
                    Value.execute_disable = 1;
                    Value.page_frame_number = PhysicalAddress >> 12;
                    if (!ClaimEntry(PTE_4KB, Value)) continue;
                    ClaimGuard<pte> Holder(PTE_4KB);   // releases on every exit path

                    VA.offset = PhysicalAddress.offset;
                    VA.p1_index = PT_IDX;
                    VA.p2_index = PD_IDX;
                    VA.p3_index = PDPT_IDX;
                    VA.p4_index = PML4_IDX;
                    VA.sign = (PML4_IDX >= 256) ? 0xFFFF : 0;   // kernel-half VAs sign-extend bit 47

                    Callback(VA);
                    return true;
                }
            }
        }
    }

    return false;
}

#ifdef DEBUG
// Verifies the PTE_BASE extracted by GetPteBase() against the kernel itself: the exported MM routines
// are ground truth, and the self-map walk must agree with them on each sample
static bool SelfMapAgrees(address PteBase, address Va, address Physical, cr3 Cr3)
{
    const uint64_t Mask = (1ULL << 39) - 8;
    uint64_t PteSlot = (uint64_t) PteBase + (((uint64_t) Va >> 9) & Mask);
    uint64_t PdeSlot = (uint64_t) PteBase + ((PteSlot >> 9) & Mask);

    if (!IsAddressValid((address) PdeSlot, Cr3)) return false;
    uint64_t Pde = *(uint64_t *) PdeSlot;
    if (!(Pde & 1)) return false;

    // Large page: frame in bits 21..51, the low 21 bits of the VA are the offset inside the 2 MB page
    if (Pde & (1ULL << 7))
        return (Pde & 0x000FFFFFFFE00000ULL) + ((uint64_t) Va & 0x1FFFFF) == (uint64_t) Physical;

    // 4 KB page: present in bit 0, frame number in bits 12..51
    if (!IsAddressValid((address) PteSlot, Cr3)) return false;
    uint64_t Pte = *(uint64_t *) PteSlot;
    return (Pte & 1) && ((Pte >> 12) & 0xFFFFFFFFFF) == ((uint64_t) Physical >> 12);
}

// Verifies GetPteBase() silently: for each sample (the driver's own code page, ntoskrnl+0x1000) the exported MM
// routines give a ground-truth physical page and the self-map walk must agree with it. False on any mismatch
bool VerifyPteBase()
{
    auto PteBase = GetPteBase();
    if (!PteBase) return false;

    const cr3 SystemCR3 = GetSystemCr3();
    address Nt = GetNtoskrnl();
    const address Samples[2] = {address((uint64_t) &VerifyPteBase), Nt ? Nt + 0x1000 : address{}};

    for (address Sample : Samples)
    {
        if (!Sample) continue;

        address Physical = win::MmGetPhysicalAddress(Sample);
        if (!SelfMapAgrees(PteBase, Sample, Physical, SystemCR3)) return false;

        // PA -> VA is a 4 KB relation: on a large-page mapping the PFN's PteAddress is the PDE/PDPTE and
        // MmGetVirtualForPhysical returns a different alias, so the comparison below is not meaningful.
        // The VA -> PA walk above already covered the sample
        address Walked{};
        pagesize PageSize{};
        if (!GetPhysicalAddress(Sample, SystemCR3, Walked, PageSize)) return false;
        if (PageSize != Page_4KB) continue;

        // MmGetVirtualForPhysical may return the sample itself, in which case there is nothing new to test
        address MmSaid = win::MmGetVirtualForPhysical(Physical);
        if (MmSaid && (uint64_t) MmSaid != (uint64_t) Sample &&
            !SelfMapAgrees(PteBase, MmSaid, Physical, SystemCR3))
            return false;

        // Our implementation must return exactly what the kernel returns for the same physical address
        if (MmSaid && (uint64_t) GetVirtualAddress(Physical) != (uint64_t) MmSaid) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Memory self-test. The vendor headers declare the kernel's own MM routines (win::MmGetPhysicalAddress,
// win::MmGetVirtualForPhysical, win::MmIsAddressValid), so their answers are ground truth for every
// step the driver does by hand. Debug builds only: release builds never call VerifyMemory, --gc-sections
// drops it, and no import table entries are created
// ---------------------------------------------------------------------------

// One kernel address through the whole stack: VA->PA (GetPhysicalAddress vs MmGetPhysicalAddress),
// PA->VA (GetVirtualAddress vs MmGetVirtualForPhysical), validity (IsAddressValid vs MmIsAddressValid)
// and the read path (AccessVirtualMemory and AccessPhysicalMemory vs a direct read; kernel memory is
// directly readable at DriverEntry's IRQL). Returns the number of failed checks
static uint32_t VerifyOneAddress(address Va, cr3 SystemCR3, const char *What)
{
    (void) What;   // diagnostic label; print() is compiled out in release
    uint32_t Failures = 0;

    // VA -> PA, our walk against the kernel's
    address Physical{};
    pagesize PageSize{};
    if (!GetPhysicalAddress(Va, SystemCR3, Physical, PageSize))
    {
        print(ERROR("VerifyMemory: %s %p: GetPhysicalAddress failed"), What, (void *) Va);
        return 1;
    }

    address MmPhysical = win::MmGetPhysicalAddress(Va);
    if ((uint64_t) Physical != (uint64_t) MmPhysical)
    {
        print(ERROR("VerifyMemory: %s %p: VA->PA ours %p, MM %p"), What, (void *) Va,
              (void *) Physical, (void *) MmPhysical);
        Failures++;
    }

    // PA -> VA, our translator against the kernel's. GetVirtualAddress is 4 KB-only (on a large page the
    // PFN's PteAddress is the PDE/PDPTE), so skip the comparison for large-page samples
    address MmVirtual{};
    if (PageSize == Page_4KB) MmVirtual = win::MmGetVirtualForPhysical(MmPhysical);
    const address OurVirtual = MmVirtual ? GetVirtualAddress(MmPhysical) : address{};
    if (MmVirtual && (uint64_t) OurVirtual != (uint64_t) MmVirtual)
    {
        print(ERROR("VerifyMemory: %s %p: PA->VA ours %p, MM %p"), What, (void *) Va,
              (void *) OurVirtual, (void *) MmVirtual);
        Failures++;
    }

    // Validity, our walk against the kernel's
    if (IsAddressValid(Va, SystemCR3) != win::MmIsAddressValid(Va))
    {
        print(ERROR("VerifyMemory: %s %p: IsAddressValid disagrees with MmIsAddressValid"), What, (void *) Va);
        Failures++;
    }

    // Read path: the rest of the page (capped at 32 bytes, so the physical read stays inside one
    // mapping) read directly, through the virtual accessor, and through the physical mapper
    size_t Bytes = 0x1000 - Va.offset;
    if (Bytes > 32) Bytes = 32;

    uint8_t Direct[32];
    memcpy(Direct, (void *) (uint64_t) Va, Bytes);

    uint8_t ViaVirtual[32] = {};
    if (!AccessVirtualMemory(Va, SystemCR3, (void *) ViaVirtual, Bytes) ||
        memcmp(Direct, ViaVirtual, Bytes))
    {
        print(ERROR("VerifyMemory: %s %p: AccessVirtualMemory read mismatch"), What, (void *) Va);
        Failures++;
    }

    uint8_t ViaPhysical[32] = {};
    if (!AccessPhysicalMemory(MmPhysical, (void *) ViaPhysical, Bytes, PageSize) ||
        memcmp(Direct, ViaPhysical, Bytes))
    {
        print(ERROR("VerifyMemory: %s %p: AccessPhysicalMemory read mismatch"), What, (void *) Va);
        Failures++;
    }

    return Failures;
}

// Write path on stack memory, so no kernel or image data is touched: a pattern goes in through the
// physical mapper and through CopyVirtualMemory, then comes back out through a direct read both
// times. Returns the number of failed checks
static uint32_t VerifyWritePath(cr3 SystemCR3)
{
    uint8_t Expected[64];
    uint8_t Zeros[64] = {};
    uint8_t Scratch[64];
    for (size_t i = 0; i < sizeof(Expected); ++i)
        Expected[i] = (uint8_t) (i * 7 + 1);
    memcpy(Scratch, Zeros, sizeof(Scratch));

    // Capped to the rest of the page, so the physical write stays inside one mapping
    address Va = address((uint64_t) (void *) Scratch);
    size_t Bytes = 0x1000 - Va.offset;
    if (Bytes > sizeof(Scratch)) Bytes = sizeof(Scratch);

    address Physical{};
    pagesize PageSize{};
    if (!GetPhysicalAddress(Va, SystemCR3, Physical, PageSize))
    {
        print(ERROR("VerifyMemory: write path: GetPhysicalAddress failed for %p"), (void *) Va);
        return 1;
    }

    uint32_t Failures = 0;

    // Physical write: the pattern goes in through the mapper, comes back out through a direct read
    if (!AccessPhysicalMemory(Physical, (void *) Expected, Bytes, PageSize, true) ||
        memcmp(Scratch, Expected, Bytes))
    {
        print(ERROR("VerifyMemory: AccessPhysicalMemory write mismatch"));
        Failures++;
    }

    memcpy(Scratch, Zeros, sizeof(Scratch));

    // CopyVirtualMemory walks both address spaces through AccessVirtualMemory; here both point at the
    // same CR3. A cross-process copy is the same code with a second CR3. It chunks across pages
    // itself, so the full 64 bytes can go in one call
    address Src = address((uint64_t) (void *) Expected);
    if (!CopyVirtualMemory(Src, SystemCR3, Va, SystemCR3, sizeof(Expected)) ||
        memcmp(Scratch, Expected, sizeof(Expected)))
    {
        print(ERROR("VerifyMemory: CopyVirtualMemory mismatch"));
        Failures++;
    }

    return Failures;
}

// Runs the memory self-test: code, data, stack and kernel-image samples through VerifyOneAddress, the
// write path through VerifyWritePath, and an unmapped-address agreement check. True when every check
// passed. Debug builds only (see the section banner above)
bool VerifyMemory()
{
    const cr3 SystemCR3 = GetSystemCr3();
    uint32_t Failures = 0;

    // Samples: the driver's own code and data, a stack local, and ntoskrnl's first page
    address Nt = GetNtoskrnl();
    uint64_t StackLocal = 0;
    const address Samples[] = {
        address((uint64_t) &VerifyOneAddress),             // driver code
        address((uint64_t) (void *) &CachedNtoskrnl),      // driver data
        address((uint64_t) &StackLocal),                   // kernel stack
        Nt ? Nt + 0x1000 : address{},                      // kernel image
    };
    const char * const Names[] = {"driver code", "driver data", "kernel stack", "kernel image"};
    static_assert(sizeof(Samples) / sizeof(Samples[0]) == sizeof(Names) / sizeof(Names[0]));

    for (size_t i = 0; i < sizeof(Samples) / sizeof(Samples[0]); ++i)
    {
        if (!Samples[i]) continue;
        print(INFO("VerifyMemory: sample %s at %p"), Names[i], (void *) Samples[i]);
        Failures += VerifyOneAddress(Samples[i], SystemCR3, Names[i]);
    }

    // An address nothing maps (low user half of the System process): both sides must call it invalid
    if (IsAddressValid(address(0x1000), SystemCR3) != win::MmIsAddressValid(address(0x1000)))
    {
        print(ERROR("VerifyMemory: IsAddressValid disagrees with MmIsAddressValid on an unmapped address"));
        Failures++;
    }

    Failures += VerifyWritePath(SystemCR3);

    if (Failures) print(ERROR("VerifyMemory: %u check(s) FAILED"), Failures);
    else print(OK("VerifyMemory: all checks passed (VA->PA, PA->VA, validity, virtual/physical read, physical write, copy)"));
    return Failures == 0;
}
#endif
