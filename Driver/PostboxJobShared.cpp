// Job-only shared helpers.
//
// Included by main.cpp for the job-only driver. The job-only image has
// no persistent channel, mailbox, timer, DPC, work item, NMI sanitizer, stack
// spoof, or reaper. This file supplies only:
//   - PostboxJobFailure / PostboxWipe
//   - the image-protection verify pass (the image section sets the PTEs)
// The job path imports no nt exports; PostboxJob.cpp reads the current process
// and calls the loader-supplied kernel API table for target access and copies.

#include "../Common/Postbox.h"

uint32_t PostboxJobFailure = 0;

extern "C" _IMAGE_DOS_HEADER __ImageBase;

// Taking &__ImageBase as a C address materializes an absolute .refptr slot in
// .rdata and a DIR64 relocation. A RIP-relative LEA yields the same runtime
// image base with no absolute pointer in the image. The job-only driver build
// uses clang, so the GNU-style inline asm form is available.
static uint64_t RuntimeImageBase()
{
    uint64_t Base;
    __asm__("leaq __ImageBase(%%rip), %0" : "=r"(Base));
    return Base;
}

static void PostboxWipe(void* Data, size_t Size)
{
    if (!Data) return;
    volatile uint8_t* p = (volatile uint8_t*) Data;
    while (Size--) *p++ = 0;
}

static uint64_t* SelfMapEntry(address Va)
{
    const uint64_t PteBase = (uint64_t) GetPteBase();
    if (!PteBase) return nullptr;
    constexpr uint64_t Mask = (1ull << 39) - 8;
    return (uint64_t*) (uintptr_t) (PteBase + (((uint64_t) Va >> 9) & Mask));
}

static bool GetPteForVa(address Va, uint64_t*& Entry)
{
    uint64_t* Pte = SelfMapEntry(Va);
    if (!Pte) return false;
    uint64_t* Pde = SelfMapEntry(address((uint64_t) (uintptr_t) Pte));
    uint64_t* Pdpte = SelfMapEntry(address((uint64_t) (uintptr_t) Pde));
    uint64_t* Pml4e = SelfMapEntry(address((uint64_t) (uintptr_t) Pdpte));
    if (!Pml4e || !Pdpte || !Pde || !Pte) return false;

    if (!(*Pml4e & 1) || !(*Pdpte & 1) || !(*Pde & 1)) return false;
    if (*Pdpte & (1ull << 7)) return false;       // 1 GB page
    if (*Pde & (1ull << 7)) return false;         // 2 MB page
    if (!(*Pte & 1)) return false;

    Entry = Pte;
    return true;
}

// The image section supplies the final per-section protections before entry,
// so this pass only verifies the split on the entry CPU. It has no resolver and
// performs no PTE write or global TLB IPI of its own. Retained layout sections
// are verified; discardable and padding pages outside the layout are left to
// the image section.
bool ProtectImageSectionsLayout(const PostboxImageLayout* Layout)
{
    PostboxJobFailure = 20;
    if (!Layout || Layout->Magic != RuntimeLayoutMagic() ||
        Layout->Version != PostboxLayoutVersion)
    {
        print(ERROR("PostboxJob: image layout missing or invalid"));
        return false;
    }

    const PostboxImageLayout& L = *Layout;
    if (L.ImageSize == 0 || L.AllocSize == 0 || L.SectionCount == 0 ||
        L.SectionCount > PostboxMaxSections || L.NtoskrnlBase == 0)
    {
        PostboxJobFailure = 21;
        return false;
    }

    constexpr uint64_t PostboxLayoutMaxBytes = 0x10000000;   // 256 MiB
    if (L.ImageSize > PostboxLayoutMaxBytes || L.AllocSize > PostboxLayoutMaxBytes ||
        L.ImageSize > L.AllocSize || L.RawBase + L.AllocSize < L.RawBase)
    {
        PostboxJobFailure = 24;
        return false;
    }

    if ((L.PteBase >> 47) != 0x1FFFF || (L.PteBase & 0xFFF) ||
        (((L.PteBase >> 39) & 0x1FF) < 0x100) ||
        (L.PfnPteAddressBase >> 48) != 0xFFFF || (L.PfnPteAddressBase & 7))
    {
        PostboxJobFailure = 25;
        return false;
    }

    MemSetPreStartNtoskrnl(L.NtoskrnlBase);
    MemSetPreStartKernelBases(L.PteBase, L.PfnPteAddressBase);

    const address ImageBase = address(RuntimeImageBase());
    if ((uint64_t) ImageBase != L.ImageBase || (L.ImageBase & 0xFFF) != 0)
    {
        print(ERROR("PostboxJob: image base mismatch (runtime %p, layout %p)"),
              (void*) (uintptr_t) ImageBase, (void*) (uintptr_t) L.ImageBase);
        PostboxJobFailure = 23;
        return false;
    }

    const uint64_t AllocEnd = (L.RawBase + L.AllocSize) & ~0xFFFull;
    if (L.ImageBase < L.RawBase || L.ImageBase >= AllocEnd ||
        L.ImageBase + L.ImageSize > AllocEnd)
    {
        print(ERROR("PostboxJob: image layout range is invalid"));
        PostboxJobFailure = 24;
        return false;
    }

    // Section protections apply only to the image. The allocation can extend
    // past it; those pages must keep their RW/NX allocation state.
    const uint64_t End = (L.ImageBase + L.ImageSize + 0xFFF) & ~0xFFFull;

    for (uint64_t Va = L.ImageBase; Va < End; Va += 0x1000)
    {
        bool Covered = false;
        uint32_t Flags = PostboxPageRNx;
        for (uint32_t i = 0; i < L.SectionCount; ++i)
        {
            const PostboxSectionLayout& S = L.Sections[i];
            const uint64_t SecStart = L.ImageBase + S.Rva;
            const uint64_t SecEnd = SecStart + S.Size;
            const uint64_t PageEnd = Va + 0x1000;
            if (PageEnd <= (SecStart & ~0xFFFull) ||
                Va >= ((SecEnd + 0xFFF) & ~0xFFFull))
                continue;
            Covered = true;
            Flags = PostboxMergePageFlags(Flags, S.Flags);
        }
        // Discardable and padding-only pages are outside the retained layout
        // policy; the image section owns their backing state.
        if (!Covered) continue;

        const bool Write = (Flags == PostboxPageRwNx);
        const bool Execute = (Flags == PostboxPageRx);

        uint64_t* Verify = nullptr;
        if (!GetPteForVa(address(Va), Verify) || !Verify)
        {
            print(ERROR("PostboxJob: PTE verify walk failed at %p"), (void*) (uintptr_t) Va);
            PostboxJobFailure = 27;
            return false;
        }
        const uint64_t Pte = *Verify;
        const bool PteWrite = (Pte & 2) != 0;
        const bool PteNx = (Pte & (1ull << 63)) != 0;
        if (PteWrite != Write || PteNx == Execute)
        {
            print(ERROR("PostboxJob: PTE verify mismatch at %p (pte 0x%llX)"),
                  (void*) (uintptr_t) Va, (unsigned long long) Pte);
            PostboxJobFailure = 27;
            return false;
        }
    }

    print(INFO("PostboxJob: image protections verified (job-only)"));
    return true;
}
