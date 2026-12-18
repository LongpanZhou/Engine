#pragma once
// ---------------------------------------------------------------------------
// mapload/mapper/orphan_sweep.h - pure helpers for the next-run orphan
// system-space image view sweep.
//
// A hard-killed run can leave a SEC_IMAGE view mapped in the system view VA
// region with no handle or loader-side record. The sweep derives that region
// from the MiState SystemVaRegions/SystemVaType tables, walks the shared kernel
// page tables, and matches present executable pages against the current
// Driver.sys image before asking the kernel to unmap a validated orphan view.
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace mapload { namespace orphan {

// Windows 10 19045 layout used for the prototype:
// MiState = nt+0xC4C900, SystemVaRegions = MiState+0x3208 (nt+0xC4FB08,
// 13 entries of {base, bytes}), SystemVaType = MiState+0x3108 (nt+0xC4FA08,
// 256 bytes indexed by PXE slot - 0x100). MmMapViewInSystemSpace views use the
// 512 GiB region whose PXE type byte is 0x0C; observing the runtime tables
// instead of a fixed index survives system-VA randomization.
constexpr uint64_t kNtoskrnlSystemVaRegionsRva = 0xC4FB08ull;
constexpr uint64_t kNtoskrnlSystemVaTypeRva = 0xC4FA08ull;
constexpr uint32_t kSystemVaRegionCount = 13;
constexpr uint64_t kSystemVaRegionAlign = 0x8000000000ull;      // 512 GiB PXE
constexpr uint64_t kSystemViewRangeMax = 0x100000000000ull;     // 16 TiB cap
constexpr uint8_t kSystemViewVaType = 0x0Cu;

inline constexpr uint32_t kMaxOrphanMatches = 8;
inline constexpr uint32_t kMaxExecFingerprints = 8;
inline constexpr uint32_t kExecFingerprintPageBytes = 0x1000;
inline constexpr uint32_t kEntryPrefixBytes = 32;
inline constexpr uint32_t kSlotReserve = 2048;
inline constexpr uint32_t kSlotPerReadMargin = 16;

// Batch and single-page reads must leave the same slot reserve after all
// requested pages; the final page is allowed while remaining exceeds the
// reserve plus margin.
inline bool BatchSlotsAvailable(uint32_t remainingSlots, uint32_t pages)
{
    const uint32_t extra = pages > 1 ? pages - 1 : 0;
    return remainingSlots > kSlotReserve + kSlotPerReadMargin + extra;
}

struct ModuleRange
{
    uint64_t Base;
    uint64_t Size;
};

inline bool RangeInsideModule(uint64_t va, uint64_t len,
                              const std::vector<ModuleRange>& modules)
{
    if (!len) return false;
    for (const ModuleRange& m : modules)
    {
        if (va < m.Base) continue;
        if (va - m.Base >= m.Size) continue;
        if (m.Size - (va - m.Base) >= len) return true;
    }
    return false;
}

// True when loaded module images cover the whole [va, va+len) span, possibly
// across several adjacent or overlapping ranges. Touching only a boundary does
// not count.
__forceinline bool RangeCoveredByModules(uint64_t va, uint64_t len,
                                         const std::vector<ModuleRange>& modules)
{
    if (!len || va > ~0ull - len) return false;
    const uint64_t end = va + len;
    uint64_t cur = va;
    while (cur < end)
    {
        uint64_t next = cur;
        for (const ModuleRange& m : modules)
        {
            if (!m.Size || m.Base > cur) continue;
            if (cur - m.Base >= m.Size) continue;
            if (m.Size > ~0ull - m.Base) continue;
            const uint64_t mEnd = m.Base + m.Size;
            if (mEnd > next) next = mEnd;
        }
        if (next == cur) return false;
        cur = next;
    }
    return true;
}

// A PDPTE/PDE can only lead to an executable 4 KiB leaf when it is present,
// is not itself a large-page translation, and has the effective-NX bit clear.
// A set NX bit at any paging level makes every translation below it
// non-executable.
inline bool TableEntryMayMapExecutablePage(uint64_t entry)
{
    return (entry & 1ull) != 0 && (entry & 0x80ull) == 0 &&
           (entry & (1ull << 63)) == 0;
}

struct ExecPageFingerprint
{
    uint32_t Rva;
    uint64_t Hash;
};

struct ImageProfile
{
    uint32_t EntryRva;
    uint32_t ImageSize;
    uint16_t SectionCount;
    uint8_t EntryBytesSize;
    uint8_t EntryBytes[kEntryPrefixBytes];
    uint32_t ExecPageCount;
    ExecPageFingerprint ExecPages[kMaxExecFingerprints];
};

inline uint64_t Fnv1a64(const uint8_t* data, size_t len)
{
    uint64_t h = 1469598103934665603ull;
    if (!data) return 0;
    for (size_t i = 0; i < len; ++i)
    {
        h ^= data[i];
        h *= 1099511628211ull;
    }
    return h;
}

// Validate a SystemVaRegions pair. The range is capped at 16 TiB and must stay
// inside the canonical kernel half; non-canonical, unaligned, zero-size, or
// wrapping ranges fail closed.
inline bool NormalizeSystemViewRange(uint64_t base, uint64_t regionBytes,
                                     uint64_t* outBase, uint64_t* outSize)
{
    if (!outBase || !outSize) return false;
    *outBase = 0;
    *outSize = 0;
    if ((base >> 47) != 0x1FFFFull) return false;
    if ((base & (kSystemVaRegionAlign - 1)) != 0) return false;
    if (!regionBytes || (regionBytes & (kSystemVaRegionAlign - 1)) != 0)
        return false;
    if (regionBytes > kSystemViewRangeMax) regionBytes = kSystemViewRangeMax;
    if (base > 0ull - regionBytes) return false;
    if (((base + regionBytes - 1) >> 47) != 0x1FFFFull) return false;
    *outBase = base;
    *outSize = regionBytes;
    return true;
}

// Select the runtime system-view region by its PXE type byte rather than a
// fixed region index. Returns the first valid matching region.
inline bool SelectSystemViewRegion(const uint64_t* regionPairs,
                                   const uint8_t* typeMap, uint32_t count,
                                   uint64_t* outBase, uint64_t* outSize)
{
    if (!regionPairs || !typeMap || !outBase || !outSize || !count)
        return false;
    for (uint32_t i = 0; i < count; ++i)
    {
        uint64_t base = 0, bytes = 0;
        if (!NormalizeSystemViewRange(regionPairs[i * 2], regionPairs[i * 2 + 1],
                                      &base, &bytes))
            continue;
        const uint64_t pxeSlot = (base >> 39) & 0x1FFull;
        if (pxeSlot < 0x100ull || pxeSlot > 0x1FFull) continue;
        if (typeMap[pxeSlot - 0x100ull] != kSystemViewVaType) continue;
        *outBase = base;
        *outSize = bytes;
        return true;
    }
    return false;
}

// Derive PDE/PPE/PXE self-map bases from the live MmPteBase (ptewin::PteBase).
inline bool DeriveSelfMapBases(uint64_t pteBase, uint64_t* outPde,
                               uint64_t* outPpe, uint64_t* outPxe)
{
    if (!outPde || !outPpe || !outPxe) return false;
    *outPde = 0;
    *outPpe = 0;
    *outPxe = 0;
    if ((pteBase >> 47) != 0x1FFFFull || (pteBase & 0xFFF)) return false;
    const uint64_t mask = 0x7FFFFFFFF8ull;
    const uint64_t pde = pteBase + ((pteBase >> 9) & mask);
    const uint64_t ppe = pteBase + ((pde >> 9) & mask);
    const uint64_t pxe = pteBase + ((ppe >> 9) & mask);
    if ((pde >> 47) != 0x1FFFFull || (ppe >> 47) != 0x1FFFFull ||
        (pxe >> 47) != 0x1FFFFull)
        return false;
    *outPde = pde;
    *outPpe = ppe;
    *outPxe = pxe;
    return true;
}

inline uint64_t PxeEntryVa(uint64_t pxeBase, uint64_t va)
{
    return pxeBase + (((va >> 39) & 0x1FFull) * 8ull);
}

inline uint64_t PpeEntryVa(uint64_t ppeBase, uint64_t va)
{
    return ppeBase + ((va >> 27) & 0x1FFFF8ull);
}

inline uint64_t PdeEntryVa(uint64_t pdeBase, uint64_t va)
{
    return pdeBase + ((va >> 18) & 0x3FFFFFF8ull);
}

inline uint64_t PteEntryVa(uint64_t pteBase, uint64_t va)
{
    return pteBase + ((va >> 9) & 0x7FFFFFFFF8ull);
}

// Table page addresses: for a VA aligned to the level's span, the entry
// address is the first entry of that table page (4 KiB aligned).
inline uint64_t PpeTablePageVa(uint64_t ppeBase, uint64_t va512gAligned)
{
    return PpeEntryVa(ppeBase, va512gAligned);
}

inline uint64_t PdeTablePageVa(uint64_t pdeBase, uint64_t va1gAligned)
{
    return PdeEntryVa(pdeBase, va1gAligned);
}

inline uint64_t PteTablePageVa(uint64_t pteBase, uint64_t va2mAligned)
{
    return PteEntryVa(pteBase, va2mAligned);
}

inline bool CandidateInRange(uint64_t candidate, uint32_t imageSize,
                             uint64_t rangeBase, uint64_t rangeSize)
{
    if (!candidate || !imageSize || (candidate & 0xFFF)) return false;
    if ((candidate >> 47) != 0x1FFFFull) return false;
    if (candidate < rangeBase) return false;
    const uint64_t off = candidate - rangeBase;
    if (off > rangeSize || imageSize > rangeSize - off) return false;
    return true;
}

inline uint64_t MatchedPageCandidateVa(uint64_t matchedPageVa,
                                        uint32_t matchedPageRva)
{
    return matchedPageVa - (static_cast<uint64_t>(matchedPageRva) & ~0xFFFull);
}

inline uint64_t OrphanEntryPageVa(uint64_t candidate, uint32_t entryRva)
{
    return candidate + (static_cast<uint64_t>(entryRva) & ~0xFFFull);
}

// Return the already-read bytes for pageVa when that page is the cached page;
// a null result means the caller must issue a provider read.
inline const uint8_t* CachedPageData(uint64_t pageVa, uint64_t cachedVa,
                                     const uint8_t* cachedData)
{
    return (cachedData && pageVa == cachedVa) ? cachedData : nullptr;
}

// Build executable page fingerprints and the entry-byte witness from the
// on-disk PE bytes. Only full 4 KiB executable pages inside a section's
// virtual size are fingerprinted, so the mapped page bytes are deterministic.
inline bool BuildImageProfile(const std::vector<uint8_t>& file,
                              ImageProfile* out)
{
    if (!out) return false;
    *out = ImageProfile{};
    if (file.size() < 0x40) return false;

    uint16_t mz = 0;
    std::memcpy(&mz, file.data(), sizeof(mz));
    if (mz != 0x5A4D) return false;

    int32_t ntOff = 0;
    std::memcpy(&ntOff, file.data() + 0x3C, sizeof(ntOff));
    if (ntOff < 0x40) return false;
    const size_t nt = static_cast<size_t>(ntOff);
    if (nt + 4 + 20 > file.size()) return false;

    uint32_t sig = 0;
    std::memcpy(&sig, file.data() + nt, sizeof(sig));
    if (sig != 0x00004550u) return false;

    const uint8_t* coff = file.data() + nt + 4;
    uint16_t machine = 0, sectionCount = 0, optionalSize = 0;
    std::memcpy(&machine, coff, sizeof(machine));
    std::memcpy(&sectionCount, coff + 2, sizeof(sectionCount));
    std::memcpy(&optionalSize, coff + 16, sizeof(optionalSize));
    if (machine != 0x8664 || sectionCount == 0 || sectionCount > 96)
        return false;

    const size_t optOff = nt + 4 + 20;
    if (optionalSize < 64 || optOff + optionalSize > file.size())
        return false;
    const uint8_t* opt = file.data() + optOff;

    uint16_t magic = 0;
    std::memcpy(&magic, opt, sizeof(magic));
    if (magic != 0x20Bu) return false;

    uint32_t entryRva = 0, imageSize = 0, headersSize = 0;
    std::memcpy(&entryRva, opt + 16, sizeof(entryRva));
    std::memcpy(&imageSize, opt + 56, sizeof(imageSize));
    std::memcpy(&headersSize, opt + 60, sizeof(headersSize));
    if (!entryRva || entryRva >= imageSize || imageSize > 0x10000000u ||
        !headersSize || headersSize > imageSize)
        return false;

    out->EntryRva = entryRva;
    out->ImageSize = imageSize;
    out->SectionCount = sectionCount;

    const size_t secTable = optOff + optionalSize;
    if (secTable + static_cast<size_t>(sectionCount) * 40 > file.size())
        return false;

    bool entryMapped = false;
    for (uint16_t i = 0; i < sectionCount; ++i)
    {
        const uint8_t* h = file.data() + secTable + static_cast<size_t>(i) * 40;
        uint32_t virtualSize = 0, rva = 0, rawSize = 0, rawPtr = 0, chars = 0;
        std::memcpy(&virtualSize, h + 8, sizeof(virtualSize));
        std::memcpy(&rva, h + 12, sizeof(rva));
        std::memcpy(&rawSize, h + 16, sizeof(rawSize));
        std::memcpy(&rawPtr, h + 20, sizeof(rawPtr));
        std::memcpy(&chars, h + 36, sizeof(chars));
        const uint32_t mappedSize = virtualSize ? virtualSize : rawSize;
        if (!mappedSize) continue;

        if (!entryMapped && entryRva >= rva &&
            entryRva - rva < mappedSize)
        {
            const uint64_t delta = entryRva - rva;
            if (delta < rawSize &&
                static_cast<uint64_t>(rawPtr) + delta < file.size())
            {
                const size_t avail =
                    file.size() - (static_cast<size_t>(rawPtr) + static_cast<size_t>(delta));
                const size_t secAvail = static_cast<size_t>(rawSize - delta);
                size_t copy = kEntryPrefixBytes;
                if (copy > avail) copy = avail;
                if (copy > secAvail) copy = secAvail;
                std::memcpy(out->EntryBytes,
                            file.data() + rawPtr + static_cast<size_t>(delta),
                            copy);
                out->EntryBytesSize = static_cast<uint8_t>(copy);
                entryMapped = copy == kEntryPrefixBytes;
            }
        }

        if (!(chars & 0x20000000u)) continue;          // IMAGE_SCN_MEM_EXECUTE
        if (chars & 0x02000000u) continue;             // DISCARDABLE
        const uint64_t first = (static_cast<uint64_t>(rva) + 0xFFF) & ~0xFFFull;
        const uint64_t end = static_cast<uint64_t>(rva) + mappedSize;
        for (uint64_t page = first;
             page + kExecFingerprintPageBytes <= end &&
             out->ExecPageCount < kMaxExecFingerprints;
             page += kExecFingerprintPageBytes)
        {
            const uint64_t delta = page - rva;
            if (delta + kExecFingerprintPageBytes > rawSize) break;
            const uint64_t off = static_cast<uint64_t>(rawPtr) + delta;
            if (off + kExecFingerprintPageBytes > file.size()) break;
            ExecPageFingerprint& fp = out->ExecPages[out->ExecPageCount++];
            fp.Rva = static_cast<uint32_t>(page);
            fp.Hash = Fnv1a64(file.data() + off, kExecFingerprintPageBytes);
        }
    }
    return entryMapped && out->ExecPageCount != 0;
}

inline bool ValidateOrphanHeader(const uint8_t* page, size_t pageLen,
                                 const ImageProfile& profile)
{
    if (!page || pageLen < 0x200) return false;
    uint16_t mz = 0;
    std::memcpy(&mz, page, sizeof(mz));
    if (mz != 0x5A4D) return false;

    int32_t ntOff = 0;
    std::memcpy(&ntOff, page + 0x3C, sizeof(ntOff));
    if (ntOff < 0x40 || static_cast<size_t>(ntOff) + 4 + 20 > pageLen)
        return false;
    const size_t nt = static_cast<size_t>(ntOff);

    uint32_t sig = 0;
    std::memcpy(&sig, page + nt, sizeof(sig));
    if (sig != 0x00004550u) return false;

    uint16_t machine = 0, sectionCount = 0, optionalSize = 0;
    std::memcpy(&machine, page + nt + 4, sizeof(machine));
    std::memcpy(&sectionCount, page + nt + 6, sizeof(sectionCount));
    std::memcpy(&optionalSize, page + nt + 20, sizeof(optionalSize));
    if (machine != 0x8664 || sectionCount != profile.SectionCount ||
        optionalSize < 64)
        return false;
    const size_t optOff = nt + 24;
    if (optOff + optionalSize > pageLen) return false;

    uint16_t magic = 0;
    std::memcpy(&magic, page + optOff, sizeof(magic));
    if (magic != 0x20Bu) return false;

    uint32_t entryRva = 0, imageSize = 0;
    std::memcpy(&entryRva, page + optOff + 16, sizeof(entryRva));
    std::memcpy(&imageSize, page + optOff + 56, sizeof(imageSize));
    return entryRva == profile.EntryRva && imageSize == profile.ImageSize;
}

inline bool ValidateOrphanEntry(const uint8_t* entryPage, size_t pageLen,
                                const ImageProfile& profile)
{
    if (!entryPage || !profile.EntryBytesSize ||
        profile.EntryBytesSize > kEntryPrefixBytes)
        return false;
    const size_t off = profile.EntryRva & 0xFFF;
    if (off + profile.EntryBytesSize > pageLen) return false;
    return std::memcmp(entryPage + off, profile.EntryBytes,
                       profile.EntryBytesSize) == 0;
}

inline bool ShouldSweepOrphans(bool jobRequested, bool adoptedResidue)
{
    return jobRequested && adoptedResidue;
}

struct SweepResult
{
    bool Attempted;
    bool RangeValid;
    bool BudgetHit;
    bool ContentLimited;
    uint32_t TablePagesRead;
    uint32_t ContentPagesRead;
    uint32_t CandidatesValidated;
    uint32_t Unmapped;
    uint32_t UnmapFailed;
};

// Scan the runtime system-view VA region for orphan views of the supplied
// image and unmap validated matches through the boot PASSIVE thunk. Non-fatal
// for the caller; returns true only when the sweep completed with a valid range.
bool SweepOrphanSystemViews(uint64_t ntBase,
                            const std::vector<uint8_t>& file,
                            SweepResult* out);

} } // namespace mapload::orphan
