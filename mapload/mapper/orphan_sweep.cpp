// ---------------------------------------------------------------------------
// mapload/mapper/orphan_sweep.cpp - bounded next-run sweep for leaked system
// space SEC_IMAGE views.
//
// The system-view range is selected at runtime from MiState SystemVaRegions and
// SystemVaType (nt+0xC4FB08 / nt+0xC4FA08) and walked top-down through the live
// self-map page tables. Page reads are charged against a hard table/content
// budget and the provider's remaining one-shot window slots; validated matches
// are unmapped through the boot PASSIVE KAPC thunk before the current view is
// created.
// ---------------------------------------------------------------------------
#include "orphan_sweep.h"
#include "kmap.h"
#include "../provider/provider.h"
#include "../controller/controller.h"
#include "../controller/inhouse_system.h"
#include <windows.h>

namespace mapload { namespace orphan {

namespace {

constexpr uint32_t kMaxTablePages = 4096;
constexpr uint32_t kMaxContentPages = 2048;

struct ScanState
{
    IProvider* Provider;
    uint32_t TablePages;
    uint32_t ContentPages;
    bool BudgetHit;
    bool ContentLimited;
};

bool SlotsAvailableFor(IProvider* p, uint32_t pages)
{
    if (!p || !p->ReadVA || !p->SlotsRemaining) return false;
    return BatchSlotsAvailable(p->SlotsRemaining(), pages);
}

bool SlotsAvailable(IProvider* p)
{
    return SlotsAvailableFor(p, 1);
}

bool ReadBytes(ScanState& state, uint64_t va, void* dst, uint32_t len)
{
    if (!SlotsAvailable(state.Provider))
    {
        state.BudgetHit = true;
        return false;
    }
    return state.Provider->ReadVA(va, dst, len) != FALSE;
}

bool ReadPage(ScanState& state, uint64_t va, void* dst)
{
    return ReadBytes(state, va, dst, 0x1000);
}

// Read a bounded list of page VAs into dst at the same indices and mark each
// readable page in validFlags. Batches that cannot use the provider batch path
// (unsupported, slot guard, or failure) retry in 32-page sub-batches, then
// fall back to single-page reads with the original per-read slot guard.
__declspec(noinline) void ReadBatch(ScanState& state, const uint64_t* vas,
               uint32_t count, uint8_t* dst, uint8_t* validFlags,
               uint32_t* validCount)
{
    memset(validFlags, 0, count);
    *validCount = 0;
    IProvider* p = state.Provider;
    if (p && p->ReadPages && SlotsAvailableFor(p, count) &&
        p->ReadPages(vas, count, dst))
    {
        memset(validFlags, 1, count);
        *validCount = count;
        return;
    }
    constexpr uint32_t kFallbackBatch = 32;
    uint32_t validTotal = 0;
    for (uint32_t off = 0; off < count; )
    {
        uint32_t chunk = count - off;
        if (chunk > kFallbackBatch) chunk = kFallbackBatch;
        if (count > kFallbackBatch && p && p->ReadPages &&
            SlotsAvailableFor(p, chunk) &&
            p->ReadPages(vas + off, chunk,
                         dst + static_cast<size_t>(off) * 0x1000))
        {
            memset(validFlags + off, 1, chunk);
            validTotal += chunk;
            off += chunk;
            continue;
        }
        for (uint32_t i = 0; i < chunk; ++i)
        {
            if (!ReadPage(state, vas[off + i],
                          dst + static_cast<size_t>(off + i) * 0x1000))
            {
                if (state.BudgetHit) break;
                continue;
            }
            validFlags[off + i] = 1;
            ++validTotal;
        }
        if (state.BudgetHit) break;
        off += chunk;
    }
    *validCount = validTotal;
}

bool MatchesAny(const uint64_t* bases, uint32_t count, uint64_t candidate)
{
    for (uint32_t i = 0; i < count; ++i)
        if (bases[i] == candidate) return true;
    return false;
}

bool ValidateCandidate(ScanState& state, const ImageProfile& profile,
                       uint64_t candidate, uint64_t rangeBase,
                       uint64_t rangeSize, uint64_t* matches,
                       uint32_t* matchCount, uint64_t matchedVa,
                       const uint8_t* matchedData)
{
    if (!CandidateInRange(candidate, profile.ImageSize, rangeBase, rangeSize))
        return false;
    if (MatchesAny(matches, *matchCount, candidate)) return false;
    if (kmap::IsSystemView(candidate)) return false;
    if (*matchCount >= kMaxOrphanMatches) return false;

    uint8_t header[0x1000] = {};
    const uint8_t* headerData =
        CachedPageData(candidate, matchedVa, matchedData);
    if (!headerData)
    {
        if (state.ContentPages >= kMaxContentPages)
        {
            state.ContentLimited = true;
            return false;
        }
        if (!ReadPage(state, candidate, header)) return false;
        ++state.ContentPages;
        headerData = header;
    }
    if (!ValidateOrphanHeader(headerData, sizeof(header), profile))
        return false;

    uint8_t entry[0x1000] = {};
    const uint64_t entryPage = OrphanEntryPageVa(candidate, profile.EntryRva);
    const uint8_t* entryData =
        CachedPageData(entryPage, candidate, headerData);
    if (!entryData)
        entryData = CachedPageData(entryPage, matchedVa, matchedData);
    if (!entryData)
    {
        if (state.ContentPages >= kMaxContentPages)
        {
            state.ContentLimited = true;
            return false;
        }
        if (!ReadPage(state, entryPage, entry)) return false;
        ++state.ContentPages;
        entryData = entry;
    }
    if (!ValidateOrphanEntry(entryData, sizeof(entry), profile)) return false;

    matches[*matchCount] = candidate;
    ++(*matchCount);
    return true;
}

} // namespace

bool SweepOrphanSystemViews(uint64_t ntBase,
                            const std::vector<uint8_t>& file,
                            SweepResult* out)
{
    if (out) *out = SweepResult{};
    SweepResult result{};
    result.Attempted = true;

    IProvider* provider = ProviderPick();
    if (!provider || !provider->ReadVA || !provider->SlotsRemaining)
    {
        if (out) *out = result;
        return false;
    }

    ImageProfile profile{};
    if (!BuildImageProfile(file, &profile))
    {
        if (out) *out = result;
        return false;
    }

    // Skip present executable pages that belong to loaded kernel modules; only
    // views outside the KLDR module ranges can be orphan image views.
    std::vector<inh::InhRtlProcessModuleInformation> loadedModules;
    if (!inh::QueryKernelModules(loadedModules) || loadedModules.empty())
    {
        if (out) *out = result;
        return false;
    }
    std::vector<ModuleRange> moduleRanges;
    moduleRanges.reserve(loadedModules.size());
    for (const auto& m : loadedModules)
    {
        const uint64_t base = static_cast<uint64_t>(
            reinterpret_cast<uintptr_t>(m.ImageBase));
        if (!base || !m.ImageSize) continue;
        moduleRanges.push_back({base, m.ImageSize});
    }

    constexpr size_t kSystemVaTypeBytes = 0x100;
    constexpr size_t kSystemVaTablesBytes =
        kSystemVaTypeBytes + kSystemVaRegionCount * 2 * sizeof(uint64_t);
    static_assert(kNtoskrnlSystemVaRegionsRva ==
                      kNtoskrnlSystemVaTypeRva + kSystemVaTypeBytes,
                  "SystemVa region pairs must follow the type map");
    static_assert((kNtoskrnlSystemVaTypeRva & 0xFFF) + kSystemVaTablesBytes <=
                      0x1000,
                  "SystemVa type and region tables must share one page");
    uint8_t vaTables[kSystemVaTablesBytes] = {};
    uint64_t regionPairs[kSystemVaRegionCount * 2] = {};
    ScanState state{provider, 0, 0, false, false};
    if (!ReadBytes(state, ntBase + kNtoskrnlSystemVaTypeRva, vaTables,
                   sizeof(vaTables)))
    {
        result.BudgetHit = state.BudgetHit;
        if (out) *out = result;
        return false;
    }
    memcpy(regionPairs, vaTables + kSystemVaTypeBytes, sizeof(regionPairs));
    const uint8_t* typeMap = vaTables;

    uint64_t rangeBase = 0, rangeSize = 0;
    if (!SelectSystemViewRegion(regionPairs, typeMap, kSystemVaRegionCount,
                                &rangeBase, &rangeSize))
    {
        if (out) *out = result;
        return false;
    }
    result.RangeValid = true;

    uint64_t pteBase = 0, pdeBase = 0, ppeBase = 0, pxeBase = 0;
    pteBase = ptewin::PteBase();
    if (!DeriveSelfMapBases(pteBase, &pdeBase, &ppeBase, &pxeBase))
    {
        if (out) *out = result;
        return false;
    }

    uint64_t matches[kMaxOrphanMatches] = {};
    uint32_t matchCount = 0;
    bool stop = false;
    uint8_t pdpt[0x1000] = {};
    const uint64_t pxeCount = rangeSize / kSystemVaRegionAlign;

    // Three page batches share one allocation: PD pages, PT pages, and
    // content pages. Content candidates from the PT pages of one table batch
    // are queued and read in batches after those PT pages are scanned;
    // candidate processing stays in top-down page order.
    std::vector<uint8_t> readBuf(
        static_cast<size_t>(kReadPagesMax) * 3 * 0x1000);
    uint8_t* const pdBatch = readBuf.data();
    uint8_t* const ptBatch = pdBatch + static_cast<size_t>(kReadPagesMax) * 0x1000;
    uint8_t* const contentBatch =
        ptBatch + static_cast<size_t>(kReadPagesMax) * 0x1000;

    auto ProcessContentPage = [&](uint64_t va, const uint8_t* data)
    {
        const uint64_t hash = Fnv1a64(data, 0x1000);
        for (uint32_t f = 0; f < profile.ExecPageCount; ++f)
        {
            const ExecPageFingerprint& fp = profile.ExecPages[f];
            if (hash != fp.Hash) continue;
            const uint64_t candidate = MatchedPageCandidateVa(va, fp.Rva);
            if (!ValidateCandidate(state, profile, candidate, rangeBase,
                                   rangeSize, matches, &matchCount, va, data))
            {
                if (state.BudgetHit || state.ContentLimited)
                {
                    stop = true;
                    break;
                }
                continue;
            }
            uint64_t status = 0;
            if (kmap::UnmapOrphanSystemView(candidate, &status))
                ++result.Unmapped;
            else
                ++result.UnmapFailed;
            if (matchCount >= kMaxOrphanMatches)
            {
                stop = true;
                break;
            }
        }
    };

    uint64_t pendingContent[kReadPagesMax] = {};
    uint32_t pendingCount = 0;
    auto FlushContent = [&]()
    {
        const uint32_t count = pendingCount;
        if (!count) return;
        uint8_t mask[kReadPagesMax];
        uint32_t valid = 0;
        ReadBatch(state, pendingContent, count, contentBatch, mask, &valid);
        if (valid != 0)
        {
            for (uint32_t i = 0; i < count && !stop; ++i)
            {
                if (!mask[i]) continue;
                ++state.ContentPages;
                ProcessContentPage(pendingContent[i],
                                   contentBatch + static_cast<size_t>(i) * 0x1000);
            }
        }
        if (state.BudgetHit) stop = true;
        pendingCount = 0;
    };

    auto ProcessPtPage = [&](const uint8_t* ptData, uint64_t va2m)
    {
        const uint64_t* ptes = reinterpret_cast<const uint64_t*>(ptData);
        uint32_t i1 = 0;
        while (i1 < 512 && !stop)
        {
            const uint64_t pte = ptes[i1];
            const uint64_t va = va2m + (static_cast<uint64_t>(i1) << 12);
            if (!(pte & 1) || (pte & 0x4) || (pte & (1ull << 63)))
            {
                ++i1;
                continue;
            }
            if (RangeInsideModule(va, 0x1000ull, moduleRanges))
            {
                ++i1;
                continue;
            }
            if (state.ContentPages + pendingCount >= kMaxContentPages)
            {
                if (pendingCount == 0)
                {
                    state.ContentLimited = true;
                    stop = true;
                    break;
                }
                FlushContent();
                if (stop) break;
                if (state.ContentPages >= kMaxContentPages)
                {
                    state.ContentLimited = true;
                    stop = true;
                    break;
                }
                continue;
            }
            pendingContent[pendingCount++] = va;
            ++i1;
            if (pendingCount == kReadPagesMax)
            {
                FlushContent();
                if (stop) break;
            }
        }
    };

    auto ProcessPdPage = [&](const uint8_t* pdData, uint64_t va1g)
    {
        const uint64_t* pdes = reinterpret_cast<const uint64_t*>(pdData);
        uint32_t i2 = 0;
        while (i2 < 512 && !stop)
        {
            uint64_t vas1g[kReadPagesMax];
            uint64_t vas[kReadPagesMax];
            uint32_t count = 0;
            while (i2 < 512)
            {
                const uint64_t pde = pdes[i2];
                const uint64_t va2m = va1g + (static_cast<uint64_t>(i2) << 21);
                if (!TableEntryMayMapExecutablePage(pde))
                {
                    ++i2;
                    continue;
                }
                if (RangeCoveredByModules(va2m, 0x200000ull, moduleRanges))
                {
                    ++i2;
                    continue;
                }
                if (state.TablePages + count >= kMaxTablePages)
                {
                    if (count == 0)
                    {
                        state.BudgetHit = true;
                        stop = true;
                    }
                    break;
                }
                vas1g[count] = va2m;
                vas[count] = PteTablePageVa(pteBase, va2m);
                ++count;
                ++i2;
                if (count == kReadPagesMax) break;
            }
            if (count == 0) break;
            uint8_t mask[kReadPagesMax];
            uint32_t valid = 0;
            ReadBatch(state, vas, count, ptBatch, mask, &valid);
            if (valid == 0)
            {
                if (state.BudgetHit) stop = true;
                continue;
            }
            state.TablePages += valid;
            for (uint32_t i = 0; i < count && !stop; ++i)
            {
                if (mask[i])
                    ProcessPtPage(ptBatch + static_cast<size_t>(i) * 0x1000,
                                  vas1g[i]);
            }
            if (pendingCount)
            {
                if (!stop) FlushContent();
                else pendingCount = 0;
            }
            if (state.BudgetHit) stop = true;
        }
    };

    for (uint64_t pi = 0; pi < pxeCount && !stop; ++pi)
    {
        const uint64_t chunk = rangeBase + pi * kSystemVaRegionAlign;
        if (state.TablePages >= kMaxTablePages)
        {
            state.BudgetHit = true;
            break;
        }
        if (!ReadPage(state, PpeTablePageVa(ppeBase, chunk), pdpt))
        {
            if (state.BudgetHit) break;
            continue;
        }
        ++state.TablePages;
        const uint64_t* ppes = reinterpret_cast<const uint64_t*>(pdpt);
        uint32_t i3 = 0;
        while (i3 < 512 && !stop)
        {
            uint64_t vas1g[kReadPagesMax];
            uint64_t vas[kReadPagesMax];
            uint32_t count = 0;
            while (i3 < 512)
            {
                const uint64_t ppe = ppes[i3];
                const uint64_t va1g = chunk + (static_cast<uint64_t>(i3) << 30);
                if (!TableEntryMayMapExecutablePage(ppe))
                {
                    ++i3;
                    continue;
                }
                if (RangeCoveredByModules(va1g, 0x40000000ull, moduleRanges))
                {
                    ++i3;
                    continue;
                }
                if (state.TablePages + count >= kMaxTablePages)
                {
                    if (count == 0)
                    {
                        state.BudgetHit = true;
                        stop = true;
                    }
                    break;
                }
                vas1g[count] = va1g;
                vas[count] = PdeTablePageVa(pdeBase, va1g);
                ++count;
                ++i3;
                if (count == kReadPagesMax) break;
            }
            if (count == 0) break;
            uint8_t mask[kReadPagesMax];
            uint32_t valid = 0;
            ReadBatch(state, vas, count, pdBatch, mask, &valid);
            if (valid == 0)
            {
                if (state.BudgetHit) stop = true;
                continue;
            }
            state.TablePages += valid;
            for (uint32_t i = 0; i < count && !stop; ++i)
            {
                if (mask[i])
                    ProcessPdPage(pdBatch + static_cast<size_t>(i) * 0x1000,
                                  vas1g[i]);
            }
            if (state.BudgetHit) stop = true;
        }
    }

    result.TablePagesRead = state.TablePages;
    result.ContentPagesRead = state.ContentPages;
    result.BudgetHit = result.BudgetHit || state.BudgetHit;
    result.ContentLimited = state.ContentLimited;
    result.CandidatesValidated = matchCount;
    if (out) *out = result;
    return result.RangeValid;
}

} } // namespace mapload::orphan
