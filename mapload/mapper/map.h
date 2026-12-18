#pragma once
#include <cstdint>
#include <vector>

namespace mapload { namespace mapper {

// Maps a driver .sys image into kernel executable memory and returns the base
// and entry RVA. Job payloads invoke runner::CallEntryApc(); generic payloads
// use runner::CallEntry().
// PageAlign = true gets a page-aligned base inside the block, which the
// image section map requires (the pool base must be page-aligned). Pass false
// only for pool-backed payloads: the base is then used unaligned and the
// allocation is not a page-aligned pool block.
// outAllocationBase (optional, may be null) receives the allocator return: the
// only pointer the matching free (kmap::Free for global-PTE, KfHeapFree for
// pool) can take. It can be below outBase: in PageAlign mode outBase is rounded
// up to a page inside the block, so up to 0xFFF bytes of the allocation precede
// the published image. Written on the success path only.
//
// Find an export RVA in a PE32+ file. The job entry uses the build-embedded
// POSTBOX_APC_THUNK_RVA (PostboxApcEntry); this helper remains for host tests
// and PE validation.
bool FindExportRva(const std::vector<uint8_t>& file, const char* name, uint32_t* outRva);

bool MapImage(const std::vector<uint8_t>& file, uint64_t* outBase, uint64_t* outEntryRva,
              bool PageAlign = true, uint64_t* outAllocationBase = nullptr,
              uint64_t* outAllocationSize = nullptr, bool StripPdata = false,
              bool UseGlobalPte = false, bool* outGlobalPte = nullptr);

} } // namespace mapload::mapper
