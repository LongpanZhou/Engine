// ---------------------------------------------------------------------------
// mapload/mapper/map.cpp - section mapping, relocations, import resolution.
// Self-contained. Imports are resolved through KernelForge's
// KfGetKernelProcAddress (user-side export table of ntoskrnl).
//
// Order:
//   1. validate the PE (entry in an executable section, relocations not stripped)
//   2. build the sections image in user memory
//   3. allocate the backing (global PTE or pool) and, for pool modes,
//      align the base up to a page unless PageAlign is false
//   4. apply relocations for the final base
//   5. resolve imports (ntoskrnl-only contract)
//   6. zero [0, SizeOfHeaders) in the local image
//   7. KfMemCopy(KernelImageBase, Image, ImageSize)
//
// Three backing modes: global PTE, page-aligned pool, raw pool. For the
// pool modes the alignment is not cosmetic: pool allocations are not
// contractually page-aligned, and the image section map expects a page base.
// The 0xFFF of slack bytes guarantee an aligned base inside the allocation.
// That slack is only ever needed for the alignment, so pool-backed payloads can
// skip both: PageAlign = false uses the raw base,
// which avoids manufacturing a page-aligned pool block (itself a scanner tell)
// and costs one page less of pool. In both pool modes the random pad on top
// keeps the block size from tracking SizeOfImage, so a pool-size scan cannot
// recover the mapped image size from the allocation.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <cstring>
#include "../controller/controller.h"
#include "../controller/pure.h"
#include "map.h"
#include "kmap.h"
#ifndef MAPLOAD_JOB_ONLY
#include "kforge_library.h"
#endif
#include "kforge_driver.h"

namespace mapload {
namespace mapper {

static bool RangeInImage(uint64_t offset, uint64_t length, DWORD imageSize)
{
    return offset <= imageSize && length <= static_cast<uint64_t>(imageSize) - offset;
}

bool FindExportRva(const std::vector<uint8_t>& file, const char* name, uint32_t* outRva)
{
    if (!name || !outRva || file.size() < 0x40) return false;
    *outRva = 0;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const int32_t ntOffset = dos->e_lfanew;
    if (ntOffset < 0 || static_cast<size_t>(ntOffset) + sizeof(IMAGE_NT_HEADERS64) > file.size())
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + ntOffset);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    const IMAGE_DATA_DIRECTORY& Exp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!Exp.VirtualAddress || Exp.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;

    const auto* sections = IMAGE_FIRST_SECTION(nt);
    auto rvaToFile = [&](uint32_t rva, uint32_t size) -> uint64_t
    {
        if (!rva) return 0;
        if (rva < nt->OptionalHeader.SizeOfHeaders &&
            static_cast<uint64_t>(rva) + size <= file.size())
            return rva;
        for (uint32_t i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const IMAGE_SECTION_HEADER& s = sections[i];
            const uint32_t virt = s.Misc.VirtualSize > s.SizeOfRawData
                                      ? s.Misc.VirtualSize : s.SizeOfRawData;
            if (rva < s.VirtualAddress ||
                static_cast<uint64_t>(rva) >= static_cast<uint64_t>(s.VirtualAddress) + virt)
                continue;
            const uint64_t off = static_cast<uint64_t>(s.PointerToRawData) +
                                 (rva - s.VirtualAddress);
            if (off + size <= file.size()) return off;
        }
        return 0;
    };

    const uint64_t expOff = rvaToFile(Exp.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY));
    if (!expOff) return false;
    const auto* dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(file.data() + expOff);

    const uint32_t count = dir->NumberOfNames;
    if (!count || count > 0x10000) return false;
    const uint64_t namesOff = rvaToFile(dir->AddressOfNames,
                                        static_cast<uint32_t>(count) * 4);
    const uint64_t funcsOff = rvaToFile(dir->AddressOfFunctions,
                                        static_cast<uint32_t>(count) * 4);
    const uint64_t ordsOff = rvaToFile(dir->AddressOfNameOrdinals,
                                       static_cast<uint32_t>(count) * 2);
    if (!namesOff || !funcsOff || !ordsOff) return false;

    for (uint32_t i = 0; i < count; ++i)
    {
        uint32_t nameRva = 0;
        uint16_t ordinal = 0;
        memcpy(&nameRva, file.data() + namesOff + i * 4, 4);
        memcpy(&ordinal, file.data() + ordsOff + i * 2, 2);
        const uint64_t nameOff = rvaToFile(nameRva, 1);
        if (!nameOff) continue;
        const char* candidate = reinterpret_cast<const char*>(file.data() + nameOff);
        if (strcmp(candidate, name) != 0) continue;
        if (static_cast<uint64_t>(funcsOff) + static_cast<uint64_t>(ordinal) * 4 + 4 > file.size())
            return false;
        uint32_t funcRva = 0;
        memcpy(&funcRva, file.data() + funcsOff + static_cast<uint64_t>(ordinal) * 4, 4);
        if (!funcRva) return false;
        *outRva = funcRva;
        return true;
    }
    return false;
}

struct RelocProbe
{
    bool     valid = false;
    uint64_t rva = 0;
    uint64_t expected = 0;
};

static bool ApplyRelocs(uint8_t* image, DWORD imageSize, uint64_t deltaBase,
                        RelocProbe* probe)
{
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    auto nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    auto dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0)
    {
        // A size with no RVA is malformed. Mapping it as "no relocations" would
        // publish absolute pointers still aimed at the preferred base.
        if (dir.Size != 0)
        {
            MAPLOAD_LOGF("[-] relocations: rejected");
            return false;
        }
        return true;
    }
    if (dir.Size == 0) return true;
    if (!RangeInImage(dir.VirtualAddress, dir.Size, imageSize))
    {
        MAPLOAD_LOGF("[-] relocations: rejected");
        return false;
    }

    auto base = image + dir.VirtualAddress;
    auto end  = base + dir.Size;
    auto cur  = base;

    size_t applied = 0;
    while (cur + sizeof(IMAGE_BASE_RELOCATION) <= end)
    {
        auto rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(cur);
        if (rel->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            cur + rel->SizeOfBlock > end)
        {
            MAPLOAD_LOGF("[-] relocations: rejected");
            return false;
        }

        auto words = reinterpret_cast<WORD*>(cur + sizeof(IMAGE_BASE_RELOCATION));
        const size_t count =
            (rel->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);

        for (size_t i = 0; i < count; ++i)
        {
            const WORD w = words[i];
            const WORD type = (w >> 12) & 0xF;
            const WORD off  = w & 0xFFF;
            const uint64_t target = static_cast<uint64_t>(rel->VirtualAddress) + off;

            switch (type)
            {
            case IMAGE_REL_BASED_ABSOLUTE:
                break;

            case IMAGE_REL_BASED_DIR64:
                if (!RangeInImage(target, sizeof(uint64_t), imageSize))
                {
                    MAPLOAD_LOGF("[-] relocations: rejected");
                    return false;
                }
                {
                    const uint64_t before = *reinterpret_cast<uint64_t*>(image + target);
                    const uint64_t after  = before + deltaBase;
                    *reinterpret_cast<uint64_t*>(image + target) = after;
                    if (probe && !probe->valid)
                    {
                        probe->valid    = true;
                        probe->rva      = target;
                        probe->expected = after;
                    }
                }
                ++applied;
                break;

            case IMAGE_REL_BASED_HIGHLOW:
                if (!RangeInImage(target, sizeof(uint32_t), imageSize))
                {
                    MAPLOAD_LOGF("[-] relocations: rejected");
                    return false;
                }
                *reinterpret_cast<uint32_t*>(image + target) +=
                    static_cast<uint32_t>(deltaBase);
                ++applied;
                break;

            default:
                MAPLOAD_LOGF("[-] relocations: rejected");
                return false;
            }
        }
        cur += rel->SizeOfBlock;
    }

    MAPLOAD_LOGF("[*] relocations: %u entries patched", (unsigned)applied);
    return true;
}

static bool NameInImage(const uint8_t* image, DWORD imageSize, uint64_t rva)
{
    if (rva >= imageSize) return false;
    const char* text = reinterpret_cast<const char*>(image + rva);
    return memchr(text, 0, imageSize - rva) != nullptr;
}

#ifdef MAPLOAD_JOB_ONLY
// Job-only loader: the payload is import-free (the job driver imports no nt
// exports), so any declared import directory is rejected without touching
// KernelForge's user-side export resolver.
static bool ResolveImports(uint8_t* image, DWORD imageSize)
{
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    auto nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress != 0)
    {
        MAPLOAD_LOGF("[-] imports: job-only loader requires an import-free payload");
        return false;
    }
    MAPLOAD_LOGF("[*] imports: none declared");
    return true;
}
#else
static bool ResolveImports(uint8_t* image, DWORD imageSize)
{
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    auto nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    auto dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0)
    {
        MAPLOAD_LOGF("[*] imports: none declared");
        return true;
    }
    if (!RangeInImage(dir.VirtualAddress, dir.Size, imageSize) ||
        dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR))
    {
        MAPLOAD_LOGF("[-] imports: directory is outside the image");
        return false;
    }

    bool terminated = false;
    for (DWORD index = 0; index < 256; ++index)
    {
        const uint64_t descriptorRva =
            static_cast<uint64_t>(dir.VirtualAddress) +
            index * sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (!RangeInImage(descriptorRva, sizeof(IMAGE_IMPORT_DESCRIPTOR), imageSize))
        {
            MAPLOAD_LOGF("[-] imports: descriptor table ends outside the image");
            return false;
        }

        auto imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image + descriptorRva);
        if (imp->FirstThunk == 0 && imp->Name == 0 && imp->OriginalFirstThunk == 0)
        {
            terminated = true;
            break;
        }

        if (!NameInImage(image, imageSize, imp->Name))
        {
            MAPLOAD_LOGF("[-] imports: module name RVA 0x%X is invalid", imp->Name);
            return false;
        }

        const char* dllName = reinterpret_cast<const char*>(image + imp->Name);
        if (_stricmp(dllName, "ntoskrnl.exe") != 0)
        {
            MAPLOAD_LOGF("[-] unexpected import module: %s", dllName);
            return false;
        }

        const uint32_t thunkRva = imp->FirstThunk;
        const uint32_t nameRva = imp->OriginalFirstThunk
            ? imp->OriginalFirstThunk : imp->FirstThunk;
        if (thunkRva == 0 || !RangeInImage(thunkRva, sizeof(IMAGE_THUNK_DATA64), imageSize) ||
            !RangeInImage(nameRva, sizeof(IMAGE_THUNK_DATA64), imageSize))
        {
            MAPLOAD_LOGF("[-] imports: thunk table for %s is invalid", dllName);
            return false;
        }

        for (DWORD slot = 0; slot < 4096; ++slot)
        {
            const uint64_t thunkOffset = static_cast<uint64_t>(thunkRva) +
                                         slot * sizeof(IMAGE_THUNK_DATA64);
            const uint64_t nameOffset = static_cast<uint64_t>(nameRva) +
                                        slot * sizeof(IMAGE_THUNK_DATA64);
            if (!RangeInImage(thunkOffset, sizeof(IMAGE_THUNK_DATA64), imageSize) ||
                !RangeInImage(nameOffset, sizeof(IMAGE_THUNK_DATA64), imageSize))
            {
                MAPLOAD_LOGF("[-] imports: thunk table for %s runs past the image", dllName);
                return false;
            }

            auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + thunkOffset);
            auto* orig  = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + nameOffset);
            if (orig->u1.AddressOfData == 0)
                break;

            if ((orig->u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0)
            {
                MAPLOAD_LOGF("[-] imports: ordinal import (0x%llX) is not supported",
                    (unsigned long long)(orig->u1.Ordinal & 0xFFFF));
                return false;
            }

            const uint64_t byNameRva = orig->u1.AddressOfData;
            if (!RangeInImage(byNameRva, sizeof(WORD) + 1, imageSize) ||
                !NameInImage(image, imageSize, byNameRva + sizeof(WORD)))
            {
                MAPLOAD_LOGF("[-] imports: name entry 0x%llX is outside the image",
                    (unsigned long long)byNameRva);
                return false;
            }

            auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image + byNameRva);
            auto* proc = KfGetKernelProcAddress(const_cast<char*>(byName->Name));
            if (!proc)
            {
                MAPLOAD_LOGF("[-] unresolved import: %s", byName->Name);
                return false;
            }
            thunk->u1.Function = reinterpret_cast<uint64_t>(proc);
        }
    }

    if (!terminated)
    {
        MAPLOAD_LOGF("[-] imports: descriptor table has no terminator");
        return false;
    }

    MAPLOAD_LOGF("[*] imports: resolved (user-side export walk)");
    return true;
}

// The IAT is live after ResolveImports; the descriptor, ILT, hint/name entries and
// module-name strings are dead. Zero them in the local image before publish: a
// headerless image that still carries a valid import directory naming ntoskrnl is a
// stable manual-map signature on the R/NX .rdata page.
#endif

#ifndef MAPLOAD_JOB_ONLY
static void StripImportMetadata(uint8_t* image, DWORD imageSize)
{
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    auto nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || !RangeInImage(dir.VirtualAddress, dir.Size, imageSize))
        return;

    for (DWORD index = 0; index < 256; ++index)
    {
        const uint64_t descriptorRva =
            static_cast<uint64_t>(dir.VirtualAddress) +
            index * sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (!RangeInImage(descriptorRva, sizeof(IMAGE_IMPORT_DESCRIPTOR), imageSize))
            break;

        auto imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image + descriptorRva);
        if (imp->FirstThunk == 0 && imp->Name == 0 && imp->OriginalFirstThunk == 0)
            break;

        if (imp->Name && NameInImage(image, imageSize, imp->Name))
        {
            char* name = reinterpret_cast<char*>(image + imp->Name);
            memset(name, 0, strlen(name));
        }

        if (imp->OriginalFirstThunk)
        {
            for (DWORD slot = 0; slot < 4096; ++slot)
            {
                const uint64_t off = static_cast<uint64_t>(imp->OriginalFirstThunk) +
                                     slot * sizeof(IMAGE_THUNK_DATA64);
                if (!RangeInImage(off, sizeof(IMAGE_THUNK_DATA64), imageSize))
                    break;
                auto* orig = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + off);
                if (orig->u1.AddressOfData == 0)
                    break;
                if ((orig->u1.Ordinal & IMAGE_ORDINAL_FLAG64) == 0)
                {
                    const uint64_t byNameRva = orig->u1.AddressOfData;
                    if (RangeInImage(byNameRva, sizeof(WORD) + 1, imageSize) &&
                        NameInImage(image, imageSize,
                                    byNameRva + sizeof(WORD)))
                    {
                        auto* byName =
                            reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image + byNameRva);
                        memset(byName, 0, sizeof(WORD) + strlen(byName->Name));
                    }
                }
                memset(orig, 0, sizeof(IMAGE_THUNK_DATA64));
            }
        }

        memset(imp, 0, sizeof(IMAGE_IMPORT_DESCRIPTOR));
    }

    dir.VirtualAddress = 0;
    dir.Size = 0;
    MAPLOAD_LOGF("[*] imports: descriptor/ILT/name metadata stripped");
}

#endif

// Per-page final protection modes for the global-PTE image mapping, matching
// the driver's page-merge verification: header/padding R/NX, executable
// sections RX, writable sections RW/NX. Returned modes use PostboxPageFlags
// values (0=RX, 1=RW/NX, 2=R/NX).
static bool ComputeImagePageModes(const IMAGE_NT_HEADERS64* nt,
                                  const IMAGE_SECTION_HEADER* sections,
                                  DWORD allocSize, std::vector<uint8_t>& modes)
{
    if (!nt || !sections || !allocSize || (allocSize & 0xFFF) || allocSize > 0x200000)
        return false;

    const size_t pages = allocSize / 0x1000;
    modes.assign(pages, static_cast<uint8_t>(PostboxPageRNx));

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        const IMAGE_SECTION_HEADER& s = sections[i];
        const DWORD virt = s.Misc.VirtualSize == 0 ? s.SizeOfRawData : s.Misc.VirtualSize;
        if (!virt) continue;

        const uint8_t flags =
            (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) ? PostboxPageRx :
            (s.Characteristics & IMAGE_SCN_MEM_WRITE)   ? PostboxPageRwNx :
                                                          PostboxPageRNx;

        const uint64_t start = static_cast<uint64_t>(s.VirtualAddress) & ~0xFFFull;
        const uint64_t end =
            (static_cast<uint64_t>(s.VirtualAddress) + virt + 0xFFF) & ~0xFFFull;
        if (end > allocSize) return false;

        for (uint64_t va = start; va < end; va += 0x1000)
        {
            const size_t idx = static_cast<size_t>(va >> 12);
            modes[idx] = static_cast<uint8_t>(
                PostboxMergePageFlags(modes[idx], flags));
        }
    }
    return true;
}

bool MapImage(const std::vector<uint8_t>& file, uint64_t* outBase, uint64_t* outEntryRva,
              bool PageAlign, uint64_t* outAllocationBase, uint64_t* outAllocationSize,
              bool StripPdata, bool UseGlobalPte, bool* outGlobalPte)
{
    if (file.size() < sizeof(IMAGE_DOS_HEADER))
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }
    if (dos->e_lfanew < 0 ||
        static_cast<uint64_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > file.size())
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    const DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    if (imageSize == 0 || imageSize > 0x10000000)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }
    if (nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    const uint64_t sectionTable =
        static_cast<uint64_t>(dos->e_lfanew) +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
        nt->FileHeader.SizeOfOptionalHeader;
    if (sectionTable + nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) >
        file.size())
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    if (nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    const DWORD entryRva = nt->OptionalHeader.AddressOfEntryPoint;
    bool entryInCode = false;
    auto sections = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        const IMAGE_SECTION_HEADER& s = sections[i];
        const uint64_t span = s.Misc.VirtualSize > s.SizeOfRawData
            ? s.Misc.VirtualSize : s.SizeOfRawData;
        if ((s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
            entryRva >= s.VirtualAddress &&
            static_cast<uint64_t>(entryRva) < s.VirtualAddress + span)
        {
            entryInCode = true;
        }
    }
    if (!entryInCode)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    MAPLOAD_LOGF("[*] image: SizeOfImage=0x%X entryRva=0x%X sections=%u",
        imageSize, entryRva, (unsigned)nt->FileHeader.NumberOfSections);

    std::vector<uint8_t> image(imageSize, 0);

    // Wipe the local section image on every return path. The kernel copy is the
    // only copy that should survive; the user-side buffer is a full plaintext
    // driver image and would otherwise sit in the loader heap until process exit.
    struct ImageWiper
    {
        std::vector<uint8_t>& V;
        ~ImageWiper()
        {
            if (!V.empty()) SecureZeroMemory(V.data(), V.size());
        }
    } ImageWipe{image};

    auto p = file.data();
    const uint64_t fileSize = file.size();

    // 0. PE headers. ApplyRelocs/ResolveImports re-parse the image buffer, so
    //    the DOS/NT headers must be present there. A sections-only copy leaves
    //    e_lfanew == 0, which silently skips both relocations and imports, so a
    //    link-time pointer in the payload still targets the preferred base.
    const DWORD headersSize = nt->OptionalHeader.SizeOfHeaders;
    if (headersSize == 0 || headersSize > imageSize ||
        static_cast<uint64_t>(headersSize) > fileSize)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }
    // ApplyRelocs/ResolveImports re-parse the DOS/NT headers out of `image`,
    // so the copied header region must really contain them. Without this a file
    // with a tiny SizeOfHeaders leaves e_lfanew at whatever the copied prefix
    // holds and the re-parse reads past the image buffer.
    if (static_cast<uint64_t>(headersSize) <
        static_cast<uint64_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64))
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }
    memcpy(image.data(), p, headersSize);

    // 1. sections image
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        const IMAGE_SECTION_HEADER& s = sections[i];
        const DWORD virt = s.Misc.VirtualSize == 0 ? s.SizeOfRawData : s.Misc.VirtualSize;
        const DWORD raw  = s.SizeOfRawData < virt ? s.SizeOfRawData : virt;
        if (raw == 0) continue;

        if (s.PointerToRawData >= fileSize ||
            static_cast<uint64_t>(s.PointerToRawData) + raw > fileSize)
        {
            MAPLOAD_LOGF("[-] image: rejected");
            return false;
        }
        if (s.VirtualAddress >= imageSize ||
            static_cast<uint64_t>(s.VirtualAddress) + raw > imageSize)
        {
            MAPLOAD_LOGF("[-] image: rejected");
            return false;
        }
        memcpy(image.data() + s.VirtualAddress, p + s.PointerToRawData, raw);
    }

    // 2. executable kernel backing.
    //    Aligned mode (PageAlign, the default): align the base up to a page. The
    //    0xFFF of slack covers the worst case for the page-aligned base: pool is
    //    not contractually page-aligned, so the usable image must start somewhere
    //    inside the block. That slack exists only for the alignment, which only
    //    the section map needs.
    //    Unaligned mode (PageAlign = false, --noalign): use the block at its
    //    natural address. pool-backed payloads do not link that
    //    table, so no alignment is required, and skipping the mask avoids
    //    handing the scanner a page-aligned pool block.
    //    Both pool modes keep a small random pad so the pool block size does not equal
    //    SizeOfImage (or SizeOfImage + 0xFFF), which is a fingerprint a size scan
    //    can match against a PE on disk.
    // Backing mode: independent PFN-backed pages, page-aligned pool, or raw pool.
    enum class BackingMode { GlobalPte, AlignedPool, RawPool };
    const BackingMode mode = UseGlobalPte ? BackingMode::GlobalPte
                           : PageAlign          ? BackingMode::AlignedPool
                                                : BackingMode::RawPool;

    SIZE_T allocSize = 0;
    const char* modeLabel = nullptr;
    uint64_t kmapBase = 0;
    switch (mode)
    {
    case BackingMode::GlobalPte:
        // Page-granular PFN-backed pages: not registered in SystemBigPoolInformation.
        allocSize = (static_cast<SIZE_T>(imageSize) + 0xFFF) & ~static_cast<SIZE_T>(0xFFF);
        modeLabel = "global PTE";
        break;
    case BackingMode::AlignedPool:
        // Round the block up to a whole page. The loader passes this block to the
        // driver, which flips every page after the image to R/NX; a page-aligned end
        // lets it cover the padding without touching a neighbouring pool allocation.
        allocSize = (static_cast<SIZE_T>(imageSize) + 0xFFF +
                     (CurrentTicks() & 0x3FFF) + 0xFFF) & ~static_cast<SIZE_T>(0xFFF);
        modeLabel = "aligned base";
        break;
    case BackingMode::RawPool:
        allocSize = (static_cast<SIZE_T>(imageSize) +
                     (CurrentTicks() & 0x3FF) + 0xFFF) & ~static_cast<SIZE_T>(0xFFF);
        modeLabel = "unaligned base used as-is";
        break;
    }

    PVOID pbase = nullptr;
    std::vector<uint8_t> pageModes;
    if (mode == BackingMode::GlobalPte)
    {
        // In-house path: lock a user buffer and map it into the shared
        // KUSER_SHARED_DATA PT window with the final per-page permissions in
        // a single PTE write. No transient RWX window, no protect pass.
        if (!ComputeImagePageModes(nt, sections, static_cast<DWORD>(allocSize), pageModes))
        {
            MAPLOAD_LOGF("[-] image: rejected");
            return false;
        }
        void* user = nullptr;
        if (!kmap::Alloc(allocSize, &user, &kmapBase, pageModes.data()))
        {
            MAPLOAD_LOGF("[-] image: rejected");
            return false;
        }
        pbase = user;
    }
#ifndef MAPLOAD_JOB_ONLY
    else
    {
        pbase = KfHeapAlloc(allocSize);
    }
#endif
    if (!pbase)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    auto FreeBacking = [&]()
    {
        if (mode == BackingMode::GlobalPte)
        {
            if (kmapBase) kmap::Free(kmapBase);
        }
#ifndef MAPLOAD_JOB_ONLY
        else
        {
            KfHeapFree(pbase);
        }
#endif
    };

    // Zero the whole allocation before copying the image: the tail/padding bytes
    // otherwise expose whatever the allocator left there.
#ifndef MAPLOAD_JOB_ONLY
    if (mode != BackingMode::GlobalPte)
    if (!KfMemSet(pbase, 0, allocSize))
    {
        MAPLOAD_LOGF("[-] image: rejected");
        FreeBacking();
        return false;
    }
#endif

    uint64_t rawBase = 0;
    uint64_t kbase = 0;
    if (mode == BackingMode::GlobalPte)
    {
        rawBase = kmapBase;
        kbase = kmapBase;
    }
    else
    {
        rawBase = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pbase));
        kbase = rawBase;
        if (mode == BackingMode::AlignedPool)
            kbase = (rawBase + 0xFFF) & ~0xFFFull;
    }
    if (kbase < 0xFFFF800000000000ull)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        FreeBacking();
        return false;
    }
    MAPLOAD_LOGF("[*] image: backing mapped");

    // 3. relocations for the final base
    RelocProbe relocProbe;
    if (!ApplyRelocs(image.data(), imageSize,
                     kbase - nt->OptionalHeader.ImageBase, &relocProbe))
    {
        FreeBacking();
        return false;
    }

    // 4. imports
    if (!ResolveImports(image.data(), imageSize))
    {
        FreeBacking();
        return false;
    }
#ifndef MAPLOAD_JOB_ONLY
    StripImportMetadata(image.data(), imageSize);
#endif

    // The base-relocation section has been consumed by ApplyRelocs and has no runtime
    // use. Zero it in the local image before publish so the published image does not
    // carry a fixed-RVA .reloc fingerprint (the header is already zeroed below).
    uint32_t ZeroedRva = 0;
    bool MetadataStripped = false;
    const uint32_t RelocZeroed = ZeroSectionByName(
        image.data(), imageSize, sections, nt->FileHeader.NumberOfSections,
        ".reloc", &ZeroedRva);
    if (RelocZeroed) MetadataStripped = true;

    // Postbox/job payloads are manual-map only and have no exception/unwind
    // handlers; zero .pdata in the local image before publish so the fixed-RVA
    // unwind fingerprint is gone. Generic non-job payloads keep their unwind tables.
    if (StripPdata)
    {
        const uint32_t PdataZeroed = ZeroSectionByName(
            image.data(), imageSize, sections, nt->FileHeader.NumberOfSections,
            ".pdata", &ZeroedRva);
        if (PdataZeroed) MetadataStripped = true;

        // The job loader resolves the APC thunk RVA from the file buffer and the
        // mapped image never resolves its own exports. Zero the export directory
        // before publish so its plaintext names (DLL and export names in .rdata)
        // do not survive in kernel memory.
        const IMAGE_DATA_DIRECTORY& ExportDir =
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (ExportDir.VirtualAddress || ExportDir.Size)
        {
            if (ExportDir.Size == 0 || ExportDir.VirtualAddress >= imageSize ||
                static_cast<uint64_t>(ExportDir.VirtualAddress) + ExportDir.Size > imageSize)
            {
                MAPLOAD_LOGF("[-] image: rejected");
                FreeBacking();
                return false;
            }
            memset(image.data() + ExportDir.VirtualAddress, 0, ExportDir.Size);
            MetadataStripped = true;
        }
    }
    if (MetadataStripped)
        MAPLOAD_LOGF("[*] image: metadata stripped");

    // 5. zero the header, then publish (ROP memcpy shot). The header is zeroed
    //    in the local image first, so the kernel copy is created headerless:
    //    writing MZ and erasing it afterwards would leave a window and cost a
    //    second ROP call. Nothing below re-parses the header - relocations and
    //    imports are already applied - and the payload tolerates a headerless
    //    image on this path, because GetOwnImageBase falls back to &__ImageBase
    //    when there is no driver object. SizeOfHeaders was range-checked above.
    memset(image.data(), 0, headersSize);

    if (UseGlobalPte)
    {
        // The global PTE alias points at the locked user pages; write the image
        // through the user mapping before the driver entry. No kernel copy call.
        if (!kmap::Write(kbase, image.data(), imageSize))
        {
            MAPLOAD_LOGF("[-] image: rejected");
            FreeBacking();
            return false;
        }
    }
#ifndef MAPLOAD_JOB_ONLY
    else
    if (!KfMemCopy(reinterpret_cast<PVOID>(uintptr_t(kbase)), image.data(), imageSize))
    {
        MAPLOAD_LOGF("[-] KfMemCopy(image) failed (ROP gate)");
        FreeBacking();
        return false;
    }
#endif

    // Verify that the published image really contains a relocated pointer. The
    // user-side buffer and the provider write are independent steps, so trusting
    // the buffer alone can publish an unrelocated image. Read the first DIR64
    // target back through the provider.
    if (relocProbe.valid)
    {
        uint64_t observed = 0;
        if (!DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(kbase + relocProbe.rva)),
                           &observed, sizeof(observed)) ||
            observed != relocProbe.expected)
        {
            MAPLOAD_LOGF("[-] image: rejected");
            FreeBacking();
            return false;
        }
        MAPLOAD_LOGF("[+] image: published verified");
    }

    // Confirm the published image really is headerless. The buffer was zeroed before the copy, so a
    // failure here means the publish itself is wrong, not that the erase was skipped. Reported only:
    // the payload's own ErasePeHeader is still a second line of defence.
    {
        WORD magic = 0;
        if (!DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(kbase)), &magic, sizeof(magic)))
            MAPLOAD_LOGF("[-] image: rejected");
        else if (magic == IMAGE_DOS_SIGNATURE)
            MAPLOAD_LOGF("[-] image: rejected");
        else
            MAPLOAD_LOGF("[+] image: published verified");
    }

    // The published job image no longer needs a user-readable alias: clear the
    // loader's user PTEs so the plaintext PE has no present user translation
    // during the batch, while the vendor pin keeps the PFNs resident for the
    // kernel PTEs. kmap::Free restores the user PTEs only for teardown.
    if (mode == BackingMode::GlobalPte && !kmap::SealUserAlias(kbase))
    {
        MAPLOAD_LOGF("[-] image: rejected");
        FreeBacking();
        return false;
    }

    *outBase = kbase;
    *outEntryRva = entryRva;
    // The KfHeapAlloc return, not the published base: in PageAlign mode kbase is
    // rounded up inside the block and must never be handed to KfHeapFree.
    if (outAllocationBase)
        *outAllocationBase = rawBase;
    if (outAllocationSize)
        *outAllocationSize = allocSize;
    if (outGlobalPte)
    {
        *outGlobalPte = UseGlobalPte;
    }
    return true;
}

} // namespace mapper
} // namespace mapload
