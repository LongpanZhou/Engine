// ---------------------------------------------------------------------------
// Engine-ci/tests/host/mapload_tests.cpp
//
// Host-side unit tests for mapload's pure logic (no provider/KernelForge/SCM
// traffic happens here):
//   * mapper/map.cpp    - MapImage's helpers exercised as fragments:
//                         RangeInImage, ApplyRelocs (+reject paths),
//                         ResolveImports (+reject paths),
//                         StripImportMetadata; a minimal PE image is built in
//                         the test so the layouts are under our control.
//   * controller/config.cpp - the mapload.json reader: Parser::ParseObject
//                         for full/defaults/unknown-keys/number-formats/
//                         malformed cases and LoadConfig's temp-file path.
//   * controller/inhouse_format.h - the in-house printf subset: integer,
//                         string, pointer, width, and truncation contracts.
//
// Both fragments are static/anonymous inside their translation units, so the
// fragments themselves are included. The control layer (IsHvciAllowed, Log,
// WorkspaceRoot, EnablePrivilege, ShutdownProvider, LogSetQuiet) and the
// KernelForge foreign-memory layer (KfGetKernelProcAddress, KfHeapAlloc,
// KfMemCopy, ...) are stubbed - the unit tests never touch real kernel
// surfaces.
//
// Built and run by scripts/run-unit-tests.ps1 (Debug gate); never ships.
// No external framework: micro harness of CHECK() counters.
// ---------------------------------------------------------------------------

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <stdarg.h>
#include <string>
#include <vector>

#include "check.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "../../../mapload/controller/controller.h"
#include "../../../KernelForge/include/kforge_library.h"
#include "../../../KernelForge/include/kforge_driver.h"
#include "../../../mapload/controller/config.h"
#include "../../../mapload/controller/inhouse_format.h"
#include "../../../mapload/controller/pure.h"
#include "../../../mapload/mapper/orphan_sweep.h"

// --- Host stubs ----------------------------------------------------------
// map.cpp/config.cpp call Log() directly; the tests never exercise the
// provider/KernelForge layers, so stub every external they touch.
namespace mapload {
    static bool IsHvciAllowed() { return true; }
    static void ShutdownProvider() {}
    static void LogSetQuiet(bool) {}
    // Forwards to stdout with a [stub-Log] tag so the product's own branch
    // diagnostics surface in the test output (this is how ResolveImports
    // rejects were localized in the mapload unit tests).
    static void Log(const char* fmt, ...)
    {
        va_list args;
        va_start(args, fmt);
        std::printf("[stub-Log] ");
        std::vprintf(fmt, args);
        std::printf("\n");
        va_end(args);
    }
    static void DecodeLogFmt(char* out, const uint8_t* in, size_t n)
    {
        for (size_t i = 0; i < n; ++i)
            out[i] = static_cast<char>(in[i] ^ mapload::obf::Mask(i));
    }
    static bool EnablePrivilege(const char*) { return true; }
    // Configurable workspace root for LoadConfig("") tests.
    static char g_TestWorkspaceRoot[MAX_PATH] = {};

    static void WorkspaceRoot(char* out, size_t outlen)
    {
        if (!out || !outlen) return;
        strncpy_s(out, outlen, g_TestWorkspaceRoot, _TRUNCATE);
    }
} // namespace mapload

// Host stubs for the KernelForge foreign-memory layer. MapImage requires a
// kernel-range base and touches it only through KfMemSet/KfMemCopy/
// DriverMemRead/DriverMemWrite, so the stubs emulate a small kernel heap:
// addresses live in the 0xFFFFF800... range and translate to host buffers.
// KfGetKernelProcAddress records the last name and returns a deterministic
// address, so ResolveImports can be checked exactly (address AND name).
static char g_LastResolvedName[128] = {};

struct FakeKernelHeap
{
    struct Block
    {
        uint64_t Base;
        std::vector<uint8_t> Data;
    };
    std::vector<Block> Blocks;
    uint64_t Next = 0xFFFFF80000000123ull;   // deliberately not page-aligned

    uint64_t Alloc(size_t Size)
    {
        const uint64_t Base = Next;
        Blocks.push_back({Base, std::vector<uint8_t>(Size, 0xCD)});
        Next += (Size + 0xFFF) & ~static_cast<size_t>(0xFFF);
        return Base;
    }

    void Free(uint64_t Base)
    {
        for (auto it = Blocks.begin(); it != Blocks.end(); ++it)
            if (it->Base == Base) { Blocks.erase(it); return; }
    }

    uint8_t* Translate(uint64_t Addr, size_t Size)
    {
        for (auto& B : Blocks)
            if (Addr >= B.Base && Addr - B.Base + Size <= B.Data.size())
                return B.Data.data() + (Addr - B.Base);
        return nullptr;
    }
};
static FakeKernelHeap g_Heap;

extern "C" {
    static PVOID KfGetKernelProcAddress(char* name)
    {
        std::memset(g_LastResolvedName, 0, sizeof(g_LastResolvedName));
        std::strncpy(g_LastResolvedName, name, sizeof(g_LastResolvedName) - 1);
        static const uint64_t fake = 0xFFFFF8012C600000ull;
        return reinterpret_cast<PVOID>(fake + strlen(name));
    }
    static PVOID KfHeapAlloc(SIZE_T Size)
    {
        return reinterpret_cast<PVOID>(g_Heap.Alloc(Size));
    }
    static void KfHeapFree(PVOID Addr)
    {
        g_Heap.Free(reinterpret_cast<uint64_t>(Addr));
    }
    static PVOID KfMemCopy(PVOID Dst, PVOID Src, SIZE_T Size)
    {
        auto* d = g_Heap.Translate(reinterpret_cast<uint64_t>(Dst), Size);
        if (!d) return nullptr;
        std::memcpy(d, Src, Size);
        return Dst;
    }
    static PVOID KfMemSet(PVOID Dst, int Val, SIZE_T Size)
    {
        auto* d = g_Heap.Translate(reinterpret_cast<uint64_t>(Dst), Size);
        if (!d) return nullptr;
        std::memset(d, Val, Size);
        return Dst;
    }
    static BOOL DriverInit(void) { return FALSE; }
    static BOOL DriverUninit(void) { return FALSE; }
    static BOOL DriverMemRead(PVOID Addr, PVOID Data, DWORD_PTR Size)
    {
        auto* s = g_Heap.Translate(reinterpret_cast<uint64_t>(Addr), Size);
        if (!s) return FALSE;
        std::memcpy(Data, s, Size);
        return TRUE;
    }
    static BOOL DriverMemWrite(PVOID Addr, PVOID Data, DWORD_PTR Size)
    {
        auto* d = g_Heap.Translate(reinterpret_cast<uint64_t>(Addr), Size);
        if (!d) return FALSE;
        std::memcpy(d, Data, Size);
        return TRUE;
    }
}

// Product-path stubs: map.cpp uses the in-house kmap layer, mapped onto the
// same fake kernel heap.
namespace mapload { namespace kmap {
static std::vector<uint8_t> g_LastModes;
static uint64_t g_LastSealedKva = 0;
bool Alloc(size_t size, void** user, uint64_t* kva, const uint8_t* modes)
{
    if (!size || !user || !kva) return false;
    const uint64_t Base = g_Heap.Alloc(size);
    void* Host = g_Heap.Translate(Base, size);
    if (!Host) return false;
    g_LastModes.clear();
    if (modes) g_LastModes.assign(modes, modes + size / 0x1000);
    *user = Host;
    *kva = Base;
    return true;
}
bool Write(uint64_t kva, const void* data, size_t size)
{
    auto* d = g_Heap.Translate(kva, size);
    if (!d || !data) return false;
    std::memcpy(d, data, size);
    return true;
}
bool SealUserAlias(uint64_t kva) { g_LastSealedKva = kva; return true; }
bool Free(uint64_t kva) { g_Heap.Free(kva); return true; }
bool IsMapped(uint64_t kva) { return g_Heap.Translate(kva, 1) != nullptr; }
} } // namespace mapload::kmap

// Deliberately no `_strtoui64` remap: the MSVC C++ runtime provides it natively
// (and mapload already compiles cleanly there).

#include "../../../mapload/mapper/map.cpp"
#include "../../../mapload/controller/config.cpp"

// ---------------------------------------------------------------------------
// Micro harness
// ---------------------------------------------------------------------------

// ===========================================================================
// 1. mapper/map.cpp - range guard + relocations
// ===========================================================================

// Every fixture below puts the 64-bit NT headers at file offset 0x40.
static IMAGE_NT_HEADERS64* NtHeaders(std::vector<uint8_t>& image)
{
    return reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + 0x40);
}

// Minimal 64-bit PE: 64-byte DOS header at 0, NT headers at 0x40, one
// ".text" section header; SizeOfImage 0x2000. DataDirectories returned via
// the two input RVA/Size pairs.
static std::vector<uint8_t> BuildMiniPe(DWORD RelocRva = 0, DWORD RelocSize = 0,
                                        DWORD ImportRva = 0, DWORD ImportSize = 0)
{
    std::vector<uint8_t> image(0x2000, 0);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;

    auto* nt = NtHeaders(image);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] =
        {RelocRva, RelocSize};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
        {ImportRva, ImportSize};

    auto* sec = reinterpret_cast<IMAGE_SECTION_HEADER*>(
        image.data() + 0x40 + sizeof(IMAGE_NT_HEADERS64));
    memcpy(sec->Name, ".text", 5);
    sec->VirtualAddress = 0x1000;
    sec->Misc.VirtualSize = 0x1000;

    return image;
}

static void TestRangeInImage()
{
    CHECK(mapload::mapper::RangeInImage(0, 0, 0x1000));
    CHECK(mapload::mapper::RangeInImage(0xFFF, 1, 0x1000));
    CHECK(!mapload::mapper::RangeInImage(0x1000, 1, 0x1000));   // start past end
    CHECK(!mapload::mapper::RangeInImage(1, 0x1000, 0x1000));   // would overflow
    CHECK(mapload::mapper::RangeInImage(5, 0, 0x1000));         // zero length
    // documented edge: offset == image size with a zero-length range is
    // *in-bounds* by the product guard (offset <= size && len <= size - offset)
    CHECK(mapload::mapper::RangeInImage(0x2000, 0, 0x2000));
    CHECK(!mapload::mapper::RangeInImage(0x2001, 0, 0x2000));   // past the end
    CHECK(!mapload::mapper::RangeInImage(0, 0x1001, 0x1000));   // length > size
    CHECK(mapload::mapper::RangeInImage(0x1000, 0, 0x1000));    // zero at the edge
    CHECK(!mapload::mapper::RangeInImage(0x1000, 1, 0x1000));
}

static void TestApplyRelocs()
{
    // valid DIR64 + ABSOLUTE block: the DIR64 target is patched by deltaBase,
    // the ABSOLUTE entry is skipped, and the probe carries the first patch.
    std::vector<uint8_t> image = BuildMiniPe(0x1800, 16);
    const uint64_t deltaBase = 0x4000'0000ull;

    auto* rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + 0x1800);
    rel->VirtualAddress = 0x1000;
    rel->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION) + 2 * sizeof(WORD);
    auto* words = reinterpret_cast<WORD*>(image.data() + 0x1800
                                          + sizeof(IMAGE_BASE_RELOCATION));
    words[0] = static_cast<WORD>((IMAGE_REL_BASED_DIR64 << 12) | 0x010);
    words[1] = static_cast<WORD>((IMAGE_REL_BASED_ABSOLUTE << 12) | 0x000);

    const uint64_t pre = 0x1400000000001234ull;
    memcpy(image.data() + 0x1010, &pre, 8);

    mapload::mapper::RelocProbe probe{};
    CHECK(mapload::mapper::ApplyRelocs(image.data(), 0x2000, deltaBase, &probe));

    uint64_t after = 0;
    memcpy(&after, image.data() + 0x1010, 8);
    CHECK(after == pre + deltaBase);
    CHECK(probe.valid);
    CHECK(probe.rva == 0x1010);
    CHECK(probe.expected == after);

    // second application with the probe pre-filled must not overwrite the probe
    mapload::mapper::RelocProbe probe2{true, 0x99, 0x98};
    CHECK(mapload::mapper::ApplyRelocs(image.data(), 0x2000, deltaBase, &probe2));
    CHECK(probe2.rva == 0x99 && probe2.expected == 0x98);
}

static void TestApplyRelocsRejects()
{
    auto image = BuildMiniPe(0, 16);
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));

    // directory range outside the image: {0x1FF8, 16} ends at 0x2008 > 0x2000,
    // rejected by the RangeInImage guard before any block is read
    image = BuildMiniPe();
    auto* nt = NtHeaders(image);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x1FF8, 16};
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));

    // malformed block: a zero-filled block has SizeOfBlock == 0, rejected by
    // the per-block sanity check
    image = BuildMiniPe(0x1F00, 16);
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));

    // block claiming more bytes than the directory grants -> malformed
    image = BuildMiniPe(0x1800, 16);
    auto* rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + 0x1800);
    rel->VirtualAddress = 0x1000;
    rel->SizeOfBlock = 0x1000;                    // larger than dir size
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));

    // unsupported relocation type -> reject (type 6 = IMAGE_REL_BASED_SECTION;
    // some SDK headers omit it, so aim for a type that never ships on x64)
    image = BuildMiniPe(0x1800, 16);
    rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + 0x1800);
    rel->VirtualAddress = 0x1000;
    rel->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION) + 1 * sizeof(WORD);
    auto* words = reinterpret_cast<WORD*>(image.data() + 0x1800
                                          + sizeof(IMAGE_BASE_RELOCATION));
    words[0] = static_cast<WORD>((0x6 << 12) | 0x010);
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));

    // DIR64 *target* outside the image: the target is the block's VirtualAddress
    // plus the 12-bit offset, so the block VA itself must sit at the top of the
    // image (target = 0x1F00 + 0x0F9 = 0x1FF9; 8 bytes needed, 7 remain).
    image = BuildMiniPe(0x1F00, 16);
    rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + 0x1F00);
    rel->VirtualAddress = 0x1F00;
    rel->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION) + 1 * sizeof(WORD);
    words = reinterpret_cast<WORD*>(image.data() + 0x1F00 + sizeof(IMAGE_BASE_RELOCATION));
    words[0] = static_cast<WORD>((IMAGE_REL_BASED_DIR64 << 12) | 0x0F9);
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));
}

static void TestApplyRelocsEmptyDirectory()
{
    // A nonzero RVA with Size 0 short-circuits to "no relocations" (true), and
    // a fully empty directory {0,0} is the normal no-reloc case.
    auto image = BuildMiniPe(0x1800, 0);
    CHECK(mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));

    image = BuildMiniPe();
    CHECK(mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));
}

static void TestApplyRelocsHighlow()
{
    // HIGHLOW (type 3) is unexpected on x64 but still applied: the low 32 bits
    // get the delta and the rest of the image is untouched.
    auto image = BuildMiniPe(0x1800, 16);
    auto* rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + 0x1800);
    rel->VirtualAddress = 0x1000;
    rel->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION) + 1 * sizeof(WORD);
    auto* words = reinterpret_cast<WORD*>(image.data() + 0x1800 + sizeof(IMAGE_BASE_RELOCATION));
    words[0] = static_cast<WORD>((IMAGE_REL_BASED_HIGHLOW << 12) | 0x020);

    *reinterpret_cast<uint32_t*>(image.data() + 0x1020) = 0x11223344;
    CHECK(mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));
    CHECK(*reinterpret_cast<uint32_t*>(image.data() + 0x1020) == 0x11224344u);

    // HIGHLOW target outside the image: block VA 0x1FFE + 4 bytes > 0x2000
    image = BuildMiniPe(0x1800, 16);
    rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + 0x1800);
    rel->VirtualAddress = 0x1FFE;
    rel->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION) + 1 * sizeof(WORD);
    words = reinterpret_cast<WORD*>(image.data() + 0x1800 + sizeof(IMAGE_BASE_RELOCATION));
    words[0] = static_cast<WORD>((IMAGE_REL_BASED_HIGHLOW << 12) | 0x000);
    CHECK(!mapload::mapper::ApplyRelocs(image.data(), 0x2000, 0x1000, nullptr));
}

// ===========================================================================
// 2. mapper/map.cpp - import resolution
// ===========================================================================

// Import descriptor for ntoskrnl.exe at dirRva with one by-name entry whose
// module name/by-name string live inside the image. Also publishes the import
// data-directory entry (VA + 2 descriptors), which the loader contract needs
// for `dir.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR)` before a single import can
// be walked.
static void AddNtImport(std::vector<uint8_t>& image, uint32_t dirRva)
{
    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + dirRva);
    const char* name = "ntoskrnl.exe";
    memcpy(image.data() + dirRva + 0x40, name, strlen(name) + 1);
    auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image.data() + dirRva + 0x60);
    byName->Hint = 1;
    const char* fname = "PsLookupProcessByProcessId";
    memcpy(byName->Name, fname, strlen(fname) + 1);

    imp->Name = dirRva + 0x40;
    imp->OriginalFirstThunk = dirRva + 0x90;
    imp->FirstThunk = dirRva + 0x80;

    auto* orig = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + dirRva + 0x90);
    orig->u1.AddressOfData = dirRva + 0x60;
    (orig + 1)->u1.AddressOfData = 0;                       // terminator

    auto* nt = NtHeaders(image);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
        {dirRva, sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2};
}

static void TestResolveImportsOk()
{
    std::vector<uint8_t> image = BuildMiniPe();
    AddNtImport(image, 0x1700);            // publishes dir = {0x1700, 0x28}

    CHECK(mapload::mapper::ResolveImports(image.data(), static_cast<DWORD>(image.size())));

    // exact fake address = 0xFFFFF8012C600000 + strlen("PsLookupProcessByProcessId")
    // (26) -> a wrong or empty name passed to the resolver cannot pass this
    CHECK(strcmp(g_LastResolvedName, "PsLookupProcessByProcessId") == 0);
    auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1700 + 0x80);
    CHECK(thunk->u1.Function == 0xFFFFF8012C60001Aull);

    // the ILT (OriginalFirstThunk) is not modified by resolution; the
    // terminator slot stays zero
    auto* orig = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1700 + 0x90);
    CHECK(orig[0].u1.AddressOfData == 0x1760u);
    CHECK(orig[1].u1.AddressOfData == 0);
}

static void TestResolveImportsRejects()
{
    // descriptor chain whose module name slot holds zeros: the empty name fails
    // the ntoskrnl-only _stricmp check (there is no explicit blank-name test in
    // the product; the empty string simply does not equal "ntoskrnl.exe")
    auto image = BuildMiniPe();
    auto* nt = NtHeaders(image);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
        {0x1700, sizeof(IMAGE_IMPORT_DESCRIPTOR)};

    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + 0x1700);
    imp->Name = 0x1740;
    imp->OriginalFirstThunk = 0x1790;
    imp->FirstThunk = 0x1750;
    CHECK(!mapload::mapper::ResolveImports(image.data(), static_cast<DWORD>(image.size())));

    // non-ntoskrnl import -> reject (the mapload contract is ntoskrnl-only)
    image = BuildMiniPe();
    nt = NtHeaders(image);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
        {0x1700, sizeof(IMAGE_IMPORT_DESCRIPTOR)};
    imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + 0x1700);
    memcpy(image.data() + 0x1740, "user32.dll", 10);
    imp->Name = 0x1740;
    imp->OriginalFirstThunk = 0x1790;
    imp->FirstThunk = 0x1750;
    auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image.data() + 0x1790 + 0x20);
    byName->Hint = 1;
    memcpy(byName->Name, "MessageBoxW", 11);
    auto* orig = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1790);
    orig[0].u1.AddressOfData = static_cast<uint64_t>(0x1790) + 0x20;   // the byName rva
    CHECK(!mapload::mapper::ResolveImports(image.data(), static_cast<DWORD>(image.size())));

    // no-import image resolves trivially ("imports: none declared")
    image = BuildMiniPe();
    nt = NtHeaders(image);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0, 0};
    CHECK(mapload::mapper::ResolveImports(image.data(), static_cast<DWORD>(image.size())));
}

static void TestResolveImportsRejectsExpanded()
{
    const DWORD size = 0x2000;
    auto ntOf = [](std::vector<uint8_t>& image) {
        return reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + 0x40);
    };
    auto impOf = [](std::vector<uint8_t>& image) {
        return reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + 0x1700);
    };
    auto iltOf = [](std::vector<uint8_t>& image) {
        return reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1700 + 0x90);
    };

    // directory too small for one descriptor
    {
        auto image = BuildMiniPe();
        ntOf(image)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
            {0x1700, 8};
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // module-name RVA outside the image (NameInImage rejects at >= imageSize)
    {
        auto image = BuildMiniPe();
        AddNtImport(image, 0x1700);
        impOf(image)->Name = 0x2000;
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // ordinal import is not supported
    {
        auto image = BuildMiniPe();
        AddNtImport(image, 0x1700);
        iltOf(image)->u1.Ordinal = IMAGE_ORDINAL_FLAG64 | 5;
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // by-name RVA outside the image
    {
        auto image = BuildMiniPe();
        AddNtImport(image, 0x1700);
        iltOf(image)->u1.AddressOfData = 0x1FFF;
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // FirstThunk == 0 with a valid name/ILT is invalid
    {
        auto image = BuildMiniPe();
        AddNtImport(image, 0x1700);
        impOf(image)->FirstThunk = 0;
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // descriptor table outside the image
    {
        auto image = BuildMiniPe();
        ntOf(image)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
            {0x1FF0, 0x20};
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // 256 valid descriptors with no terminator -> fail closed instead of looping
    {
        auto image = BuildMiniPe();
        auto* nt = ntOf(image);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0x600, 0x1400};
        memcpy(image.data() + 0x1A00, "ntoskrnl.exe", 13);
        auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image.data() + 0x1A20);
        byName->Hint = 1;
        memcpy(byName->Name, "PsLookupProcessByProcessId", 27);
        auto* thunks = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1A40);
        thunks[0].u1.AddressOfData = 0;                 // empty import list
        for (uint32_t i = 0; i < 256; ++i)
        {
            auto* d = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
                image.data() + 0x600 + i * sizeof(IMAGE_IMPORT_DESCRIPTOR));
            d->Name = 0x1A00;
            d->OriginalFirstThunk = 0x1A40;
            d->FirstThunk = 0x1A80;
        }
        CHECK(!mapload::mapper::ResolveImports(image.data(), size));
    }

    // module name is matched case-insensitively (_stricmp)
    {
        auto image = BuildMiniPe();
        AddNtImport(image, 0x1700);
        memcpy(image.data() + 0x1740, "NTOSKRNL.EXE", 13);
        CHECK(mapload::mapper::ResolveImports(image.data(), size));
    }

    // documented asymmetry: RVA 0 with a nonzero Size is "none declared" here
    // (ApplyRelocs rejects the same shape), and {0,0} is the normal no-import case
    {
        auto image = BuildMiniPe();
        ntOf(image)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
            {0, 0x28};
        CHECK(mapload::mapper::ResolveImports(image.data(), size));
        ntOf(image)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
            {0, 0};
        CHECK(mapload::mapper::ResolveImports(image.data(), size));
    }
}

static void TestStripImportMetadataOftZero()
{
    // OriginalFirstThunk == 0: ResolveImports uses FirstThunk as the name table
    // and overwrites it with the resolved pointer. StripImportMetadata only
    // walks OFT, so the hint/name string survives. The IAT still must survive
    // and the module name/descriptor are still wiped. This pins the documented
    // limitation (the by-name metadata is not stripped in this shape).
    auto image = BuildMiniPe();
    auto* nt = NtHeaders(image);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
        {0x1700, sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2};

    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + 0x1700);
    memcpy(image.data() + 0x1740, "ntoskrnl.exe", 13);
    auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image.data() + 0x1760);
    byName->Hint = 1;
    memcpy(byName->Name, "PsLookupProcessByProcessId", 27);
    imp->Name = 0x1740;
    imp->FirstThunk = 0x1780;
    imp->OriginalFirstThunk = 0;

    auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1780);
    thunk[0].u1.AddressOfData = 0x1760;
    thunk[1].u1.AddressOfData = 0;

    CHECK(mapload::mapper::ResolveImports(image.data(), static_cast<DWORD>(image.size())));
    CHECK(thunk[0].u1.Function == 0xFFFFF8012C60001Aull);

    mapload::mapper::StripImportMetadata(image.data(), static_cast<DWORD>(image.size()));

    CHECK(thunk[0].u1.Function == 0xFFFFF8012C60001Aull);   // IAT survives
    CHECK(image[0x1740] == 0);                              // module name wiped
    // OFT == 0: the hint/name entry is NOT wiped (documented limitation)
    CHECK(strcmp(reinterpret_cast<const char*>(image.data() + 0x1762),
                 "PsLookupProcessByProcessId") == 0);
}

static void TestStripImportMetadata()
{
    std::vector<uint8_t> image = BuildMiniPe();
    AddNtImport(image, 0x1700);
    CHECK(mapload::mapper::ResolveImports(image.data(), static_cast<DWORD>(image.size())));

    mapload::mapper::StripImportMetadata(image.data(), static_cast<DWORD>(image.size()));

    auto* nt = NtHeaders(image);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    CHECK(dir.VirtualAddress == 0 && dir.Size == 0);

    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + 0x1700);
    const uint8_t zero[sizeof(IMAGE_IMPORT_DESCRIPTOR)] = {};
    CHECK(memcmp(imp, zero, sizeof(zero)) == 0);

    // The IAT must SURVIVE stripping (that is the whole point: the resolved
    // pointers are live), while the ILT, the hint/name entry and the module
    // name string are wiped.
    auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1700 + 0x80);
    CHECK(iat->u1.Function == 0xFFFFF8012C60001Aull);

    auto* ilt = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + 0x1700 + 0x90);
    CHECK(ilt[0].u1.AddressOfData == 0);
    CHECK(ilt[1].u1.AddressOfData == 0);

    // by-name entry: WORD hint + 26-byte name = 28 bytes zeroed
    CHECK(AllBytesZero(image.data() + 0x1700 + 0x60, 2 + 26));

    // module name "ntoskrnl.exe" (12 bytes incl. NUL) fully zeroed
    CHECK(AllBytesZero(image.data() + 0x1700 + 0x40, 12));
}

// ===========================================================================
// 3. controller/config.cpp - mapload.json Parser + LoadConfig
// ===========================================================================

static void TestConfigParserFull()
{
    mapload::Config cfg{};
    const char* json =
        "{"
        "  \"driver\": \"Engine-ci\\\\Driver\\\\build-x\\\\Driver.sys\","
        "  \"providers\": [\"pte\"],"
        "  \"keep_provider\": true,"
        "  \"canary\": true,"
        "  \"verify\": true,"
        "  \"pause_after_map\": true"
        "}";
    mapload::Parser p(json);
    CHECK(p.ParseObject(cfg));
    CHECK(cfg.driver == "Engine-ci\\Driver\\build-x\\Driver.sys");
    CHECK(cfg.providers.size() == 1 && cfg.providers[0] == "pte");
    CHECK(cfg.keepProvider && cfg.canary && cfg.verify
          && cfg.pauseAfterMap);
}

static void TestConfigProviderConfig()
{
    mapload::Config cfg{};
    const char* json =
        "{"
        "  \"provider\": {"
        "    \"reader\": {\"file\": \"reader.sys\", \"sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"service\": \"readerSvc\"},"
        "    \"writer\": {\"file\": \"writer.sys\", \"sha256\": \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\", \"service\": \"writerSvc\", \"device\": \"\\\\\\\\.\\\\WriterDevice\"},"
        "    \"oracle\": {\"file\": \"oracle.sys\", \"sha256\": \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\", \"service\": \"oracleSvc\"}"
        "  }"
        "}";
    mapload::Parser p(json);
    CHECK(p.ParseObject(cfg));
    CHECK(cfg.provider.Complete());
    CHECK(cfg.provider.reader.file == "reader.sys");
    CHECK(cfg.provider.reader.service == "readerSvc");
    CHECK(cfg.provider.reader.device.empty());
    CHECK(cfg.provider.writer.file == "writer.sys");
    CHECK(cfg.provider.writer.device == "\\\\.\\WriterDevice");
    CHECK(cfg.provider.oracle.service == "oracleSvc");

    mapload::Config empty{};
    CHECK(!empty.provider.Complete());

    mapload::Config partial{};
    mapload::Parser q("{\"provider\": {\"reader\": {\"file\": \"reader.sys\"}}}");
    CHECK(q.ParseObject(partial));
    CHECK(!partial.provider.Complete());

    mapload::Config bad{};
    mapload::Parser r("{\"provider\": {\"reader\": {\"file\": }}}");
    CHECK(!r.ParseObject(bad));
}

static void TestConfigParserDefaults()
{
    mapload::Config cfg{};
    mapload::Parser p("{}");
    CHECK(p.ParseObject(cfg));
    CHECK(!cfg.keepProvider && !cfg.canary && !cfg.verify
          && !cfg.pauseAfterMap);
    CHECK(cfg.providers.empty());
}

static void TestConfigParserUnknownKey()
{
    mapload::Config cfg{};
    mapload::Parser p("{\"future_key\": {\"nested\": 1}, \"keep_provider\": true}");
    CHECK(p.ParseObject(cfg));
    CHECK(cfg.keepProvider);
}

static void TestConfigParserTrailingGarbage()
{
    // documented product quirk: ParseObject returns at the closing '}' without
    // checking that the input is exhausted, so trailing text is accepted
    mapload::Config cfg{};
    mapload::Parser p("{\"keep_provider\": true}xyz");
    CHECK(p.ParseObject(cfg) && cfg.keepProvider);
}

static void TestConfigParserProvidersAndEscapes()
{
    mapload::Config cfg{};

    mapload::Parser a("{\"providers\": [\"pte\", \"table\"]}");
    CHECK(a.ParseObject(cfg));
    CHECK(cfg.providers.size() == 2 && cfg.providers[0] == "pte"
          && cfg.providers[1] == "table");

    mapload::Parser b("{\"providers\": []}");
    CHECK(b.ParseObject(cfg) && cfg.providers.empty());

    mapload::Parser c("{\"driver\": \"A\\u0042C\\nD\\/E\\\\F\"}");
    CHECK(c.ParseObject(cfg));
    CHECK(cfg.driver == "ABC\nD/E\\F");

    mapload::Parser d("{\"driver\": \"\\u00E9\"}");   // >=0x80 mapped to '?'
    CHECK(d.ParseObject(cfg) && cfg.driver == "?");

    mapload::Parser e("{\"driver\": \"\\q\"}");       // unknown escape
    CHECK(!e.ParseObject(cfg));
}

static void TestConfigParserMalformed()
{
    mapload::Config cfg{};
    mapload::Parser a("");
    CHECK(!a.ParseObject(cfg));                  // not an object

    mapload::Parser b("{\"driver\"}");           // missing ':'
    CHECK(!b.ParseObject(cfg));

    mapload::Parser d("{\"canary\": 12}");       // bad bool
    CHECK(!d.ParseObject(cfg));

    mapload::Parser e("{\"driver\": \"no\\u00zz\"}");   // bad \u escape
    CHECK(!e.ParseObject(cfg));

    mapload::Parser f("{\"providers\": [\"pte\"}");     // unbalanced array
    CHECK(!f.ParseObject(cfg));

    mapload::Parser g("{\"providers\": [\"pte\",]}");   // trailing comma in array
    CHECK(!g.ParseObject(cfg));
}

static std::string TempTestPath(const char* name)
{
    char path[MAX_PATH] = {};
    GetTempPathA(MAX_PATH, path);
    return std::string(path) + name;
}

static void WriteTestText(const std::string& file, const char* text)
{
    std::ofstream out(file.c_str(), std::ios::out | std::ios::binary | std::ios::trunc);
    out.write(text, static_cast<std::streamsize>(strlen(text)));
}

static void TestLoadConfigTempFile()
{
    const std::string file = TempTestPath("kf_unit_test_config.json");
    WriteTestText(file, "{\"providers\": [\"pte\"], \"keep_provider\": true}");
    mapload::Config cfg{};
    CHECK(mapload::LoadConfig(file, cfg));
    CHECK(cfg.loaded);
    CHECK(cfg.path == file);
    CHECK(cfg.providers.size() == 1 && cfg.providers[0] == "pte");
    CHECK(cfg.keepProvider);
    DeleteFileA(file.c_str());

    // explicit request for a nonexistent file -> clean failure
    mapload::Config miss{};
    CHECK(!mapload::LoadConfig(TempTestPath("kf_unit_test_missing.json"), miss));
    CHECK(!miss.loaded);
}

static void TestLoadConfigEdgeFiles()
{
    // UTF-8 BOM is stripped before parsing
    const char bomJson[] = "\xEF\xBB\xBF{\"keep_provider\": true}";
    const std::string f1 = TempTestPath("kf_ut_bom.json");
    WriteTestText(f1, bomJson);
    mapload::Config c1{};
    CHECK(mapload::LoadConfig(f1, c1));
    CHECK(c1.loaded && c1.keepProvider);
    DeleteFileA(f1.c_str());

    // empty file -> parse failure (not a JSON object)
    const std::string f2 = TempTestPath("kf_ut_empty.json");
    WriteTestText(f2, "");
    mapload::Config c2{};
    CHECK(!mapload::LoadConfig(f2, c2));
    CHECK(!c2.loaded);
    DeleteFileA(f2.c_str());

    // truncated object -> parse failure, cfg not marked loaded
    const std::string f3 = TempTestPath("kf_ut_bad.json");
    WriteTestText(f3, "{");
    mapload::Config c3{};
    CHECK(!mapload::LoadConfig(f3, c3));
    CHECK(!c3.loaded);
    DeleteFileA(f3.c_str());
}

// ===========================================================================
// 3a. controller/inhouse_format.h - in-house printf subset
// ===========================================================================

static int CallVFormat(char* out, size_t size, const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    const int result = mapload::inh::FormatV(out, size, fmt, args);
    va_end(args);
    return result;
}

static void TestInHouseFormat()
{
    char b[64];

    // Plain text, %%, and the va_list core.
    CHECK(mapload::inh::Format(b, sizeof(b), "plain") == 5);
    CHECK(std::strcmp(b, "plain") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "100%%") == 4);
    CHECK(std::strcmp(b, "100%") == 0);
    CHECK(CallVFormat(b, sizeof(b), "%s=%d", "x", 7) == 3);
    CHECK(std::strcmp(b, "x=7") == 0);

    // Signed and unsigned decimal.
    CHECK(mapload::inh::Format(b, sizeof(b), "%d", -42) == 3);
    CHECK(std::strcmp(b, "-42") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%d", INT_MIN) == 11);
    CHECK(std::strcmp(b, "-2147483648") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%u", UINT_MAX) == 10);
    CHECK(std::strcmp(b, "4294967295") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%lld", LLONG_MIN) == 20);
    CHECK(std::strcmp(b, "-9223372036854775808") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%llu", ULLONG_MAX) == 20);
    CHECK(std::strcmp(b, "18446744073709551615") == 0);

    // Hex, width, and zero padding.
    CHECK(mapload::inh::Format(b, sizeof(b), "%x", 0xDEADBEEFu) == 8);
    CHECK(std::strcmp(b, "deadbeef") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%X", 0xDEADBEEFu) == 8);
    CHECK(std::strcmp(b, "DEADBEEF") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%02x", 0x05u) == 2);
    CHECK(std::strcmp(b, "05") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%08X", 0x1234u) == 8);
    CHECK(std::strcmp(b, "00001234") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%016llX", 0x1234ULL) == 16);
    CHECK(std::strcmp(b, "0000000000001234") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%#x", 0x2Au) == 4);
    CHECK(std::strcmp(b, "0x2a") == 0);

    // Width and justification for integers.
    CHECK(mapload::inh::Format(b, sizeof(b), "%5d", 42) == 5);
    CHECK(std::strcmp(b, "   42") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%-5d|", 42) == 6);
    CHECK(std::strcmp(b, "42   |") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%05d", -42) == 5);
    CHECK(std::strcmp(b, "-0042") == 0);

    // Strings and precision.
    CHECK(mapload::inh::Format(b, sizeof(b), "%s", "abc") == 3);
    CHECK(std::strcmp(b, "abc") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%s", (const char*)nullptr) == 6);
    CHECK(std::strcmp(b, "(null)") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%5s", "ab") == 5);
    CHECK(std::strcmp(b, "   ab") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%-5s|", "cd") == 6);
    CHECK(std::strcmp(b, "cd   |") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%.8s", "0123456789") == 8);
    CHECK(std::strcmp(b, "01234567") == 0);

    // size_t and pointer conversions.
    CHECK(mapload::inh::Format(b, sizeof(b), "%zu",
                               static_cast<size_t>(0x1122334455667788ULL)) == 19);
    CHECK(std::strcmp(b, "1234605616436508552") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%p",
                               reinterpret_cast<void*>(
                                   static_cast<uintptr_t>(0xDEADBEEF))) == 16);
    CHECK(std::strcmp(b, "00000000DEADBEEF") == 0);
    CHECK(mapload::inh::Format(b, sizeof(b), "%p",
                               static_cast<void*>(nullptr)) == 16);
    CHECK(std::strcmp(b, "0000000000000000") == 0);

    // Working-buffer truncation contracts.
    char small[5];
    CHECK(mapload::inh::Format(small, sizeof(small), "abcdef") == 6);
    CHECK(std::strcmp(small, "abcd") == 0);
    CHECK(mapload::inh::FormatS(small, sizeof(small), "abcdef") == -1);
    CHECK(small[0] == '\0');
    CHECK(mapload::inh::FormatTruncate(small, sizeof(small), "abcdef") == -1);
    CHECK(std::strcmp(small, "abcd") == 0);
    CHECK(mapload::inh::FormatTruncate(small, sizeof(small), "abcd") == 4);
    CHECK(std::strcmp(small, "abcd") == 0);

    // Exact config.cpp error prefix.
    char where[64];
    CHECK(mapload::inh::FormatS(where, sizeof(where),
                                "line %d, col %d: ", 12, 34) == 17);
    CHECK(std::strcmp(where, "line 12, col 34: ") == 0);
    CHECK(std::string(where) + "expected ':'" ==
          "line 12, col 34: expected ':'");

    // Exact provider hash loop and path joins from table.cpp.
    const uint8_t digest[] = { 0x00, 0x0f, 0xa5, 0xff };
    char actual[9] = {};
    for (uint32_t i = 0; i < 4; ++i)
        CHECK(mapload::inh::FormatS(actual + 2 * i, 3, "%02x", digest[i]) == 2);
    CHECK(std::strcmp(actual, "000fa5ff") == 0);

    char path[MAX_PATH];
    CHECK(mapload::inh::FormatS(path, sizeof(path), "%s\\%s",
                                "C:\\drivers", "provider.sys") > 0);
    CHECK(std::strcmp(path, "C:\\drivers\\provider.sys") == 0);
    CHECK(mapload::inh::FormatS(path, sizeof(path),
                                "%s\\mapload\\providers\\%s",
                                "C:\\Program Files", "a.sys") > 0);
    CHECK(std::strcmp(path, "C:\\Program Files\\mapload\\providers\\a.sys") == 0);

    // Exact _snprintf_s(_TRUNCATE) contract from the staging-prefix check.
    char providers[12];
    CHECK(mapload::inh::FormatTruncate(providers, sizeof(providers),
                                       "%s\\mapload\\providers\\",
                                       "C:\\ProgramFiles") == -1);
    CHECK(std::strcmp(providers, "C:\\ProgramF") == 0);

    char providersFull[64];
    CHECK(mapload::inh::FormatTruncate(providersFull, sizeof(providersFull),
                                       "%s\\mapload\\providers\\",
                                       "C:\\PF") == 24);
    CHECK(std::strcmp(providersFull, "C:\\PF\\mapload\\providers\\") == 0);
}

// ===========================================================================
// 3b. mapper/map.cpp - MapImage end to end (fake kernel heap)
// ===========================================================================

// A complete PE32+ image for MapImage: headers, .text (DIR64 target + one
// ntoskrnl import), .reloc (one DIR64), .pdata (nonzero), .rdata (export payload).
// Layout:
//   file 0x000..0x400 headers, .text raw @0x400, .reloc @0x600, .pdata @0x800,
//   .rdata @0xA00; SizeOfImage 0x3000, SizeOfHeaders 0x400, entry 0x1000.
static std::vector<uint8_t> BuildMapImagePe()
{
    std::vector<uint8_t> f(0xC00, 0);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(f.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;

    auto* nt = NtHeaders(f);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 4;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x140000000ull;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x2000, 0x10};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0x1100, 40};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = {0x2A00, 0x80};

    auto* sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 6);
    sec[0].VirtualAddress = 0x1000;
    sec[0].Misc.VirtualSize = 0x200;          // keep the entry test unambiguous
    sec[0].SizeOfRawData = 0x200;
    sec[0].PointerToRawData = 0x400;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    memcpy(sec[1].Name, ".reloc", 7);
    sec[1].VirtualAddress = 0x2000;
    sec[1].Misc.VirtualSize = 0x200;
    sec[1].SizeOfRawData = 0x200;
    sec[1].PointerToRawData = 0x600;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(sec[2].Name, ".pdata", 7);
    sec[2].VirtualAddress = 0x2800;
    sec[2].Misc.VirtualSize = 0x100;
    sec[2].SizeOfRawData = 0x100;
    sec[2].PointerToRawData = 0x800;
    sec[2].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(sec[3].Name, ".rdata", 7);
    sec[3].VirtualAddress = 0x2A00;
    sec[3].Misc.VirtualSize = 0x200;
    sec[3].SizeOfRawData = 0x200;
    sec[3].PointerToRawData = 0xA00;
    sec[3].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    // .text: a preferred-base pointer at RVA 0x1010 (relocated by MapImage)
    const uint64_t preferred = 0x140000000ull + 0x1234;
    memcpy(f.data() + 0x410, &preferred, sizeof(preferred));

    // import descriptor at RVA 0x1100, module name 0x1140, by-name 0x1160,
    // IAT 0x1180, ILT 0x1190
    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(f.data() + 0x500);
    imp->Name = 0x1140;
    imp->OriginalFirstThunk = 0x1190;
    imp->FirstThunk = 0x1180;
    memcpy(f.data() + 0x540, "ntoskrnl.exe", 13);
    auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(f.data() + 0x560);
    byName->Hint = 1;
    memcpy(byName->Name, "PsLookupProcessByProcessId", 27);
    auto* ilt = reinterpret_cast<IMAGE_THUNK_DATA64*>(f.data() + 0x590);
    ilt[0].u1.AddressOfData = 0x1160;
    ilt[1].u1.AddressOfData = 0;

    // .reloc: one DIR64 for RVA 0x1010
    auto* rel = reinterpret_cast<IMAGE_BASE_RELOCATION*>(f.data() + 0x600);
    rel->VirtualAddress = 0x1000;
    rel->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION) + 1 * sizeof(WORD);
    auto* words = reinterpret_cast<WORD*>(f.data() + 0x600 + sizeof(IMAGE_BASE_RELOCATION));
    words[0] = static_cast<WORD>((IMAGE_REL_BASED_DIR64 << 12) | 0x010);

    // .pdata: nonzero payload that StripPdata must zero
    memset(f.data() + 0x800, 0xAA, 0x100);

    // .rdata: export directory payload that the job strip pass must zero
    memset(f.data() + 0xA00, 0x55, 0x80);

    return f;
}

static void TestMapImageEndToEnd()
{
    const auto file = BuildMapImagePe();

    // PageAlign: raw base is not page-aligned; kbase is rounded up inside the
    // allocation and outAllocationBase stays the KfHeapAlloc return.
    g_Heap.Blocks.clear();
    g_Heap.Next = 0xFFFFF80000000123ull;
    uint64_t base = 0, entry = 0, allocBase = 0, allocSize = 0;

    CHECK(mapload::mapper::MapImage(file, &base, &entry, true, &allocBase, &allocSize,
                                    true, false, nullptr));
    CHECK(entry == 0x1000);
    CHECK(allocBase == 0xFFFFF80000000123ull);
    CHECK(base == 0xFFFFF80000001000ull);        // rounded up inside the block
    CHECK(allocSize >= 0x3000 + 0xFFF);

    auto* pub = g_Heap.Translate(base, 0x3000);
    CHECK(pub != nullptr);
    if (pub)
    {
        uint16_t magic = 0;
        memcpy(&magic, pub, sizeof(magic));
        CHECK(magic != IMAGE_DOS_SIGNATURE);      // published image is headerless

        uint64_t relocated = 0;
        memcpy(&relocated, pub + 0x1010, sizeof(relocated));
        CHECK(relocated == base + 0x1234);        // preferred pointer + delta

        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(pub + 0x1180);
        CHECK(iat->u1.Function == 0xFFFFF8012C60001Aull);
        CHECK(strcmp(g_LastResolvedName, "PsLookupProcessByProcessId") == 0);

        CHECK(pub[0x1140] == 0);                  // module name stripped
        const uint8_t zeroDesc[sizeof(IMAGE_IMPORT_DESCRIPTOR)] = {};
        CHECK(memcmp(pub + 0x1100, zeroDesc, sizeof(zeroDesc)) == 0);

        CHECK(AllBytesZero(pub + 0x2000, 0x200));
        CHECK(AllBytesZero(pub + 0x2800, 0x100));   // StripPdata = true
        CHECK(AllBytesZero(pub + 0x2A00, 0x80));    // job export metadata stripped
    }

    // Unaligned mode (pool-backed payloads): raw base used as-is; .pdata kept.
    g_Heap.Blocks.clear();
    g_Heap.Next = 0xFFFFF80000000201ull;
    CHECK(mapload::mapper::MapImage(file, &base, &entry, false, &allocBase, &allocSize,
                                    false, false, nullptr));
    CHECK(base == 0xFFFFF80000000201ull);
    pub = g_Heap.Translate(base, 0x3000);
    CHECK(pub != nullptr);
    if (pub)
    {
        CHECK(AnyByteNonZero(pub + 0x2800, 0x100));
        CHECK(AnyByteNonZero(pub + 0x2A00, 0x80));  // non-job payload keeps exports
    }

    // Global-PTE mapping: kmap-backed, base as-is, final per-page protection
    // modes handed to the single-write mapper.
    g_Heap.Blocks.clear();
    g_Heap.Next = 0xFFFFF80000000333ull;
    CHECK(mapload::mapper::MapImage(file, &base, &entry, true, &allocBase, &allocSize,
                                    true, true, nullptr));
    CHECK(base == 0xFFFFF80000000333ull);
    CHECK(mapload::kmap::g_LastSealedKva == base);
    CHECK(mapload::kmap::g_LastModes.size() == 3);
    if (mapload::kmap::g_LastModes.size() == 3)
    {
        CHECK(mapload::kmap::g_LastModes[0] == PostboxPageRNx);   // header page
        CHECK(mapload::kmap::g_LastModes[1] == PostboxPageRx);    // .text
        CHECK(mapload::kmap::g_LastModes[2] == PostboxPageRNx);   // .reloc/.pdata/.rdata
    }
}

static void TestMapImageValidation()
{
    auto Rejects = [](const std::vector<uint8_t>& image) {
        uint64_t base = 0, entry = 0;
                return !mapload::mapper::MapImage(image, &base, &entry, true, nullptr, nullptr,
                                          false, false, nullptr);
    };

    std::vector<uint8_t> tiny(0x10, 0);
    CHECK(Rejects(tiny));

    auto badMZ = BuildMapImagePe();
    badMZ[0] = 0;
    CHECK(Rejects(badMZ));

    auto badPE = BuildMapImagePe();
    badPE[0x40] = 0;                                   // PE signature
    CHECK(Rejects(badPE));

    auto stripped = BuildMapImagePe();
    NtHeaders(stripped)->FileHeader.Characteristics |= IMAGE_FILE_RELOCS_STRIPPED;
    CHECK(Rejects(stripped));

    auto badEntry = BuildMapImagePe();
    NtHeaders(badEntry)->OptionalHeader.AddressOfEntryPoint = 0x1800;  // outside .text
    CHECK(Rejects(badEntry));

    auto badSection = BuildMapImagePe();
    auto* nt = NtHeaders(badSection);
    IMAGE_FIRST_SECTION(nt)[0].PointerToRawData = 0xFF00;   // past the file
    CHECK(Rejects(badSection));

    auto badLfanew = BuildMapImagePe();
    reinterpret_cast<IMAGE_DOS_HEADER*>(badLfanew.data())->e_lfanew = 0x7FFFFFFF;
    CHECK(Rejects(badLfanew));

    auto pe32 = BuildMapImagePe();
    NtHeaders(pe32)->OptionalHeader.Magic = 0x10B;                    // PE32, not PE32+
    CHECK(Rejects(pe32));

    auto zeroImage = BuildMapImagePe();
    NtHeaders(zeroImage)->OptionalHeader.SizeOfImage = 0;
    CHECK(Rejects(zeroImage));

    auto hugeImage = BuildMapImagePe();
    NtHeaders(hugeImage)->OptionalHeader.SizeOfImage = 0x20000000;
    CHECK(Rejects(hugeImage));

    auto noSections = BuildMapImagePe();
    NtHeaders(noSections)->FileHeader.NumberOfSections = 0;
    CHECK(Rejects(noSections));

    auto tooManySections = BuildMapImagePe();
    NtHeaders(tooManySections)->FileHeader.NumberOfSections = 97;
    CHECK(Rejects(tooManySections));

    auto badHeaders = BuildMapImagePe();
    NtHeaders(badHeaders)->OptionalHeader.SizeOfHeaders = 0x100;             // does not cover NT headers
    CHECK(Rejects(badHeaders));
}

static std::string TestExeDir()
{
    char path[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (char* sep = strrchr(path, '\\')) *sep = 0;
    return path;
}

static void TestLoadConfigDefaultSearchOrder()
{
    const std::string ws = TempTestPath("kf_ut_ws");
    CreateDirectoryA(ws.c_str(), nullptr);
    const std::string wsFile = ws + "\\mapload.json";

    // 1. workspace mapload.json wins
    WriteTestText(wsFile, "{\"keep_provider\": true}");
    strcpy_s(mapload::g_TestWorkspaceRoot, ws.c_str());
    mapload::Config c1{};
    CHECK(mapload::LoadConfig("", c1));
    CHECK(c1.loaded);
    CHECK(c1.path == wsFile);
    CHECK(c1.keepProvider);

    // 2. a malformed workspace file is a hard failure (no exe-dir fallback)
    WriteTestText(wsFile, "{");
    mapload::Config c2{};
    CHECK(!mapload::LoadConfig("", c2));
    CHECK(!c2.loaded);

    // 3. no file anywhere -> defaults, not an error
    DeleteFileA(wsFile.c_str());
    mapload::Config c3{};
    CHECK(mapload::LoadConfig("", c3));
    CHECK(!c3.loaded);
    CHECK(c3.driver.empty());

    // 4. exe-dir fallback when the workspace has no mapload.json
    const std::string exeFile = TestExeDir() + "\\mapload.json";
    const bool preexisting = GetFileAttributesA(exeFile.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!preexisting)
    {
        WriteTestText(exeFile, "{\"keep_provider\": true}");
        mapload::Config c4{};
        CHECK(mapload::LoadConfig("", c4));
        CHECK(c4.loaded);
        CHECK(c4.path == exeFile);
        CHECK(c4.keepProvider);
        DeleteFileA(exeFile.c_str());
    }

    mapload::g_TestWorkspaceRoot[0] = '\0';
    RemoveDirectoryA(ws.c_str());
}

// ===========================================================================
// 4. controller/pure.h - extracted bootstrap helpers
// ===========================================================================

static void TestIsAbsolutePathAndJoin()
{
    CHECK(mapload::IsAbsolutePath("C:\\x"));
    CHECK(mapload::IsAbsolutePath("C:/x"));
    CHECK(mapload::IsAbsolutePath("\\\\server\\share"));
    // documented product semantics (Windows disagrees on both):
    // a single-rooted path is NOT treated as absolute; a drive-relative path IS
    CHECK(!mapload::IsAbsolutePath("\\x"));
    CHECK(mapload::IsAbsolutePath("C:x"));
    CHECK(mapload::IsAbsolutePath("C:"));
    CHECK(!mapload::IsAbsolutePath("x\\y"));
    CHECK(!mapload::IsAbsolutePath(""));

    CHECK(mapload::JoinPath("C:\\root", "a\\b") == "C:\\root\\a\\b");
    CHECK(mapload::JoinPath("C:\\root", "D:\\abs") == "D:\\abs");
    CHECK(mapload::JoinPath("", "a\\b") == "a\\b");
    // documented quirk: a trailing backslash is not collapsed
    CHECK(mapload::JoinPath("C:\\root\\", "a") == "C:\\root\\\\a");
}

static void TestParseU64Arg()
{
    uint64_t v = 0;
    CHECK(mapload::ParseU64Arg("0x1234", v) && v == 0x1234);
    CHECK(mapload::ParseU64Arg("4660", v) && v == 4660);
    CHECK(mapload::ParseU64Arg("0X10", v) && v == 16);
    CHECK(mapload::ParseU64Arg("0", v) && v == 0);
    CHECK(!mapload::ParseU64Arg("0x", v));
    CHECK(!mapload::ParseU64Arg("", v));
    CHECK(!mapload::ParseU64Arg("1234xyz", v));
    CHECK(!mapload::ParseU64Arg(nullptr, v));
    // documented product quirk: _strtoui64 saturates on overflow (ERANGE is
    // not checked), so an out-of-range value parses as ULLONG_MAX
    CHECK(mapload::ParseU64Arg("18446744073709551616", v) && v == 0xFFFFFFFFFFFFFFFFull);
}

static void TestPostboxHash()
{
    // Pinned values of the custom FNV-1a variant (offset 1469598103934665603,
    // not the standard 14695981039346656037).
    CHECK(mapload::PostboxHashBytes(nullptr, 0) == 0x14650fb0739d0383ull);
    const uint8_t one[1] = {0x00};
    CHECK(mapload::PostboxHashBytes(one, 1) == 0x44bd2bd473ccf799ull);

    std::vector<uint8_t> fixture(0x40);
    for (uint32_t i = 0; i < 0x40; ++i) fixture[i] = static_cast<uint8_t>(i);
    const uint64_t h = mapload::PostboxHashBytes(fixture.data(), fixture.size());
    CHECK(h == 0xcf7236ee29d93e83ull);

    const char* reason = "sentinel";
    CHECK(mapload::PostboxMarkerPresent(fixture, h, &reason));
    CHECK(reason == nullptr);

    reason = "sentinel";
    CHECK(!mapload::PostboxMarkerPresent(fixture, h ^ 1, &reason));
    CHECK(reason && strcmp(reason, "build hash mismatch") == 0);

    std::vector<uint8_t> tiny(0x10, 0);
    reason = "sentinel";
    CHECK(!mapload::PostboxMarkerPresent(tiny, 0, &reason));
    CHECK(reason && strcmp(reason, "file is too small for a PE header") == 0);
}

static void TestResolveDriverPath()
{
    const std::string root = "C:\\repo";
    CHECK(mapload::ResolveDriverPath("C:\\cli.sys", root, "")
          == "C:\\cli.sys");
    CHECK(mapload::ResolveDriverPath("", root, "cfg\\D.sys")
          == "C:\\repo\\cfg\\D.sys");
    CHECK(mapload::ResolveDriverPath("", root, "")
          == "C:\\repo\\Engine-ci\\Driver\\build-postbox-job-only\\Driver.sys");
}

static void TestFillPostboxImageLayout()
{
    const auto file = BuildMapImagePe();
    PostboxImageLayout L{};
    CHECK(mapload::FillPostboxImageLayout(file, 0x1000, 0x2000, 0x3000, &L));
    CHECK(L.Magic == PostboxLayoutMagic);
    CHECK(L.Version == PostboxLayoutVersion);
    CHECK(L.ImageSize == 0x3000);
    CHECK(L.RawBase == 0x1000 && L.ImageBase == 0x2000 && L.AllocSize == 0x3000);
    CHECK(L.SectionCount == 5);                // header + 4 PE sections
    CHECK(L.Sections[0].Rva == 0 && L.Sections[0].Size == 0x400);
    CHECK(L.Sections[0].Flags == PostboxPageRNx);

    bool textRx = false, pdataRNx = false, rdataRNx = false;
    for (uint32_t i = 1; i < L.SectionCount; ++i)
    {
        if (L.Sections[i].Rva == 0x1000 && L.Sections[i].Flags == PostboxPageRx) textRx = true;
        if (L.Sections[i].Rva == 0x2800 && L.Sections[i].Flags == PostboxPageRNx) pdataRNx = true;
        if (L.Sections[i].Rva == 0x2A00 && L.Sections[i].Flags == PostboxPageRNx) rdataRNx = true;
    }
    CHECK(textRx);
    CHECK(pdataRNx);
    CHECK(rdataRNx);

    // Not-paged is a residency property; layout protections still follow only
    // execute/write/discardable characteristics.
    auto notPaged = file;
    auto* nsecs = IMAGE_FIRST_SECTION(NtHeaders(notPaged));
    for (WORD i = 0; i < NtHeaders(notPaged)->FileHeader.NumberOfSections; ++i)
        nsecs[i].Characteristics |= IMAGE_SCN_MEM_NOT_PAGED;
    CHECK(mapload::FillPostboxImageLayout(notPaged, 0x1000, 0x2000, 0x3000, &L));
    CHECK(L.SectionCount == 5);
    bool npTextRx = false, npDataRNx = false;
    for (uint32_t i = 1; i < L.SectionCount; ++i)
    {
        if (L.Sections[i].Rva == 0x1000) npTextRx = L.Sections[i].Flags == PostboxPageRx;
        if (L.Sections[i].Rva == 0x2A00) npDataRNx = L.Sections[i].Flags == PostboxPageRNx;
    }
    CHECK(npTextRx);
    CHECK(npDataRNx);

    auto discard = file;
    IMAGE_FIRST_SECTION(NtHeaders(discard))[1].Characteristics |=
        IMAGE_SCN_MEM_DISCARDABLE;
    CHECK(mapload::FillPostboxImageLayout(discard, 0x1000, 0x2000, 0x3000, &L));
    CHECK(L.SectionCount == 4);
    for (uint32_t i = 1; i < L.SectionCount; ++i)
        CHECK(L.Sections[i].Rva != 0x2000);

    auto bad = file;
    bad[0] = 0;                                 // not MZ
    CHECK(!mapload::FillPostboxImageLayout(bad, 0, 0, 0, &L));

    auto pe32 = file;
    NtHeaders(pe32)->OptionalHeader.Magic = 0x10B;         // PE32, not PE32+
    CHECK(!mapload::FillPostboxImageLayout(pe32, 0, 0, 0, &L));

    auto badSize = file;
    NtHeaders(badSize)->OptionalHeader.SizeOfImage = 0;
    CHECK(!mapload::FillPostboxImageLayout(badSize, 0, 0, 0, &L));
}

static void TestSelectViewConfigRva()
{
    PostboxImageLayout L{};
    L.ImageSize = 0x6000;
    L.SectionCount = 4;
    L.Sections[0] = {0, 0x400, PostboxPageRNx, 0};
    L.Sections[1] = {0x1000, 0x2000, PostboxPageRx, 0};
    L.Sections[2] = {0x4000, 0x20, PostboxPageRNx, 0};
    L.Sections[3] = {0x5000, 4, PostboxPageRwNx, 0};

    uint32_t Rva = 0;
    CHECK(mapload::SelectViewConfigRva(L, &Rva));
    CHECK(Rva == 0x5100);
    CHECK(!mapload::SelectViewConfigRva(L, nullptr));

    // A writable section is required.
    auto noWritable = L;
    noWritable.Sections[3].Flags = PostboxPageRNx;
    CHECK(!mapload::SelectViewConfigRva(noWritable, &Rva));
    CHECK(Rva == 0);

    // Initialized writable bytes may not reach into the config offset.
    auto bytesAtOffset = L;
    bytesAtOffset.Sections[3].Size = mapload::kViewConfigPageOffset + 1;
    CHECK(!mapload::SelectViewConfigRva(bytesAtOffset, &Rva));

    // The page must not be shared with another layout section.
    auto shared = L;
    shared.Sections[2].Rva = 0x5000;
    shared.Sections[2].Size = 0x20;
    CHECK(!mapload::SelectViewConfigRva(shared, &Rva));

    // The status word must fit in the image.
    auto tooSmall = L;
    tooSmall.ImageSize = 0x5A00;
    CHECK(!mapload::SelectViewConfigRva(tooSmall, &Rva));

    // A section ending exactly at the config offset is accepted.
    auto exact = L;
    exact.Sections[3].Size = mapload::kViewConfigPageOffset;
    CHECK(mapload::SelectViewConfigRva(exact, &Rva));
    CHECK(Rva == 0x5100);
}

static void TestExtractPteBasesFromCode()
{
    uint8_t code[0x40] = {};
    const uint64_t pte = 0xFFFFF68000000000ull;
    const uint64_t pfn = 0xFFFFFA8000000008ull;

    // 48 B8 <pfn> 48 8B 04 D0 48 C1 E0 19 (mov rax, pfn; mov rax,[rax+rdx*8]; shl rax,19h)
    const size_t pfnOff = 4;
    code[pfnOff] = 0x48; code[pfnOff + 1] = 0xB8;
    memcpy(code + pfnOff + 2, &pfn, sizeof(pfn));
    code[pfnOff + 10] = 0x48; code[pfnOff + 11] = 0x8B;
    code[pfnOff + 12] = 0x04; code[pfnOff + 13] = 0xD0;
    code[pfnOff + 14] = 0x48; code[pfnOff + 15] = 0xC1;
    code[pfnOff + 16] = 0xE0; code[pfnOff + 17] = 0x19;

    // 48 BA <pte> 48 C1 E2 19 (mov rdx, pte; shl rdx,19h)
    const size_t pteOff = 26;
    code[pteOff] = 0x48; code[pteOff + 1] = 0xBA;
    memcpy(code + pteOff + 2, &pte, sizeof(pte));
    code[pteOff + 10] = 0x48; code[pteOff + 11] = 0xC1;
    code[pteOff + 12] = 0xE2; code[pteOff + 13] = 0x19;

    uint64_t outPte = 0, outPfn = 0;
    CHECK(mapload::ExtractPteBasesFromCode(code, sizeof(code), &outPte, &outPfn));
    CHECK(outPte == pte);
    CHECK(outPfn == pfn);

    // A non-canonical PTE_BASE value is rejected.
    uint8_t badPte[0x40];
    memcpy(badPte, code, sizeof(code));
    const uint64_t userPte = 0x0000F68000000000ull;
    memcpy(badPte + pteOff + 2, &userPte, sizeof(userPte));
    CHECK(!mapload::ExtractPteBasesFromCode(badPte, sizeof(badPte), &outPte, &outPfn));

    // Missing either instruction fails closed.
    uint8_t noPfn[0x40];
    memcpy(noPfn, code, sizeof(code));
    noPfn[pfnOff] = 0;
    CHECK(!mapload::ExtractPteBasesFromCode(noPfn, sizeof(noPfn), &outPte, &outPfn));
    uint8_t noPte[0x40];
    memcpy(noPte, code, sizeof(code));
    noPte[pteOff] = 0;
    CHECK(!mapload::ExtractPteBasesFromCode(noPte, sizeof(noPte), &outPte, &outPfn));

    // A different instruction shape must not match.
    uint8_t wrongGuard[0x40];
    memcpy(wrongGuard, code, sizeof(code));
    wrongGuard[pfnOff + 17] = 0x18;
    wrongGuard[pteOff + 13] = 0x18;
    CHECK(!mapload::ExtractPteBasesFromCode(wrongGuard, sizeof(wrongGuard), &outPte, &outPfn));
}

static void TestDecodeKiProcessorBlockVa()
{
    const uint64_t nt = 0xFFFFF80000000000ull;
    const uint64_t image = 0x1100000ull;
    const uint64_t fn = nt + 0x514400ull;
    const uint64_t kpb = nt + 0xCFDCC0ull;
    uint8_t stub[14] = {0x8B, 0xC1, 0x48, 0x8D, 0x0D, 0, 0, 0, 0,
                        0x48, 0x8B, 0x04, 0xC1, 0xC3};
    const int32_t disp = static_cast<int32_t>(kpb - (fn + 9));
    memcpy(stub + 5, &disp, sizeof(disp));

    uint64_t out = 0;
    CHECK(mapload::DecodeKiProcessorBlockVa(stub, sizeof(stub), fn, nt, image,
                                            &out));
    CHECK(out == kpb);

    // Short windows, null arguments, and a changed stub fail closed.
    CHECK(!mapload::DecodeKiProcessorBlockVa(stub, 13, fn, nt, image, &out));
    CHECK(!mapload::DecodeKiProcessorBlockVa(stub, sizeof(stub), fn, nt, image,
                                             nullptr));
    CHECK(!mapload::DecodeKiProcessorBlockVa(nullptr, sizeof(stub), fn, nt,
                                             image, &out));
    uint8_t bad[14];
    memcpy(bad, stub, sizeof(stub));
    bad[13] = 0xCC;
    CHECK(!mapload::DecodeKiProcessorBlockVa(bad, sizeof(bad), fn, nt, image,
                                             &out));

    // The decoded array must stay aligned and inside the nt image.
    int32_t misaligned = disp + 1;
    memcpy(stub + 5, &misaligned, sizeof(misaligned));
    CHECK(!mapload::DecodeKiProcessorBlockVa(stub, sizeof(stub), fn, nt, image,
                                             &out));
    memcpy(stub + 5, &disp, sizeof(disp));
    CHECK(!mapload::DecodeKiProcessorBlockVa(stub, sizeof(stub), fn, nt,
                                             kpb - nt, &out));
    CHECK(!mapload::DecodeKiProcessorBlockVa(stub, sizeof(stub), nt + image, nt,
                                             image, &out));

    // A backward RIP-relative displacement is accepted when in bounds.
    const uint64_t fn2 = nt + 0xD00000ull;
    const int32_t disp2 = static_cast<int32_t>(kpb - (fn2 + 9));
    uint8_t stub2[14];
    memcpy(stub2, stub, sizeof(stub));
    memcpy(stub2 + 5, &disp2, sizeof(disp2));
    CHECK(mapload::DecodeKiProcessorBlockVa(stub2, sizeof(stub2), fn2, nt,
                                            image, &out));
    CHECK(out == kpb);
}

static void TestKernelRuntimeHelpers()
{
    uint16_t group = 0xFFFF;
    uint8_t number = 0xFF;
    CHECK(mapload::DecodeTscAuxProcessorNumber(0u, &group, &number));
    CHECK(group == 0 && number == 0);
    CHECK(mapload::DecodeTscAuxProcessorNumber(0x0000000Au, &group, &number));
    CHECK(group == 0 && number == 10);
    CHECK(mapload::DecodeTscAuxProcessorNumber(0x00000203u, &group, &number));
    CHECK(group == 2 && number == 3);
    CHECK(mapload::DecodeTscAuxProcessorNumber(0x0000FF3Fu, &group, &number));
    CHECK(group == 255 && number == 63);
    CHECK(!mapload::DecodeTscAuxProcessorNumber(0x00010000u, &group, &number));
    CHECK(group == 0 && number == 0);
    CHECK(!mapload::DecodeTscAuxProcessorNumber(0xFFFFFFFFu, &group, &number));
    CHECK(!mapload::DecodeTscAuxProcessorNumber(0xAu, nullptr, &number));
    CHECK(!mapload::DecodeTscAuxProcessorNumber(0xAu, &group, nullptr));

    CHECK(mapload::IsKernelPointerAligned(0xFFFF800000000000ull, 0x10));
    CHECK(mapload::IsKernelPointerAligned(0xFFFFFFFFFFFFF000ull, 0x1000));
    CHECK(mapload::IsKernelPointerAligned(0xFFFF800000000008ull, 0x8));
    CHECK(!mapload::IsKernelPointerAligned(0xFFFF800000000008ull, 0x10));
    CHECK(!mapload::IsKernelPointerAligned(0xFFFF7FFFFFFFFFF0ull, 0x10));
    CHECK(!mapload::IsKernelPointerAligned(0x0000000000000000ull, 8));
    CHECK(!mapload::IsKernelPointerAligned(0xFFFF800000000000ull, 0));
    CHECK(!mapload::IsKernelPointerAligned(0xFFFF800000000000ull, 0xC));

    CHECK(mapload::IsValidKernelLockValue(0));
    CHECK(mapload::IsValidKernelLockValue(1));
    CHECK(!mapload::IsValidKernelLockValue(2));
    CHECK(!mapload::IsValidKernelLockValue(0x100000000ull));
    CHECK(!mapload::IsValidKernelLockValue(~0ull));
}

static void TestWorkspaceRootWalk()
{
    // The walk starts at the executable's directory and returns the parent of
    // the first "out" directory that owns a "build" directory.
    auto isBuildDir = [](const std::string& p) {
        return p == "C:\\repo\\out\\build";
    };
    CHECK(mapload::FindWorkspaceRootFromExe(
              "C:\\repo\\out\\build\\release\\mapload\\mapload.exe", isBuildDir)
          == "C:\\repo");

    // exe outside the cmake tree -> exe directory
    CHECK(mapload::FindWorkspaceRootFromExe("D:\\tools\\mapload.exe", isBuildDir)
          == "D:\\tools");

    // an "out" directory without "build" is skipped; the walk continues upward
    auto noBuild = [](const std::string&) { return false; };
    CHECK(mapload::FindWorkspaceRootFromExe(
              "C:\\repo\\out\\build\\x\\mapload.exe", noBuild)
          == "C:\\repo\\out\\build\\x");
}

// ===========================================================================
// 5. controller/pure.h - section zeroing and image layout helpers
// ===========================================================================

static void TestZeroSectionByName()
{
    std::vector<uint8_t> image(0x2000, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    auto* nt = NtHeaders(image);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 3;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".reloc", 7);
    sec[0].VirtualAddress = 0x1800;
    sec[0].Misc.VirtualSize = 0x100;
    memcpy(sec[1].Name, ".pdata", 7);
    sec[1].VirtualAddress = 0x1900;
    sec[1].Misc.VirtualSize = 0x80;
    memcpy(sec[2].Name, ".data", 6);
    sec[2].VirtualAddress = 0x1A00;
    sec[2].Misc.VirtualSize = 0;               // falls back to SizeOfRawData
    sec[2].SizeOfRawData = 0x40;
    memset(image.data() + 0x1800, 0xAA, 0x100);
    memset(image.data() + 0x1900, 0xAA, 0x80);
    memset(image.data() + 0x1A00, 0xAA, 0x40);

    uint32_t rva = 0;
    CHECK(mapload::ZeroSectionByName(image.data(), image.size(), sec, 3, ".reloc", &rva)
          == 0x100);
    CHECK(rva == 0x1800);
    CHECK(AllBytesZero(image.data() + 0x1800, 0x100));
    CHECK(image[0x1900] == 0xAA);              // .pdata untouched by the .reloc call

    CHECK(mapload::ZeroSectionByName(image.data(), image.size(), sec, 3, ".pdata", &rva)
          == 0x80);
    CHECK(rva == 0x1900);
    CHECK(image[0x1A00] == 0xAA);

    CHECK(mapload::ZeroSectionByName(image.data(), image.size(), sec, 3, ".data", &rva)
          == 0x40);                              // VirtualSize 0 -> RawSize
    CHECK(mapload::ZeroSectionByName(image.data(), image.size(), sec, 3, ".nope", &rva)
          == 0);

    // a section starting past the image is a no-op; one crossing the end is clamped
    sec[0].VirtualAddress = 0x2000;
    CHECK(mapload::ZeroSectionByName(image.data(), image.size(), sec, 3, ".reloc", &rva)
          == 0);
    sec[0].VirtualAddress = 0x1FF0;
    sec[0].Misc.VirtualSize = 0x100;
    CHECK(mapload::ZeroSectionByName(image.data(), image.size(), sec, 3, ".reloc", &rva)
          == 0x10);
}

static void TestOrphanSweepHelpers()
{
    using namespace mapload::orphan;

    // The sweep is gated on a job run that adopted prior provider residue;
    // clean runs and non-job runs skip it.
    CHECK(ShouldSweepOrphans(true, true));
    CHECK(!ShouldSweepOrphans(true, false));
    CHECK(!ShouldSweepOrphans(false, true));
    CHECK(!ShouldSweepOrphans(false, false));

    // Bounded batch slot guard matches the per-page reserve semantics for the
    // first and last page of a batch.
    constexpr uint32_t kFloor = kSlotReserve + kSlotPerReadMargin;
    CHECK(!BatchSlotsAvailable(kFloor, 1));
    CHECK(BatchSlotsAvailable(kFloor + 1, 1));
    CHECK(!BatchSlotsAvailable(kFloor + 1, 2));
    CHECK(BatchSlotsAvailable(kFloor + 2, 2));
    CHECK(BatchSlotsAvailable(kFloor + 32, 32));
    CHECK(!BatchSlotsAvailable(kFloor + 31, 32));
    CHECK(BatchSlotsAvailable(kFloor + 256, 256));
    CHECK(!BatchSlotsAvailable(kFloor + 255, 256));
    CHECK(BatchSlotsAvailable(kFloor + 511, 511));
    CHECK(!BatchSlotsAvailable(kFloor + 510, 511));
    CHECK(!BatchSlotsAvailable(0, 1));

    // Module-range checks: a single range lookup stays overflow-safe, while
    // full coverage can chain adjacent or overlapping module ranges.
    const std::vector<ModuleRange> moduleRanges = {
        {0xFFFFF80020000000ull, 0x200000ull},
        {0xFFFFF80020180000ull, 0x200000ull},
        {0xFFFFF80020380000ull, 0x80000ull},
        {0xFFFFFFFFFFFFF000ull, 0x2000ull},
        {0xFFFFF80030000000ull, 0},
    };
    CHECK(RangeInsideModule(0xFFFFF80020001000ull, 0x1000ull, moduleRanges));
    CHECK(RangeInsideModule(0xFFFFF800201FFFFFULL, 1, moduleRanges));
    CHECK(!RangeInsideModule(0xFFFFF80020400000ull, 1, moduleRanges));
    CHECK(!RangeInsideModule(0xFFFFF80020000000ull, 0, moduleRanges));
    CHECK(!RangeInsideModule(0xFFFFF8001FFFF000ull, 0x2000ull, moduleRanges));
    CHECK(RangeCoveredByModules(0xFFFFF80020000000ull, 0x400000ull,
                                moduleRanges));
    CHECK(RangeCoveredByModules(0xFFFFF80020180000ull, 0x280000ull,
                                moduleRanges));
    CHECK(!RangeCoveredByModules(0xFFFFF80020000000ull, 0x400001ull,
                                 moduleRanges));
    CHECK(!RangeCoveredByModules(0xFFFFF8001FFFF000ull, 0x1000ull,
                                 moduleRanges));
    CHECK(!RangeCoveredByModules(0xFFFFF80020380000ull, 0x80001ull,
                                 moduleRanges));
    CHECK(!RangeCoveredByModules(0xFFFFF80020000000ull, 0, moduleRanges));
    CHECK(!RangeCoveredByModules(0xFFFFFFFFFFFFF000ull, 0x2000ull,
                                 moduleRanges));
    CHECK(!RangeCoveredByModules(0xFFFFF80020000000ull, 0x400000ull,
                                 std::vector<ModuleRange>{}));

    // Higher-level table entries only descend for present non-large entries
    // without effective NX; leaf protection bits do not change that decision.
    CHECK(TableEntryMayMapExecutablePage(0x0000000127261121ull));
    CHECK(TableEntryMayMapExecutablePage(0x000000014A363121ull));
    CHECK(TableEntryMayMapExecutablePage(0x0000000000000001ull));
    CHECK(!TableEntryMayMapExecutablePage(0));
    CHECK(!TableEntryMayMapExecutablePage(0x00000000000000A1ull));
    CHECK(!TableEntryMayMapExecutablePage(0x8000000127261121ull));
    CHECK(!TableEntryMayMapExecutablePage(0x80000001272611A1ull));

    // Runtime SystemVaRegions validation: canonical 512GB-aligned base and
    // aligned nonzero size, capped at 16TB. The 512GB view region is valid.
    uint64_t base = 0, size = 0;
    CHECK(NormalizeSystemViewRange(0xFFFFF00000000000ull, 0x100000000000ull,
                                   &base, &size));
    CHECK(base == 0xFFFFF00000000000ull && size == 0x100000000000ull);
    CHECK(NormalizeSystemViewRange(0xFFFFF80000000000ull, 0x8000000000ull,
                                   &base, &size));
    CHECK(base == 0xFFFFF80000000000ull && size == 0x8000000000ull);
    CHECK(!NormalizeSystemViewRange(0xFFFFF00000001000ull, 0x100000000000ull,
                                    &base, &size));
    CHECK(!NormalizeSystemViewRange(0xFFFFF00000000000ull, 0x4000000000ull,
                                    &base, &size));
    CHECK(!NormalizeSystemViewRange(0x0000000000000000ull, 0x100000000000ull,
                                    &base, &size));

    // Region selection uses the runtime PXE type byte (0x0C for system views),
    // not a fixed region index.
    uint64_t pairs[kSystemVaRegionCount * 2] = {};
    uint8_t types[0x100] = {};
    pairs[2 * 3] = 0xFFFFD00000000000ull;
    pairs[2 * 3 + 1] = 0x100000000000ull;
    pairs[2 * 12] = 0xFFFFF80000000000ull;
    pairs[2 * 12 + 1] = 0x8000000000ull;
    const uint64_t pxe3 = (pairs[2 * 3] >> 39) & 0x1FFull;
    const uint64_t pxe12 = (pairs[2 * 12] >> 39) & 0x1FFull;
    types[pxe3 - 0x100] = 9;
    types[pxe12 - 0x100] = kSystemViewVaType;
    CHECK(SelectSystemViewRegion(pairs, types, kSystemVaRegionCount, &base, &size));
    CHECK(base == 0xFFFFF80000000000ull && size == 0x8000000000ull);
    types[pxe12 - 0x100] = 9;
    CHECK(!SelectSystemViewRegion(pairs, types, kSystemVaRegionCount, &base, &size));

    // Live self-map bases derived from MmPteBase. The first vector is the
    // documented static default; the second is a live 19045 guest value.
    uint64_t pde = 0, ppe = 0, pxe = 0;
    CHECK(DeriveSelfMapBases(0xFFFFF68000000000ull, &pde, &ppe, &pxe));
    CHECK(pde == 0xFFFFF6FB40000000ull);
    CHECK(ppe == 0xFFFFF6FB7DA00000ull);
    CHECK(pxe == 0xFFFFF6FB7DBED000ull);
    CHECK(DeriveSelfMapBases(0xFFFF890000000000ull, &pde, &ppe, &pxe));
    CHECK(pde == 0xFFFF894480000000ull);
    CHECK(ppe == 0xFFFF8944A2400000ull);
    CHECK(pxe == 0xFFFF8944A2512000ull);
    CHECK(!DeriveSelfMapBases(0x0000000000001000ull, &pde, &ppe, &pxe));

    constexpr uint64_t kPteBase = 0xFFFFF68000000000ull;
    constexpr uint64_t kPdeBase = 0xFFFFF6FB40000000ull;
    constexpr uint64_t kPpeBase = 0xFFFFF6FB7DA00000ull;
    constexpr uint64_t kPxeBase = 0xFFFFF6FB7DBED000ull;
    constexpr uint64_t kVa = 0xFFFFF807F4300000ull;
    CHECK(PteEntryVa(kPteBase, kVa) == 0xFFFFF6FC03FA1800ull);
    CHECK(PdeEntryVa(kPdeBase, kVa) == 0xFFFFF6FB7E01FD08ull);
    CHECK(PpeEntryVa(kPpeBase, kVa) == 0xFFFFF6FB7DBF00F8ull);
    CHECK(PxeEntryVa(kPxeBase, kVa) == 0xFFFFF6FB7DBEDF80ull);
    CHECK((PteTablePageVa(kPteBase, 0xFFFFF807F4200000ull) & 0xFFF) == 0);
    CHECK((PdeTablePageVa(kPdeBase, 0xFFFFF807C0000000ull) & 0xFFF) == 0);
    CHECK((PpeTablePageVa(kPpeBase, 0xFFFFF80000000000ull) & 0xFFF) == 0);

    const uint64_t rangeBase = 0xFFFFF00000000000ull;
    const uint64_t rangeSize = 0x100000000000ull;
    CHECK(CandidateInRange(rangeBase + 0x100000, 0x8000,
                           rangeBase, rangeSize));
    CHECK(!CandidateInRange(rangeBase - 0x1000, 0x8000,
                            rangeBase, rangeSize));
    CHECK(!CandidateInRange(rangeBase + 0x1001, 0x8000,
                            rangeBase, rangeSize));
    CHECK(!CandidateInRange(rangeBase + rangeSize - 0x1000, 0x8000,
                            rangeBase, rangeSize));

    // Minimal PE32+ image with one executable section covering two full pages.
    std::vector<uint8_t> file(0x2400, 0);
    const uint32_t ntOff = 0x80;
    const uint32_t optOff = ntOff + 4 + 20;
    const uint32_t secOff = optOff + 0xF0;
    const uint16_t mz = 0x5A4D;
    const uint32_t peSig = 0x00004550u;
    const uint16_t machine = 0x8664, nsec = 1, optSize = 0xF0;
    const uint16_t magic = 0x20B;
    memcpy(file.data(), &mz, 2);
    memcpy(file.data() + 0x3C, &ntOff, 4);
    memcpy(file.data() + ntOff, &peSig, 4);
    memcpy(file.data() + ntOff + 4, &machine, 2);
    memcpy(file.data() + ntOff + 6, &nsec, 2);
    memcpy(file.data() + ntOff + 20, &optSize, 2);
    memcpy(file.data() + optOff, &magic, 2);
    const uint32_t entryRva = 0x1010, imageSize = 0x4000, headersSize = 0x400;
    memcpy(file.data() + optOff + 16, &entryRva, 4);
    memcpy(file.data() + optOff + 56, &imageSize, 4);
    memcpy(file.data() + optOff + 60, &headersSize, 4);
    const uint32_t virtualSize = 0x2000, rva = 0x1000, rawSize = 0x2000,
                   rawPtr = 0x400, chars = 0x60000020;
    memcpy(file.data() + secOff + 8, &virtualSize, 4);
    memcpy(file.data() + secOff + 12, &rva, 4);
    memcpy(file.data() + secOff + 16, &rawSize, 4);
    memcpy(file.data() + secOff + 20, &rawPtr, 4);
    memcpy(file.data() + secOff + 36, &chars, 4);
    for (size_t i = 0; i < 0x2000; ++i)
        file[rawPtr + i] = static_cast<uint8_t>(0x40 + (i & 0x3F));

    ImageProfile profile{};
    CHECK(BuildImageProfile(file, &profile));
    CHECK(profile.EntryRva == entryRva);
    CHECK(profile.ImageSize == imageSize);
    CHECK(profile.SectionCount == 1);
    CHECK(profile.EntryBytesSize == kEntryPrefixBytes);
    CHECK(profile.ExecPageCount == 2);
    CHECK(profile.ExecPages[0].Rva == 0x1000);
    CHECK(profile.ExecPages[1].Rva == 0x2000);
    CHECK(profile.ExecPages[0].Hash ==
          Fnv1a64(file.data() + rawPtr, 0x1000));

    uint8_t header[0x1000] = {};
    memcpy(header, file.data(), headersSize);
    CHECK(ValidateOrphanHeader(header, sizeof(header), profile));
    uint32_t bad = 0x1020;
    memcpy(header + optOff + 16, &bad, 4);
    CHECK(!ValidateOrphanHeader(header, sizeof(header), profile));
    memcpy(header + optOff + 16, &entryRva, 4);
    memcpy(header + optOff + 56, &bad, 4);
    CHECK(!ValidateOrphanHeader(header, sizeof(header), profile));

    uint8_t entryPage[0x1000] = {};
    memcpy(entryPage, file.data() + rawPtr, sizeof(entryPage));
    CHECK(ValidateOrphanEntry(entryPage, sizeof(entryPage), profile));
    entryPage[entryRva & 0xFFF] ^= 1;
    CHECK(!ValidateOrphanEntry(entryPage, sizeof(entryPage), profile));

    // Candidate and validation-page formulas pinned on a non-2MB-aligned view
    // base. A page already present in the fingerprint batch is reused only for
    // the exact same VA.
    const uint64_t viewBase = 0xFFFFF800DB860000ull;
    CHECK(MatchedPageCandidateVa(viewBase + 0x1000, 0x1000) == viewBase);
    CHECK(MatchedPageCandidateVa(viewBase + 0x2000, 0x2000) == viewBase);
    CHECK(MatchedPageCandidateVa(viewBase + 0x3000, 0x2123) == viewBase + 0x1000);
    CHECK(OrphanEntryPageVa(viewBase, 0x120C) == viewBase + 0x1000);
    CHECK(OrphanEntryPageVa(viewBase, 0x0FFF) == viewBase);
    CHECK(OrphanEntryPageVa(viewBase, 0x2000) == viewBase + 0x2000);
    uint8_t samplePage[4] = {};
    CHECK(CachedPageData(viewBase + 0x1000, viewBase + 0x1000, samplePage) ==
          samplePage);
    CHECK(CachedPageData(viewBase, viewBase + 0x1000, samplePage) == nullptr);
    CHECK(CachedPageData(viewBase + 0x1000, viewBase + 0x1000, nullptr) ==
          nullptr);

    file[0] = 0;
    CHECK(!BuildImageProfile(file, &profile));
}

static void RunMaploadUnitTests()
{
    TestRangeInImage();
    TestApplyRelocs();
    TestApplyRelocsRejects();
    TestApplyRelocsEmptyDirectory();
    TestApplyRelocsHighlow();

    TestResolveImportsOk();
    TestResolveImportsRejects();
    TestResolveImportsRejectsExpanded();
    TestStripImportMetadata();
    TestStripImportMetadataOftZero();

    TestMapImageEndToEnd();
    TestMapImageValidation();

    TestConfigParserFull();
    TestConfigProviderConfig();
    TestConfigParserDefaults();
    TestConfigParserUnknownKey();
    TestConfigParserTrailingGarbage();
    TestConfigParserProvidersAndEscapes();
    TestConfigParserMalformed();
    TestLoadConfigTempFile();
    TestLoadConfigEdgeFiles();
    TestLoadConfigDefaultSearchOrder();
    TestInHouseFormat();

    TestIsAbsolutePathAndJoin();
    TestParseU64Arg();
    TestPostboxHash();
    TestResolveDriverPath();
    TestFillPostboxImageLayout();
    TestSelectViewConfigRva();
    TestExtractPteBasesFromCode();
    TestDecodeKiProcessorBlockVa();
    TestKernelRuntimeHelpers();
    TestWorkspaceRootWalk();

    TestZeroSectionByName();
    TestOrphanSweepHelpers();
}

int main()
{
    RunMaploadUnitTests();
    return Summary("kf_mapload_tests");
}
