#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/pure.h - pure helpers with no direct Win32 calls.
//
// Filesystem and directory checks are passed in as predicates; call sites supply
// the real Win32 operations.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <intrin.h>     // __rdtsc for the in-house tick source
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../../Common/Postbox.h"
#include "obfuscated_literal.h"

namespace mapload {

// GetTickCount/GetTickCount64 replacement. Callers use this only for nonces
// and allocation padding, not for wall-clock time, so the TSC is sufficient.
inline uint64_t CurrentTicks()
{
    return static_cast<uint64_t>(__rdtsc());
}

// IA32_TSC_AUX value observed through RDTSCP: the kernel writes the KPRCB
// group in bits 8..15 and the KPRCB number in bits 0..7, with upper bits zero.
inline bool DecodeTscAuxProcessorNumber(uint32_t Aux, uint16_t* Group,
                                        uint8_t* Number)
{
    if (!Group || !Number) return false;
    *Group = 0;
    *Number = 0;
    if (Aux & 0xFFFF0000u) return false;
    *Group = static_cast<uint16_t>((Aux >> 8) & 0xFFu);
    *Number = static_cast<uint8_t>(Aux & 0xFFu);
    return true;
}

// Kernel object/field pointers are sign-extended above bit 47 and aligned;
// Alignment must be a nonzero power of two.
inline bool IsKernelPointerAligned(uint64_t Value, uint64_t Alignment)
{
    if (!Alignment || (Alignment & (Alignment - 1)) != 0) return false;
    if (Value < 0xFFFF800000000000ull) return false;
    return (Value & (Alignment - 1)) == 0;
}

// A KTHREAD spinlock word is either free (0) or held (1); any other value
// means the field is not the expected lock.
inline bool IsValidKernelLockValue(uint64_t Value)
{
    return (Value & ~1ull) == 0;
}

// GetModuleFileNameA(nullptr, ...) replacement. x64 layout:
//   TEB+0x60 -> PEB, PEB+0x20 -> RTL_USER_PROCESS_PARAMETERS,
//   +0x60 UNICODE_STRING ImagePathName (Length u16, Buffer at +0x68).
// The project only needs the ANSI executable path; non-ASCII code units
// become '?' rather than depending on the process ANSI code page.
inline bool ModuleFileNameA(char* Out, size_t OutSize)
{
    if (!Out || OutSize == 0) return false;
    Out[0] = 0;

    const auto* Teb = reinterpret_cast<const unsigned char*>(NtCurrentTeb());
    uint64_t Peb = 0;
    memcpy(&Peb, Teb + 0x60, sizeof(Peb));
    if (!Peb) return false;

    uint64_t Params = 0;
    memcpy(&Params, reinterpret_cast<const void*>(static_cast<uintptr_t>(Peb + 0x20)),
           sizeof(Params));
    if (!Params) return false;

    uint16_t Length = 0;
    memcpy(&Length, reinterpret_cast<const void*>(static_cast<uintptr_t>(Params + 0x60)),
           sizeof(Length));
    uint64_t Buffer = 0;
    memcpy(&Buffer, reinterpret_cast<const void*>(static_cast<uintptr_t>(Params + 0x68)),
           sizeof(Buffer));
    if (!Buffer || Length < sizeof(wchar_t)) return false;

    const auto* Src = reinterpret_cast<const wchar_t*>(static_cast<uintptr_t>(Buffer));
    const size_t Count = Length / sizeof(wchar_t);
    size_t i = 0;
    for (; i + 1 < OutSize && i < Count; ++i)
    {
        const wchar_t c = Src[i];
        Out[i] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '?';
    }
    Out[i] = 0;
    return i > 0;
}

// lstrcmpiA replacement: ASCII case-insensitive compare, no locale tables and
// no KERNEL32 import. Returns <0, 0, >0 like the API. Driver, switch, and
// module names in this project are ASCII; a non-ASCII byte compares by value.
inline int StrCmpIA(const char* a, const char* b)
{
    if (!a) a = "";
    if (!b) b = "";

    while (*a && *b)
    {
        unsigned char ca = static_cast<unsigned char>(*a++);
        unsigned char cb = static_cast<unsigned char>(*b++);
        if (ca >= 'a' && ca <= 'z') ca = static_cast<unsigned char>(ca - 0x20);
        if (cb >= 'a' && cb <= 'z') cb = static_cast<unsigned char>(cb - 0x20);
        if (ca != cb) return static_cast<int>(ca) - static_cast<int>(cb);
    }
    return static_cast<int>(static_cast<unsigned char>(*a)) -
           static_cast<int>(static_cast<unsigned char>(*b));
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

inline bool IsAbsolutePath(const std::string& path)
{
    if (path.size() >= 2 && path[1] == ':') return true;
    return path.size() >= 2 &&
           (path[0] == '\\' || path[0] == '/') &&
           (path[1] == '\\' || path[1] == '/');
}

inline std::string JoinPath(const std::string& base, const std::string& rel)
{
    if (IsAbsolutePath(rel)) return rel;
    if (base.empty()) return rel;
    return base + "\\" + rel;
}

// Walk up from the executable's directory until the "out" ancestor that owns a
// "build" directory is found (cmake layout out\build\<preset>\mapload\mapload.exe).
// depth-independent; falls back to the exe directory when the walk fails.
// isDir is the caller's directory-existence predicate (Win32 at the call site).
template <typename IsDirFn>
inline std::string FindWorkspaceRootFromExe(const std::string& exePath, IsDirFn isDir)
{
    std::string exeDir = exePath;
    if (const auto sep = exeDir.find_last_of("\\"); sep != std::string::npos)
        exeDir.resize(sep);

    std::string root = exeDir;
    MAPLOAD_DECODE_STR(buildSeg, "\\build");
    for (int i = 0; i < 8; ++i)
    {
        const auto s = root.find_last_of("\\");
        if (s == std::string::npos) break;
        const std::string name = root.substr(s + 1);
        bool hit = _stricmp(name.c_str(), "out") == 0;
        if (hit)
            hit = isDir(root + buildSeg);
        root.resize(s);
        if (hit) return root;              // repo root (parent of "out")
    }
    return exeDir;
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

// Strict u64: decimal or 0x-prefixed hex, whole string consumed, non-empty.
inline bool ParseU64Arg(const char* text, uint64_t& out)
{
    if (!text || !*text) return false;
    char* end = nullptr;
    const unsigned long long value = _strtoui64(text, &end, 0);
    if (!end || *end != '\0') return false;
    out = value;
    return true;
}

// ---------------------------------------------------------------------------
// Build identity (custom FNV-1a variant: the offset basis is
// 1469598103934665603, not the standard 14695981039346656037; the build
// script uses the same variant, so both sides agree)
// ---------------------------------------------------------------------------

inline uint64_t PostboxHashBytes(const uint8_t* data, size_t size)
{
    uint64_t Hash = 1469598103934665603ull;
    for (size_t i = 0; i < size; ++i)
    {
        Hash ^= data[i];
        Hash *= 1099511628211ull;
    }
    return Hash;
}

inline const char* PostboxReasonBuildMismatch()
{
    static constexpr auto kEnc = obf::Make("build hash mismatch");
    static char buf[sizeof(kEnc.b)] = {};
    if (!buf[0]) kEnc.Decode(buf);
    return buf;
}

inline const char* PostboxReasonTooSmall()
{
    static constexpr auto kEnc = obf::Make("file is too small for a PE header");
    static char buf[sizeof(kEnc.b)] = {};
    if (!buf[0]) kEnc.Decode(buf);
    return buf;
}

inline bool PostboxMarkerPresent(const std::vector<uint8_t>& file,
                                 uint64_t expectedHash, const char** reason)
{
    *reason = PostboxReasonBuildMismatch();
    if (file.size() < 0x40)
    {
        *reason = PostboxReasonTooSmall();
        return false;
    }
    if (PostboxHashBytes(file.data(), file.size()) != expectedHash)
        return false;
    *reason = nullptr;
    return true;
}

// ---------------------------------------------------------------------------
// Driver path precedence
// ---------------------------------------------------------------------------

// CLI --sys > config driver > canonical job-only build.
inline std::string ResolveDriverPath(const std::string& sysPath,
                                     const std::string& root,
                                     const std::string& configDriver)
{
    if (!sysPath.empty()) return sysPath;
    if (!configDriver.empty()) return JoinPath(root, configDriver);
    MAPLOAD_OBF(kDefaultDriver, "Driver\\build-postbox-job-only\\Driver.sys");
    return JoinPath(root, kDefaultDriver.Str());
}

// ---------------------------------------------------------------------------
// Postbox image section layout (loader-built map applied by the driver)
// ---------------------------------------------------------------------------

inline bool FillPostboxImageLayout(const std::vector<uint8_t>& file,
                                   uint64_t RawBase, uint64_t ImageBase,
                                   uint64_t AllocSize, PostboxImageLayout* Out)
{
    if (!Out || file.size() < 0x40) return false;

    uint16_t dosMagic = 0;
    memcpy(&dosMagic, file.data(), sizeof(dosMagic));
    if (dosMagic != 0x5A4D) return false;

    int32_t ntOffset = 0;
    memcpy(&ntOffset, file.data() + 0x3C, sizeof(ntOffset));
    if (ntOffset < 0 || static_cast<size_t>(ntOffset) + 4 + 20 > file.size()) return false;

    uint32_t signature = 0;
    memcpy(&signature, file.data() + ntOffset, sizeof(signature));
    if (signature != 0x00004550) return false;

    const uint8_t* coff = file.data() + ntOffset + 4;
    uint16_t sectionCount = 0;
    uint16_t optionalSize = 0;
    memcpy(&sectionCount, coff + 2, sizeof(sectionCount));
    memcpy(&optionalSize, coff + 16, sizeof(optionalSize));

    const size_t optionalOffset = static_cast<size_t>(ntOffset) + 4 + 20;
    if (optionalSize < 64 || optionalOffset + optionalSize > file.size()) return false;

    const uint8_t* opt = file.data() + optionalOffset;
    uint16_t optMagic = 0;
    memcpy(&optMagic, opt, sizeof(optMagic));
    if (optMagic != 0x20B) return false;             // PE32+

    uint32_t imageSize = 0;
    uint32_t headersSize = 0;
    memcpy(&imageSize, opt + 56, sizeof(imageSize));
    memcpy(&headersSize, opt + 60, sizeof(headersSize));
    if (imageSize == 0 || imageSize > 0x10000000 ||
        headersSize == 0 || headersSize > imageSize) return false;

    if (sectionCount == 0 || sectionCount + 1 > PostboxMaxSections) return false;

    const size_t sectionTable = optionalOffset + optionalSize;
    if (sectionTable + static_cast<size_t>(sectionCount) * 40 > file.size()) return false;

    PostboxImageLayout L{};
    L.Magic = RuntimeLayoutMagic();
    L.Version = PostboxLayoutVersion;
    L.ImageSize = imageSize;
    L.RawBase = RawBase;
    L.ImageBase = ImageBase;
    L.AllocSize = AllocSize;

    // The PE header page is retained read-only/NX in the image view.
    L.Sections[0].Rva = 0;
    L.Sections[0].Size = headersSize;
    L.Sections[0].Flags = PostboxPageRNx;

    uint32_t n = 1;
    for (uint16_t i = 0; i < sectionCount; ++i)
    {
        const uint8_t* h = file.data() + sectionTable + static_cast<size_t>(i) * 40;
        uint32_t virtualSize = 0;
        uint32_t rva = 0;
        uint32_t rawSize = 0;
        uint32_t characteristics = 0;
        memcpy(&virtualSize, h + 8, sizeof(virtualSize));
        memcpy(&rva, h + 12, sizeof(rva));
        memcpy(&rawSize, h + 16, sizeof(rawSize));
        memcpy(&characteristics, h + 36, sizeof(characteristics));

        const uint32_t size = virtualSize ? virtualSize : rawSize;
        if (size == 0) continue;
        // Discardable sections are not runtime image policy and may stay
        // non-present in the system view; omit them from the verification map.
        if (characteristics & IMAGE_SCN_MEM_DISCARDABLE) continue;
        if (n >= PostboxMaxSections) return false;

        L.Sections[n].Rva = rva;
        L.Sections[n].Size = size;
        L.Sections[n].Flags =
            (characteristics & IMAGE_SCN_MEM_EXECUTE) ? PostboxPageRx :
            (characteristics & IMAGE_SCN_MEM_WRITE)   ? PostboxPageRwNx :
                                                        PostboxPageRNx;
        ++n;
    }

    L.SectionCount = n;
    *Out = L;
    return true;
}

// ---------------------------------------------------------------------------
// Job view control page placement.
//
// The entry control anchor starts at page offset 0x100, the KAPC slot at
// anchor+0x800, and the status word at anchor+0x900, all inside one 4 KiB
// writable image page. The page must be owned solely by a writable layout
// section so its merged layout flags stay RW/NX and the warm write touch turns
// it into a private copy before the loader writes the entry bootstrap.
// ---------------------------------------------------------------------------

inline constexpr uint32_t kViewConfigPageOffset = 0x100;
inline constexpr uint32_t kViewConfigApcOffset = 0x800;
inline constexpr uint32_t kViewConfigStatusOffset = 0x900;

inline bool SelectViewConfigRva(const PostboxImageLayout& L, uint32_t* OutRva)
{
    if (!OutRva) return false;
    *OutRva = 0;
    if (!L.ImageSize || !L.SectionCount) return false;
    for (uint32_t i = 0; i < L.SectionCount; ++i)
    {
        const PostboxSectionLayout& S = L.Sections[i];
        if (S.Flags != PostboxPageRwNx || !S.Size) continue;
        const uint64_t PageRva = static_cast<uint64_t>(S.Rva) & ~0xFFFull;
        if (PageRva + 0x1000 > L.ImageSize) continue;
        if ((static_cast<uint64_t>(S.Rva) & 0xFFFull) + S.Size >
            kViewConfigPageOffset)
            continue;
        bool Overlap = false;
        for (uint32_t j = 0; j < L.SectionCount; ++j)
        {
            if (j == i) continue;
            const PostboxSectionLayout& O = L.Sections[j];
            if (!O.Size) continue;
            const uint64_t OStart = static_cast<uint64_t>(O.Rva) & ~0xFFFull;
            const uint64_t OEnd =
                (static_cast<uint64_t>(O.Rva) + O.Size + 0xFFF) & ~0xFFFull;
            if (PageRva < OEnd && OStart < PageRva + 0x1000)
            {
                Overlap = true;
                break;
            }
        }
        if (Overlap) continue;
        if (PageRva + kViewConfigPageOffset + kViewConfigStatusOffset +
                sizeof(uint32_t) > L.ImageSize)
            continue;
        *OutRva = static_cast<uint32_t>(PageRva) + kViewConfigPageOffset;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Zero a named section in the local image before publish. Used for the
// consumed .reloc directory (always) and .pdata (job images only).
// Returns the number of bytes zeroed; outRva receives the section RVA.
// ---------------------------------------------------------------------------

inline uint32_t ZeroSectionByName(uint8_t* Image, size_t ImageSize,
                                  const IMAGE_SECTION_HEADER* Sections,
                                  uint16_t SectionCount, const char* Name,
                                  uint32_t* OutRva)
{
    if (OutRva) *OutRva = 0;
    if (!Image || !Sections || !Name || !*Name) return 0;

    const size_t NameLen = strlen(Name) + 1;      // match the terminating NUL too
    for (uint16_t i = 0; i < SectionCount; ++i)
    {
        const IMAGE_SECTION_HEADER& s = Sections[i];
        if (memcmp(s.Name, Name, NameLen) != 0) continue;

        const uint32_t virt = s.Misc.VirtualSize == 0 ? s.SizeOfRawData : s.Misc.VirtualSize;
        if (virt == 0 || s.VirtualAddress >= ImageSize) return 0;
        const uint32_t zero = (virt <= ImageSize - s.VirtualAddress)
            ? virt : static_cast<uint32_t>(ImageSize - s.VirtualAddress);
        memset(Image + s.VirtualAddress, 0, zero);
        if (OutRva) *OutRva = s.VirtualAddress;
        return zero;
    }
    return 0;
}

// Extract the kernel self-map base and the PfnDatabase PteAddress column base
// from the live MmGetVirtualForPhysical code window. The two instruction shapes
// are:
//   48 BA <imm64> 48 C1 E2 19            mov rdx, PTE_BASE; shl rdx, 19h
//   48 B8 <imm64> 48 8B 04 D0 48 C1 E0 19 mov rax, PFN_BASE; mov rax,[rax+rdx*8]; shl rax, 19h
// Both values are validated as canonical kernel pointers before returning true.
inline bool ExtractPteBasesFromCode(const uint8_t* Code, size_t CodeSize,
                                    uint64_t* OutPteBase, uint64_t* OutPfnBase)
{
    if (OutPteBase) *OutPteBase = 0;
    if (OutPfnBase) *OutPfnBase = 0;
    if (!Code || !OutPteBase || !OutPfnBase) return false;

    uint64_t PteBase = 0;
    uint64_t PfnBase = 0;
    for (size_t i = 0; i < CodeSize; ++i)
    {
        if (i + 14 <= CodeSize && Code[i] == 0x48 && Code[i + 1] == 0xBA &&
            Code[i + 10] == 0x48 && Code[i + 11] == 0xC1 &&
            Code[i + 12] == 0xE2 && Code[i + 13] == 0x19)
        {
            uint64_t v = 0;
            memcpy(&v, Code + i + 2, sizeof(v));
            if ((v >> 47) == 0x1FFFF && (v & 0xFFF) == 0 &&
                (((v >> 39) & 0x1FF) >= 0x100) && !PteBase)
                PteBase = v;
        }
        if (i + 18 <= CodeSize && Code[i] == 0x48 && Code[i + 1] == 0xB8 &&
            Code[i + 10] == 0x48 && Code[i + 11] == 0x8B &&
            Code[i + 12] == 0x04 && Code[i + 13] == 0xD0 &&
            Code[i + 14] == 0x48 && Code[i + 15] == 0xC1 &&
            Code[i + 16] == 0xE0 && Code[i + 17] == 0x19)
        {
            uint64_t v = 0;
            memcpy(&v, Code + i + 2, sizeof(v));
            if ((v >> 48) == 0xFFFF && (v & 7) == 0 && !PfnBase)
                PfnBase = v;
        }
    }
    if (!PteBase || !PfnBase) return false;
    *OutPteBase = PteBase;
    *OutPfnBase = PfnBase;
    return true;
}

// Decode the non-exported KiProcessorBlock address from the exported
// KeQueryPrcbAddress stub:
//   8B C1                mov eax, ecx
//   48 8D 0D <disp32>    lea rcx, [rip + KiProcessorBlock]
//   48 8B 04 C1          mov rax, [rcx + rax*8]
//   C3                   ret
// The target must be an 8-byte-aligned address inside the nt image; any other
// instruction shape fails closed.
inline bool DecodeKiProcessorBlockVa(const uint8_t* Code, size_t CodeSize,
                                     uint64_t QueryPrcbVa, uint64_t NtBase,
                                     uint64_t ImageSize, uint64_t* OutVa)
{
    if (OutVa) *OutVa = 0;
    if (!Code || !OutVa || CodeSize < 14 || !NtBase || ImageSize < 14 ||
        (NtBase >> 48) != 0xFFFF)
        return false;
    if (QueryPrcbVa < NtBase || QueryPrcbVa - NtBase > ImageSize - 14)
        return false;
    if (Code[0] != 0x8B || Code[1] != 0xC1 || Code[2] != 0x48 ||
        Code[3] != 0x8D || Code[4] != 0x0D ||
        Code[9] != 0x48 || Code[10] != 0x8B || Code[11] != 0x04 ||
        Code[12] != 0xC1 || Code[13] != 0xC3)
        return false;
    int32_t Disp = 0;
    memcpy(&Disp, Code + 5, sizeof(Disp));
    uint64_t Target = QueryPrcbVa + 9;
    if (Disp >= 0)
        Target += static_cast<uint32_t>(Disp);
    else
        Target -= static_cast<uint64_t>(0u - static_cast<uint32_t>(Disp));
    if (Target < NtBase || (Target & 7) || Target - NtBase > ImageSize - 8)
        return false;
    *OutVa = Target;
    return true;
}

} // namespace mapload
