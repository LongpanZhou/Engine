#pragma once
#include <cstddef>
#include <cstdint>

// POSTBOX_BUILD_HASH is supplied by the loader build. It is the 64-bit FNV-1a
// hash of the driver file; the loader embeds only this value.

// Protocol tags, domain constants, and masks derive from POSTBOX_PROTOCOL_KEY.
// The loader and driver builds receive the same per-tree key, so wire values
// stay paired while the encoded immediates and masks rotate per build. A zero
// key (host tests and direct source builds) leaves the base constants unchanged.
#ifndef POSTBOX_PROTOCOL_KEY
#define POSTBOX_PROTOCOL_KEY 0u
#endif
constexpr uint32_t PostboxProtocolKey32(uint32_t Domain)
{
    const uint32_t Mixed = static_cast<uint32_t>(POSTBOX_PROTOCOL_KEY) * 0x9E3779B1u;
    const uint32_t Base = Mixed ^ (Mixed >> 16);
    return Base == 0 ? 0u : Base ^ (Domain * 0x85EBCA6Bu);
}
constexpr uint64_t PostboxProtocolKey64(uint32_t Domain)
{
    const uint64_t Low = PostboxProtocolKey32(Domain);
    const uint64_t High = PostboxProtocolKey32(Domain ^ 0xA5A5A5A5u);
    return (High << 32) | Low;
}
constexpr uint32_t PostboxProtocolTag32(uint32_t Base, uint32_t Domain)
{ return Base ^ PostboxProtocolKey32(Domain); }
constexpr uint64_t PostboxProtocolTag64(uint64_t Base, uint32_t Domain)
{ return Base ^ PostboxProtocolKey64(Domain); }

// Job-only ABI shared by the loader and the one-shot driver entry.

// The mapped image is a SEC_IMAGE system view with its PE header and retained
// sections, but the driver does not parse its own section table at runtime.
// The loader builds this compact layout from the file and passes it in the job
// config. The driver verifies that the image section applied it before the jobs
// run: .text RX, writable sections RW/NX, header and read-only sections R/NX,
// discardable sections omitted.
constexpr uint32_t PostboxLayoutMagic = PostboxProtocolTag32(0x3C9A6F52u, 0x01u);   // non-ASCII layout tag
constexpr uint32_t PostboxLayoutVersion = 2;
constexpr uint32_t PostboxMaxSections = 8;

enum PostboxPageFlags : uint32_t
{
    PostboxPageRx = 0,              // executable, read-only
    PostboxPageRwNx = 1,            // writable, non-executable
    PostboxPageRNx = 2,             // read-only, non-executable
};

struct PostboxSectionLayout
{
    uint32_t Rva;
    uint32_t Size;
    uint32_t Flags;                 // PostboxPageFlags
    uint32_t Reserved;
};

struct PostboxImageLayout
{
    uint32_t Magic;                 // PostboxLayoutMagic
    uint32_t Version;               // PostboxLayoutVersion
    uint32_t ImageSize;             // SizeOfImage
    uint32_t SectionCount;          // header entry + PE sections, <= PostboxMaxSections
    uint64_t RawBase;               // mapped view base (may precede ImageBase)
    uint64_t ImageBase;             // aligned mapped image base
    uint64_t AllocSize;             // page-rounded mapped view size
    uint64_t NtoskrnlBase;          // loader-resolved ntoskrnl image base
    uint64_t PteBase;               // loader-resolved PTE_BASE self-map base
    uint64_t PfnPteAddressBase;     // loader-resolved PfnDatabase PteAddress column
    PostboxSectionLayout Sections[PostboxMaxSections];
};

static_assert(sizeof(PostboxSectionLayout) == 16, "section layout changed");
static_assert(sizeof(PostboxImageLayout) == 0xC0, "image layout changed");
static_assert(offsetof(PostboxImageLayout, PteBase) == 0x30, "layout PteBase offset changed");
static_assert(offsetof(PostboxImageLayout, PfnPteAddressBase) == 0x38,
              "layout PfnPteAddressBase offset changed");

// User-mode addresses must stay below MmUserProbeAddress, not 2^47. Use the
// tighter bound for every job section and target range check so an address near
// the old limit fails cleanly in the pure validators.
constexpr uint64_t PostboxUserLimit = 0x00007FFFFFFF0000ull;

// Page-flag precedence when several sections share one page: executable wins
// (never downgrade a code page), then writable, else read-only/NX.
inline uint32_t PostboxMergePageFlags(uint32_t Current, uint32_t Incoming)
{
    if (Incoming == PostboxPageRx) return PostboxPageRx;
    if (Incoming == PostboxPageRwNx && Current != PostboxPageRx) return PostboxPageRwNx;
    return Current;
}

inline bool PostboxKeyNonZero(const uint8_t* Key, size_t Size)
{
    bool Any = false;
    for (size_t i = 0; i < Size; ++i)
        Any |= (Key[i] != 0);
    return Any;
}

// ---------------------------------------------------------------------------
// Job-only batch ABI.
//
// One map, one entry, N jobs, one teardown. The single-process loader owns a
// private RW staging buffer containing a sealed PostboxJobBatch plus the job
// data. The driver runs inline in the loader's own thread, copies the sealed
// batch to its stack, opens it, executes each job with the in-house CR3 copy,
// writes the sealed result records back, and returns. No timer, DPC, work
// item, thread, or state page is created. TargetPid == 0 means the current
// (loader) process.
//
// Version 4 seals the batch body and every data region with ChaCha20 and
// authenticates the request ciphertext body with SipKey0 and the result
// ciphertext body with SipKey1. ResultMac is a plaintext trailer excluded from
// the sealed body and from the result MAC. Each job's Reserved field carries
// the sealed-region data MAC: write regions use SipKey0, result read regions
// use SipKey1. The loader derives the key schedule from the master on its own
// stack and passes only the derived keys in the config/API entry block; the
// driver consumes and wipes them (PostboxJobCrypto.h). The staging buffer
// never carries keys, plaintext target VAs, sizes, or data.
// ---------------------------------------------------------------------------

// Build-keyed non-ASCII tags: the job config, batch, and done markers derive
// from POSTBOX_PROTOCOL_KEY so no fixed protocol constant appears in the image
// or the section.
// PostboxJobBatch is version 4: the sealed body is PostboxJobBatchBodySize
// bytes ending at ResultMac; ResultMac is a plaintext trailer in a result and
// must be zero in a request.
constexpr uint32_t PostboxJobConfigMagic = PostboxProtocolTag32(0x8F3A27C1u, 0x02u);
constexpr uint32_t PostboxJobConfigVersion = 6;
constexpr uint32_t PostboxJobBatchMagic = PostboxProtocolTag32(0x9B4D62E5u, 0x03u);
constexpr uint32_t PostboxJobBatchVersion = 4;
constexpr uint64_t PostboxJobDoneMagic = PostboxProtocolTag64(0xA7C3E91D5B28F064ull, 0x04u);

// Runtime-decoded protocol tags so binaries omit the plaintext immediates.
constexpr uint32_t kTagMask32 = PostboxProtocolTag32(0xA5A5F00Du, 0x11u);
constexpr uint64_t kTagMask64 = PostboxProtocolTag64(0x9E3779B97F4A7C15ull, 0x12u);
#if defined(_MSC_VER)
#define PB_NOINLINE __declspec(noinline)
#elif defined(__clang__) || defined(__GNUC__)
#define PB_NOINLINE __attribute__((noinline))
#else
#define PB_NOINLINE
#endif
PB_NOINLINE inline uint32_t MaskedTag32(uint32_t encoded, uint32_t mask)
{
    volatile uint32_t m = mask;
    return encoded ^ m;
}
PB_NOINLINE inline uint64_t MaskedTag64(uint64_t encoded, uint64_t mask)
{
    volatile uint64_t m = mask;
    return encoded ^ m;
}
inline uint32_t RuntimeLayoutMagic()
{ return MaskedTag32(PostboxLayoutMagic ^ kTagMask32, kTagMask32); }
inline uint32_t RuntimeJobConfigMagic()
{ return MaskedTag32(PostboxJobConfigMagic ^ kTagMask32, kTagMask32); }
inline uint32_t RuntimeJobBatchMagic()
{ return MaskedTag32(PostboxJobBatchMagic ^ kTagMask32, kTagMask32); }
inline uint64_t RuntimeJobDoneMagic()
{ return MaskedTag64(PostboxJobDoneMagic ^ kTagMask64, kTagMask64); }

constexpr uint32_t PostboxJobMax = 32;
constexpr uint32_t PostboxJobMaxBytes = 0x10000;         // per job
constexpr uint32_t PostboxJobSectionMax = 0x100000;      // 1 MiB

enum PostboxJobOp : uint32_t
{
    pb_job_ping = 1,        // no data transfer; proves inline execution
    pb_job_read = 2,        // target Address -> section DataOffset
    pb_job_write = 3,       // section DataOffset -> target Address
};

struct PostboxJobRecord
{
    uint32_t Op;            // PostboxJobOp
    uint32_t Status;        // out: NTSTATUS
    uint32_t Size;          // in: bytes
    uint32_t Done;          // out: bytes copied
    uint64_t Address;       // target VA
    uint64_t DataOffset;    // section offset for the data
    uint64_t Reserved;      // request: write SipKey0 data MAC, ping/read 0;
                            // result: read SipKey1 data MAC, write request MAC, ping 0
};
static_assert(sizeof(PostboxJobRecord) == 0x28, "job record ABI changed");

struct PostboxJobBatch
{
    uint32_t Magic;                 // PostboxJobBatchMagic
    uint32_t Version;               // PostboxJobBatchVersion
    uint32_t Count;                 // 1..PostboxJobMax
    uint32_t Flags;                 // must be 0 in a request
    uint64_t TargetPid;             // 0 = current process
    uint64_t TargetCreateTime;      // 0 = do not verify
    uint64_t Nonce;                 // must match the config
    uint64_t Reserved;              // input 0; PostboxJobDoneMagic in a result
    PostboxJobRecord Jobs[PostboxJobMax];
    uint64_t ResultMac;             // input 0; SipKey1 MAC over sealed result body
};
constexpr uint32_t PostboxJobBatchBodySize = 0x530;
static_assert(sizeof(PostboxJobBatch) == 0x538, "job batch ABI changed");
static_assert(offsetof(PostboxJobBatch, Jobs) == 0x30, "job batch Jobs offset changed");
static_assert(offsetof(PostboxJobBatch, ResultMac) == PostboxJobBatchBodySize,
              "job batch ResultMac offset changed");

struct PostboxJobConfig
{
    uint32_t Magic;                 // PostboxJobConfigMagic
    uint32_t Version;               // PostboxJobConfigVersion
    uint32_t Count;                 // must match the batch
    uint32_t Reserved;
    uint64_t SectionVa;             // loader VA of the job section
    uint64_t SectionSize;           // bytes mapped at SectionVa
    uint64_t TargetPid;             // 0 = current process
    uint64_t TargetCreateTime;      // 0 = do not verify
    uint64_t Nonce;                 // binds this config to the batch
    uint8_t ChaChaKey[32];          // derived ChaCha20 key; driver consumes and wipes
    uint8_t SipKey0[16];            // derived SipHash-2-4 key
    uint8_t SipKey1[16];            // derived result ciphertext MAC key
    PostboxImageLayout Layout;      // loader-built image section map
    uint64_t Mac;                   // SipHash-2-4 over the sealed PostboxJobBatch
};
static_assert(sizeof(PostboxJobConfig) == 0x140, "job config ABI changed");
static_assert(offsetof(PostboxJobConfig, ChaChaKey) == 0x38, "job config ChaChaKey offset changed");
static_assert(offsetof(PostboxJobConfig, SipKey0) == 0x58, "job config SipKey0 offset changed");
static_assert(offsetof(PostboxJobConfig, SipKey1) == 0x68, "job config SipKey1 offset changed");
static_assert(offsetof(PostboxJobConfig, Layout) == 0x78, "job config Layout offset changed");
static_assert(offsetof(PostboxJobConfig, Mac) == 0x138, "job config tail offset changed");

// Optional kernel-API thunk table. The loader fills it with resolved ntoskrnl
// pointers and places it in the config/API block after PostboxJobConfig; the
// driver copies that block at entry and wipes it before running.
constexpr uint32_t PostboxJobApiOffset = 0x200;
constexpr uint32_t PostboxJobApiVersion = 3;
struct PostboxJobApi
{
    uint32_t Version;
    uint32_t Reserved;
    uint64_t FnLookupProcess;       // PsLookupProcessByProcessId
    uint64_t FnDerefObject;         // ObfDereferenceObject / ObDereferenceObject
    uint64_t FnCopyVirtualMemory;   // MmCopyVirtualMemory
    uint64_t FnGetCurrentProcess;   // PsGetCurrentProcess
    uint64_t FnGetProcessId;        // PsGetProcessId
    uint64_t FnGetProcessCreateTime; // PsGetProcessCreateTimeQuadPart
    uint64_t FnGetProcessImageFileName; // PsGetProcessImageFileName
};
static_assert(sizeof(PostboxJobApi) == 0x40, "job API table layout changed");

// View control-page offsets shared by the loader and the driver. The anchor
// starts at the selected writable page +0x100: the entry bootstrap occupies
// the anchor prefix, the transient KAPC sits at PostboxJobApcOffset, and the
// entry returns its status word at PostboxJobStatusOffset. The driver wipes
// the anchor prefix and dead KAPC slot on entry; only the status word is
// written back afterwards.
constexpr uint32_t PostboxJobApcOffset = 0x800;
constexpr uint32_t PostboxJobApcSize = 0x58;
constexpr uint32_t PostboxJobStatusOffset = 0x900;
static_assert(PostboxJobApiOffset + sizeof(PostboxJobApi) <= PostboxJobApcOffset,
              "job API table overlaps the KAPC slot");
static_assert(PostboxJobApcOffset + PostboxJobApcSize <= PostboxJobStatusOffset,
              "KAPC slot overlaps the status word");
static_assert(PostboxJobStatusOffset + sizeof(uint32_t) <= 0x1000,
              "status word exceeds the view control page");

// Entry bootstrap stored at the view control anchor before the entry KAPC is
// linked. It carries only the two kernel thunks needed to copy the config/API
// block from loader memory into the driver, so derived keys, layout, target,
// nonce, MAC, and the API table stay out of the view page. The driver wipes the
// anchor prefix and dead KAPC slot before the copy and zeroes the loader block
// after it.
struct PostboxEntryBootstrap
{
    uint64_t FnCopyVirtualMemory;   // MmCopyVirtualMemory
    uint64_t FnGetCurrentProcess;   // PsGetCurrentProcess
};
static_assert(sizeof(PostboxEntryBootstrap) == 0x10, "entry bootstrap layout changed");
static_assert(offsetof(PostboxEntryBootstrap, FnCopyVirtualMemory) == 0x00,
              "entry bootstrap copy thunk offset changed");
static_assert(offsetof(PostboxEntryBootstrap, FnGetCurrentProcess) == 0x08,
              "entry bootstrap current-process offset changed");
static_assert(sizeof(PostboxEntryBootstrap) <= PostboxJobApiOffset,
              "entry bootstrap overlaps the API slot");

// Loader staging page layout: the sealed batch occupies the start of the first
// page and the region at PostboxJobEntryBlockOffset (+0x800) is reserved zero
// space before the first job data page at +0x1000. The loader re-zeroes that
// region on every path. The config/API entry block (PostboxJobConfig at +0 and
// PostboxJobApi at +0x200) is prepared in loader stack memory and handed to
// the KAPC by user VA; the driver copies it from that address at entry and
// zeroes it before running.
constexpr uint32_t PostboxJobEntryBlockOffset = 0x800;
constexpr uint32_t PostboxJobEntryBlockSize =
    PostboxJobApiOffset + sizeof(PostboxJobApi);
static_assert(sizeof(PostboxJobBatch) <= PostboxJobEntryBlockOffset,
              "job batch overlaps the entry block");
static_assert(PostboxJobEntryBlockOffset + PostboxJobEntryBlockSize <= 0x1000,
              "entry block overlaps the job data page");

inline bool PostboxKernelFunctionPtr(uint64_t Va)
{
    return (Va >> 48) == 0xFFFF;
}

inline bool PostboxEntryBootstrapValid(const PostboxEntryBootstrap& Bootstrap)
{
    return PostboxKernelFunctionPtr(Bootstrap.FnCopyVirtualMemory) &&
           PostboxKernelFunctionPtr(Bootstrap.FnGetCurrentProcess);
}

inline bool PostboxEntryBlockRangeValid(uint64_t Va, size_t Size)
{
    if (!Va || !Size || (Va & 7) != 0 || Va >= PostboxUserLimit) return false;
    return Size <= PostboxUserLimit - Va;
}

inline bool PostboxJobConfigValid(const PostboxJobConfig& cfg, uint32_t* error = nullptr)
{
    auto fail = [&]() { if (error) *error = 40; return false; };

    if (cfg.Magic != RuntimeJobConfigMagic() || cfg.Version != PostboxJobConfigVersion)
        return fail();
    if (cfg.Reserved != 0) return fail();

    if (!PostboxKeyNonZero(cfg.ChaChaKey, sizeof(cfg.ChaChaKey)) ||
        !PostboxKeyNonZero(cfg.SipKey0, sizeof(cfg.SipKey0)) ||
        !PostboxKeyNonZero(cfg.SipKey1, sizeof(cfg.SipKey1)))
        return fail();

    if (!cfg.SectionVa || !cfg.SectionSize || (cfg.SectionVa & 7)) return fail();
    if (cfg.SectionSize < sizeof(PostboxJobBatch) || cfg.SectionSize > PostboxJobSectionMax)
        return fail();
    if (cfg.SectionVa > PostboxUserLimit - cfg.SectionSize) return fail();
    if (!cfg.Count || cfg.Count > PostboxJobMax) return fail();
    if (cfg.TargetPid > 0xFFFFFFFFull) return fail();
    // A cross-process batch must bind the PID to its create time, otherwise a
    // recycled PID can redirect the batch to a different process. A same-process
    // batch (TargetPid == 0) must leave the create time zero.
    if (cfg.TargetPid && !cfg.TargetCreateTime) return fail();
    if (!cfg.TargetPid && cfg.TargetCreateTime) return fail();
    if (cfg.Layout.Magic != RuntimeLayoutMagic() ||
        cfg.Layout.Version != PostboxLayoutVersion ||
        !cfg.Layout.NtoskrnlBase || !cfg.Layout.PteBase ||
        !cfg.Layout.PfnPteAddressBase || !cfg.Layout.ImageBase || !cfg.Layout.AllocSize)
        return fail();

    if (error) *error = 0;
    return true;
}

inline bool PostboxJobBatchValid(const PostboxJobBatch& batch,
                                 const PostboxJobConfig& cfg,
                                 uint32_t* error = nullptr)
{
    auto fail = [&]() { if (error) *error = 41; return false; };

    if (batch.Magic != RuntimeJobBatchMagic() || batch.Version != PostboxJobBatchVersion)
        return fail();
    if (batch.Flags != 0 || batch.Reserved != 0 ||
        batch.ResultMac != 0 ||
        batch.Count != cfg.Count || batch.Count == 0 ||
        batch.Count > PostboxJobMax)
        return fail();
    if (batch.TargetPid != cfg.TargetPid ||
        batch.TargetCreateTime != cfg.TargetCreateTime ||
        batch.Nonce != cfg.Nonce)
        return fail();

    for (uint32_t i = 0; i < batch.Count; ++i)
    {
        const PostboxJobRecord& job = batch.Jobs[i];
        if (job.Op != pb_job_ping && job.Op != pb_job_read && job.Op != pb_job_write)
            return fail();
        if (job.Size > PostboxJobMaxBytes) return fail();

        if (job.Op == pb_job_ping)
        {
            if (job.Reserved != 0 || job.Size != 0 || job.Address != 0 ||
                job.DataOffset != 0)
                return fail();
            continue;
        }
        // Read requests carry no request data region; only write requests
        // carry the SipKey0 data MAC in Reserved.
        if (job.Op == pb_job_read && job.Reserved != 0) return fail();

        if (!job.Size || !job.Address || job.Address >= PostboxUserLimit) return fail();
        if (job.Size > PostboxUserLimit - job.Address) return fail();
        // Explicit two-sided check: SectionSize - DataOffset must not underflow
        // when a job is larger than the section.
        if (job.DataOffset < sizeof(PostboxJobBatch) ||
            job.DataOffset > cfg.SectionSize ||
            job.Size > cfg.SectionSize - job.DataOffset)
            return fail();
    }

    if (error) *error = 0;
    return true;
}
