#pragma once
#include <cstddef>
#include <cstdint>

// POSTBOX_BUILD_HASH is supplied by the loader build. It is the 64-bit FNV-1a
// hash of the driver file; the loader embeds only this value.

// Job-only ABI shared by the loader and the one-shot driver entry.

// The mapped image is headerless and .pdata/.reloc are zeroed, so the driver
// cannot parse its own PE section table at runtime. The loader builds this
// compact layout from the file and passes it in the job config. The driver
// verifies that the loader applied it to the image PTE block before the jobs
// run: .text RX, writable sections RW/NX, everything else (header, .rdata,
// .pdata, .reloc, pool padding) R/NX.
constexpr uint32_t PostboxLayoutMagic = 0x3C9A6F52;   // non-ASCII layout tag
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
    uint64_t RawBase;               // pool allocation base (may precede ImageBase)
    uint64_t ImageBase;             // aligned mapped image base
    uint64_t AllocSize;             // page-rounded pool allocation size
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
// One map, one entry, N jobs, one teardown. The controller owns an unnamed
// pagefile-backed section containing a PostboxJobBatch plus the job data. The
// driver runs inline in the loader's own thread, copies
// the sealed batch to its stack, opens it, executes each job with the in-house
// CR3 copy, writes the sealed result records back, and returns. No timer, DPC,
// work item, thread, or state page is created. TargetPid == 0 means the
// current (loader) process.
//
// Version 2 seals the batch and every data region with ChaCha20 and
// authenticates the ciphertext batch with SipHash-2-4. The master key is the
// 32-byte Key field; each hop erases its copy once the child key schedule is
// derived (see PostboxJobCrypto.h). The section never carries plaintext target
// VAs, sizes, or read/write data.
// ---------------------------------------------------------------------------

// Non-ASCII tags: the job config/batch must not add a plaintext "PBJ1"/"BJB1"
// signature to the image or the section.
constexpr uint32_t PostboxJobConfigMagic = 0x8F3A27C1;
constexpr uint32_t PostboxJobConfigVersion = 3;
constexpr uint32_t PostboxJobBatchMagic = 0x9B4D62E5;
constexpr uint32_t PostboxJobBatchVersion = 2;
constexpr uint64_t PostboxJobDoneMagic = 0xA7C3E91D5B28F064ull;
constexpr uint32_t PostboxJobMax = 32;
constexpr uint32_t PostboxJobMaxBytes = 0x10000;         // per job
constexpr uint32_t PostboxJobSectionMax = 0x100000;      // 1 MiB

// Controller-owned job section. The controller writes this header at offset 0,
// the PostboxJobBatch at +0x100, and the data regions after +0x1000. The child
// loader maps the inherited handle and builds the driver config from it.
constexpr uint32_t PostboxJobSectionMagic = 0x8C4E71B3;
constexpr uint32_t PostboxJobSectionVersion = 2;
constexpr uint32_t PostboxJobSectionHeaderBytes = 0x100;
constexpr uint32_t PostboxJobSectionBatchOffset = 0x100;

struct PostboxJobSectionHeader
{
    uint32_t Magic;                 // PostboxJobSectionMagic
    uint32_t Version;               // PostboxJobSectionVersion
    uint32_t Count;                 // matches the batch
    uint32_t Flags;                 // must be 0
    uint64_t SectionSize;           // total mapped section bytes
    uint64_t TargetPid;             // nonzero; controller or game process
    uint64_t TargetCreateTime;      // nonzero
    uint64_t Nonce;                 // matches the batch/config
    uint8_t Key[32];                // master key; child zeroes after load
    uint64_t Mac;                   // SipHash-2-4 over the sealed batch
    uint8_t Reserved[0x100 - 0x58];
};
static_assert(sizeof(PostboxJobSectionHeader) == 0x100,
              "job section header ABI changed");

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
    uint64_t Reserved;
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
};
static_assert(sizeof(PostboxJobBatch) == 0x530, "job batch ABI changed");
static_assert(offsetof(PostboxJobBatch, Jobs) == 0x30, "job batch Jobs offset changed");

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
    uint8_t Key[32];                // master key; driver derives and wipes
    PostboxImageLayout Layout;      // loader-built image section map
    uint64_t Mac;                   // SipHash-2-4 over the sealed PostboxJobBatch
};
static_assert(sizeof(PostboxJobConfig) == 0x120, "job config ABI changed");
static_assert(offsetof(PostboxJobConfig, Layout) == 0x58, "job config Layout offset changed");
static_assert(offsetof(PostboxJobConfig, Mac) == 0x118, "job config tail offset changed");

inline bool PostboxJobConfigValid(const PostboxJobConfig& cfg, uint32_t* error = nullptr)
{
    auto fail = [&]() { if (error) *error = 40; return false; };

    if (cfg.Magic != PostboxJobConfigMagic || cfg.Version != PostboxJobConfigVersion)
        return fail();
    if (cfg.Reserved != 0) return fail();

    if (!PostboxKeyNonZero(cfg.Key, sizeof(cfg.Key))) return fail();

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
    if (cfg.Layout.Magic != PostboxLayoutMagic ||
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

    if (batch.Magic != PostboxJobBatchMagic || batch.Version != PostboxJobBatchVersion)
        return fail();
    if (batch.Flags != 0 || batch.Reserved != 0 ||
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
        if (job.Reserved != 0) return fail();
        if (job.Op != pb_job_ping && job.Op != pb_job_read && job.Op != pb_job_write)
            return fail();
        if (job.Size > PostboxJobMaxBytes) return fail();

        if (job.Op == pb_job_ping)
        {
            if (job.Size != 0 || job.Address != 0 || job.DataOffset != 0) return fail();
            continue;
        }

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
