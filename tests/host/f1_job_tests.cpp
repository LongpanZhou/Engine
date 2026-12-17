// ---------------------------------------------------------------------------
// Engine-ci/tests/host/f1_job_tests.cpp
//
// Host-side tests for the job-only batch ABI and its pure validators. These tests
// do not touch the kernel: they pin the struct sizes/offsets the loader and the
// driver share, and every accept/reject branch that runs before the driver
// touches the job section.
//
// Build/run:
//   clang++ -O0 -std=c++23 -DDEBUG f1_job_tests.cpp -o f1_job_tests.exe
//   f1_job_tests.exe
// ---------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "check.h"
#include "../../Common/Postbox.h"
#include "../../Common/PostboxCrypto.h"
#include "../../Common/PostboxJobCrypto.h"

static PostboxJobConfig MakeValidConfig()
{
    PostboxJobConfig cfg{};
    cfg.Magic = PostboxJobConfigMagic;
    cfg.Version = PostboxJobConfigVersion;
    cfg.Count = 2;
    cfg.SectionVa = 0x1F0000;
    cfg.SectionSize = 0x3000;
    cfg.TargetPid = 1234;
    cfg.TargetCreateTime = 0x1122334455667788ull;
    cfg.Nonce = 0x99AABBCCDDEEFF00ull;
    for (uint32_t i = 0; i < sizeof(cfg.ChaChaKey); ++i)
        cfg.ChaChaKey[i] = static_cast<uint8_t>(i + 1);
    for (uint32_t i = 0; i < sizeof(cfg.SipKey0); ++i)
        cfg.SipKey0[i] = static_cast<uint8_t>(i + 0x21);
    for (uint32_t i = 0; i < sizeof(cfg.SipKey1); ++i)
        cfg.SipKey1[i] = static_cast<uint8_t>(i + 0x31);
    cfg.Mac = 0x123456789ABCDEF0ull;
    cfg.Layout.Magic = PostboxLayoutMagic;
    cfg.Layout.Version = PostboxLayoutVersion;
    cfg.Layout.ImageSize = 0xB000;
    cfg.Layout.SectionCount = 1;
    cfg.Layout.ImageBase = 0xFFFF810000000000ull;
    cfg.Layout.AllocSize = 0xB000;
    cfg.Layout.NtoskrnlBase = 0xFFFFF8012C600000ull;
    cfg.Layout.PteBase = 0xFFFFF68000000000ull;
    cfg.Layout.PfnPteAddressBase = 0xFFFFFA8000000008ull;
    cfg.Layout.Sections[0].Rva = 0x1000;
    cfg.Layout.Sections[0].Size = 0xA000;
    cfg.Layout.Sections[0].Flags = PostboxPageRx;
    return cfg;
}

static PostboxJobBatch MakeValidBatch(const PostboxJobConfig& cfg)
{
    PostboxJobBatch batch{};
    batch.Magic = PostboxJobBatchMagic;
    batch.Version = PostboxJobBatchVersion;
    batch.Count = cfg.Count;
    batch.TargetPid = cfg.TargetPid;
    batch.TargetCreateTime = cfg.TargetCreateTime;
    batch.Nonce = cfg.Nonce;

    batch.Jobs[0].Op = pb_job_ping;
    batch.Jobs[1].Op = pb_job_read;
    batch.Jobs[1].Address = 0x10000;
    batch.Jobs[1].Size = 0x100;
    batch.Jobs[1].DataOffset = 0x1000;
    return batch;
}

static void TestAbi()
{
    CHECK(sizeof(PostboxJobRecord) == 0x28);
    CHECK(offsetof(PostboxJobRecord, Op) == 0x00);
    CHECK(offsetof(PostboxJobRecord, Status) == 0x04);
    CHECK(offsetof(PostboxJobRecord, Size) == 0x08);
    CHECK(offsetof(PostboxJobRecord, Done) == 0x0C);
    CHECK(offsetof(PostboxJobRecord, Address) == 0x10);
    CHECK(offsetof(PostboxJobRecord, DataOffset) == 0x18);

    CHECK(sizeof(PostboxJobBatch) == 0x538);
    CHECK(offsetof(PostboxJobBatch, Jobs) == 0x30);
    CHECK(offsetof(PostboxJobBatch, ResultMac) == 0x530);
    CHECK(PostboxJobBatchBodySize == 0x530);
    CHECK(sizeof(PostboxJobBatch::Jobs) / sizeof(PostboxJobRecord) == PostboxJobMax);

    CHECK(sizeof(PostboxJobConfig) == 0x140);
    CHECK(offsetof(PostboxJobConfig, SectionVa) == 0x10);
    CHECK(offsetof(PostboxJobConfig, TargetPid) == 0x20);
    CHECK(offsetof(PostboxJobConfig, Nonce) == 0x30);
    CHECK(offsetof(PostboxJobConfig, ChaChaKey) == 0x38);
    CHECK(offsetof(PostboxJobConfig, SipKey0) == 0x58);
    CHECK(offsetof(PostboxJobConfig, SipKey1) == 0x68);
    CHECK(offsetof(PostboxJobConfig, Layout) == 0x78);
    CHECK(offsetof(PostboxJobConfig, Mac) == 0x138);

    CHECK(PostboxJobApiVersion == 3);
    CHECK(sizeof(PostboxJobApi) == 0x40);
    CHECK(offsetof(PostboxJobApi, FnGetCurrentProcess) == 0x20);
    CHECK(offsetof(PostboxJobApi, FnGetProcessId) == 0x28);
    CHECK(offsetof(PostboxJobApi, FnGetProcessCreateTime) == 0x30);
    CHECK(offsetof(PostboxJobApi, FnGetProcessImageFileName) == 0x38);
    CHECK(PostboxJobApiOffset == 0x200);
    CHECK(PostboxJobApcOffset == 0x800);
    CHECK(PostboxJobApcSize == 0x58);
    CHECK(PostboxJobStatusOffset == 0x900);
    CHECK(PostboxJobApiOffset + sizeof(PostboxJobApi) <= PostboxJobApcOffset);
    CHECK(PostboxJobApcOffset + PostboxJobApcSize <= PostboxJobStatusOffset);
    CHECK(PostboxJobStatusOffset + sizeof(uint32_t) <= 0x1000);

    CHECK(sizeof(PostboxEntryBootstrap) == 0x10);
    CHECK(offsetof(PostboxEntryBootstrap, FnCopyVirtualMemory) == 0x00);
    CHECK(offsetof(PostboxEntryBootstrap, FnGetCurrentProcess) == 0x08);
    CHECK(PostboxJobEntryBlockOffset == 0x800);
    CHECK(PostboxJobEntryBlockSize == 0x240);
    CHECK(sizeof(PostboxJobBatch) <= PostboxJobEntryBlockOffset);
    CHECK(PostboxJobEntryBlockOffset + PostboxJobEntryBlockSize <= 0x1000);

    CHECK(PostboxJobConfigMagic == 0x8F3A27C1);
    CHECK(PostboxJobConfigVersion == 6);
    CHECK(PostboxJobBatchMagic == 0x9B4D62E5);
    CHECK(PostboxJobBatchVersion == 4);
    CHECK(PostboxJobDoneMagic == 0xA7C3E91D5B28F064ull);
    CHECK(PostboxJobMax == 32);
    CHECK(PostboxJobMaxBytes == 0x10000);
    CHECK(PostboxJobSectionMax == 0x100000);
}

static void TestConfigValid()
{
    auto IsInvalid = [](auto mutate) {
        PostboxJobConfig cfg = MakeValidConfig();
        mutate(cfg);
        uint32_t err = 0xFFFF;
        return !PostboxJobConfigValid(cfg, &err) && err == 40;
    };

    PostboxJobConfig cfg = MakeValidConfig();
    uint32_t err = 0xFFFF;
    CHECK(PostboxJobConfigValid(cfg, &err));
    CHECK(err == 0);

    // Pure: validation must not mutate the config.
    const PostboxJobConfig snapshot = cfg;
    CHECK(PostboxJobConfigValid(cfg, &err));
    CHECK(memcmp(&snapshot, &cfg, sizeof(cfg)) == 0);

    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Magic = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Version = PostboxJobConfigVersion - 1; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Reserved = 1; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { memset(c.ChaChaKey, 0, sizeof(c.ChaChaKey)); }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { memset(c.SipKey0, 0, sizeof(c.SipKey0)); }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { memset(c.SipKey1, 0, sizeof(c.SipKey1)); }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.SectionVa = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.SectionVa = 0x1004; }));   // unaligned
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.SectionSize = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.SectionSize = sizeof(PostboxJobBatch) - 1; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.SectionSize = PostboxJobSectionMax + 0x1000; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) {
        c.SectionVa = PostboxUserLimit - c.SectionSize + 8;
    }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Count = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Count = PostboxJobMax + 1; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.TargetCreateTime = 0; }));       // cross-process
    CHECK(IsInvalid([](PostboxJobConfig& c) {
        c.TargetPid = 0;                                                        // same-process
        c.TargetCreateTime = 1;
    }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.TargetPid = 0x100000000ull; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.Magic = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.Version = PostboxLayoutVersion - 1; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.NtoskrnlBase = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.PteBase = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.PfnPteAddressBase = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.ImageBase = 0; }));
    CHECK(IsInvalid([](PostboxJobConfig& c) { c.Layout.AllocSize = 0; }));

    // Edges that must be accepted.
    auto IsValid = [&err](auto mutate) {
        PostboxJobConfig c = MakeValidConfig();
        mutate(c);
        return PostboxJobConfigValid(c, &err);
    };

    CHECK(IsValid([](PostboxJobConfig& c) {
        c.SectionVa = PostboxUserLimit - c.SectionSize;   // exact edge
    }));
    CHECK(IsValid([](PostboxJobConfig& c) {
        c.SectionSize = PostboxJobSectionMax;             // exact max
    }));
    CHECK(IsValid([](PostboxJobConfig& c) {
        c.Count = PostboxJobMax;                          // exact max
    }));
    CHECK(IsValid([](PostboxJobConfig& c) {
        c.TargetPid = 0;                                  // current process
        c.TargetCreateTime = 0;
    }));
    CHECK(IsValid([](PostboxJobConfig& c) {
        // Validation requires only the first byte of the ChaCha key to be nonzero.
        memset(c.ChaChaKey, 0, sizeof(c.ChaChaKey));
        c.ChaChaKey[0] = 1;
    }));
    {
        PostboxJobConfig ok = MakeValidConfig();
        CHECK(PostboxJobConfigValid(ok));                 // error output optional
        ok.Magic = 0;
        CHECK(!PostboxJobConfigValid(ok));
    }
}

static void TestBatchValid()
{
    auto IsInvalid = [](auto mutate) {
        PostboxJobConfig cfg = MakeValidConfig();
        PostboxJobBatch batch = MakeValidBatch(cfg);
        mutate(batch);
        uint32_t err = 0xFFFF;
        return !PostboxJobBatchValid(batch, cfg, &err) && err == 41;
    };

    PostboxJobConfig cfg = MakeValidConfig();
    PostboxJobBatch batch = MakeValidBatch(cfg);
    uint32_t err = 0xFFFF;
    CHECK(PostboxJobBatchValid(batch, cfg, &err));
    CHECK(err == 0);

    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Magic = 0; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Version = PostboxJobBatchVersion - 1; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Flags = 1; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Reserved = 1; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Reserved = PostboxJobDoneMagic; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.ResultMac = 1; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[0].Reserved = 1; }));  // ping
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[1].Reserved = 1; }));  // read request
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Count = 0; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Count = PostboxJobMax + 1; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Count = 1; }));       // config says 2
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.TargetPid++; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.TargetCreateTime++; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Nonce++; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[1].Op = 99; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[1].Size = PostboxJobMaxBytes + 1; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[1].Size = 0; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[1].Address = 0; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[1].Address = PostboxUserLimit; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) {
        b.Jobs[1].Address = PostboxUserLimit - 0x10;
        b.Jobs[1].Size = 0x20;
    }));
    CHECK(IsInvalid([](PostboxJobBatch& b) {
        b.Jobs[1].DataOffset = sizeof(PostboxJobBatch) - 1;
    }));
    CHECK(IsInvalid([](PostboxJobBatch& b) {
        b.Jobs[1].DataOffset = 0x2F01;                 // section 0x3000, size 0x100
    }));
    CHECK(IsInvalid([](PostboxJobBatch& b) {
        b.Jobs[1].Size = 0x10000;                      // larger than the section
        b.Jobs[1].DataOffset = 0x1000;
    }));
    CHECK(IsInvalid([](PostboxJobBatch& b) {
        b.Jobs[0].Size = 1;                            // ping must be all-zero
    }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[0].Address = 0x1000; }));
    CHECK(IsInvalid([](PostboxJobBatch& b) { b.Jobs[0].DataOffset = 0x1000; }));

    // Edges that must be accepted.
    auto IsValid = [&err](auto mutate) {
        PostboxJobConfig c = MakeValidConfig();
        PostboxJobBatch b = MakeValidBatch(c);
        mutate(b);
        return PostboxJobBatchValid(b, c, &err);
    };

    CHECK(IsValid([](PostboxJobBatch& b) {
        b.Jobs[1].DataOffset = sizeof(PostboxJobBatch);    // first legal data offset
        b.Jobs[1].Size = 0x100;
    }));
    CHECK(IsValid([](PostboxJobBatch& b) {
        b.Jobs[1].Address = PostboxUserLimit - 0x100;      // exact end
        b.Jobs[1].Size = 0x100;
    }));
    CHECK(IsValid([](PostboxJobBatch& b) {
        b.Jobs[1].DataOffset = 0x3000 - 0x100;             // exact end
        b.Jobs[1].Size = 0x100;
    }));
    CHECK(IsValid([](PostboxJobBatch& b) {
        // A write job is valid with the same range rules and carries a
        // nonzero SipKey0 data MAC in Reserved.
        b.Jobs[1].Op = pb_job_write;
        b.Jobs[1].Reserved = 0x1122334455667788ull;
    }));
    {
        PostboxJobConfig ok = MakeValidConfig();
        PostboxJobBatch b = MakeValidBatch(ok);
        CHECK(PostboxJobBatchValid(b, ok));                // error output optional
        b.Magic = 0;
        CHECK(!PostboxJobBatchValid(b, ok));
    }
}

static void TestBatchMac()
{
    PostboxJobConfig cfg = MakeValidConfig();
    PostboxJobBatch batch = MakeValidBatch(cfg);
    uint8_t key[16] = {};
    for (uint32_t i = 0; i < sizeof(key); ++i)
        key[i] = static_cast<uint8_t>(0x80 + i);

    const uint64_t mac1 = pb::SipHash24(key, &batch, sizeof(batch));
    batch.Jobs[1].Size ^= 1;
    const uint64_t mac2 = pb::SipHash24(key, &batch, sizeof(batch));
    CHECK(mac1 != mac2);

    batch.Jobs[1].Size ^= 1;
    CHECK(pb::SipHash24(key, &batch, sizeof(batch)) == mac1);

    uint8_t other[16] = {};
    memcpy(other, key, sizeof(other));
    other[0] ^= 1;
    CHECK(pb::SipHash24(other, &batch, sizeof(batch)) != mac1);

    // Result MAC uses SipKey1 over the sealed body and ignores ResultMac.
    pb::PostboxKeys keys{};
    memcpy(keys.SipKey0, key, sizeof(keys.SipKey0));
    memcpy(keys.SipKey1, key, sizeof(keys.SipKey1));
    keys.SipKey0[0] ^= 1;
    keys.SipKey1[0] ^= 1;

    const uint64_t resultMac = pb::JobResultMac(keys, batch);
    CHECK(resultMac == pb::JobResultMac(keys, batch));
    batch.ResultMac = 0xDEADBEEFCAFEBABEull;
    CHECK(pb::JobResultMac(keys, batch) == resultMac);
    batch.ResultMac = 0;
    batch.Jobs[1].Size ^= 1;
    CHECK(pb::JobResultMac(keys, batch) != resultMac);
    batch.Jobs[1].Size ^= 1;
    CHECK(pb::JobResultMac(keys, batch) == resultMac);

    pb::PostboxKeys otherKeys = keys;
    otherKeys.SipKey1[0] ^= 1;
    CHECK(pb::JobResultMac(otherKeys, batch) != resultMac);
    otherKeys = keys;
    otherKeys.SipKey0[0] ^= 1;
    CHECK(pb::JobResultMac(otherKeys, batch) == resultMac);
}

static void TestDataMac()
{
    pb::PostboxKeys keys{};
    for (uint32_t i = 0; i < sizeof(keys.SipKey0); ++i)
    {
        keys.SipKey0[i] = static_cast<uint8_t>(0x10 + i);
        keys.SipKey1[i] = static_cast<uint8_t>(0x60 + i);
    }
    const uint64_t nonce = 0x0123456789ABCDEFull;
    uint8_t data[0x100];
    for (uint32_t i = 0; i < sizeof(data); ++i)
        data[i] = static_cast<uint8_t>(i * 0x3D + 7);

    auto Compute = [&](const uint8_t key[16], uint64_t n, uint32_t index,
                       uint32_t op, uint32_t size, const void* bytes,
                       size_t len) {
        pb::SipHashState state{};
        CHECK(pb::JobDataMacInit(&state, key, n, index, op, size));
        pb::JobDataMacUpdate(&state, bytes, len);
        const uint64_t mac = pb::JobDataMacFinish(&state);
        CHECK(AllBytesZero(&state, sizeof(state)));
        return mac;
    };

    const uint64_t base = Compute(keys.SipKey0, nonce, 3, pb_job_write,
                                  sizeof(data), data, sizeof(data));
    CHECK(base == Compute(keys.SipKey0, nonce, 3, pb_job_write,
                          sizeof(data), data, sizeof(data)));

    // Streaming equals a one-shot buffer hash across arbitrary chunk splits.
    pb::SipHashState chunked{};
    CHECK(pb::JobDataMacInit(&chunked, keys.SipKey0, nonce, 3, pb_job_write,
                             sizeof(data)));
    pb::JobDataMacUpdate(&chunked, data, 0x33);
    pb::JobDataMacUpdate(&chunked, data + 0x33, 0x40);
    pb::JobDataMacUpdate(&chunked, data + 0x73, sizeof(data) - 0x73);
    CHECK(pb::JobDataMacFinish(&chunked) == base);
    CHECK(AllBytesZero(&chunked, sizeof(chunked)));

    // Key, nonce, index, op, size, and data bytes are all bound.
    CHECK(base != Compute(keys.SipKey1, nonce, 3, pb_job_write,
                          sizeof(data), data, sizeof(data)));
    CHECK(base != Compute(keys.SipKey0, nonce + 1, 3, pb_job_write,
                          sizeof(data), data, sizeof(data)));
    CHECK(base != Compute(keys.SipKey0, nonce, 4, pb_job_write,
                          sizeof(data), data, sizeof(data)));
    CHECK(base != Compute(keys.SipKey0, nonce, 3, pb_job_read,
                          sizeof(data), data, sizeof(data)));
    CHECK(base != Compute(keys.SipKey0, nonce, 3, pb_job_write,
                          sizeof(data) - 1, data, sizeof(data)));
    uint8_t bad[sizeof(data)];
    memcpy(bad, data, sizeof(bad));
    bad[0] ^= 1;
    CHECK(base != Compute(keys.SipKey0, nonce, 3, pb_job_write,
                          sizeof(data), bad, sizeof(bad)));

    // Abort wipes state, and invalid init arguments fail closed.
    pb::SipHashState aborted{};
    CHECK(pb::JobDataMacInit(&aborted, keys.SipKey0, nonce, 0,
                             pb_job_write, sizeof(data)));
    pb::JobDataMacUpdate(&aborted, data, 16);
    pb::JobDataMacAbort(&aborted);
    CHECK(AllBytesZero(&aborted, sizeof(aborted)));
    CHECK(!pb::JobDataMacInit(nullptr, keys.SipKey0, nonce, 0,
                              pb_job_write, sizeof(data)));
    CHECK(!pb::JobDataMacInit(&aborted, nullptr, nonce, 0,
                              pb_job_write, sizeof(data)));
}

static void TestJobCrypto()
{
    uint8_t master[32] = {};
    for (uint32_t i = 0; i < sizeof(master); ++i)
        master[i] = static_cast<uint8_t>(0x40 + i);

    pb::PostboxKeys keys{};
    uint8_t masterCopy[32] = {};
    memcpy(masterCopy, master, sizeof(masterCopy));
    pb::DerivePostboxKeys(&keys, masterCopy);

    CHECK(AllBytesZero(masterCopy, sizeof(masterCopy)));

    PostboxJobConfig cfg = MakeValidConfig();
    PostboxJobBatch batch = MakeValidBatch(cfg);
    const PostboxJobBatch original = batch;
    const uint64_t nonce = cfg.Nonce;

    PostboxJobBatch sealed = batch;
    CHECK(pb::JobCryptBatch(&sealed, keys, nonce, false));
    CHECK(memcmp(&sealed, &batch, sizeof(batch)) != 0);
    CHECK(sealed.ResultMac == 0);          // trailer excluded from sealed body

    const uint64_t mac = pb::JobBatchMac(keys, sealed);
    CHECK(mac == pb::JobBatchMac(keys, sealed));
    CHECK(mac != pb::JobBatchMac(keys, batch));

    PostboxJobBatch opened = sealed;
    CHECK(pb::JobCryptBatch(&opened, keys, nonce, false));
    CHECK(memcmp(&opened, &original, sizeof(batch)) == 0);

    // Request and result domains must not share a keystream.
    PostboxJobBatch result = original;
    CHECK(pb::JobCryptBatch(&result, keys, nonce, true));
    CHECK(memcmp(&result, &sealed, sizeof(batch)) != 0);
    CHECK(result.ResultMac == 0);
    const uint64_t resultMac = pb::JobResultMac(keys, result);
    result.ResultMac = resultMac;
    PostboxJobBatch resultOpen = result;
    const uint64_t receivedMac = resultOpen.ResultMac;
    resultOpen.ResultMac = 0;
    CHECK(pb::JobResultMac(keys, resultOpen) == receivedMac);
    CHECK(pb::JobCryptBatch(&resultOpen, keys, nonce, true));
    CHECK(memcmp(&resultOpen, &original, sizeof(batch)) == 0);

    // Tampering with either the sealed result body or the plaintext MAC fails.
    PostboxJobBatch badResult = result;
    badResult.Jobs[1].Status ^= 1;
    CHECK(pb::JobResultMac(keys, badResult) != receivedMac);
    badResult = result;
    badResult.ResultMac ^= 1;
    CHECK(badResult.ResultMac != receivedMac);

    // A one-bit ciphertext change changes the request tag.
    sealed.Jobs[1].Size ^= 1;
    CHECK(pb::JobBatchMac(keys, sealed) != mac);

    // Chunked sealing must continue one keystream: encrypting a 0x1000 buffer
    // at offset 0 equals two 0x800 encryptions at offsets 0 and 0x800.
    uint8_t whole[0x1000];
    uint8_t chunk0[0x800];
    uint8_t chunk1[0x800];
    for (uint32_t i = 0; i < sizeof(whole); ++i)
        whole[i] = static_cast<uint8_t>(i * 7u + 3u);
    memcpy(chunk0, whole, sizeof(chunk0));
    memcpy(chunk1, whole + 0x800, sizeof(chunk1));

    CHECK(pb::JobCryptData(whole, sizeof(whole), keys, nonce, 3, pb_job_read, 0));
    CHECK(pb::JobCryptData(chunk0, sizeof(chunk0), keys, nonce, 3, pb_job_read, 0));
    CHECK(pb::JobCryptData(chunk1, sizeof(chunk1), keys, nonce, 3, pb_job_read, 0x800));
    CHECK(memcmp(whole, chunk0, sizeof(chunk0)) == 0);
    CHECK(memcmp(whole + 0x800, chunk1, sizeof(chunk1)) == 0);

    // Domain separation: the same bytes under the write direction do not open
    // with the read direction.
    uint8_t wrong[0x800];
    memcpy(wrong, chunk0, sizeof(wrong));
    CHECK(pb::JobCryptData(wrong, sizeof(wrong), keys, nonce, 3, pb_job_write, 0));
    CHECK(memcmp(wrong, chunk0, sizeof(wrong)) != 0);

    CHECK(pb::JobDataDomain(1, pb_job_read) != pb::JobDataDomain(1, pb_job_write));
    CHECK(pb::JobDataDomain(1, pb_job_read) != pb::JobDataDomain(2, pb_job_read));

    uint8_t small[64] = {};
    CHECK(!pb::JobCryptData(small, sizeof(small), keys, nonce, 0, pb_job_read, 1));
}

// End-to-end ABI flow without a kernel: controller seals a request, the driver
// side authenticates/opens/validates it, then the driver seals a result and the
// controller opens it. This pins the version handshake and the MAC coverage.
static void TestBatchSealFlow()
{
    PostboxJobConfig cfg = MakeValidConfig();
    pb::PostboxKeys keys{};
    memcpy(keys.ChaChaKey, cfg.ChaChaKey, sizeof(keys.ChaChaKey));
    memcpy(keys.SipKey0, cfg.SipKey0, sizeof(keys.SipKey0));
    memcpy(keys.SipKey1, cfg.SipKey1, sizeof(keys.SipKey1));

    PostboxJobBatch request = MakeValidBatch(cfg);
    const PostboxJobBatch plain = request;
    CHECK(pb::JobCryptBatch(&request, keys, cfg.Nonce, false));
    const uint64_t mac = pb::JobBatchMac(keys, request);
    cfg.Mac = mac;

    // Driver side: authenticate the ciphertext, open it, validate it.
    CHECK(pb::JobBatchMac(keys, request) == cfg.Mac);
    PostboxJobBatch opened = request;
    CHECK(pb::JobCryptBatch(&opened, keys, cfg.Nonce, false));
    CHECK(memcmp(&opened, &plain, sizeof(plain)) == 0);
    uint32_t err = 0xFFFF;
    CHECK(PostboxJobBatchValid(opened, cfg, &err));
    CHECK(err == 0);

    // Sealed write data: controller seals, driver opens, bytes round-trip.
    uint8_t data[0x100];
    for (uint32_t i = 0; i < sizeof(data); ++i)
        data[i] = static_cast<uint8_t>(i ^ 0x5A);
    uint8_t sealedData[sizeof(data)];
    memcpy(sealedData, data, sizeof(data));
    CHECK(pb::JobCryptData(sealedData, sizeof(sealedData), keys, cfg.Nonce,
                           1, pb_job_write, 0));
    CHECK(pb::JobCryptData(sealedData, sizeof(sealedData), keys, cfg.Nonce,
                           1, pb_job_write, 0));
    CHECK(memcmp(sealedData, data, sizeof(data)) == 0);

    // Per-job data MACs over chunked sealed regions with metadata binding.
    auto DataMac = [&](const uint8_t key[16], uint32_t index, uint32_t op,
                       const uint8_t* bytes, size_t len) {
        pb::SipHashState state{};
        CHECK(pb::JobDataMacInit(&state, key, cfg.Nonce, index, op,
                                 static_cast<uint32_t>(len)));
        for (size_t off = 0; off < len; off += 0x40)
        {
            const size_t n = (len - off < 0x40) ? (len - off) : 0x40;
            pb::JobDataMacUpdate(&state, bytes + off, n);
        }
        return pb::JobDataMacFinish(&state);
    };
    const uint64_t writeDataMac = DataMac(keys.SipKey0, 1, pb_job_write,
                                           sealedData, sizeof(sealedData));
    uint8_t tamperedSealed[sizeof(sealedData)];
    memcpy(tamperedSealed, sealedData, sizeof(tamperedSealed));
    tamperedSealed[0] ^= 1;
    CHECK(DataMac(keys.SipKey0, 1, pb_job_write, tamperedSealed,
                  sizeof(tamperedSealed)) != writeDataMac);
    CHECK(DataMac(keys.SipKey1, 1, pb_job_write, sealedData,
                  sizeof(sealedData)) != writeDataMac);

    uint8_t readData[sizeof(data)];
    memcpy(readData, data, sizeof(readData));
    CHECK(pb::JobCryptData(readData, sizeof(readData), keys, cfg.Nonce,
                           1, pb_job_read, 0));
    const uint64_t readDataMac = DataMac(keys.SipKey1, 1, pb_job_read,
                                         readData, sizeof(readData));
    CHECK(readDataMac != writeDataMac);

    // Driver side: seal the result batch body, compute the SipKey1 MAC over
    // the sealed body, and store the plaintext MAC trailer. The read job
    // carries the SipKey1 data MAC computed over its sealed result region.
    PostboxJobBatch result = opened;
    result.Jobs[1].Status = 0;
    result.Jobs[1].Done = result.Jobs[1].Size;
    result.Jobs[1].Reserved = readDataMac;
    result.Reserved = PostboxJobDoneMagic;
    result.ResultMac = 0;
    CHECK(pb::JobCryptBatch(&result, keys, cfg.Nonce, true));
    CHECK(result.ResultMac == 0);
    result.ResultMac = pb::JobResultMac(keys, result);
    CHECK(result.ResultMac != 0);

    // Controller side: verify ResultMac before decrypting or trusting fields.
    PostboxJobBatch resultOpen = result;
    const uint64_t receivedMac = resultOpen.ResultMac;
    resultOpen.ResultMac = 0;
    CHECK(pb::JobResultMac(keys, resultOpen) == receivedMac);
    CHECK(pb::JobCryptBatch(&resultOpen, keys, cfg.Nonce, true));
    CHECK(resultOpen.Reserved == PostboxJobDoneMagic);
    CHECK(resultOpen.Count == cfg.Count);
    CHECK(resultOpen.Jobs[1].Done == resultOpen.Jobs[1].Size);
    CHECK(resultOpen.Jobs[1].Reserved == readDataMac);

    // Tampering with the trailer or the sealed result body is rejected.
    PostboxJobBatch badMac = result;
    badMac.ResultMac ^= 1;
    const uint64_t badReceived = badMac.ResultMac;
    badMac.ResultMac = 0;
    CHECK(pb::JobResultMac(keys, badMac) != badReceived);

    PostboxJobBatch badBody = result;
    badBody.Jobs[1].Done ^= 1;
    const uint64_t bodyReceived = badBody.ResultMac;
    badBody.ResultMac = 0;
    CHECK(pb::JobResultMac(keys, badBody) != bodyReceived);
}

static void TestEntryBootstrap()
{
    const PostboxEntryBootstrap ok{0xFFFFF80012345678ull, 0xFFFFF8009ABCDEF0ull};
    CHECK(PostboxEntryBootstrapValid(ok));
    CHECK(PostboxKernelFunctionPtr(0xFFFF800000000000ull));
    CHECK(!PostboxKernelFunctionPtr(0x00007FF612345678ull));
    CHECK(!PostboxEntryBootstrapValid({0, ok.FnGetCurrentProcess}));
    CHECK(!PostboxEntryBootstrapValid({ok.FnCopyVirtualMemory, 0}));
    CHECK(!PostboxEntryBootstrapValid({0x00007FF612345678ull, ok.FnGetCurrentProcess}));
    CHECK(!PostboxEntryBootstrapValid({ok.FnCopyVirtualMemory, 0x1234ull}));

    const uint64_t BlockSize = PostboxJobEntryBlockSize;
    CHECK(PostboxEntryBlockRangeValid(0x10000, BlockSize));
    CHECK(PostboxEntryBlockRangeValid(PostboxUserLimit - BlockSize, BlockSize));
    CHECK(!PostboxEntryBlockRangeValid(0, BlockSize));
    CHECK(!PostboxEntryBlockRangeValid(0x10004, BlockSize));
    CHECK(!PostboxEntryBlockRangeValid(0x10000, 0));
    CHECK(!PostboxEntryBlockRangeValid(PostboxUserLimit, BlockSize));
    CHECK(!PostboxEntryBlockRangeValid(PostboxUserLimit - BlockSize + 8, BlockSize));
}

int main()
{
    TestAbi();
    TestConfigValid();
    TestBatchValid();
    TestBatchMac();
    TestDataMac();
    TestJobCrypto();
    TestBatchSealFlow();
    TestEntryBootstrap();

    return Summary("kf_f1_job_tests");
}
