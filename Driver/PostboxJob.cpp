// Job-only batch: one map, one entry, N jobs, one teardown.
//
// Included by main.cpp for the job-only driver. The single-process loader owns
// a private staging buffer containing a sealed PostboxJobBatch and the sealed
// job data; the staging page's +0x800 region stays reserved zero. The driver
// runs inline in the entry thread, copies the ciphertext batch to its stack,
// authenticates it, opens it, executes each job through the loader-supplied
// MmCopyVirtualMemory thunk, seals the results back into the buffer, and
// returns. There is no timer, DPC, work item, thread, or state page.
// The loader releases the system image view after the entry returns.
//
// Version 4 transport: the batch body and each data region are ChaCha20-sealed.
// The request ciphertext body is authenticated with SipKey0; the result
// ciphertext body is authenticated with SipKey1 and stored in the plaintext
// ResultMac trailer. Per-job data regions carry streaming SipHash MACs in each
// record's Reserved field (SipKey0 write, SipKey1 read). The entry block holds
// the loader-derived key schedule and API table (never the master):
// PostboxApcEntry copies it from the loader's user-mode config image into a
// kernel stack block and zeroes the user block before DriverEntry runs, the
// view page never carries it, and the stack copy is wiped on every return path
// (PostboxJobCrypto.h).
//
// TargetPid == 0 means the current (loader) process. Cross-process batches
// resolve the target through the loader-supplied PsLookupProcessByProcessId
// thunk and release it on every exit path with ObfDereferenceObject. The create
// time is read through the loader-supplied PsGetProcessCreateTimeQuadPart
// accessor. The job path imports no nt exports; all kernel calls go through the
// loader-supplied API table.

// Each data transfer goes through a kernel stack chunk, so a 64 KiB job never
// needs a pool allocation. The chunk size is a multiple of the ChaCha20 block
// size, so the byte offset stays block-aligned across chunks.
constexpr uint32_t PostboxJobChunkBytes = 0x400;

// Kernel API thunk table resolved and supplied by the loader in the entry block.
using PostboxFnLookupProcess = int32_t (*)(void* ProcessId, void** Process);
using PostboxFnDerefObject = void (*)(void* Object);
using PostboxFnCopyVirtualMemory = int32_t (*)(
    void* SourceProcess, uint64_t SourceVa, void* TargetProcess,
    uint64_t TargetVa, size_t Size, uint32_t PreviousMode, size_t* BytesCopied);
using PostboxFnGetCurrentProcess = void* (*)();
using PostboxFnGetProcessId = void* (*)(void* Process);
using PostboxFnGetProcessCreateTime = int64_t (*)(void* Process);
using PostboxFnGetProcessImageFileName = const uint8_t* (*)(void* Process);

// Copy Size bytes between two process address spaces through MmCopyVirtualMemory.
// KernelMode avoids user probing so kernel stack chunks and user section/target
// addresses share one path; callers validate user ranges before queueing.
static int32_t PostboxJobCopy(PostboxFnCopyVirtualMemory CopyFn,
                              void* SourceProcess, uint64_t SourceVa,
                              void* TargetProcess, uint64_t TargetVa,
                              size_t Size, size_t* DoneOut)
{
    if (DoneOut) *DoneOut = 0;
    if (!Size) return 0;
    if (Size > 0xFFFFFFFFull) return (int32_t) 0xC0000001;
    if (!CopyFn || !SourceProcess || !TargetProcess)
        return (int32_t) 0xC0000100;

    size_t Done = 0;
    const int32_t Status = CopyFn(SourceProcess, SourceVa, TargetProcess,
                                  TargetVa, Size, 0 /* KernelMode */, &Done);
    if (Status < 0) return Status;
    if (Done != Size) return (int32_t) 0xC0000001;
    if (DoneOut) *DoneOut = Done;
    return 0;
}

// Layout sanity for the current process using only loader-supplied ntoskrnl
// accessors, so the driver carries no EPROCESS field offsets.
static bool PostboxJobLayoutOk(void* Current,
                               PostboxFnGetProcessId GetProcessId,
                               PostboxFnGetProcessImageFileName GetImageFileName)
{
    if (!Current || !GetProcessId || !GetImageFileName) return false;
    if (!GetProcessId(Current)) return false;
    const uint8_t* ImageName = GetImageFileName(Current);
    if (!ImageName || !ImageName[0]) return false;
    return true;
}

// Runs one batch inline in the entry thread. PASSIVE_LEVEL (DriverEntry).
bool PostboxRunJobs(const PostboxJobConfig* Config)
{
    if (!Config) return false;

    // Config points at the kernel stack entry block PostboxApcEntry copied
    // from the loader config image. Copy the config struct and the API thunk
    // table out of it, then wipe both stack regions immediately: the loader
    // only reads the status word at +0x900 and owns the KAPC at +0x800 in the
    // view page. Stack copies are wiped on every return path.
    PostboxJobConfig Cfg = *Config;
    PostboxJobApi Api{};
    {
        const uint8_t* Page = reinterpret_cast<const uint8_t*>(Config);
        auto* PageApi = reinterpret_cast<PostboxJobApi*>(
            const_cast<uint8_t*>(Page + PostboxJobApiOffset));
        Api = *PageApi;
        PostboxWipe(PageApi, sizeof(Api));
    }
    PostboxWipe(const_cast<PostboxJobConfig*>(Config), sizeof(*Config));

    if (!PostboxJobConfigValid(Cfg))
    {
        PostboxWipe(&Api, sizeof(Api));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    }
    if (Api.Version != PostboxJobApiVersion || Api.Reserved != 0 ||
        !Api.FnLookupProcess || !Api.FnDerefObject ||
        !Api.FnCopyVirtualMemory || !Api.FnGetCurrentProcess ||
        !Api.FnGetProcessId || !Api.FnGetProcessCreateTime ||
        !Api.FnGetProcessImageFileName)
    {
        PostboxWipe(&Api, sizeof(Api));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    }

    void* TargetProcess = nullptr;
    bool TargetReferenced = false;
    auto ReleaseTarget = [&]()
    {
        if (TargetReferenced && TargetProcess && Api.FnDerefObject)
        {
            reinterpret_cast<PostboxFnDerefObject>(Api.FnDerefObject)(TargetProcess);
        }
        TargetProcess = nullptr;
        TargetReferenced = false;
    };

    auto FailEarly = [&]() -> bool
    {
        ReleaseTarget();
        PostboxWipe(&Api, sizeof(Api));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    };

    const auto GetProcessId =
        reinterpret_cast<PostboxFnGetProcessId>(Api.FnGetProcessId);
    const auto GetProcessCreateTime =
        reinterpret_cast<PostboxFnGetProcessCreateTime>(Api.FnGetProcessCreateTime);
    const auto GetProcessImageFileName =
        reinterpret_cast<PostboxFnGetProcessImageFileName>(
            Api.FnGetProcessImageFileName);

    void* Current = reinterpret_cast<PostboxFnGetCurrentProcess>(
        Api.FnGetCurrentProcess)();
    if (!Current || !IsObjectKernelPointer((uint64_t) (uintptr_t) Current))
        return FailEarly();

    if (!PostboxJobLayoutOk(Current, GetProcessId, GetProcessImageFileName))
        return FailEarly();

    // The loader already derived the key schedule; copy it to the stack and
    // drop the config copy. No master key ever reaches the driver.
    pb::PostboxKeys Keys{};
    static_assert(sizeof(Keys.ChaChaKey) == sizeof(Cfg.ChaChaKey), "key layout changed");
    static_assert(sizeof(Keys.SipKey0) == sizeof(Cfg.SipKey0), "key layout changed");
    static_assert(sizeof(Keys.SipKey1) == sizeof(Cfg.SipKey1), "key layout changed");
    memcpy(Keys.ChaChaKey, Cfg.ChaChaKey, sizeof(Keys.ChaChaKey));
    memcpy(Keys.SipKey0, Cfg.SipKey0, sizeof(Keys.SipKey0));
    memcpy(Keys.SipKey1, Cfg.SipKey1, sizeof(Keys.SipKey1));

    // The stack copy of the config is the only live copy now. Keys holds the
    // schedule and the layout bases are dead after validation, so clear both
    // contiguous regions before the target lookup and data-copy loop run.
    constexpr size_t ConfigKeyLayoutBytes =
        offsetof(PostboxJobConfig, Mac) - offsetof(PostboxJobConfig, ChaChaKey);
    static_assert(ConfigKeyLayoutBytes ==
                  sizeof(Cfg.ChaChaKey) + sizeof(Cfg.SipKey0) +
                  sizeof(Cfg.SipKey1) + sizeof(Cfg.Layout),
                  "config key/layout region is not contiguous");
    PostboxWipe(&Cfg.ChaChaKey, ConfigKeyLayoutBytes);

    PostboxJobBatch Batch{};
    uint8_t Chunk[PostboxJobChunkBytes] = {};

    auto Fail = [&]() -> bool
    {
        ReleaseTarget();
        PostboxWipe(&Api, sizeof(Api));
        PostboxWipe(&Keys, sizeof(Keys));
        PostboxWipe(Chunk, sizeof(Chunk));
        PostboxWipe(&Batch, sizeof(Batch));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    };

    const auto CopyFn = reinterpret_cast<PostboxFnCopyVirtualMemory>(Api.FnCopyVirtualMemory);

    // Copy the sealed batch. Authenticate the ciphertext before opening it.
    size_t HeaderDone = 0;
    const int32_t HeaderStatus = PostboxJobCopy(
        CopyFn, Current, Cfg.SectionVa, Current,
        (uint64_t) (uintptr_t) &Batch, sizeof(Batch), &HeaderDone);
    if (HeaderStatus < 0 || HeaderDone != sizeof(Batch))
    {
        print(ERROR("PostboxJob: cannot read batch header"));
        return Fail();
    }

    if (pb::JobBatchMac(Keys, Batch) != Cfg.Mac)
    {
        print(ERROR("PostboxJob: batch MAC mismatch"));
        return Fail();
    }
    PostboxWipe(&Cfg.Mac, sizeof(Cfg.Mac));

    if (!pb::JobCryptBatch(&Batch, Keys, Cfg.Nonce, false))
        return Fail();

    if (!PostboxJobBatchValid(Batch, Cfg))
    {
        print(ERROR("PostboxJob: invalid batch"));
        return Fail();
    }

    // Verify every write job's sealed request-region MAC before resolving the
    // target or committing any write. The MAC binds nonce, index, op, size,
    // and the sealed bytes with SipKey0.
    for (uint32_t i = 0; i < Batch.Count; ++i)
    {
        const PostboxJobRecord& Job = Batch.Jobs[i];
        if (Job.Op != pb_job_write) continue;

        pb::SipHashState DataMac{};
        if (!pb::JobDataMacInit(&DataMac, Keys.SipKey0, Cfg.Nonce,
                                i, Job.Op, Job.Size))
            return Fail();

        bool CopyOk = true;
        for (size_t Off = 0; Off < Job.Size; Off += PostboxJobChunkBytes)
        {
            const size_t Left = Job.Size - Off;
            const size_t N = Left < PostboxJobChunkBytes
                ? Left : PostboxJobChunkBytes;
            size_t Done = 0;
            const int32_t Status = PostboxJobCopy(
                CopyFn, Current, Cfg.SectionVa + Job.DataOffset + Off,
                Current, (uint64_t) (uintptr_t) Chunk, N, &Done);
            if (Status < 0 || Done != N)
            {
                CopyOk = false;
                break;
            }
            pb::JobDataMacUpdate(&DataMac, Chunk, N);
        }
        const uint64_t ComputedMac = pb::JobDataMacFinish(&DataMac);
        if (!CopyOk || ComputedMac != Job.Reserved)
        {
            print(ERROR("PostboxJob: data MAC mismatch"));
            return Fail();
        }
    }

    // SipKey0 authenticates only the request ciphertext (batch body and write
    // regions). The result path uses ChaChaKey and SipKey1, so drop SipKey0
    // before resolving the target and running jobs.
    PostboxWipe(Keys.SipKey0, sizeof(Keys.SipKey0));

    // Resolve the target once through PsLookupProcessByProcessId. TargetPid == 0
    // uses the current process without a reference; cross-process holds a
    // reference until the batch finishes.
    TargetProcess = Current;
    const bool CrossProcess = Cfg.TargetPid != 0;
    if (CrossProcess)
    {
        void* Found = nullptr;
        const int32_t LookupStatus = reinterpret_cast<PostboxFnLookupProcess>(
            Api.FnLookupProcess)((void*) (uintptr_t) Cfg.TargetPid, &Found);
        if (LookupStatus < 0 || !Found)
        {
            print(ERROR("PostboxJob: target process %llu not found"),
                  (unsigned long long) Cfg.TargetPid);
            return Fail();
        }
        TargetProcess = Found;
        TargetReferenced = true;

        if (static_cast<uint64_t>(GetProcessCreateTime(TargetProcess)) !=
            Cfg.TargetCreateTime)
        {
            print(ERROR("PostboxJob: target create time mismatch"));
            return Fail();
        }
    }

    bool AllOk = true;
    for (uint32_t i = 0; i < Batch.Count; ++i)
    {
        PostboxJobRecord& Job = Batch.Jobs[i];
        Job.Status = 0;
        Job.Done = 0;

        if (Job.Op == pb_job_ping)
            continue;

        const bool IsRead = Job.Op == pb_job_read;
        pb::SipHashState DataMac{};
        if (IsRead &&
            !pb::JobDataMacInit(&DataMac, Keys.SipKey1, Cfg.Nonce,
                                i, Job.Op, Job.Size))
        {
            Job.Status = (uint32_t) (int32_t) 0xC0000001;
            Job.Done = 0;
            AllOk = false;
            continue;
        }

        uint64_t DataVa = Cfg.SectionVa + Job.DataOffset;
        size_t Total = 0;
        int32_t Status = 0;
        for (size_t Off = 0; Off < Job.Size; Off += PostboxJobChunkBytes)
        {
            const size_t Left = Job.Size - Off;
            const size_t N = Left < PostboxJobChunkBytes
                ? Left : PostboxJobChunkBytes;
            size_t Done = 0;

            if (Job.Op == pb_job_read)
            {
                // target -> chunk, open, chunk -> section
                Status = PostboxJobCopy(CopyFn, TargetProcess,
                                        Job.Address + Off,
                                        Current, (uint64_t) (uintptr_t) Chunk,
                                        N, &Done);
                if (Status < 0 || Done != N) break;

                if (!pb::JobCryptData(Chunk, N, Keys, Cfg.Nonce, i, Job.Op, Off))
                {
                    Status = (int32_t) 0xC0000001;
                    break;
                }

                pb::JobDataMacUpdate(&DataMac, Chunk, N);
                Status = PostboxJobCopy(CopyFn, Current,
                                        (uint64_t) (uintptr_t) Chunk,
                                        Current, DataVa + Off, N, &Done);
                if (Status < 0 || Done != N) break;
            }
            else
            {
                // section -> chunk, open, chunk -> target
                Status = PostboxJobCopy(CopyFn, Current, DataVa + Off,
                                        Current, (uint64_t) (uintptr_t) Chunk,
                                        N, &Done);
                if (Status < 0 || Done != N) break;

                if (!pb::JobCryptData(Chunk, N, Keys, Cfg.Nonce, i, Job.Op, Off))
                {
                    Status = (int32_t) 0xC0000001;
                    break;
                }

                Status = PostboxJobCopy(CopyFn, Current,
                                        (uint64_t) (uintptr_t) Chunk,
                                        TargetProcess, Job.Address + Off, N, &Done);
                if (Status < 0 || Done != N) break;
            }

            Total += Done;
        }

        Job.Status = (uint32_t) Status;
        Job.Done = (uint32_t) Total;
        if (Status < 0 || Total != Job.Size) AllOk = false;
        if (IsRead)
        {
            if (Status == 0 && Total == Job.Size)
                Job.Reserved = pb::JobDataMacFinish(&DataMac);
            else
            {
                pb::JobDataMacAbort(&DataMac);
                Job.Reserved = 0;
            }
        }
        PostboxWipe(&DataVa, sizeof(DataVa));
        PostboxWipe(&Total, sizeof(Total));
    }

    // The completion marker and result records are sealed as one body. The
    // ResultMac trailer is excluded from the sealed body, computed over the
    // sealed body with SipKey1, and stored in plaintext for the loader.
    Batch.Reserved = RuntimeJobDoneMagic();
    Batch.ResultMac = 0;
    const bool BatchSealed = pb::JobCryptBatch(&Batch, Keys, Cfg.Nonce, true);
    PostboxWipe(Keys.ChaChaKey, sizeof(Keys.ChaChaKey));
    if (!BatchSealed)
    {
        AllOk = false;
    }
    else
    {
        Batch.ResultMac = pb::JobResultMac(Keys, Batch);
        PostboxWipe(Keys.SipKey1, sizeof(Keys.SipKey1));
        size_t ResultDone = 0;
        const int32_t ResultStatus = PostboxJobCopy(
            CopyFn, Current, (uint64_t) (uintptr_t) &Batch, Current,
            Cfg.SectionVa, sizeof(Batch), &ResultDone);
        if (ResultStatus < 0 || ResultDone != sizeof(Batch))
        {
            print(ERROR("PostboxJob: cannot write results"));
            AllOk = false;
        }
    }

    ReleaseTarget();
    PostboxWipe(&Current, sizeof(Current));
    PostboxWipe(&Api, sizeof(Api));
    PostboxWipe(Chunk, sizeof(Chunk));
    PostboxWipe(&Keys, sizeof(Keys));
    PostboxWipe(&Batch, sizeof(Batch));
    PostboxWipe(&Cfg, sizeof(Cfg));

    return AllOk;
}
