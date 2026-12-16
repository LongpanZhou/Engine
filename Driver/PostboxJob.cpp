// Job-only batch: one map, one entry, N jobs, one teardown.
//
// Included by main.cpp for the job-only driver. The single-process loader owns
// a private staging buffer containing a sealed PostboxJobBatch and the sealed
// job data. The driver runs inline in the entry thread, copies the ciphertext
// batch to its stack, authenticates it, opens it, executes each job through the
// loader-supplied MmCopyVirtualMemory thunk, seals the results back into the
// buffer, and returns. There is no timer, DPC, work item, thread, or state page.
// The loader releases the system image view after the entry returns.
//
// Version 3 transport: the batch body and each data region are ChaCha20-sealed.
// The request ciphertext body is authenticated with SipKey0; the result
// ciphertext body is authenticated with SipKey1 and the resulting MAC is stored
// in the plaintext ResultMac trailer. The config page holds only the
// loader-derived key schedule (never the master): it is copied to the stack and
// the page copy is wiped immediately, and the stack copy is wiped on every
// return path (PostboxJobCrypto.h).
//
// TargetPid == 0 means the current (loader) process. Cross-process batches
// resolve the target through the loader-supplied PsLookupProcessByProcessId
// thunk and release it on every exit path with ObfDereferenceObject. The create
// time is read directly from _EPROCESS->CreateTime. The job path imports no nt
// exports; all kernel calls go through the loader-supplied API table.

// Each data transfer goes through a kernel stack chunk, so a 64 KiB job never
// needs a pool allocation. The chunk size is a multiple of the ChaCha20 block
// size, so the byte offset stays block-aligned across chunks.
constexpr uint32_t PostboxJobChunkBytes = 0x400;

// Kernel API thunk table resolved and supplied by the loader in the config page.
using PostboxFnLookupProcess = int32_t (*)(void* ProcessId, void** Process);
using PostboxFnDerefObject = void (*)(void* Object);
using PostboxFnCopyVirtualMemory = int32_t (*)(
    void* SourceProcess, uint64_t SourceVa, void* TargetProcess,
    uint64_t TargetVa, size_t Size, uint32_t PreviousMode, size_t* BytesCopied);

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

// Current EPROCESS without the PsGetCurrentProcess export. 19041 x64: the GS base is the
// KPCR, KPCR.PrcbData.CurrentThread is at +0x188, KTHREAD.ApcState is at +0x98,
// and KAPC_STATE.Process is +0x20. These are the same fields the export reads,
// so an attached thread still reports the attached process.
static void* PostboxJobCurrentProcess()
{
    const uint64_t Kpcr = rdmsr(0xC0000101);
    if (!IsObjectKernelPointer(Kpcr)) return nullptr;

    void* Thread = *(void* const*) (uintptr_t) (Kpcr + 0x188);
    if (!IsObjectKernelPointer((uint64_t) (uintptr_t) Thread)) return nullptr;

    void* Process = *(void* const*) ((uintptr_t) Thread + 0x98 + 0x20);
    return IsObjectKernelPointer((uint64_t) (uintptr_t) Process) ? Process : nullptr;
}

// EPROCESS layout check for the job-only build. The fields below are the same
// offsets pinned by the static asserts in Lib/structs.h.
static bool PostboxJobLayoutOk(void* Current)
{
    if (!Current) return false;
    const _EPROCESS* P = (_EPROCESS*) Current;
    if (!P->UniqueProcessId) return false;
    if (!P->ActiveProcessLinks.Flink || !P->ActiveProcessLinks.Blink) return false;
    if (!P->Peb) return false;
    if (!P->ImageFileName[0]) return false;
    return true;
}

// Runs one batch inline in the entry thread. PASSIVE_LEVEL (DriverEntry).
bool PostboxRunJobs(const PostboxJobConfig* Config)
{
    PostboxJobFailure = 40;
    if (!Config) return false;

    // The config page is kernel memory owned by the loader. Copy the config
    // struct and the API thunk table from the page tail, then wipe both page
    // regions immediately: the loader only reads the status word at +0x900 and
    // owns the KAPC at +0x800. Stack copies are wiped on every return path.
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

    uint32_t ConfigError = 0;
    if (!PostboxJobConfigValid(Cfg, &ConfigError))
    {
        PostboxJobFailure = ConfigError ? ConfigError : 40;
        PostboxWipe(&Api, sizeof(Api));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    }
    if (Api.Version != PostboxJobApiVersion || Api.Reserved != 0 ||
        !Api.FnLookupProcess || !Api.FnDerefObject || !Api.FnCopyVirtualMemory)
    {
        PostboxJobFailure = 50;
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

    auto FailEarly = [&](uint32_t Code) -> bool
    {
        PostboxJobFailure = Code;
        ReleaseTarget();
        PostboxWipe(&Api, sizeof(Api));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    };

    void* Current = PostboxJobCurrentProcess();
    if (!Current)
        return FailEarly(47);

    if (!PostboxJobLayoutOk(Current))
        return FailEarly(49);

    // The loader already derived the key schedule; copy it to the stack and
    // drop the config copy. No master key ever reaches the driver.
    pb::PostboxKeys Keys{};
    static_assert(sizeof(Keys.ChaChaKey) == sizeof(Cfg.ChaChaKey), "key layout changed");
    static_assert(sizeof(Keys.SipKey0) == sizeof(Cfg.SipKey0), "key layout changed");
    static_assert(sizeof(Keys.SipKey1) == sizeof(Cfg.SipKey1), "key layout changed");
    memcpy(Keys.ChaChaKey, Cfg.ChaChaKey, sizeof(Keys.ChaChaKey));
    memcpy(Keys.SipKey0, Cfg.SipKey0, sizeof(Keys.SipKey0));
    memcpy(Keys.SipKey1, Cfg.SipKey1, sizeof(Keys.SipKey1));

    PostboxJobBatch Batch{};
    uint8_t Chunk[PostboxJobChunkBytes] = {};

    auto Fail = [&](uint32_t Code) -> bool
    {
        PostboxJobFailure = Code;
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
        return Fail(42);
    }

    if (pb::JobBatchMac(Keys, Batch) != Cfg.Mac)
    {
        print(ERROR("PostboxJob: batch MAC mismatch"));
        return Fail(48);
    }

    if (!pb::JobCryptBatch(&Batch, Keys, Cfg.Nonce, false))
        return Fail(48);

    uint32_t BatchError = 0;
    if (!PostboxJobBatchValid(Batch, Cfg, &BatchError))
    {
        print(ERROR("PostboxJob: invalid batch"));
        return Fail(BatchError ? BatchError : 41);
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
            return Fail(48);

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
            return Fail(48);
        }
    }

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
            return Fail(43);
        }
        TargetProcess = Found;
        TargetReferenced = true;

        if ((uint64_t) ((const _EPROCESS*) TargetProcess)->CreateTime.QuadPart !=
            Cfg.TargetCreateTime)
        {
            print(ERROR("PostboxJob: target create time mismatch"));
            return Fail(44);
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
    if (!pb::JobCryptBatch(&Batch, Keys, Cfg.Nonce, true))
    {
        AllOk = false;
    }
    else
    {
        Batch.ResultMac = pb::JobResultMac(Keys, Batch);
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

    PostboxJobFailure = AllOk ? 0 : 46;
    return AllOk;
}
