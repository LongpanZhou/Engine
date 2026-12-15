// Job-only batch: one map, one entry, N jobs, one teardown.
//
// Included by main.cpp for the job-only driver. The controller owns an
// unnamed pagefile-backed section containing a sealed PostboxJobBatch and the
// sealed job data. The driver runs inline in the entry thread, copies the
// ciphertext batch to its stack, authenticates it, opens it, executes each job
// with the in-house CR3 CopyVirtualMemory path, seals the results back into the
// section, and returns. There is no timer, DPC, work item, thread, or state
// page. The image is freed by the loader after the entry returns.
//
// Version 2 transport: the batch and each data region are ChaCha20-sealed, and
// the batch ciphertext is authenticated with SipHash-2-4. The 32-byte master in
// the config page is copied to the stack, the page copy and the stack copy are
// then zeroed, and only the derived key schedule survives on the transient
// entry stack (PostboxJobCrypto.h).
//
// TargetPid == 0 means the current (loader) process. Cross-process batches
// resolve the target by walking ActiveProcessLinks from the current process;
// the job layer takes no object-manager reference (documented limitation). The
// create time is read directly from _EPROCESS->CreateTime. No nt exports are
// imported or called by the job path.

// Each data transfer goes through a kernel stack chunk, so a 64 KiB job never
// needs a pool allocation. The chunk size is a multiple of the ChaCha20 block
// size, so the byte offset stays block-aligned across chunks.
constexpr uint32_t PostboxJobChunkBytes = 0x400;

// Copy Size bytes between two CR3 address spaces. Source and destination may be
// user VAs in different processes or kernel VAs in the current process; the
// in-house path walks the page tables and maps each physical page, so it never
// calls the Windows copy routine and never changes the current process.
//
// Resident-page policy: the walk requires present PTEs in both address spaces.
// A paged-out target/source page is reported as 0xC0000101 (source) or
// 0xC0000102 (destination); the job path does not fault pages in.
static int32_t PostboxJobCopy(uint64_t SourceCr3, uint64_t SourceVa,
                              uint64_t TargetCr3, uint64_t TargetVa,
                              size_t Size, size_t* DoneOut)
{
    if (DoneOut) *DoneOut = 0;
    if (!Size) return 0;
    if (Size > 0xFFFFFFFFull) return (int32_t) 0xC0000001;
    if (!SourceCr3 || !TargetCr3) return (int32_t) 0xC0000100;

    const cr3 SrcCr3{SourceCr3};
    const cr3 DstCr3{TargetCr3};
    if (!IsAddressValid(address(SourceVa), SrcCr3))
        return (int32_t) 0xC0000101;
    if (!IsAddressValid(address(TargetVa), DstCr3))
        return (int32_t) 0xC0000102;

    if (!CopyVirtualMemory(address(SourceVa), SrcCr3,
                           address(TargetVa), DstCr3,
                           (uint32_t) Size))
        return (int32_t) 0xC0000005;

    if (DoneOut) *DoneOut = Size;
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

// Process lookup equivalent: walk ActiveProcessLinks from the
// current process. The job layer deliberately takes no object reference; the
// caller's create-time check rejects a recycled PID, and the target must stay
// alive for the batch. The walk is bounded and only follows kernel pointers.
static void* PostboxJobLookupProcess(uint64_t Pid)
{
    void* Current = PostboxJobCurrentProcess();
    if (!Current) return nullptr;

    const _EPROCESS* Start = (const _EPROCESS*) Current;
    const _EPROCESS* P = Start;
    for (uint32_t Steps = 0; Steps < 0x10000; ++Steps)
    {
        if ((uint64_t) (uintptr_t) P->UniqueProcessId == Pid)
            return (void*) P;

        const _LIST_ENTRY* Next = P->ActiveProcessLinks.Flink;
        if (!Next || !IsObjectKernelPointer((uint64_t) (uintptr_t) Next))
            return nullptr;
        P = (const _EPROCESS*) (uintptr_t)
            ((const uint8_t*) Next - offsetof(_EPROCESS, ActiveProcessLinks));
        if (P == Start) break;
    }
    return nullptr;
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

    // The config page is kernel memory owned by the loader. Copy it first so a
    // concurrent loader-side write cannot change the batch mid-run.
    PostboxJobConfig Cfg = *Config;

    // After the stack copy the loader only reads the status word at +0x900 and
    // owns the KAPC at +0x800, so wipe the whole config struct from the page
    // now: the master, target binding, nonce, layout and MAC do not stay live
    // for the batch. The stack copy is wiped on every return path below.
    auto WipeConfigPage = [&]()
    {
        PostboxWipe(const_cast<PostboxJobConfig*>(Config), sizeof(*Config));
    };

    uint32_t ConfigError = 0;
    if (!PostboxJobConfigValid(Cfg, &ConfigError))
    {
        PostboxJobFailure = ConfigError ? ConfigError : 40;
        WipeConfigPage();
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    }

    auto FailEarly = [&](uint32_t Code) -> bool
    {
        PostboxJobFailure = Code;
        WipeConfigPage();
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    };

    void* Current = PostboxJobCurrentProcess();
    if (!Current)
        return FailEarly(47);

    if (!PostboxJobLayoutOk(Current))
        return FailEarly(49);

    // The entry thread runs in the loader process, so its live CR3 is the
    // section/stack address space. Cross-process jobs use the target
    // KPROCESS->UserDirectoryTableBase instead (the user CR3 under KVA shadow).
    uint64_t CurrentCr3 = (uint64_t) read_cr3();
    if (!CurrentCr3)
        return FailEarly(47);

    // CopyVirtualMemory reads present PTEs directly and does not fault. The
    // controller maps and writes the whole section before spawning this process,
    // so every batch/data page is resident before the first CR3 copy. A job
    // section with a paged-out page is treated as unmapped (0xC0000101/0x102).

    // Take the master out of the stack copy and wipe the loader-owned page
    // before touching the section; the stack copy is wiped right after.
    uint8_t Master[32] = {};
    for (uint32_t i = 0; i < sizeof(Master); ++i)
        Master[i] = Cfg.Key[i];
    WipeConfigPage();

    pb::PostboxKeys Keys{};
    pb::DerivePostboxKeys(&Keys, Master);   // wipes Master

    PostboxJobBatch Batch{};
    uint8_t Chunk[PostboxJobChunkBytes] = {};

    auto Fail = [&](uint32_t Code) -> bool
    {
        PostboxJobFailure = Code;
        PostboxWipe(&Keys, sizeof(Keys));
        PostboxWipe(Master, sizeof(Master));
        PostboxWipe(Chunk, sizeof(Chunk));
        PostboxWipe(&Batch, sizeof(Batch));
        PostboxWipe(&Cfg, sizeof(Cfg));
        return false;
    };

    // Copy the sealed batch. Authenticate the ciphertext before opening it.
    size_t HeaderDone = 0;
    const int32_t HeaderStatus = PostboxJobCopy(
        CurrentCr3, Cfg.SectionVa, CurrentCr3,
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

    // Resolve the target once. TargetPid == 0 is the current process and takes
    // no reference and no exit synchronization.
    uint64_t TargetCr3 = CurrentCr3;
    const bool CrossProcess = Cfg.TargetPid != 0;
    if (CrossProcess)
    {
        void* Process = PostboxJobLookupProcess(Cfg.TargetPid);
        if (!Process)
        {
            print(ERROR("PostboxJob: target process %llu not found"),
                  (unsigned long long) Cfg.TargetPid);
            return Fail(43);
        }

        // User VAs live in the process's user directory when KVA shadow is
        // active. Fall back to the kernel directory when the user one is zero.
        TargetCr3 = ((const _KPROCESS*) Process)->UserDirectoryTableBase;
        if (!TargetCr3)
            TargetCr3 = ((const _KPROCESS*) Process)->DirectoryTableBase;
        if (!TargetCr3)
            return Fail(43);

        if ((uint64_t) ((const _EPROCESS*) Process)->CreateTime.QuadPart !=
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
                Status = PostboxJobCopy(TargetCr3, Job.Address + Off,
                                        CurrentCr3, (uint64_t) (uintptr_t) Chunk,
                                        N, &Done);
                if (Status < 0 || Done != N) break;

                if (!pb::JobCryptData(Chunk, N, Keys, Cfg.Nonce, i, Job.Op, Off))
                {
                    Status = (int32_t) 0xC0000001;
                    break;
                }

                Status = PostboxJobCopy(CurrentCr3,
                                        (uint64_t) (uintptr_t) Chunk,
                                        CurrentCr3, DataVa + Off, N, &Done);
                if (Status < 0 || Done != N) break;
            }
            else
            {
                // section -> chunk, open, chunk -> target
                Status = PostboxJobCopy(CurrentCr3, DataVa + Off,
                                        CurrentCr3, (uint64_t) (uintptr_t) Chunk,
                                        N, &Done);
                if (Status < 0 || Done != N) break;

                if (!pb::JobCryptData(Chunk, N, Keys, Cfg.Nonce, i, Job.Op, Off))
                {
                    Status = (int32_t) 0xC0000001;
                    break;
                }

                Status = PostboxJobCopy(CurrentCr3,
                                        (uint64_t) (uintptr_t) Chunk,
                                        TargetCr3, Job.Address + Off, N, &Done);
                if (Status < 0 || Done != N) break;
            }

            Total += Done;
        }

        Job.Status = (uint32_t) Status;
        Job.Done = (uint32_t) Total;
        if (Status < 0 || Total != Job.Size) AllOk = false;
        PostboxWipe(&DataVa, sizeof(DataVa));
        PostboxWipe(&Total, sizeof(Total));
    }

    // The completion marker and result records are sealed as one batch. The
    // controller opens it with the result-domain nonce and verifies DoneMagic.
    Batch.Reserved = PostboxJobDoneMagic;
    if (!pb::JobCryptBatch(&Batch, Keys, Cfg.Nonce, true))
    {
        AllOk = false;
    }
    else
    {
        size_t ResultDone = 0;
        const int32_t ResultStatus = PostboxJobCopy(
            CurrentCr3, (uint64_t) (uintptr_t) &Batch, CurrentCr3,
            Cfg.SectionVa, sizeof(Batch), &ResultDone);
        if (ResultStatus < 0 || ResultDone != sizeof(Batch))
        {
            print(ERROR("PostboxJob: cannot write results"));
            AllOk = false;
        }
    }

    PostboxWipe(&TargetCr3, sizeof(TargetCr3));
    PostboxWipe(&CurrentCr3, sizeof(CurrentCr3));
    PostboxWipe(&Current, sizeof(Current));
    PostboxWipe(Chunk, sizeof(Chunk));
    PostboxWipe(&Keys, sizeof(Keys));
    PostboxWipe(&Batch, sizeof(Batch));
    PostboxWipe(&Cfg, sizeof(Cfg));
    PostboxWipe(Master, sizeof(Master));

    PostboxJobFailure = AllOk ? 0 : 46;
    return AllOk;
}
