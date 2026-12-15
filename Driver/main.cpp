// Unity build: the whole driver is one translation unit and main.cpp is its root.
// The include order below is the definition order, so each file may only use what
// the files above it provide.
//
// This tree is job-only: one map, one entry, N jobs, one teardown. There is no
// persistent channel, mailbox, timer, DPC, work item, worker thread, state page,
// reaper, or inline poll loop.
#include "Lib/structs.h"   // kernel struct layouts and the vendor's arch types (address, cr3, ...)
#include "Lib/utils.h"     // print() and the INFO/OK/WARN/ERROR macros
#include "Lib/pure.h"      // host-testable helpers: WideEqualsIgnoreCase, IsObjectKernelPointer

// arch and intrin names are used unqualified in every file below
using namespace arch;
using namespace intrin;

#include "Crypt.cpp"   // compile-time string crypto: Encode, Decode, EncodeBytes
#include "Scan.cpp"    // pattern parsing + PE image scanning: HexToByte, PatternToBytes, SignatureScan, SectionScan, FindFuncExports, FindFuncExportsBatch

#include "MemCache.h"  // transient cache contract used by Mem.cpp
#include "Mem.cpp"     // kernel memory: CR3, page-table walk, Access*/CopyVirtualMemory, GetNtoskrnl, GetPteBase
#include "Process.cpp" // process & module enumeration: EnumerateEProcess, EnumerateKProcess, EnumerateModuleBaseAddress

#include "PostboxJobShared.cpp" // job-only shared helpers
#include "../Common/PostboxCrypto.h"
#include "../Common/PostboxJobCrypto.h" // sealed job batch/data helpers
#include "PostboxJob.cpp" // job-only batch: one map, one entry, N jobs, one teardown

// The vendor's entry point walks this table to run global constructors. The driver
// has none that need to run, so the table is empty.
extern "C" void (*__CTOR_LIST__[2])() = {nullptr, nullptr};

win::ntstatus DriverEntry(win::DRIVER_OBJECT* DriverObject, win::UNICODE_STRING* RegistryPath)
{
    print(INFO("DriverEntry: start, DriverObject %p"), (void *) DriverObject);

    // A normal SCM load has both a DriverObject and a loader-created DriverSection.
    // A manual map has neither, or only a mapper-supplied fake object.
    const bool ManualMapped = !DriverObject || !DriverObject->DriverSection;
    if (!ManualMapped)
    {
        print(ERROR("DriverEntry: job-only build refused a normal load"));
        return static_cast<win::ntstatus>(0xC0000001);
    }
    if (!RegistryPath)
    {
        print(ERROR("DriverEntry: job-only build requires a PostboxJobConfig"));
        return static_cast<win::ntstatus>(0xC0000001);
    }

    const auto* JobConfig = reinterpret_cast<const PostboxJobConfig*>(RegistryPath);
    if (JobConfig->Magic != PostboxJobConfigMagic)
    {
        print(ERROR("DriverEntry: not a PostboxJobConfig"));
        return static_cast<win::ntstatus>(0xC0000001);
    }

    // The loader mapped the job image into global-PTE pages with final PTE
    // permissions before entry; this pass verifies that split on the entry CPU.
    // Failure is fail-closed; wipe the whole config (derived keys, target
    // binding, layout, MAC) now because the loader only frees the page after
    // the entry returns.
    print(INFO("DriverEntry: step 0.1 ProtectImageSectionsLayout()"));
    if (!ProtectImageSectionsLayout(&JobConfig->Layout))
    {
        PostboxWipe(const_cast<PostboxJobConfig*>(JobConfig), sizeof(*JobConfig));
        print(ERROR("DriverEntry: ProtectImageSectionsLayout failed, returning 0xC0000001"));
        return static_cast<win::ntstatus>(
            0xC0000000u | (PostboxJobFailure ? PostboxJobFailure : 20u));
    }
    print(INFO("DriverEntry: step 0.1 ProtectImageSectionsLayout() ok"));

    // Debug-only self-tests. Release builds compile both the calls and the
    // verifier functions out.
#ifdef DEBUG
    print(INFO("DriverEntry: step 0.5 VerifyPteBase()"));
    if (!VerifyPteBase())
        print(ERROR("DriverEntry: VerifyPteBase() failed"));

    print(INFO("DriverEntry: step 0.6 VerifyMemory()"));
    if (!VerifyMemory())
        print(WARN("DriverEntry: VerifyMemory() reported failures (see output above)"));

    print(INFO("DriverEntry: step 0.7 VerifyMemSetPreStartNtoskrnl()"));
    if (!VerifyMemSetPreStartNtoskrnl((uint64_t) (uintptr_t) GetNtoskrnl()))
        print(ERROR("DriverEntry: VerifyMemSetPreStartNtoskrnl() failed"));

    print(INFO("DriverEntry: step 0.8 VerifyProcessEnumeration()"));
    if (!VerifyProcessEnumeration())
        print(ERROR("DriverEntry: VerifyProcessEnumeration() failed"));

    print(INFO("DriverEntry: step 0.9 VerifyFindFuncExports()"));
    if (!VerifyFindFuncExports(GetNtoskrnl()))
        print(ERROR("DriverEntry: VerifyFindFuncExports() failed"));
#endif

    // Step 5: do not erase the PE header. The loader publishes the image headerless.
    print(INFO("DriverEntry: step 5 ErasePeHeader() skipped (mapper publishes headerless)"));

    print(INFO("DriverEntry: step 6 PostboxRunJobs()"));
    if (!PostboxRunJobs(JobConfig))
    {
        print(ERROR("DriverEntry: PostboxRunJobs() failed, returning 0xC0000001"));
        return static_cast<win::ntstatus>(
            0xC0000000u | (PostboxJobFailure ? PostboxJobFailure : 46u));
    }
    print(INFO("DriverEntry: step 6 PostboxRunJobs() ok"));
    print(INFO("DriverEntry: success"));
    return win::ntstatus::success;
}

// U-19 replacement: a kernel APC can call this thunk in the loader's own thread.
// The loader builds a KAPC in the config page, sets SystemArgument1 to the
// PostboxJobConfig VA and SystemArgument2 to a status word, inserts it into its
// current thread, and triggers APC delivery with one syscall. No kernel thread,
// event, wait, or handle is created.
// Kept alive for the KAPC entry but no longer exported: the build map supplies
// its RVA to the loader, so the image carries no export directory or name.
extern "C" __attribute__((used, retain)) void PostboxApcBootstrap(
    void* Apc, void** NormalRoutine, void** NormalContext,
    void** SystemArgument1, void** SystemArgument2)
{
    (void) Apc;
    if (NormalRoutine) *NormalRoutine = nullptr;
    if (NormalContext) *NormalContext = nullptr;

    auto* Config = (SystemArgument1 && *SystemArgument1)
        ? reinterpret_cast<win::UNICODE_STRING*>(*SystemArgument1) : nullptr;
    auto* Status = (SystemArgument2 && *SystemArgument2)
        ? reinterpret_cast<uint32_t*>(*SystemArgument2) : nullptr;

    const win::ntstatus St = DriverEntry(nullptr, Config);
    if (Status) *Status = static_cast<uint32_t>(St);
}
