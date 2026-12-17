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

#ifdef DEBUG
#include "Crypt.cpp"   // compile-time string crypto: Encode, Decode, EncodeBytes
#include "Scan.cpp"    // pattern parsing + PE image scanning helpers

#include "MemCache.h"  // transient cache contract used by Mem.cpp
#include "Mem.cpp"     // kernel memory: CR3, page-table walk, Access*/CopyVirtualMemory, GetNtoskrnl, GetPteBase
#include "Process.cpp" // process & module enumeration: EnumerateEProcess, EnumerateKProcess, EnumerateModuleBaseAddress
#endif

#include "PostboxJobShared.cpp" // job-only shared helpers
#include "../Common/PostboxCrypto.h"
#include "../Common/PostboxJobCrypto.h" // sealed job batch/data helpers
#include "PostboxJob.cpp" // job-only batch: one map, one entry, N jobs, one teardown

// Writable image page anchor. The loader places the job config, API table,
// KAPC slot, and status word in this page after the view warm write makes it a
// private copy; DriverEntry reaches them through RegistryPath, not this byte.
extern "C" __attribute__((used, retain)) volatile uint32_t PostboxViewData = 1;

// Compiler-generated bulk copies and zero-initialization call these symbols.
// Defining them in the driver keeps the linker from extracting the WDK kernel
// CRT's memlib objects (memcpy.obj, memset.obj, cpuinfo.obj), which carry
// unwind metadata in .pdata and a CPU-feature dispatcher that writes
// __isa_info in .data. The Windows x64 ABI keeps DF clear; the inline asm and
// volatile backward loop keep these routines opaque to loop-idiom recognition
// so they cannot call themselves.
extern "C" __attribute__((noinline, used)) void* memcpy(void* Dst, const void* Src, size_t Size)
{
    void* const Out = Dst;
    __asm__ volatile("rep movsb" : "+D"(Dst), "+S"(Src), "+c"(Size) : : "memory");
    return Out;
}

extern "C" __attribute__((noinline, used)) void* memmove(void* Dst, const void* Src, size_t Size)
{
    void* const Out = Dst;
    const uintptr_t D = reinterpret_cast<uintptr_t>(Dst);
    const uintptr_t S = reinterpret_cast<uintptr_t>(Src);
    if (D <= S || D - S >= Size)
    {
        __asm__ volatile("rep movsb" : "+D"(Dst), "+S"(Src), "+c"(Size) : : "memory");
    }
    else
    {
        volatile uint8_t* DstEnd = static_cast<uint8_t*>(Dst) + Size;
        const volatile uint8_t* SrcEnd = static_cast<const uint8_t*>(Src) + Size;
        while (Size--)
            *--DstEnd = *--SrcEnd;
    }
    return Out;
}

extern "C" __attribute__((noinline, used)) void* memset(void* Dst, int Value, size_t Size)
{
    void* const Out = Dst;
    __asm__ volatile("rep stosb" : "+D"(Dst), "+c"(Size) : "a"(Value) : "memory");
    return Out;
}

// The job-only driver has no dynamic initializers, so DriverEntry is linked
// directly as the image entry point (no vendor ctor-walk _start wrapper).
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
    if (JobConfig->Magic != RuntimeJobConfigMagic())
    {
        print(ERROR("DriverEntry: not a PostboxJobConfig"));
        return static_cast<win::ntstatus>(0xC0000001);
    }

    // KiDeliverApc copies KernelRoutine, NormalRoutine, and the argument
    // fields into its own frame before calling PostboxApcEntry, so the
    // loader-built KAPC in the config page is dead by the time DriverEntry
    // runs. Clear it before layout verification and the job batch so the page
    // does not expose the thread, ntoskrnl, or image-view pointers during entry.
    auto* ConfigPage = reinterpret_cast<uint8_t*>(
        const_cast<PostboxJobConfig*>(JobConfig));
    PostboxWipe(ConfigPage + PostboxJobApcOffset, PostboxJobApcSize);

    // The loader mapped the job image as a SEC_IMAGE system view with per-section
    // PTE permissions; this pass verifies that split on the entry CPU.
    // Failure is fail-closed; wipe the whole config (derived keys, target
    // binding, layout, MAC) now because the loader only frees the page after
    // the entry returns.
    print(INFO("DriverEntry: step 0.1 ProtectImageSectionsLayout()"));
    if (!ProtectImageSectionsLayout(&JobConfig->Layout))
    {
        PostboxWipe(const_cast<PostboxJobConfig*>(JobConfig), sizeof(*JobConfig));
        print(ERROR("DriverEntry: ProtectImageSectionsLayout failed, returning 0xC0000001"));
        return static_cast<win::ntstatus>(0xC0000001);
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

    // Step 5: the system image view retains the PE header and .pdata metadata.
    print(INFO("DriverEntry: step 5 ErasePeHeader() skipped (image view retains header)"));

    print(INFO("DriverEntry: step 6 PostboxRunJobs()"));
    if (!PostboxRunJobs(JobConfig))
    {
        print(ERROR("DriverEntry: PostboxRunJobs() failed, returning 0xC0000001"));
        return static_cast<win::ntstatus>(0xC0000001);
    }
    print(INFO("DriverEntry: step 6 PostboxRunJobs() ok"));
    print(INFO("DriverEntry: success"));
    return win::ntstatus::success;
}

// KAPC normal routine installed by the loader through its RVA. The KAPC
// kernel routine is a no-op ntoskrnl stub, so KiDeliverApc calls this routine
// at PASSIVE_LEVEL in the loader's own thread. SystemArgument1 is the
// PostboxJobConfig VA and SystemArgument2 is a status word; no kernel thread,
// event, wait, or handle is created. The build map supplies this routine's RVA
// to the loader, so the image carries no export directory or name.
extern "C" __attribute__((used, retain)) void PostboxApcEntry(
    void* NormalContext, void* SystemArgument1, void* SystemArgument2)
{
    (void) NormalContext;
    auto* Config = SystemArgument1
        ? reinterpret_cast<win::UNICODE_STRING*>(SystemArgument1) : nullptr;
    auto* Status = SystemArgument2
        ? reinterpret_cast<uint32_t*>(SystemArgument2) : nullptr;

    const win::ntstatus St = DriverEntry(nullptr, Config);
    if (Status) *Status = static_cast<uint32_t>(St);
}
