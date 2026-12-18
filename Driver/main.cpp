// Unity build: the whole driver is one translation unit and main.cpp is its root.
// The include order below is the definition order, so each file may only use what
// the files above it provide.
//
// This tree is job-only: one map, one entry, N jobs, one teardown. There is no
// persistent channel, mailbox, timer, DPC, work item, worker thread, state page,
// reaper, or inline poll loop.
#if defined(_MSC_VER)
#include <intrin.h>
#define PB_USED
#define PB_NOINLINE __declspec(noinline)
#else
#define PB_USED __attribute__((used, retain))
#define PB_NOINLINE __attribute__((noinline, used))
#endif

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

// Writable image page anchor. The loader places the entry bootstrap, KAPC
// slot, and status word in this page after the view warm write makes it a
// private copy; the config/API block stays in loader memory and its user VA is
// handed to the entry KAPC inside the entry shot. DriverEntry reaches the
// copied kernel stack block through RegistryPath, not this byte.
extern "C" PB_USED volatile uint32_t PostboxViewData = 1;

// Compiler-generated bulk copies and zero-initialization call these symbols.
// Defining them in the driver keeps the linker from extracting the WDK kernel
// CRT's memlib objects (memcpy.obj, memset.obj, cpuinfo.obj), which carry
// unwind metadata in .pdata and a CPU-feature dispatcher that writes
// __isa_info in .data. The job-only driver never emits a memmove call, so only
// memcpy and memset are defined here. The Windows x64 ABI keeps DF clear; the
// inline asm / string intrinsics keep these routines opaque to loop-idiom
// recognition so they cannot call themselves.
extern "C" PB_NOINLINE void* memcpy(void* Dst, const void* Src, size_t Size)
{
    void* const Out = Dst;
#if defined(_MSC_VER)
    __movsb(static_cast<unsigned char*>(Dst), static_cast<const unsigned char*>(Src), Size);
#else
    __asm__ volatile("rep movsb" : "+D"(Dst), "+S"(Src), "+c"(Size) : : "memory");
#endif
    return Out;
}

extern "C" PB_NOINLINE void* memset(void* Dst, int Value, size_t Size)
{
    void* const Out = Dst;
#if defined(_MSC_VER)
    __stosb(static_cast<unsigned char*>(Dst), static_cast<unsigned char>(Value), Size);
#else
    __asm__ volatile("rep stosb" : "+D"(Dst), "+c"(Size) : "a"(Value) : "memory");
#endif
    return Out;
}

// The job-only driver has no dynamic initializers, so DriverEntry is linked
// directly as the image entry point (no vendor ctor-walk _start wrapper).
extern "C" win::ntstatus DriverEntry(win::DRIVER_OBJECT* DriverObject, win::UNICODE_STRING* RegistryPath)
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

    // RegistryPath is the kernel stack entry block PostboxApcEntry copied from
    // the loader's user-mode config/API block; the view control prefix and dead
    // KAPC slot were wiped there before the copy.
    const auto* JobConfig = reinterpret_cast<const PostboxJobConfig*>(RegistryPath);
    if (JobConfig->Magic != RuntimeJobConfigMagic())
    {
        print(ERROR("DriverEntry: not a PostboxJobConfig"));
        return static_cast<win::ntstatus>(0xC0000001);
    }

    // The loader mapped the job image as a SEC_IMAGE system view with per-section
    // PTE permissions; this pass verifies that split on the entry CPU.
    // Failure is fail-closed; wipe the entry-block config copy (derived keys,
    // target binding, layout, MAC) now. PostboxApcEntry wipes the rest of the
    // entry block, including the API table, after this return.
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
// at PASSIVE_LEVEL in the loader's own thread. NormalContext is the view
// control anchor, SystemArgument1 is the user VA of the loader's config/API v3
// block (its stack image), and SystemArgument2 is the status word; no kernel
// thread, event, wait, or handle is created. The build map supplies this
// routine's RVA to the loader, so the image carries no export directory or
// name.
extern "C" PB_USED void PostboxApcEntry(
    void* NormalContext, void* SystemArgument1, void* SystemArgument2)
{
    auto* Control = reinterpret_cast<uint8_t*>(NormalContext);
    auto* Status = SystemArgument2
        ? reinterpret_cast<uint32_t*>(SystemArgument2) : nullptr;

    // Same layout as the loader config/API image: PostboxJobConfig at +0 and
    // the API v3 table at PostboxJobApiOffset. The copy lives on the kernel
    // stack so the view page never holds derived keys, layout, target, nonce,
    // MAC, or API pointers past the bootstrap step.
    struct EntryBlock
    {
        PostboxJobConfig Config;
        uint8_t Reserved[PostboxJobApiOffset - sizeof(PostboxJobConfig)];
        PostboxJobApi Api;
    };
    static_assert(sizeof(EntryBlock) == PostboxJobEntryBlockSize,
                  "entry block layout changed");
    EntryBlock Block{};

    bool Copied = false;
    if (Control)
    {
        PostboxEntryBootstrap Bootstrap{};
        memcpy(&Bootstrap, Control, sizeof(Bootstrap));
        // KiDeliverApc copied the KAPC arguments into its own frame before
        // this call, so the control prefix and KAPC slot are dead. Wipe both
        // before reading user memory so the view page exposes no kernel
        // pointers during the copy, and leave only the status word behind.
        PostboxWipe(Control, PostboxJobEntryBlockSize);
        PostboxWipe(Control + PostboxJobApcOffset, PostboxJobApcSize);

        const uint64_t BlockVa = (uint64_t) (uintptr_t) SystemArgument1;
        if (PostboxEntryBootstrapValid(Bootstrap) &&
            PostboxEntryBlockRangeValid(BlockVa, sizeof(Block)))
        {
            const auto CopyFn = reinterpret_cast<PostboxFnCopyVirtualMemory>(
                Bootstrap.FnCopyVirtualMemory);
            const auto GetCurrentProcess =
                reinterpret_cast<PostboxFnGetCurrentProcess>(
                    Bootstrap.FnGetCurrentProcess);
            void* Current = GetCurrentProcess();
            if (Current && IsObjectKernelPointer((uint64_t) (uintptr_t) Current) &&
                PostboxJobCopy(CopyFn, Current, BlockVa, Current,
                               (uint64_t) (uintptr_t) &Block,
                               sizeof(Block), nullptr) == 0)
            {
                uint8_t Zeros[sizeof(EntryBlock)] = {};
                Copied = PostboxJobCopy(CopyFn, Current,
                                        (uint64_t) (uintptr_t) Zeros,
                                        Current, BlockVa, sizeof(Block),
                                        nullptr) == 0;
                PostboxWipe(Zeros, sizeof(Zeros));
            }
        }
    }

    win::ntstatus St = static_cast<win::ntstatus>(0xC0000001);
    if (Copied)
        St = DriverEntry(nullptr, reinterpret_cast<win::UNICODE_STRING*>(&Block));

    PostboxWipe(&Block, sizeof(Block));
    if (Status) *Status = static_cast<uint32_t>(St);
}
