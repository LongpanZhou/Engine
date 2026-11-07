// ---------------------------------------------------------------------------
// client_plain_shim.cpp - plain-symbol trampolines for the mingw/libc++
// runtime.
//
// Unlike the MSVC loader, the clang/mingw client references some APIs through
// plain symbols (not __imp_*): libc++ calls AcquireSRWLockExclusive /
// ReleaseSRWLockExclusive, crt2.o calls __C_specific_handler, and libmingwex
// calls IsProcessorFeaturePresent. This file intentionally does not include
// windows.h, so the dllimport declarations do not conflict with these
// definitions. Each forwards to the ntdll/kernel32 export resolved from the
// PEB (via crt_shim.cpp).
// ---------------------------------------------------------------------------
#include <cstdint>
#include "../../mapload/controller/inhouse_cpu.h"

extern "C" void* KfShimResolveNtdll(const char* Name);
extern "C" void* KfShimResolveExport(const char* Module, const char* Name);

extern "C" {

void AcquireSRWLockExclusive(void* Lock)
{
    using Fn = void (*)(void*);
    static Fn Function = nullptr;
    if (!Function)
        Function = reinterpret_cast<Fn>(
            KfShimResolveNtdll("RtlAcquireSRWLockExclusive"));
    if (Function) Function(Lock);
}

void ReleaseSRWLockExclusive(void* Lock)
{
    using Fn = void (*)(void*);
    static Fn Function = nullptr;
    if (!Function)
        Function = reinterpret_cast<Fn>(
            KfShimResolveNtdll("RtlReleaseSRWLockExclusive"));
    if (Function) Function(Lock);
}

int IsProcessorFeaturePresent(unsigned long Feature)
{
    return mapload::inh::IsProcessorFeaturePresent(
        static_cast<unsigned>(Feature));
}

// EXCEPTION_DISPOSITION (int) __C_specific_handler(
//     EXCEPTION_RECORD*, void* EstablisherFrame, CONTEXT*,
//     DISPATCHER_CONTEXT*)
int __C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                         void* ContextRecord, void* DispatcherContext)
{
    using Fn = int (*)(void*, void*, void*, void*);
    static Fn Function = nullptr;
    if (!Function)
        Function = reinterpret_cast<Fn>(
            KfShimResolveNtdll("__C_specific_handler"));
    return Function
        ? Function(ExceptionRecord, EstablisherFrame, ContextRecord,
                   DispatcherContext)
        : 1;   // ExceptionContinueSearch
}

} // extern "C"
