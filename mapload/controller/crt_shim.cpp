// ---------------------------------------------------------------------------
// crt_shim.cpp - interpose the CRT/import-library pointers for APIs whose
// only remaining references are inside the CRT.
//
// The MSVC/mingw CRT calls these through __imp_* slots. Defining those slots
// here makes the linker use the in-house implementations instead of pulling
// the KERNEL32 import members. This is intentionally a narrow shim, not a
// custom CRT: the rest of the runtime is unchanged.
// ---------------------------------------------------------------------------
#include "inhouse_ntdll.h"
#include "inhouse_process.h"
#include "inhouse_system.h"
#include "inhouse_lock.h"
#include "inhouse_file.h"

#include <cstdlib>
#include <cstring>
#include <vector>

#ifndef MAPLOAD_JOB_ONLY

namespace {

// U-09: the only remaining references to the ntdll SEH/unwind routines are the
// CRT's cold crash paths (stack-cookie report and C++ unwind). A corrupted
// stack cannot be unwound safely from our code, so fail fast instead of
// resolving or calling RtlCaptureContext/RtlVirtualUnwind/RtlUnwindEx.
[[noreturn]] static void KfSehFail()
{
#if defined(_MSC_VER)
    __fastfail(2);   // FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
#else
    __builtin_trap();
#endif
    for (;;) {}
}

VOID WINAPI KfSleep(DWORD Milliseconds)
{
    mapload::inh::SleepMs(Milliseconds);
}

BOOL WINAPI KfTerminateProcess(HANDLE Process, UINT ExitCode)
{
    mapload::inh::TerminateProcess(Process, ExitCode);
    return TRUE;
}

BOOL WINAPI KfVirtualProtect(LPVOID Address, SIZE_T Size, DWORD NewProtect,
                             PDWORD OldProtect)
{
    ULONG Old = 0;
    if (!mapload::inh::ProtectVirtual(Address, Size, NewProtect, &Old))
        return FALSE;
    if (OldProtect) *OldProtect = Old;
    return TRUE;
}

SIZE_T WINAPI KfVirtualQuery(LPCVOID Address, PMEMORY_BASIC_INFORMATION Buffer,
                             SIZE_T Length)
{
    return mapload::inh::QueryVirtual(Address, Buffer, Length);
}

HMODULE WINAPI KfGetModuleHandleW(LPCWSTR Name)
{
    if (!Name) return static_cast<HMODULE>(mapload::inh::MainImageBase());
    return static_cast<HMODULE>(mapload::inh::ModuleBaseW(Name));
}

HANDLE WINAPI KfGetCurrentProcess()
{
    return mapload::inh::CurrentProcessHandle();
}

DWORD WINAPI KfGetCurrentProcessId()
{
    return mapload::inh::CurrentProcessId();
}

DWORD WINAPI KfGetCurrentThreadId()
{
    return mapload::inh::CurrentThreadId();
}

DWORD WINAPI KfGetLastError()
{
    return mapload::inh::LastErrorValue();
}

VOID WINAPI KfGetSystemTimeAsFileTime(LPFILETIME FileTime)
{
    mapload::inh::GetSystemTimeAsFileTime(FileTime);
}

VOID WINAPI KfInitializeSListHead(PSLIST_HEADER SListHead)
{
    mapload::inh::InitializeSListHead(SListHead);
}

BOOL WINAPI KfQueryPerformanceCounter(LARGE_INTEGER* PerformanceCount)
{
    return mapload::inh::QueryPerformanceCounter(PerformanceCount);
}

BOOL WINAPI KfIsDebuggerPresent()
{
    const auto* Peb = static_cast<const unsigned char*>(mapload::inh::PebBase());
    return Peb && Peb[2] ? TRUE : FALSE;   // PEB.BeingDebugged
}

BOOL WINAPI KfIsProcessorFeaturePresent(DWORD Feature)
{
    return mapload::inh::IsProcessorFeaturePresent(Feature) ? TRUE : FALSE;
}

template <typename T>
T NtdllProc(const char* Name)
{
    return reinterpret_cast<T>(mapload::inh::ResolveNtdll(Name));
}

VOID WINAPI KfInitializeCriticalSection(LPCRITICAL_SECTION Section)
{
    mapload::inh::CriticalInitialize(Section, 0);
}

BOOL WINAPI KfInitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION Section,
                                                    DWORD SpinCount)
{
    mapload::inh::CriticalInitialize(Section, SpinCount);
    return TRUE;
}

VOID WINAPI KfEnterCriticalSection(LPCRITICAL_SECTION Section)
{
    mapload::inh::CriticalEnter(Section);
}

VOID WINAPI KfLeaveCriticalSection(LPCRITICAL_SECTION Section)
{
    mapload::inh::CriticalLeave(Section);
}

VOID WINAPI KfDeleteCriticalSection(LPCRITICAL_SECTION Section)
{
    mapload::inh::CriticalDelete(Section);
}

LPVOID WINAPI KfTlsGetValue(DWORD Index)
{
    return mapload::inh::TlsGetValue(Index);
}

FARPROC WINAPI KfGetProcAddress(HMODULE Module, LPCSTR Name)
{
    if (!Module || !Name) return nullptr;
    if ((reinterpret_cast<ULONG_PTR>(Name) >> 16) == 0)
        return reinterpret_cast<FARPROC>(
            mapload::inh::ResolveExportOrdinalFromBase(
                Module, static_cast<DWORD>(
                    reinterpret_cast<ULONG_PTR>(Name))));
    return reinterpret_cast<FARPROC>(
        mapload::inh::ResolveExportFromBase(Module, Name));
}

VOID WINAPI KfRaiseException(DWORD, DWORD, DWORD, const ULONG_PTR*)
{
    KfSehFail();
}

VOID NTAPI KfRtlRestoreContext(PCONTEXT, PEXCEPTION_RECORD)
{
    KfSehFail();
}

VOID NTAPI KfRtlUnwindEx(PVOID, PVOID, PEXCEPTION_RECORD, PVOID,
                         PCONTEXT, PUNWIND_HISTORY_TABLE)
{
    KfSehFail();
}

BOOL WINAPI KfSleepConditionVariableSRW(PVOID ConditionVariable, PVOID SRWLock,
                                        DWORD Milliseconds, ULONG Flags)
{
    using Fn = LONG (WINAPI*)(PVOID, PVOID, LARGE_INTEGER*, ULONG);
    static Fn Function = NtdllProc<Fn>("RtlSleepConditionVariableSRW");
    if (!Function) return FALSE;

    LARGE_INTEGER Timeout{};
    LARGE_INTEGER* TimeoutPtr = nullptr;
    if (Milliseconds != INFINITE)
    {
        Timeout.QuadPart =
            -static_cast<LONGLONG>(Milliseconds) * 10000LL;
        TimeoutPtr = &Timeout;
    }
    return Function(ConditionVariable, SRWLock, TimeoutPtr, Flags) >= 0
        ? TRUE : FALSE;
}

VOID WINAPI KfWakeAllConditionVariable(PVOID ConditionVariable)
{
    using Fn = VOID (WINAPI*)(PVOID);
    static Fn Function = NtdllProc<Fn>("RtlWakeAllConditionVariable");
    if (Function) Function(ConditionVariable);
}

} // namespace

extern "C" void* KfShimResolveNtdll(const char* Name)
{
    return mapload::inh::ResolveNtdll(Name);
}

extern "C" void* KfShimResolveExport(const char* Module, const char* Name)
{
    return mapload::inh::ResolveExport(Module, Name);
}

namespace {

using FnGetStartupInfoW = VOID (WINAPI*)(LPSTARTUPINFOW);


// U-09: these slots are referenced only by the CRT's stack-cookie report path.
// Fail fast; do not resolve or call the ntdll unwinder from a corrupted frame.
VOID NTAPI KfRtlCaptureContext(PCONTEXT)
{
    KfSehFail();
}

PRUNTIME_FUNCTION NTAPI KfRtlLookupFunctionEntry(
    DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE)
{
    KfSehFail();
}

PEXCEPTION_ROUTINE NTAPI KfRtlVirtualUnwind(
    DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION, PCONTEXT, PVOID*,
    PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS)
{
    KfSehFail();
}

VOID WINAPI KfGetStartupInfoW(LPSTARTUPINFOW StartupInfo)
{
    mapload::inh::GetStartupInfoW(StartupInfo);
}

LPTOP_LEVEL_EXCEPTION_FILTER WINAPI KfSetUnhandledExceptionFilter(
    LPTOP_LEVEL_EXCEPTION_FILTER)
{
    // U-15: local no-op. The mini CRT does not use a top-level filter; keep the
    // libcmt-referenced slot without resolving a kernel32 export.
    return nullptr;
}

LONG WINAPI KfUnhandledExceptionFilter(PEXCEPTION_POINTERS)
{
    return EXCEPTION_EXECUTE_HANDLER;
}

} // namespace

// ---------------------------------------------------------------------------
// KernelForge interposition. kforge_static is still linked for the generic
// loader path, but its Win32 surface is redirected here so the loader has no
// KERNEL32/ADVAPI32 import-table entries.
// ---------------------------------------------------------------------------
namespace {

constexpr uintptr_t kKfFileTag = 0x4B460000;
struct KfFile
{
    bool Used;
    size_t Pos;
    size_t Size;
    size_t Capacity;
    uint8_t* Data;
};
KfFile g_KfFiles[8]{};

int KfFileIndex(HANDLE Handle)
{
    const uintptr_t Value = reinterpret_cast<uintptr_t>(Handle);
    if ((Value & ~0xFFFull) != kKfFileTag) return -1;
    const uintptr_t Index = Value & 0xFFF;
    if (Index < 1 || Index > 8) return -1;
    return static_cast<int>(Index - 1);
}

HANDLE KfFileHandle(int Index)
{
    return reinterpret_cast<HANDLE>(kKfFileTag | static_cast<uintptr_t>(Index + 1));
}

DWORD WINAPI KfGetTickCount()
{
    return static_cast<DWORD>(mapload::inh::UpTimeMs());
}

BOOL WINAPI KfSwitchToThread()
{
    mapload::inh::YieldExecution();
    return TRUE;
}

HANDLE WINAPI KfCreateThread(LPSECURITY_ATTRIBUTES, SIZE_T,
                             LPTHREAD_START_ROUTINE Start, LPVOID Argument,
                             DWORD, LPDWORD ThreadId)
{
    return mapload::inh::CreateThread(reinterpret_cast<void*>(Start), Argument,
                                      ThreadId);
}

BOOL WINAPI KfGetExitCodeThread(HANDLE Thread, LPDWORD ExitCode)
{
    return mapload::inh::QueryThreadExitStatus(Thread, ExitCode) ? TRUE : FALSE;
}

HANDLE WINAPI KfCreateEventA(LPSECURITY_ATTRIBUTES, BOOL ManualReset,
                             BOOL InitialState, LPCSTR)
{
    return mapload::inh::CreateEvent(ManualReset != FALSE,
                                     InitialState != FALSE);
}

BOOL WINAPI KfSetEvent(HANDLE Event)
{
    return mapload::inh::SetEvent(Event) ? TRUE : FALSE;
}

DWORD WINAPI KfWaitForSingleObject(HANDLE Handle, DWORD Milliseconds)
{
    const auto Status = mapload::inh::WaitForObject(Handle, Milliseconds);
    if (Status == 0) return WAIT_OBJECT_0;
    if (Status == 0x102) return WAIT_TIMEOUT;
    return WAIT_FAILED;
}

HMODULE WINAPI KfGetModuleHandleA(LPCSTR Name)
{
    if (!Name) return static_cast<HMODULE>(mapload::inh::MainImageBase());
    return static_cast<HMODULE>(mapload::inh::ModuleBase(Name));
}

HMODULE WINAPI KfLoadLibraryA(LPCSTR Name)
{
    // The loader only needs modules already present in the PEB list.
    return Name ? static_cast<HMODULE>(mapload::inh::ModuleBase(Name)) : nullptr;
}

UINT WINAPI KfGetSystemDirectoryA(LPSTR Buffer, UINT Size)
{
    if (!Buffer || !Size) return 0;
    char Root[MAX_PATH] = {};
    MAPLOAD_DECODE_STR(sysRootName, "SystemRoot");
    MAPLOAD_DECODE_STR(winDirName, "WINDIR");
    MAPLOAD_DECODE_STR(winFallback, "C:\\Windows");
    size_t Length = mapload::inh::GetEnvironmentVariableA(
        sysRootName, Root, sizeof(Root));
    if (!Length)
        Length = mapload::inh::GetEnvironmentVariableA(
            winDirName, Root, sizeof(Root));
    if (!Length)
    {
        {
            size_t k = 0;
            while (winFallback[k]) { Root[k] = winFallback[k]; ++k; }
            Root[k] = 0;
        }
        Length = std::strlen(Root);
    }
    while (Length && (Root[Length - 1] == '\\' || Root[Length - 1] == '/'))
        Root[--Length] = 0;

    MAPLOAD_DECODE_STR(Suffix, "\\System32");
    const size_t SuffixLen = sizeof(kObfLit_Suffix.b) - 1;
    const size_t Total = Length + SuffixLen;
    const size_t Copy = Total < Size ? Total : Size - 1;
    std::memcpy(Buffer, Root, Length < Copy ? Length : Copy);
    if (Copy > Length)
        std::memcpy(Buffer + Length, Suffix,
                    (Copy - Length) < SuffixLen
                        ? (Copy - Length) : SuffixLen);
    Buffer[Copy] = 0;
    return static_cast<UINT>(Total);
}

HANDLE WINAPI KfCreateFileA(LPCSTR Name, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
                            DWORD Disposition, DWORD, HANDLE)
{
    if (!Name) return INVALID_HANDLE_VALUE;
    for (int i = 0; i < 8; ++i)
    {
        KfFile& File = g_KfFiles[i];
        if (File.Used) continue;
        File.Used = true;
        File.Pos = 0;
        File.Size = 0;
        File.Capacity = 0;
        File.Data = nullptr;
        if (Disposition != CREATE_ALWAYS && Disposition != CREATE_NEW)
        {
            std::vector<uint8_t> Temp;
            if (!mapload::inh::ReadFileAll(Name, Temp))
            {
                File.Used = false;
                return INVALID_HANDLE_VALUE;
            }
            if (!Temp.empty())
            {
                File.Data = static_cast<uint8_t*>(std::malloc(Temp.size()));
                if (!File.Data)
                {
                    File.Used = false;
                    return INVALID_HANDLE_VALUE;
                }
                std::memcpy(File.Data, Temp.data(), Temp.size());
                File.Size = Temp.size();
                File.Capacity = Temp.size();
            }
        }
        return KfFileHandle(i);
    }
    return INVALID_HANDLE_VALUE;
}

DWORD WINAPI KfGetFileSize(HANDLE Handle, LPDWORD High)
{
    const int Index = KfFileIndex(Handle);
    if (Index < 0) return INVALID_FILE_SIZE;
    const uint64_t Size = g_KfFiles[Index].Size;
    if (High) *High = static_cast<DWORD>(Size >> 32);
    return static_cast<DWORD>(Size);
}

DWORD WINAPI KfSetFilePointer(HANDLE Handle, LONG Distance, PLONG High,
                              DWORD Method)
{
    const int Index = KfFileIndex(Handle);
    if (Index < 0) return INVALID_SET_FILE_POINTER;
    KfFile& File = g_KfFiles[Index];
    int64_t Base = static_cast<int64_t>(File.Pos);
    if (Method == FILE_BEGIN) Base = 0;
    else if (Method == FILE_END) Base = static_cast<int64_t>(File.Size);
    int64_t NewPos = Base + Distance;
    if (High) NewPos += static_cast<int64_t>(*High) << 32;
    if (NewPos < 0)
    {
        mapload::inh::SetLastErrorValue(ERROR_NEGATIVE_SEEK);
        return INVALID_SET_FILE_POINTER;
    }
    File.Pos = static_cast<size_t>(NewPos);
    return static_cast<DWORD>(File.Pos);
}

BOOL WINAPI KfReadFile(HANDLE Handle, LPVOID Buffer, DWORD Size,
                       LPDWORD Read, LPOVERLAPPED)
{
    const int Index = KfFileIndex(Handle);
    if (Index < 0 || !Buffer) return FALSE;
    KfFile& File = g_KfFiles[Index];
    const size_t Available = File.Pos < File.Size
        ? File.Size - File.Pos : 0;
    const size_t Count = Size < Available ? Size : Available;
    if (Count) std::memcpy(Buffer, File.Data + File.Pos, Count);
    File.Pos += Count;
    if (Read) *Read = static_cast<DWORD>(Count);
    return TRUE;
}

BOOL WINAPI KfWriteFile(HANDLE Handle, LPCVOID Buffer, DWORD Size,
                        LPDWORD Written, LPOVERLAPPED)
{
    const int Index = KfFileIndex(Handle);
    if (Index < 0 || !Buffer) return FALSE;
    KfFile& File = g_KfFiles[Index];
    const size_t Needed = File.Pos + Size;
    if (Needed > File.Capacity)
    {
        uint8_t* Grown = static_cast<uint8_t*>(std::realloc(File.Data, Needed));
        if (!Grown) return FALSE;
        File.Data = Grown;
        File.Capacity = Needed;
    }
    if (Size) std::memcpy(File.Data + File.Pos, Buffer, Size);
    File.Pos += Size;
    if (File.Pos > File.Size) File.Size = File.Pos;
    if (Written) *Written = Size;
    return TRUE;
}

BOOL WINAPI KfSetEndOfFile(HANDLE Handle)
{
    const int Index = KfFileIndex(Handle);
    if (Index < 0) return FALSE;
    g_KfFiles[Index].Size = g_KfFiles[Index].Pos;
    return TRUE;
}

HLOCAL WINAPI KfLocalAlloc(UINT, SIZE_T Size)
{
    return static_cast<HLOCAL>(std::malloc(Size ? Size : 1));
}

HLOCAL WINAPI KfLocalFree(HLOCAL Memory)
{
    std::free(Memory);
    return nullptr;
}

BOOL WINAPI KfOpenProcessToken(HANDLE Process, DWORD Access, PHANDLE Token)
{
    if (!Token) return FALSE;
    HANDLE Value = mapload::inh::OpenProcessToken(Process, Access);
    if (!Value)
    {
        mapload::inh::SetLastErrorValue(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    *Token = Value;
    return TRUE;
}

BOOL WINAPI KfLookupPrivilegeValueA(LPCSTR, LPCSTR Name, PLUID Luid)
{
    if (!Name || !Luid) return FALSE;
    uint32_t Low = 0;
    if (!mapload::inh::LookupPrivilegeLuid(Name, &Low))
    {
        mapload::inh::SetLastErrorValue(ERROR_NOT_ALL_ASSIGNED);
        return FALSE;
    }
    Luid->LowPart = Low;
    Luid->HighPart = 0;
    return TRUE;
}

BOOL WINAPI KfAdjustTokenPrivileges(HANDLE Token, BOOL,
                                    PTOKEN_PRIVILEGES NewState, DWORD,
                                    PTOKEN_PRIVILEGES, PDWORD)
{
    if (!NewState) return TRUE;
    bool Ok = true;
    for (DWORD i = 0; i < NewState->PrivilegeCount; ++i)
    {
        const LUID_AND_ATTRIBUTES& P = NewState->Privileges[i];
        const auto Status = mapload::inh::AdjustTokenPrivilege(
            Token, P.Luid.LowPart,
            (P.Attributes & SE_PRIVILEGE_ENABLED) != 0);
        if (Status != 0) Ok = false;
    }
    if (!Ok) mapload::inh::SetLastErrorValue(ERROR_NOT_ALL_ASSIGNED);
    return Ok ? TRUE : FALSE;
}

BOOL WINAPI KfCloseHandle(HANDLE Handle)
{
    const int Index = KfFileIndex(Handle);
    if (Index >= 0)
    {
        std::free(g_KfFiles[Index].Data);
        g_KfFiles[Index].Data = nullptr;
        g_KfFiles[Index].Pos = 0;
        g_KfFiles[Index].Size = 0;
        g_KfFiles[Index].Capacity = 0;
        g_KfFiles[Index].Used = false;
        return TRUE;
    }
    return mapload::inh::CloseNtHandle(Handle) ? TRUE : FALSE;
}

} // namespace

extern "C" {

VOID (WINAPI* __imp_Sleep)(DWORD) = KfSleep;
BOOL (WINAPI* __imp_TerminateProcess)(HANDLE, UINT) = KfTerminateProcess;
BOOL (WINAPI* __imp_VirtualProtect)(LPVOID, SIZE_T, DWORD, PDWORD) =
    KfVirtualProtect;
SIZE_T (WINAPI* __imp_VirtualQuery)(LPCVOID, PMEMORY_BASIC_INFORMATION,
                                    SIZE_T) = KfVirtualQuery;
HMODULE (WINAPI* __imp_GetModuleHandleW)(LPCWSTR) = KfGetModuleHandleW;
HANDLE (WINAPI* __imp_GetCurrentProcess)() = KfGetCurrentProcess;
DWORD (WINAPI* __imp_GetCurrentProcessId)() = KfGetCurrentProcessId;
DWORD (WINAPI* __imp_GetCurrentThreadId)() = KfGetCurrentThreadId;
DWORD (WINAPI* __imp_GetLastError)() = KfGetLastError;
VOID (WINAPI* __imp_GetSystemTimeAsFileTime)(LPFILETIME) =
    KfGetSystemTimeAsFileTime;
VOID (WINAPI* __imp_InitializeSListHead)(PSLIST_HEADER) =
    KfInitializeSListHead;
BOOL (WINAPI* __imp_QueryPerformanceCounter)(LARGE_INTEGER*) =
    KfQueryPerformanceCounter;
BOOL (WINAPI* __imp_IsDebuggerPresent)() = KfIsDebuggerPresent;
#ifdef _MSC_VER
// The mingw import library also defines this symbol, so keep the MSVC-only
// interposition for the loader; the clang client keeps its normal import.
BOOL (WINAPI* __imp_IsProcessorFeaturePresent)(DWORD) =
    KfIsProcessorFeaturePresent;
#endif
VOID (NTAPI* __imp_RtlCaptureContext)(PCONTEXT) = KfRtlCaptureContext;
PRUNTIME_FUNCTION (NTAPI* __imp_RtlLookupFunctionEntry)(
    DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE) = KfRtlLookupFunctionEntry;
PEXCEPTION_ROUTINE (NTAPI* __imp_RtlVirtualUnwind)(
    DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION, PCONTEXT, PVOID*,
    PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS) = KfRtlVirtualUnwind;
VOID (WINAPI* __imp_GetStartupInfoW)(LPSTARTUPINFOW) = KfGetStartupInfoW;
LPTOP_LEVEL_EXCEPTION_FILTER (WINAPI* __imp_SetUnhandledExceptionFilter)(
    LPTOP_LEVEL_EXCEPTION_FILTER) = KfSetUnhandledExceptionFilter;
LONG (WINAPI* __imp_UnhandledExceptionFilter)(PEXCEPTION_POINTERS) =
    KfUnhandledExceptionFilter;

// KernelForge-only KERNEL32/ADVAPI32 slots.
BOOL (WINAPI* __imp_SwitchToThread)() = KfSwitchToThread;
HANDLE (WINAPI* __imp_CreateThread)(LPSECURITY_ATTRIBUTES, SIZE_T,
                                    LPTHREAD_START_ROUTINE, LPVOID, DWORD,
                                    LPDWORD) = KfCreateThread;
BOOL (WINAPI* __imp_GetExitCodeThread)(HANDLE, LPDWORD) = KfGetExitCodeThread;
DWORD (WINAPI* __imp_GetTickCount)() = KfGetTickCount;
UINT (WINAPI* __imp_GetSystemDirectoryA)(LPSTR, UINT) = KfGetSystemDirectoryA;
HMODULE (WINAPI* __imp_GetModuleHandleA)(LPCSTR) = KfGetModuleHandleA;
HMODULE (WINAPI* __imp_LoadLibraryA)(LPCSTR) = KfLoadLibraryA;
HANDLE (WINAPI* __imp_CreateEventA)(LPSECURITY_ATTRIBUTES, BOOL, BOOL,
                                    LPCSTR) = KfCreateEventA;
HLOCAL (WINAPI* __imp_LocalAlloc)(UINT, SIZE_T) = KfLocalAlloc;
HLOCAL (WINAPI* __imp_LocalFree)(HLOCAL) = KfLocalFree;
HANDLE (WINAPI* __imp_CreateFileA)(LPCSTR, DWORD, DWORD,
                                   LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                   HANDLE) = KfCreateFileA;
DWORD (WINAPI* __imp_GetFileSize)(HANDLE, LPDWORD) = KfGetFileSize;
BOOL (WINAPI* __imp_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD,
                              LPOVERLAPPED) = KfReadFile;
BOOL (WINAPI* __imp_SetEndOfFile)(HANDLE) = KfSetEndOfFile;
DWORD (WINAPI* __imp_SetFilePointer)(HANDLE, LONG, PLONG, DWORD) =
    KfSetFilePointer;
BOOL (WINAPI* __imp_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD,
                               LPOVERLAPPED) = KfWriteFile;
DWORD (WINAPI* __imp_WaitForSingleObject)(HANDLE, DWORD) =
    KfWaitForSingleObject;
BOOL (WINAPI* __imp_SetEvent)(HANDLE) = KfSetEvent;
BOOL (WINAPI* __imp_CloseHandle)(HANDLE) = KfCloseHandle;
BOOL (WINAPI* __imp_OpenProcessToken)(HANDLE, DWORD, PHANDLE) =
    KfOpenProcessToken;
BOOL (WINAPI* __imp_LookupPrivilegeValueA)(LPCSTR, LPCSTR, PLUID) =
    KfLookupPrivilegeValueA;
BOOL (WINAPI* __imp_AdjustTokenPrivileges)(HANDLE, BOOL, PTOKEN_PRIVILEGES,
                                           DWORD, PTOKEN_PRIVILEGES,
                                           PDWORD) = KfAdjustTokenPrivileges;
#ifndef _MSC_VER
// The mingw/libc++ client references these; the MSVC loader does not, and
// defining the slots there pulls unrelated libcmt members (SRW condvars).
VOID (WINAPI* __imp_InitializeCriticalSection)(LPCRITICAL_SECTION) =
    KfInitializeCriticalSection;
VOID (WINAPI* __imp_EnterCriticalSection)(LPCRITICAL_SECTION) =
    KfEnterCriticalSection;
VOID (WINAPI* __imp_LeaveCriticalSection)(LPCRITICAL_SECTION) =
    KfLeaveCriticalSection;
VOID (WINAPI* __imp_DeleteCriticalSection)(LPCRITICAL_SECTION) =
    KfDeleteCriticalSection;
LPVOID (WINAPI* __imp_TlsGetValue)(DWORD) = KfTlsGetValue;
FARPROC (WINAPI* __imp_GetProcAddress)(HMODULE, LPCSTR) = KfGetProcAddress;
VOID (WINAPI* __imp_RaiseException)(DWORD, DWORD, DWORD, const ULONG_PTR*) =
    KfRaiseException;
VOID (NTAPI* __imp_RtlRestoreContext)(PCONTEXT, PEXCEPTION_RECORD) =
    KfRtlRestoreContext;
VOID (NTAPI* __imp_RtlUnwindEx)(PVOID, PVOID, PEXCEPTION_RECORD, PVOID,
                                PCONTEXT, PUNWIND_HISTORY_TABLE) =
    KfRtlUnwindEx;
BOOL (WINAPI* __imp_SleepConditionVariableSRW)(PVOID, PVOID, DWORD, ULONG) =
    KfSleepConditionVariableSRW;
VOID (WINAPI* __imp_WakeAllConditionVariable)(PVOID) =
    KfWakeAllConditionVariable;
#endif

}

#endif
