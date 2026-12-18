#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_ntdll.h - user-mode APIs implemented without
// importing KERNEL32 section/process wrappers.
//
// The resolver walks the PEB loader list to find ntdll.dll and parses its
// export directory directly. The wrappers call the resolved Nt* entry points;
// this removes the Win32 IAT imports (CreateFileMappingW, MapViewOfFile,
// UnmapViewOfFile, FlushViewOfFile, SetHandleInformation, OpenProcess,
// GetProcessTimes) but is not a claim that the syscall behavior disappears.
//
// Everything here is host-testable: a normal user-mode process can create a
// pagefile-backed section and query its own create time.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include "mini_peb.h"
#include "controller.h"

namespace mapload {
namespace inh {

using InhStatus = LONG;

constexpr ULONG kSectionAllAccess = 0xF001F;
constexpr ULONG kSectionQuery = 0x0001;
constexpr ULONG kSectionMapRead = 0x0004;
constexpr ULONG kSectionMapExecute = 0x0008;
constexpr ULONG kSecCommit = 0x8000000;
constexpr ULONG kSecImage = 0x1000000;
constexpr ULONG kViewUnmap = 2;
constexpr ULONG kObjectHandleFlagInformation = 4;
constexpr ULONG kProcessTimes = 4;
constexpr ACCESS_MASK kProcessQueryLimited = 0x1000;
constexpr ACCESS_MASK kProcessQuery = 0x0400;

inline HANDLE CurrentProcessHandle()
{
    return (HANDLE) (intptr_t) -1;
}

struct InhObjectAttributes
{
    ULONG Length;
    HANDLE RootDirectory;
    void* ObjectName;
    ULONG Attributes;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
};

struct InhClientId
{
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

struct InhUnicodeString
{
    USHORT Length;
    USHORT MaximumLength;
    wchar_t* Buffer;
};

struct InhIoStatusBlock
{
    union
    {
        InhStatus Status;
        void* Pointer;
    };
    ULONG_PTR Information;
};

struct InhObjectHandleFlags
{
    BOOLEAN Inherit;
    BOOLEAN ProtectFromClose;
};

struct InhKernelUserTimes
{
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER ExitTime;
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
};

using FnNtCreateSection = InhStatus (WINAPI*)(
    HANDLE*, ACCESS_MASK, InhObjectAttributes*, LARGE_INTEGER*,
    ULONG, ULONG, HANDLE);
using FnNtMapViewOfSection = InhStatus (WINAPI*)(
    HANDLE, HANDLE, void**, ULONG_PTR, SIZE_T, LARGE_INTEGER*,
    SIZE_T*, ULONG, ULONG, ULONG);
using FnNtUnmapViewOfSection = InhStatus (WINAPI*)(HANDLE, void*);
using FnNtClose = InhStatus (WINAPI*)(HANDLE);
using FnNtSetInformationObject = InhStatus (WINAPI*)(HANDLE, ULONG, void*, ULONG);
using FnNtFlushVirtualMemory = InhStatus (WINAPI*)(
    HANDLE, void**, SIZE_T*, InhIoStatusBlock*);
using FnNtOpenProcess = InhStatus (WINAPI*)(
    HANDLE*, ACCESS_MASK, InhObjectAttributes*, InhClientId*);
using FnNtOpenThread = InhStatus (WINAPI*)(
    HANDLE*, ACCESS_MASK, InhObjectAttributes*, InhClientId*);
using FnNtQueryInformationProcess = InhStatus (WINAPI*)(
    HANDLE, ULONG, void*, ULONG, ULONG*);
using FnNtDeviceIoControlFile = InhStatus (WINAPI*)(
    HANDLE, HANDLE, void*, void*, InhIoStatusBlock*, ULONG,
    void*, ULONG, void*, ULONG);
using FnNtWaitForSingleObject = InhStatus (WINAPI*)(
    HANDLE, BOOLEAN, LARGE_INTEGER*);
using FnNtQuerySystemInformation = InhStatus (WINAPI*)(
    ULONG, void*, ULONG, ULONG*);
using FnNtDelayExecution = InhStatus (WINAPI*)(BOOLEAN, LARGE_INTEGER*);
using FnNtAllocateVirtualMemory = InhStatus (WINAPI*)(
    HANDLE, void**, ULONG_PTR, SIZE_T*, ULONG, ULONG);
using FnNtFreeVirtualMemory = InhStatus (WINAPI*)(
    HANDLE, void**, SIZE_T*, ULONG);
using FnNtProtectVirtualMemory = InhStatus (WINAPI*)(
    HANDLE, void**, SIZE_T*, ULONG, ULONG*);
using FnNtQueryVirtualMemory = InhStatus (WINAPI*)(
    HANDLE, const void*, ULONG, void*, SIZE_T, SIZE_T*);
using FnNtReadVirtualMemory = InhStatus (WINAPI*)(
    HANDLE, const void*, void*, SIZE_T, SIZE_T*);

struct InhProcessorNumber
{
    USHORT Group;
    UCHAR Number;
    UCHAR Reserved;
};
static_assert(sizeof(InhProcessorNumber) == 4, "PROCESSOR_NUMBER size changed");
using FnNtGetCurrentProcessorNumberEx = InhStatus (WINAPI*)(InhProcessorNumber*);

struct InhSystemTimeOfDayInformation
{
    LARGE_INTEGER BootTime;
    LARGE_INTEGER CurrentTime;
    LARGE_INTEGER TimeZoneBias;
    ULONG TimeZoneId;
    ULONG Reserved;
};

// ---------------------------------------------------------------------------
// PEB/ntdll export resolver
// ---------------------------------------------------------------------------

inline const unsigned char* CurrentTeb()
{
    return reinterpret_cast<const unsigned char*>(NtCurrentTeb());
}

inline void* PebBase()
{
    const unsigned char* Teb = CurrentTeb();
    void* Peb = nullptr;
    std::memcpy(&Peb, Teb + 0x60, sizeof(Peb));   // x64 TEB.ProcessEnvironmentBlock
    return Peb;
}

inline uint64_t KuserSharedTime100ns(size_t Offset)
{
    // KSYSTEM_TIME is three LONGs: LowPart, High1Time, High2Time. Read until
    // the two high halves agree so a tick update cannot tear the value.
    const volatile LONG* P = reinterpret_cast<const volatile LONG*>(
        0x7FFE0000ull + Offset);
    LONG High1 = 0, Low = 0, High2 = 0;
    do
    {
        High1 = P[1];
        Low = P[0];
        High2 = P[2];
    } while (High1 != High2);
    return (static_cast<uint64_t>(static_cast<uint32_t>(High1)) << 32) |
           static_cast<uint32_t>(Low);
}

inline bool WideNameEqualsAscii(const void* Buffer, USHORT ByteLength,
                                const char* Ascii)
{
    if (!Buffer || !Ascii) return false;
    const auto* Wide = static_cast<const wchar_t*>(Buffer);
    const size_t Count = ByteLength / sizeof(wchar_t);
    for (size_t i = 0; i < Count; ++i)
    {
        wchar_t w = Wide[i];
        char a = Ascii[i];
        if (a == 0) return false;
        if (w >= L'A' && w <= L'Z') w = static_cast<wchar_t>(w + 32);
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
        if (w != static_cast<wchar_t>(static_cast<unsigned char>(a))) return false;
    }
    return Ascii[Count] == 0;
}

inline void* ModuleBase(const char* ModuleName)
{
    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    if (!Peb || !ModuleName) return nullptr;

    void* Ldr = nullptr;
    std::memcpy(&Ldr, Peb + 0x18, sizeof(Ldr));   // PEB.Ldr
    if (!Ldr) return nullptr;

    // PEB_LDR_DATA.InLoadOrderModuleList at +0x10.
    const auto* Head = reinterpret_cast<const unsigned char*>(Ldr) + 0x10;
    const void* First = nullptr;
    std::memcpy(&First, Head, sizeof(First));

    const void* Cur = First;
    for (uint32_t i = 0; i < 256 && Cur && Cur != Head; ++i)
    {
        // LDR_DATA_TABLE_ENTRY: InLoadOrderLinks at +0, DllBase at +0x30,
        // BaseDllName (UNICODE_STRING) at +0x58, its Buffer at +0x60.
        void* DllBase = nullptr;
        std::memcpy(&DllBase, static_cast<const unsigned char*>(Cur) + 0x30,
                    sizeof(DllBase));

        USHORT NameBytes = 0;
        std::memcpy(&NameBytes, static_cast<const unsigned char*>(Cur) + 0x58,
                    sizeof(NameBytes));
        void* NameBuffer = nullptr;
        std::memcpy(&NameBuffer, static_cast<const unsigned char*>(Cur) + 0x60,
                    sizeof(NameBuffer));

        if (DllBase && WideNameEqualsAscii(NameBuffer, NameBytes, ModuleName))
            return DllBase;

        const void* Next = nullptr;
        std::memcpy(&Next, Cur, sizeof(Next));
        Cur = Next;
    }
    return nullptr;
}

inline bool WideNameEqualsWide(const void* Buffer, USHORT ByteLength,
                               const wchar_t* Name)
{
    if (!Buffer || !Name) return false;
    const auto* Wide = static_cast<const wchar_t*>(Buffer);
    const size_t Count = ByteLength / sizeof(wchar_t);
    for (size_t i = 0; i < Count; ++i)
    {
        wchar_t A = Wide[i];
        wchar_t B = Name[i];
        if (!B) return false;
        if (A >= L'A' && A <= L'Z') A = static_cast<wchar_t>(A + 32);
        if (B >= L'A' && B <= L'Z') B = static_cast<wchar_t>(B + 32);
        if (A != B) return false;
    }
    return Name[Count] == 0;
}

inline void* ModuleBaseW(const wchar_t* ModuleName)
{
    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    if (!Peb || !ModuleName) return nullptr;

    void* Ldr = nullptr;
    std::memcpy(&Ldr, Peb + 0x18, sizeof(Ldr));
    if (!Ldr) return nullptr;

    const auto* Head = reinterpret_cast<const unsigned char*>(Ldr) + 0x10;
    const void* First = nullptr;
    std::memcpy(&First, Head, sizeof(First));

    const void* Cur = First;
    for (uint32_t i = 0; i < 256 && Cur && Cur != Head; ++i)
    {
        void* DllBase = nullptr;
        std::memcpy(&DllBase, static_cast<const unsigned char*>(Cur) + 0x30,
                    sizeof(DllBase));

        USHORT NameBytes = 0;
        std::memcpy(&NameBytes, static_cast<const unsigned char*>(Cur) + 0x58,
                    sizeof(NameBytes));
        void* NameBuffer = nullptr;
        std::memcpy(&NameBuffer, static_cast<const unsigned char*>(Cur) + 0x60,
                    sizeof(NameBuffer));

        if (DllBase &&
            WideNameEqualsWide(NameBuffer, NameBytes, ModuleName))
            return DllBase;

        const void* Next = nullptr;
        std::memcpy(&Next, Cur, sizeof(Next));
        Cur = Next;
    }
    return nullptr;
}

inline void* MainImageBase()
{
    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    void* Base = nullptr;
    if (Peb) std::memcpy(&Base, Peb + 0x10, sizeof(Base));
    return Base;
}

inline void* PcToFileHeader(const void* Pc, void** BaseOfImage)
{
    if (BaseOfImage) *BaseOfImage = nullptr;
    if (!Pc) return nullptr;

    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    if (!Peb) return nullptr;

    void* Ldr = nullptr;
    std::memcpy(&Ldr, Peb + 0x18, sizeof(Ldr));
    if (!Ldr) return nullptr;

    const auto* Head = static_cast<const unsigned char*>(Ldr) + 0x10;
    const void* First = nullptr;
    std::memcpy(&First, Head, sizeof(First));

    const void* Cur = First;
    const uintptr_t Address = reinterpret_cast<uintptr_t>(Pc);
    for (unsigned i = 0; i < 512 && Cur && Cur != Head; ++i)
    {
        void* DllBase = nullptr;
        std::memcpy(&DllBase, static_cast<const unsigned char*>(Cur) + 0x30,
                    sizeof(DllBase));
        ULONG ImageSize = 0;
        std::memcpy(&ImageSize, static_cast<const unsigned char*>(Cur) + 0x40,
                    sizeof(ImageSize));

        if (DllBase && ImageSize)
        {
            const uintptr_t Base = reinterpret_cast<uintptr_t>(DllBase);
            if (Address >= Base && Address < Base + ImageSize)
            {
                if (BaseOfImage) *BaseOfImage = DllBase;
                return DllBase;
            }
        }

        const void* Next = nullptr;
        std::memcpy(&Next, Cur, sizeof(Next));
        Cur = Next;
    }
    return nullptr;
}

inline void* NtdllBase()
{
    static constexpr auto kDllEnc = MiniMakeEnc("ntdll.dll");
    char dllName[sizeof(kDllEnc.b)];
    kDllEnc.Decode(dllName);
    return ModuleBase(dllName);
}

inline const IMAGE_EXPORT_DIRECTORY* ExportDirectory(void* ModuleBase,
                                                     const DWORD** Names,
                                                     const WORD** Ordinals,
                                                     const DWORD** Functions)
{
    auto* Base = static_cast<unsigned char*>(ModuleBase);
    if (!Base) return nullptr;

    const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(Base);
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

    const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(Base + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    const auto& Dir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!Dir.VirtualAddress || !Dir.Size) return nullptr;

    const auto* Exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        Base + Dir.VirtualAddress);
    if (Names) *Names = reinterpret_cast<const DWORD*>(Base + Exp->AddressOfNames);
    if (Ordinals) *Ordinals = reinterpret_cast<const WORD*>(
        Base + Exp->AddressOfNameOrdinals);
    if (Functions) *Functions = reinterpret_cast<const DWORD*>(
        Base + Exp->AddressOfFunctions);
    return Exp;
}

inline void* ResolveExportFromBase(void* ModuleBase, const char* Name)
{
    auto* Base = static_cast<unsigned char*>(ModuleBase);
    if (!Base || !Name) return nullptr;

    const DWORD* Names = nullptr;
    const WORD* Ordinals = nullptr;
    const DWORD* Functions = nullptr;
    const auto* Exp = ExportDirectory(Base, &Names, &Ordinals, &Functions);
    if (!Exp) return nullptr;

    const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(Base);
    const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        Base + Dos->e_lfanew);
    const auto& Dir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    for (DWORD i = 0; i < Exp->NumberOfNames; ++i)
    {
        const char* Candidate = reinterpret_cast<const char*>(Base + Names[i]);
        if (std::strcmp(Candidate, Name) != 0) continue;

        const DWORD Rva = Functions[Ordinals[i]];
        if (!Rva) return nullptr;
        // Forwarded exports point back into the export directory; Nt* are not.
        if (Rva >= Dir.VirtualAddress && Rva < Dir.VirtualAddress + Dir.Size)
            return nullptr;
        return Base + Rva;
    }
    return nullptr;
}

inline void* ResolveExportOrdinalFromBase(void* ModuleBase, DWORD Ordinal)
{
    auto* Base = static_cast<unsigned char*>(ModuleBase);
    if (!Base) return nullptr;

    const DWORD* Names = nullptr;
    const WORD* Ordinals = nullptr;
    const DWORD* Functions = nullptr;
    const auto* Exp = ExportDirectory(Base, &Names, &Ordinals, &Functions);
    if (!Exp) return nullptr;
    (void) Names;
    (void) Ordinals;

    if (Ordinal < Exp->Base || Ordinal - Exp->Base >= Exp->NumberOfFunctions)
        return nullptr;
    const DWORD Rva = Functions[Ordinal - Exp->Base];
    if (!Rva) return nullptr;
    return Base + Rva;
}

inline void* ResolveExport(const char* ModuleName, const char* Name)
{
    return ResolveExportFromBase(ModuleBase(ModuleName), Name);
}

inline void* ResolveNtdll(const char* Name)
{
    return MiniResolveNtdll(Name);
}

// Syscall wrappers resolve ntdll exports through the in-house PEB export walk.
inline void* ResolveSyscall(const char* Name)
{
    return MiniResolveSyscall(Name);
}

template <typename T>
inline T Resolve(const char* Name)
{
    if (!Name) return nullptr;
    // Fail closed when ntdll does not export the requested entry point.
    if (void* Fn = ResolveNtdll(Name))
        return reinterpret_cast<T>(Fn);
    return nullptr;
}

#define INH_RESOLVE_OBF(T, s) ([&]() -> T { \
    static constexpr auto kObfApiEnc = MiniMakeEnc(s); \
    char kObfApiBuf[sizeof(kObfApiEnc.b)]; \
    kObfApiEnc.Decode(kObfApiBuf); \
    return Resolve<T>(kObfApiBuf); \
}())

using FnLdrLoadDll = InhStatus (WINAPI*)(
    const wchar_t*, ULONG*, InhUnicodeString*, void**);

inline void* LoadModule(const wchar_t* Name)
{
    auto Fn = INH_RESOLVE_OBF(FnLdrLoadDll, "LdrLoadDll");
    if (!Fn || !Name) return nullptr;
    InhUnicodeString Module{};
    Module.Buffer = const_cast<wchar_t*>(Name);
    Module.Length = static_cast<USHORT>(std::wcslen(Name) * sizeof(wchar_t));
    Module.MaximumLength = static_cast<USHORT>(
        (std::wcslen(Name) + 1) * sizeof(wchar_t));
    void* Base = nullptr;
    if (Fn(nullptr, nullptr, &Module, &Base) != 0) return nullptr;
    return Base;
}

inline FnNtCreateSection NtCreateSectionFn()
{
    static FnNtCreateSection Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtCreateSection, "NtCreateSection");
    return Fn;
}

inline FnNtMapViewOfSection NtMapViewOfSectionFn()
{
    static FnNtMapViewOfSection Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtMapViewOfSection, "NtMapViewOfSection");
    return Fn;
}

inline FnNtUnmapViewOfSection NtUnmapViewOfSectionFn()
{
    static FnNtUnmapViewOfSection Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtUnmapViewOfSection, "NtUnmapViewOfSection");
    return Fn;
}

inline FnNtClose NtCloseFn()
{
    static FnNtClose Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtClose, "NtClose");
    return Fn;
}

inline FnNtSetInformationObject NtSetInformationObjectFn()
{
    static FnNtSetInformationObject Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtSetInformationObject, "NtSetInformationObject");
    return Fn;
}

inline FnNtFlushVirtualMemory NtFlushVirtualMemoryFn()
{
    static FnNtFlushVirtualMemory Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtFlushVirtualMemory, "NtFlushVirtualMemory");
    return Fn;
}

inline FnNtOpenProcess NtOpenProcessFn()
{
    static FnNtOpenProcess Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtOpenProcess, "NtOpenProcess");
    return Fn;
}

inline FnNtQueryInformationProcess NtQueryInformationProcessFn()
{
    static FnNtQueryInformationProcess Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQueryInformationProcess, "NtQueryInformationProcess");
    return Fn;
}

inline FnNtOpenThread NtOpenThreadFn()
{
    static FnNtOpenThread Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtOpenThread, "NtOpenThread");
    return Fn;
}

inline HANDLE OpenThreadById(uint32_t ThreadId, ACCESS_MASK Access)
{
    auto Fn = NtOpenThreadFn();
    if (!Fn || !ThreadId) return nullptr;

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    InhClientId Client{};
    Client.UniqueProcess = nullptr;   // NtOpenThread keys on UniqueThread
    Client.UniqueThread = reinterpret_cast<HANDLE>(
        static_cast<uintptr_t>(ThreadId));
    HANDLE Thread = nullptr;
    return Fn(&Thread, Access, &Oa, &Client) == 0 ? Thread : nullptr;
}

inline DWORD LastErrorValue()
{
    return static_cast<DWORD>(__readgsqword(0x68));   // TEB.LastErrorValue
}

inline void* TlsGetValue(DWORD Index)
{
    const auto* Teb = CurrentTeb();
    if (!Teb) return nullptr;
    if (Index < 64)
    {
        void* Value = nullptr;
        std::memcpy(&Value, Teb + 0x1480 + static_cast<size_t>(Index) * 8,
                    sizeof(Value));
        return Value;
    }

    void* Expansion = nullptr;
    std::memcpy(&Expansion, Teb + 0x1780, sizeof(Expansion));
    if (!Expansion) return nullptr;
    void* Value = nullptr;
    std::memcpy(&Value,
                static_cast<unsigned char*>(Expansion) +
                    static_cast<size_t>(Index - 64) * 8,
                sizeof(Value));
    return Value;
}

inline FnNtWaitForSingleObject NtWaitForSingleObjectFn()
{
    static FnNtWaitForSingleObject Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtWaitForSingleObject, "NtWaitForSingleObject");
    return Fn;
}

inline FnNtQuerySystemInformation NtQuerySystemInformationFn()
{
    static FnNtQuerySystemInformation Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQuerySystemInformation, "NtQuerySystemInformation");
    return Fn;
}

inline FnNtDelayExecution NtDelayExecutionFn()
{
    static FnNtDelayExecution Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtDelayExecution, "NtDelayExecution");
    return Fn;
}

inline uint32_t CurrentProcessId()
{
    const auto* Teb = CurrentTeb();
    uint64_t Value = 0;
    std::memcpy(&Value, Teb + 0x40, sizeof(Value));   // TEB.ClientId.UniqueProcess
    return static_cast<uint32_t>(Value);
}

inline uint32_t CurrentThreadId()
{
    const auto* Teb = CurrentTeb();
    uint64_t Value = 0;
    std::memcpy(&Value, Teb + 0x48, sizeof(Value));   // TEB.ClientId.UniqueThread
    return static_cast<uint32_t>(Value);
}

inline uint64_t UpTimeMs()
{
    return KuserSharedTime100ns(0x8) / 10000;
}

inline void SleepMs(uint32_t Milliseconds)
{
    auto Fn = NtDelayExecutionFn();
    if (!Fn || Milliseconds == 0) return;
    LARGE_INTEGER Interval{};
    Interval.QuadPart = -static_cast<LONGLONG>(Milliseconds) * 10000LL;
    Fn(FALSE, &Interval);
}

inline FnNtAllocateVirtualMemory NtAllocateVirtualMemoryFn()
{
    static FnNtAllocateVirtualMemory Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtAllocateVirtualMemory, "NtAllocateVirtualMemory");
    return Fn;
}

inline FnNtFreeVirtualMemory NtFreeVirtualMemoryFn()
{
    static FnNtFreeVirtualMemory Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtFreeVirtualMemory, "NtFreeVirtualMemory");
    return Fn;
}

inline FnNtProtectVirtualMemory NtProtectVirtualMemoryFn()
{
    static FnNtProtectVirtualMemory Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtProtectVirtualMemory, "NtProtectVirtualMemory");
    return Fn;
}

inline void* AllocVirtual(size_t Size, ULONG Protect, bool TopDown)
{
    auto Fn = NtAllocateVirtualMemoryFn();
    if (!Fn || !Size) return nullptr;
    void* Base = nullptr;
    SIZE_T Region = static_cast<SIZE_T>(Size);
    ULONG Type = MEM_COMMIT | MEM_RESERVE | (TopDown ? MEM_TOP_DOWN : 0);
    if (Fn(CurrentProcessHandle(), &Base, 0, &Region, Type, Protect) != 0)
        return nullptr;
    return Base;
}

inline bool FreeVirtual(void* Base)
{
    auto Fn = NtFreeVirtualMemoryFn();
    if (!Fn || !Base) return false;
    SIZE_T Region = 0;
    return Fn(CurrentProcessHandle(), &Base, &Region, MEM_RELEASE) == 0;
}

inline bool ProtectVirtual(void* Base, size_t Size, ULONG Protect, ULONG* Old)
{
    auto Fn = NtProtectVirtualMemoryFn();
    if (!Fn || !Base || !Size) return false;
    void* Address = Base;
    SIZE_T Region = static_cast<SIZE_T>(Size);
    ULONG Previous = 0;
    if (Fn(CurrentProcessHandle(), &Address, &Region, Protect, &Previous) != 0)
        return false;
    if (Old) *Old = Previous;
    return true;
}

inline void* AllocVirtualEx(size_t Size, ULONG Type, ULONG Protect,
                            void* Preferred, bool TopDown)
{
    auto Fn = NtAllocateVirtualMemoryFn();
    if (!Fn || !Size) return nullptr;
    void* Base = Preferred;
    SIZE_T Region = static_cast<SIZE_T>(Size);
    ULONG Flags = Type | (TopDown ? MEM_TOP_DOWN : 0);
    if (Fn(CurrentProcessHandle(), &Base, 0, &Region, Flags, Protect) != 0)
        return nullptr;
    return Base;
}

inline void* ReserveVirtual(size_t Size, ULONG Protect)
{
    return AllocVirtualEx(Size, MEM_RESERVE, Protect, nullptr, false);
}

inline bool CommitVirtual(void* Base, size_t Size, ULONG Protect)
{
    return AllocVirtualEx(Size, MEM_COMMIT, Protect, Base, false) == Base;
}

inline FnNtQueryVirtualMemory NtQueryVirtualMemoryFn()
{
    static FnNtQueryVirtualMemory Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQueryVirtualMemory, "NtQueryVirtualMemory");
    return Fn;
}

inline SIZE_T QueryVirtual(const void* Address, MEMORY_BASIC_INFORMATION* Buffer,
                           SIZE_T Length)
{
    auto Fn = NtQueryVirtualMemoryFn();
    if (!Fn || !Buffer) return 0;
    SIZE_T Returned = 0;
    if (Fn(CurrentProcessHandle(), Address, 0 /* MemoryBasicInformation */,
           Buffer, Length, &Returned) != 0)
        return 0;
    return Returned;
}

inline FnNtReadVirtualMemory NtReadVirtualMemoryFn()
{
    static FnNtReadVirtualMemory Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtReadVirtualMemory, "NtReadVirtualMemory");
    return Fn;
}

// ---------------------------------------------------------------------------
// Thread/event wrappers (CreateThread/CreateEvent/SetEvent/SwitchToThread)
// ---------------------------------------------------------------------------

using FnNtCreateEvent = InhStatus (WINAPI*)(HANDLE*, ACCESS_MASK,
                                           InhObjectAttributes*, ULONG, BOOLEAN);
using FnNtSetEvent = InhStatus (WINAPI*)(HANDLE, LONG*);
using FnNtYieldExecution = InhStatus (WINAPI*)();
using FnNtCreateThreadEx = InhStatus (WINAPI*)(
    HANDLE*, ACCESS_MASK, InhObjectAttributes*, HANDLE, void*, void*,
    ULONG, SIZE_T, SIZE_T, SIZE_T, void*);
using FnNtQueryInformationThread = InhStatus (WINAPI*)(HANDLE, ULONG, void*,
                                                       ULONG, ULONG*);

constexpr ACCESS_MASK kEventAllAccess = 0x1F0003;
constexpr ACCESS_MASK kThreadAllAccess = 0x1FFFFF;
constexpr ULONG kSynchronizationEvent = 1;
constexpr ULONG kNotificationEvent = 0;
constexpr ULONG kThreadBasicInformation = 0;

struct InhThreadBasicInformation
{
    InhStatus ExitStatus;
    void* TebBaseAddress;
    InhClientId ClientId;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
};
static_assert(sizeof(InhThreadBasicInformation) == 0x30,
              "THREAD_BASIC_INFORMATION size changed");

inline FnNtCreateEvent NtCreateEventFn()
{
    static FnNtCreateEvent Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtCreateEvent, "NtCreateEvent");
    return Fn;
}

inline FnNtSetEvent NtSetEventFn()
{
    static FnNtSetEvent Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtSetEvent, "NtSetEvent");
    return Fn;
}

inline FnNtYieldExecution NtYieldExecutionFn()
{
    static FnNtYieldExecution Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtYieldExecution, "NtYieldExecution");
    return Fn;
}

inline FnNtGetCurrentProcessorNumberEx NtGetCurrentProcessorNumberExFn()
{
    static FnNtGetCurrentProcessorNumberEx Fn = nullptr;
    if (!Fn)
        Fn = INH_RESOLVE_OBF(FnNtGetCurrentProcessorNumberEx,
                             "NtGetCurrentProcessorNumberEx");
    return Fn;
}

inline bool CurrentProcessorNumber(InhProcessorNumber* Out)
{
    if (!Out) return false;
    auto Fn = NtGetCurrentProcessorNumberExFn();
    if (!Fn) return false;
    InhProcessorNumber Value{};
    if (Fn(&Value) != 0) return false;
    *Out = Value;
    return true;
}

inline FnNtCreateThreadEx NtCreateThreadExFn()
{
    static FnNtCreateThreadEx Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtCreateThreadEx, "NtCreateThreadEx");
    return Fn;
}

inline FnNtQueryInformationThread NtQueryInformationThreadFn()
{
    static FnNtQueryInformationThread Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQueryInformationThread, "NtQueryInformationThread");
    return Fn;
}

inline HANDLE CreateEvent(bool ManualReset, bool InitialState)
{
    auto Fn = NtCreateEventFn();
    if (!Fn) return nullptr;
    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    HANDLE Event = nullptr;
    const ULONG Type = ManualReset ? kNotificationEvent : kSynchronizationEvent;
    if (Fn(&Event, kEventAllAccess, &Oa, Type,
           InitialState ? TRUE : FALSE) != 0)
        return nullptr;
    return Event;
}

inline bool SetEvent(HANDLE Event)
{
    auto Fn = NtSetEventFn();
    return Fn && Event && Fn(Event, nullptr) == 0;
}

// Create a named notification event in the object namespace. Returns the event
// handle, or nullptr with *AlreadyExists set when another process already owns
// the name. The handle is released by the kernel on process exit.
inline HANDLE CreateNamedEvent(const wchar_t* Name, bool* AlreadyExists)
{
    if (AlreadyExists) *AlreadyExists = false;
    auto Fn = NtCreateEventFn();
    if (!Fn || !Name || !*Name) return nullptr;

    InhUnicodeString NameStr{};
    NameStr.Buffer = const_cast<wchar_t*>(Name);
    NameStr.Length = static_cast<USHORT>(std::wcslen(Name) * sizeof(wchar_t));
    NameStr.MaximumLength = static_cast<USHORT>(NameStr.Length + sizeof(wchar_t));

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &NameStr;
    Oa.Attributes = 0x40;   // OBJ_CASE_INSENSITIVE

    HANDLE Event = nullptr;
    const InhStatus Status = Fn(&Event, kEventAllAccess, &Oa,
                                kNotificationEvent, FALSE);
    if (Status == (InhStatus) 0xC0000035)   // STATUS_OBJECT_NAME_COLLISION
    {
        if (AlreadyExists) *AlreadyExists = true;
        return nullptr;
    }
    if (Status != 0 || !Event) return nullptr;
    return Event;
}

inline void YieldExecution()
{
    auto Fn = NtYieldExecutionFn();
    if (Fn) Fn();
}

inline bool QueryThreadBasic(HANDLE Thread, InhThreadBasicInformation* Info)
{
    auto Fn = NtQueryInformationThreadFn();
    if (!Fn || !Thread || !Info) return false;
    ULONG Returned = 0;
    return Fn(Thread, kThreadBasicInformation, Info, sizeof(*Info),
              &Returned) == 0;
}

inline HANDLE CreateThread(void* StartRoutine, void* Argument,
                           DWORD* ThreadIdOut)
{
    auto Fn = NtCreateThreadExFn();
    if (!Fn || !StartRoutine) return nullptr;

    HANDLE Thread = nullptr;
    const InhStatus Status = Fn(
        &Thread, kThreadAllAccess, nullptr, CurrentProcessHandle(),
        StartRoutine, Argument, 0, 0, 0, 0, nullptr);
    if (Status != 0 || !Thread) return nullptr;

    if (ThreadIdOut)
    {
        InhThreadBasicInformation Info{};
        *ThreadIdOut = QueryThreadBasic(Thread, &Info)
            ? static_cast<uint32_t>(reinterpret_cast<uintptr_t>(
                  Info.ClientId.UniqueThread))
            : 0;
    }
    return Thread;
}

inline bool QueryThreadExitStatus(HANDLE Thread, DWORD* ExitCode)
{
    InhThreadBasicInformation Info{};
    if (!QueryThreadBasic(Thread, &Info) || !ExitCode) return false;
    *ExitCode = static_cast<uint32_t>(Info.ExitStatus);
    return true;
}

inline FnNtDeviceIoControlFile NtDeviceIoControlFileFn()
{
    static FnNtDeviceIoControlFile Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtDeviceIoControlFile, "NtDeviceIoControlFile");
    return Fn;
}

// Small in-house NTSTATUS -> Win32 mapping for the statuses the loader and
// client generate. Unmapped values fall back to ERROR_MR_MID_NOT_FOUND.
inline DWORD NtStatusToDosError(InhStatus Status)
{
    switch (static_cast<uint32_t>(Status))
    {
    case 0x00000000: return 0;
    case 0xC0000001: return 31;    // ERROR_GEN_FAILURE
    case 0xC0000002: return 1;     // ERROR_INVALID_FUNCTION
    case 0xC0000004: return 122;   // ERROR_INSUFFICIENT_BUFFER
    case 0xC0000005: return 5;     // ERROR_ACCESS_DENIED
    case 0xC000000D: return 87;    // ERROR_INVALID_PARAMETER
    case 0xC0000010: return 1;     // ERROR_INVALID_FUNCTION
    case 0xC0000011: return 38;    // ERROR_HANDLE_EOF
    case 0xC0000017: return 8;     // ERROR_NOT_ENOUGH_MEMORY
    case 0xC0000022: return 5;     // ERROR_ACCESS_DENIED
    case 0xC0000023: return 122;   // ERROR_INSUFFICIENT_BUFFER
    case 0xC0000033: return 123;   // ERROR_INVALID_NAME
    case 0xC0000034: return 2;     // ERROR_FILE_NOT_FOUND
    case 0xC0000035: return 183;   // ERROR_ALREADY_EXISTS
    case 0xC000003A: return 3;     // ERROR_PATH_NOT_FOUND
    case 0xC0000043: return 32;    // ERROR_SHARING_VIOLATION
    case 0xC0000061: return 1314;  // ERROR_PRIVILEGE_NOT_HELD
    case 0xC000006D: return 1326;  // ERROR_LOGON_FAILURE
    case 0xC000006E: return 1327;
    case 0xC000006F: return 1328;
    case 0xC0000070: return 1329;
    case 0xC0000071: return 1330;
    case 0xC0000072: return 1331;  // ERROR_ACCOUNT_DISABLED
    case 0xC000007F: return 112;   // ERROR_DISK_FULL
    case 0xC000009A: return 1450;  // ERROR_NO_SYSTEM_RESOURCES
    case 0xC00000BB: return 50;    // ERROR_NOT_SUPPORTED
    case 0xC000010E: return 183;   // ERROR_ALREADY_EXISTS
    case 0xC0000135: return 126;   // ERROR_MOD_NOT_FOUND
    case 0xC0000142: return 1114;  // ERROR_DLL_INIT_FAILED
    default: return 317;           // ERROR_MR_MID_NOT_FOUND
    }
}

inline void SetLastErrorValue(DWORD Value)
{
    __writegsqword(0x68, Value);   // TEB.LastErrorValue
}

// Win32-compatible wrapper around NtReadVirtualMemory. The caller must already
// hold PROCESS_VM_READ on the target process.
inline BOOL ReadProcessMemory(HANDLE Process, const void* Base, void* Buffer,
                              SIZE_T Size, SIZE_T* Read)
{
    auto Fn = NtReadVirtualMemoryFn();
    if (Read) *Read = 0;
    if (!Fn || !Process || !Buffer)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    SIZE_T Got = 0;
    const InhStatus Status = Fn(Process, Base, Buffer, Size, &Got);
    if (Read) *Read = Got;
    if (Status < 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return FALSE;
    }
    return TRUE;
}

// Win32-compatible wrapper: BOOL result, bytes returned, last error on failure.
inline BOOL DeviceIoControl(HANDLE Device, DWORD Code, void* Input,
                            DWORD InputSize, void* Output, DWORD OutputSize,
                            DWORD* Returned, void* /*Overlapped*/ = nullptr)
{
    auto Fn = NtDeviceIoControlFileFn();
    if (!Fn || !Device) return FALSE;

    InhIoStatusBlock Io{};
    const InhStatus Status = Fn(Device, nullptr, nullptr, nullptr, &Io, Code,
                                Input, InputSize, Output, OutputSize);
    if (Returned) *Returned = static_cast<DWORD>(Io.Information);
    if (Status < 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return FALSE;
    }
    return TRUE;
}

inline InhStatus WaitForObject(HANDLE Handle, uint32_t TimeoutMs)
{
    auto Fn = NtWaitForSingleObjectFn();
    if (!Fn || !Handle) return (InhStatus) 0xC0000001;
    LARGE_INTEGER Timeout{};
    LARGE_INTEGER* TimeoutPtr = nullptr;
    if (TimeoutMs != 0xFFFFFFFFu)
    {
        Timeout.QuadPart = -static_cast<LONGLONG>(TimeoutMs) * 10000LL;
        TimeoutPtr = &Timeout;
    }
    return Fn(Handle, FALSE, TimeoutPtr);
}

// ---------------------------------------------------------------------------
// Section wrappers
// ---------------------------------------------------------------------------

inline HANDLE CreatePagefileSection(uint64_t Size)
{
    auto Fn = NtCreateSectionFn();
    if (!Fn || !Size)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    LARGE_INTEGER Maximum{};
    Maximum.QuadPart = static_cast<LONGLONG>(Size);
    HANDLE Section = nullptr;
    const InhStatus Status = Fn(&Section, kSectionAllAccess, &Oa, &Maximum,
                                PAGE_READWRITE, kSecCommit, nullptr);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return Section;
}

inline void* MapSection(HANDLE Section, uint64_t Size, ULONG Protect)
{
    auto Fn = NtMapViewOfSectionFn();
    if (!Fn || !Section)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    void* Base = nullptr;
    SIZE_T ViewSize = static_cast<SIZE_T>(Size);
    const InhStatus Status = Fn(Section, CurrentProcessHandle(), &Base, 0, 0, nullptr,
                                &ViewSize, kViewUnmap, 0, Protect);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return Base;
}

inline bool UnmapSection(void* Base)
{
    auto Fn = NtUnmapViewOfSectionFn();
    if (!Fn || !Base)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return false;
    }
    const InhStatus Status = Fn(CurrentProcessHandle(), Base);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return false;
    }
    return true;
}

inline bool CloseNtHandle(HANDLE Handle)
{
    auto Fn = NtCloseFn();
    return Fn && Handle && Fn(Handle) == 0;
}

inline bool SetHandleInherit(HANDLE Handle)
{
    auto Fn = NtSetInformationObjectFn();
    if (!Fn || !Handle)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return false;
    }
    InhObjectHandleFlags Flags{};
    Flags.Inherit = TRUE;
    Flags.ProtectFromClose = FALSE;
    const InhStatus Status =
        Fn(Handle, kObjectHandleFlagInformation, &Flags, sizeof(Flags));
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return false;
    }
    return true;
}

inline bool FlushSection(void* Base, uint64_t Size)
{
    auto Fn = NtFlushVirtualMemoryFn();
    if (!Fn || !Base)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return false;
    }
    void* Address = Base;
    SIZE_T Length = static_cast<SIZE_T>(Size);
    InhIoStatusBlock Io{};
    const InhStatus Status = Fn(CurrentProcessHandle(), &Address, &Length, &Io);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Process query wrappers
// ---------------------------------------------------------------------------

inline HANDLE OpenProcessById(uint32_t Pid, ACCESS_MASK Access)
{
    auto Fn = NtOpenProcessFn();
    if (!Fn || !Pid)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    InhClientId Client{};
    Client.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(Pid));
    Client.UniqueThread = nullptr;
    HANDLE Process = nullptr;
    const InhStatus Status = Fn(&Process, Access, &Oa, &Client);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return Process;
}

inline bool QueryProcessCreateTime(HANDLE Process, uint64_t* CreateTime)
{
    auto Fn = NtQueryInformationProcessFn();
    if (!Fn || !Process || !CreateTime)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return false;
    }

    InhKernelUserTimes Times{};
    ULONG Returned = 0;
    const InhStatus Status = Fn(Process, kProcessTimes, &Times, sizeof(Times),
                                &Returned);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return false;
    }
    *CreateTime = static_cast<uint64_t>(Times.CreateTime.QuadPart);
    if (*CreateTime == 0)
    {
        SetLastErrorValue(ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Token/privilege wrappers
// ---------------------------------------------------------------------------

using FnNtOpenProcessToken = InhStatus (WINAPI*)(HANDLE, ACCESS_MASK, HANDLE*);
using FnNtQueryInformationToken = InhStatus (WINAPI*)(HANDLE, ULONG, void*,
                                                      ULONG, ULONG*);
using FnNtAdjustPrivilegesToken = InhStatus (WINAPI*)(HANDLE, BOOLEAN, void*,
                                                      ULONG, void*, ULONG*);

constexpr InhStatus kStatusNotAllAssigned = (InhStatus) 0x0000016A;
constexpr ULONG kTokenElevationInformation = 20;

struct InhTokenElevation
{
    ULONG TokenIsElevated;
};

inline FnNtOpenProcessToken NtOpenProcessTokenFn()
{
    static FnNtOpenProcessToken Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtOpenProcessToken, "NtOpenProcessToken");
    return Fn;
}

inline FnNtQueryInformationToken NtQueryInformationTokenFn()
{
    static FnNtQueryInformationToken Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQueryInformationToken, "NtQueryInformationToken");
    return Fn;
}

inline FnNtAdjustPrivilegesToken NtAdjustPrivilegesTokenFn()
{
    static FnNtAdjustPrivilegesToken Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtAdjustPrivilegesToken, "NtAdjustPrivilegesToken");
    return Fn;
}

inline HANDLE OpenProcessToken(HANDLE Process, ACCESS_MASK Access)
{
    auto Fn = NtOpenProcessTokenFn();
    if (!Fn)
    {
        SetLastErrorValue(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    HANDLE Token = nullptr;
    const InhStatus Status = Fn(Process, Access, &Token);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return Token;
}

inline bool QueryTokenElevation(HANDLE Token)
{
    auto Fn = NtQueryInformationTokenFn();
    if (!Fn || !Token) return false;
    InhTokenElevation Elevation{};
    ULONG Returned = 0;
    if (Fn(Token, kTokenElevationInformation, &Elevation,
           sizeof(Elevation), &Returned) != 0)
        return false;
    return Elevation.TokenIsElevated != 0;
}

inline bool AsciiEqualsNoCase(const char* A, const char* B)
{
    if (!A || !B) return false;
    while (*A && *B)
    {
        char X = *A++;
        char Y = *B++;
        if (X >= 'A' && X <= 'Z') X = static_cast<char>(X + 32);
        if (Y >= 'A' && Y <= 'Z') Y = static_cast<char>(Y + 32);
        if (X != Y) return false;
    }
    return *A == 0 && *B == 0;
}

// The loader only enables these two privileges (provider service load and
// configured reader device access). Keep the table to the used LUIDs so unused
// privilege names do not ship in the loader's .rdata.
inline bool LookupPrivilegeLuid(const char* Name, uint32_t* LowPart)
{
    if (!Name || !LowPart) return false;
    const char* loadPrivName = PrivilegeName(false);
    const char* debugPrivName = PrivilegeName(true);
    if (AsciiEqualsNoCase(Name, loadPrivName))
    {
        *LowPart = 10;
        return true;
    }
    if (AsciiEqualsNoCase(Name, debugPrivName))
    {
        *LowPart = 20;
        return true;
    }
    return false;
}

inline InhStatus AdjustTokenPrivilege(HANDLE Token, uint32_t LuidLow,
                                      bool Enable)
{
    auto Fn = NtAdjustPrivilegesTokenFn();
    if (!Fn || !Token) return (InhStatus) 0xC0000001;

    TOKEN_PRIVILEGES Tp{};
    Tp.PrivilegeCount = 1;
    Tp.Privileges[0].Luid.LowPart = LuidLow;
    Tp.Privileges[0].Luid.HighPart = 0;
    Tp.Privileges[0].Attributes = Enable ? SE_PRIVILEGE_ENABLED : 0;
    return Fn(Token, FALSE, &Tp, sizeof(Tp), nullptr, nullptr);
}

} // namespace inh
} // namespace mapload
