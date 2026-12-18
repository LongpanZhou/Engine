#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_system.h - PEB environment, kernel module list,
// standard handles, and registry value reads through ntdll entry points.
//
// Removes GetEnvironmentVariableA, EnumDeviceDrivers/GetDeviceDriverBaseNameA,
// GetStdHandle, and RegOpenKeyExW/RegQueryValueExW/RegCloseKey from the loader
// IAT. NtQuerySystemInformation and the registry Nt* calls are resolved from
// the PEB loader list in inhouse_ntdll.h.
// ---------------------------------------------------------------------------
#include "inhouse_ntdll.h"
#include "inhouse_slist.h"
#include "inhouse_cpu.h"
#include "obfuscated_literal.h"
#include <intrin.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace mapload {
namespace inh {

// ---------------------------------------------------------------------------
// Environment (PEB -> RTL_USER_PROCESS_PARAMETERS -> Environment)
// ---------------------------------------------------------------------------

inline const wchar_t* ProcessEnvironmentBlock()
{
    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    if (!Peb) return nullptr;
    void* Parameters = nullptr;
    std::memcpy(&Parameters, Peb + 0x20, sizeof(Parameters)); // ProcessParameters
    if (!Parameters) return nullptr;
    const wchar_t* Environment = nullptr;
    std::memcpy(&Environment, static_cast<unsigned char*>(Parameters) + 0x80,
                sizeof(Environment));
    return Environment;
}

inline unsigned char* ProcessParameters()
{
    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    if (!Peb) return nullptr;
    void* Parameters = nullptr;
    std::memcpy(&Parameters, Peb + 0x20, sizeof(Parameters));
    return static_cast<unsigned char*>(Parameters);
}

inline bool AsciiPrefixNoCase(const char* Text, const char* Prefix)
{
    if (!Text || !Prefix) return false;
    while (*Prefix)
    {
        char A = *Text++;
        char B = *Prefix++;
        if (!A) return false;
        if (A >= 'A' && A <= 'Z') A = static_cast<char>(A + 32);
        if (B >= 'A' && B <= 'Z') B = static_cast<char>(B + 32);
        if (A != B) return false;
    }
    return true;
}

// Returns the value length excluding the terminator; 0 when absent. The copy
// is ASCII and null-terminated. Truncation still returns the full length, like
// GetEnvironmentVariableA.
inline size_t GetEnvironmentVariableA(const char* Name, char* Buffer, size_t Size)
{
    if (!Name || !Buffer || Size == 0) return 0;
    Buffer[0] = 0;

    const wchar_t* Cur = ProcessEnvironmentBlock();
    if (!Cur) return 0;

    const size_t NameLength = std::strlen(Name);
    const wchar_t* Limit = Cur + 0x40000;   // 256 Ki wchar safety bound
    while (Cur < Limit && *Cur)
    {
        const wchar_t* Eq = Cur;
        while (Eq < Limit && *Eq && *Eq != L'=') ++Eq;
        if (Eq >= Limit) break;

        bool Match = (*Eq == L'=') && (static_cast<size_t>(Eq - Cur) == NameLength);
        for (size_t i = 0; Match && i < NameLength; ++i)
        {
            wchar_t A = Cur[i];
            char B = Name[i];
            if (A >= L'A' && A <= L'Z') A = static_cast<wchar_t>(A + 32);
            if (B >= 'A' && B <= 'Z') B = static_cast<char>(B + 32);
            if (A != static_cast<wchar_t>(static_cast<unsigned char>(B)))
                Match = false;
        }

        if (Match)
        {
            const wchar_t* Value = Eq + 1;
            const wchar_t* End = Value;
            while (End < Limit && *End) ++End;
            const size_t Length = static_cast<size_t>(End - Value);
            const size_t Copy = Length < Size - 1 ? Length : Size - 1;
            for (size_t i = 0; i < Copy; ++i)
            {
                const wchar_t Ch = Value[i];
                Buffer[i] = (Ch >= 0x20 && Ch < 0x7F)
                    ? static_cast<char>(Ch) : '?';
            }
            Buffer[Copy] = 0;
            return Length;
        }

        const wchar_t* Next = Eq;
        while (Next < Limit && *Next) ++Next;
        Cur = Next + 1;
    }
    return 0;
}

// GetStdHandle replacement. The standard handles are part of the process
// parameters block; this reads the same three values the API returns.
inline HANDLE GetStdHandle(DWORD Which)
{
    const unsigned char* Params = ProcessParameters();
    if (!Params) return nullptr;

    size_t Offset = 0;
    switch (Which)
    {
    case (DWORD) -10: Offset = 0x20; break;   // STD_INPUT_HANDLE
    case (DWORD) -11: Offset = 0x28; break;   // STD_OUTPUT_HANDLE
    case (DWORD) -12: Offset = 0x30; break;   // STD_ERROR_HANDLE
    default: return nullptr;
    }

    HANDLE Handle = nullptr;
    std::memcpy(&Handle, Params + Offset, sizeof(Handle));
    return Handle;
}

// ---------------------------------------------------------------------------
// Kernel module list (NtQuerySystemInformation SystemModuleInformation = 11)
// ---------------------------------------------------------------------------

struct InhRtlProcessModuleInformation
{
    void* Section;
    void* MappedBase;
    void* ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
};
static_assert(sizeof(InhRtlProcessModuleInformation) == 0x128,
              "RTL_PROCESS_MODULE_INFORMATION size changed");

constexpr ULONG kSystemModuleInformation = 11;
constexpr InhStatus kStatusInfoLengthMismatch = (InhStatus) 0xC0000004;

inline bool QueryKernelModules(
    std::vector<InhRtlProcessModuleInformation>& Modules)
{
    auto Fn = NtQuerySystemInformationFn();
    if (!Fn) return false;
    Modules.clear();

    ULONG Size = 0x10000;
    std::vector<uint8_t> Buffer;
    for (int Attempt = 0; Attempt < 8; ++Attempt)
    {
        Buffer.assign(Size, 0);
        ULONG Returned = 0;
        const InhStatus Status = Fn(kSystemModuleInformation, Buffer.data(),
                                    Size, &Returned);
        if (Status == 0)
        {
            ULONG Count = 0;
            std::memcpy(&Count, Buffer.data(), sizeof(Count));
            const size_t Header = 8;   // ULONG + alignment
            if (Count == 0 ||
                Header + static_cast<size_t>(Count) *
                    sizeof(InhRtlProcessModuleInformation) > Size)
                return false;
            Modules.resize(Count);
            std::memcpy(Modules.data(), Buffer.data() + Header,
                        static_cast<size_t>(Count) *
                            sizeof(InhRtlProcessModuleInformation));
            return true;
        }
        if (Status != kStatusInfoLengthMismatch) return false;
        if (Returned <= Size || Returned > 0x4000000) return false;
        Size = Returned + 0x1000;
    }
    return false;
}

// Find the kernel image by filename prefix (ntoskrnl*.exe / ntkrnl*.exe).
inline bool FindKernelModule(char* NameOut, size_t NameCapacity,
                             uint64_t* BaseOut, uint32_t* SizeOut)
{
    std::vector<InhRtlProcessModuleInformation> Modules;
    if (!QueryKernelModules(Modules)) return false;
    MINI_DECODE_STR(ntoskrnlName, "ntoskrnl");
    MINI_DECODE_STR(ntkrnlName, "ntkrnl");

    for (const auto& Module : Modules)
    {
        if (!Module.ImageBase || Module.OffsetToFileName >= sizeof(Module.FullPathName))
            continue;
        const char* Name = reinterpret_cast<const char*>(
            Module.FullPathName + Module.OffsetToFileName);
        if (!AsciiPrefixNoCase(Name, ntoskrnlName) &&
            !AsciiPrefixNoCase(Name, ntkrnlName))
            continue;

        if (NameOut && NameCapacity)
        {
            size_t i = 0;
            for (; i + 1 < NameCapacity && Name[i]; ++i) NameOut[i] = Name[i];
            NameOut[i] = 0;
        }
        if (BaseOut) *BaseOut = static_cast<uint64_t>(
            reinterpret_cast<uintptr_t>(Module.ImageBase));
        if (SizeOut) *SizeOut = Module.ImageSize;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Registry dwords (NtOpenKey / NtQueryValueKey / NtClose)
// ---------------------------------------------------------------------------

using FnNtOpenKey = InhStatus (WINAPI*)(HANDLE*, ACCESS_MASK, InhObjectAttributes*);
using FnNtQueryValueKey = InhStatus (WINAPI*)(HANDLE, InhUnicodeString*,
                                              ULONG, void*, ULONG, ULONG*);

constexpr ACCESS_MASK kKeyRead = 0x20019;
constexpr ULONG kKeyValuePartialInformation = 2;
constexpr ULONG kRegDword = 4;

inline FnNtOpenKey NtOpenKeyFn()
{
    static FnNtOpenKey Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtOpenKey, "NtOpenKey");
    return Fn;
}

inline FnNtQueryValueKey NtQueryValueKeyFn()
{
    static FnNtQueryValueKey Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQueryValueKey, "NtQueryValueKey");
    return Fn;
}

inline bool QueryRegistryDword(const wchar_t* SubKey, const wchar_t* ValueName,
                               uint32_t* Out)
{
    auto OpenKey = NtOpenKeyFn();
    auto QueryValue = NtQueryValueKeyFn();
    if (!OpenKey || !QueryValue || !SubKey || !ValueName || !Out)
        return false;

    wchar_t Path[512];
    MAPLOAD_OBF_W(kMachinePrefix, L"\\Registry\\Machine\\");
    const std::wstring Prefix = kMachinePrefix.WStr();
    const size_t PrefixLength = Prefix.size();
    size_t SubLength = 0;
    while (SubKey[SubLength]) ++SubLength;
    if (PrefixLength + SubLength + 1 >= sizeof(Path) / sizeof(Path[0]))
        return false;
    std::memcpy(Path, Prefix.data(), PrefixLength * sizeof(wchar_t));
    std::memcpy(Path + PrefixLength, SubKey,
                (SubLength + 1) * sizeof(wchar_t));

    InhUnicodeString KeyName{};
    KeyName.Buffer = Path;
    KeyName.Length = static_cast<USHORT>(SubLength * sizeof(wchar_t) +
                                        PrefixLength * sizeof(wchar_t));
    KeyName.MaximumLength = static_cast<USHORT>(KeyName.Length + sizeof(wchar_t));

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &KeyName;

    HANDLE Key = nullptr;
    if (OpenKey(&Key, kKeyRead, &Oa) != 0 || !Key) return false;

    InhUnicodeString Value{};
    Value.Buffer = const_cast<wchar_t*>(ValueName);
    Value.Length = static_cast<USHORT>(std::wcslen(ValueName) * sizeof(wchar_t));
    Value.MaximumLength = static_cast<USHORT>(Value.Length + sizeof(wchar_t));

    uint8_t Buffer[0x100] = {};
    ULONG Returned = 0;
    const InhStatus Status = QueryValue(Key, &Value, kKeyValuePartialInformation,
                                        Buffer, sizeof(Buffer), &Returned);
    CloseNtHandle(Key);
    if (Status != 0) return false;

    uint32_t Type = 0, DataLength = 0;
    std::memcpy(&Type, Buffer + 4, sizeof(Type));
    std::memcpy(&DataLength, Buffer + 8, sizeof(DataLength));
    if (Type != kRegDword || DataLength < sizeof(uint32_t)) return false;
    std::memcpy(Out, Buffer + 12, sizeof(uint32_t));
    return true;
}

// ---------------------------------------------------------------------------
// Time, SList and startup-info support (no KERNEL32 imports)
// ---------------------------------------------------------------------------

inline void GetSystemTimeAsFileTime(FILETIME* Out)
{
    if (!Out) return;
    const uint64_t Time = KuserSharedTime100ns(0x14);   // KUSER_SHARED_DATA.SystemTime
    Out->dwLowDateTime = static_cast<DWORD>(Time);
    Out->dwHighDateTime = static_cast<DWORD>(Time >> 32);
}

inline void InitializeSListHead(void* Head)
{
    SlistInitialize(Head);
}

inline void* InterlockedPushEntrySList(void* Head, void* Entry)
{
    return SlistPush(Head, Entry);
}

inline void* InterlockedFlushSList(void* Head)
{
    return SlistFlush(Head);
}

struct InhQpcState
{
    uint64_t TscBase;
    uint64_t TscPerSec;
    volatile long Init;
};

inline InhQpcState& QpcState()
{
    static InhQpcState State{};
    return State;
}

inline uint64_t ReadTsc()
{
    unsigned int Aux = 0;
    return __rdtscp(&Aux);
}

inline BOOL QueryPerformanceCounter(LARGE_INTEGER* Count)
{
    if (!Count) return FALSE;
    InhQpcState& State = QpcState();

    if (_InterlockedCompareExchange(
            const_cast<volatile long*>(&State.Init), 1, 0) == 0)
    {
        uint64_t T0 = KuserSharedTime100ns(0x8);   // InterruptTime
        uint64_t C0 = ReadTsc();
        uint64_t T1 = T0;
        uint64_t C1 = C0;
        // Calibrate over at least 10 ms. The loop is bounded so a broken
        // counter cannot hang startup.
        for (int i = 0; i < 200000 && (T1 - T0) < 100000; ++i)
        {
            T1 = KuserSharedTime100ns(0x8);
            C1 = ReadTsc();
        }
        if (T1 > T0 && C1 > C0)
        {
            State.TscBase = C0;
            State.TscPerSec =
                (C1 - C0) * 10000000ull / (T1 - T0);
        }
        _InterlockedExchange(const_cast<volatile long*>(&State.Init), 2);
    }
    else
    {
        while (State.Init != 2) _mm_pause();
    }

    if (!State.TscPerSec) { Count->QuadPart = 0; return FALSE; }
    const uint64_t Delta = ReadTsc() - State.TscBase;
    const uint64_t Seconds = Delta / State.TscPerSec;
    const uint64_t Remainder = Delta % State.TscPerSec;
    Count->QuadPart = static_cast<LONGLONG>(
        Seconds * 10000000ull + Remainder * 10000000ull / State.TscPerSec);
    return TRUE;
}

inline void GetStartupInfoW(LPSTARTUPINFOW Info)
{
    if (!Info) return;
    const unsigned char* Params = ProcessParameters();
    const DWORD Cb = Info->cb ? Info->cb : sizeof(STARTUPINFOW);
    STARTUPINFOW Out{};
    Out.cb = Cb;

    if (Params)
    {
        auto Read64 = [&](size_t Off) -> uint64_t
        {
            uint64_t Value = 0;
            std::memcpy(&Value, Params + Off, sizeof(Value));
            return Value;
        };
        auto Read32 = [&](size_t Off) -> uint32_t
        {
            uint32_t Value = 0;
            std::memcpy(&Value, Params + Off, sizeof(Value));
            return Value;
        };
        auto ReadString = [&](size_t Off) -> LPWSTR
        {
            struct LocalUnicode
            {
                USHORT Length;
                USHORT MaximumLength;
                wchar_t* Buffer;
            } Value{};
            std::memcpy(&Value, Params + Off, sizeof(Value));
            return Value.Length ? Value.Buffer : nullptr;
        };

        Out.hStdInput = reinterpret_cast<HANDLE>(Read64(0x20));
        Out.hStdOutput = reinterpret_cast<HANDLE>(Read64(0x28));
        Out.hStdError = reinterpret_cast<HANDLE>(Read64(0x30));
        Out.dwX = static_cast<DWORD>(Read32(0x88));
        Out.dwY = static_cast<DWORD>(Read32(0x8C));
        Out.dwXSize = static_cast<DWORD>(Read32(0x90));
        Out.dwYSize = static_cast<DWORD>(Read32(0x94));
        Out.dwXCountChars = static_cast<DWORD>(Read32(0x98));
        Out.dwYCountChars = static_cast<DWORD>(Read32(0x9C));
        Out.dwFillAttribute = static_cast<DWORD>(Read32(0xA0));
        Out.dwFlags = static_cast<DWORD>(Read32(0xA4));
        Out.wShowWindow = static_cast<WORD>(Read32(0xA8));
        Out.lpTitle = ReadString(0xB0);
        Out.lpDesktop = ReadString(0xC0);
    }

    if (Cb >= sizeof(STARTUPINFOW))
    {
        *Info = Out;
    }
    else
    {
        std::memcpy(Info, &Out, Cb);
        Info->cb = Cb;
    }
}

} // namespace inh
} // namespace mapload
