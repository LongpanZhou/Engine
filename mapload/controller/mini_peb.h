#pragma once
// Minimal PEB/ntdll layer for the custom-runtime build. No windows.h and no
// CRT headers, so the mini runtime can define the CRT symbols without
// conflicting dllimport/intrinsic declarations.
#include <cstddef>
#include <intrin.h>
#include <cstdint>

#ifdef POSTBOX_BUILD_HASH
constexpr unsigned int kMiniSeed =
    static_cast<unsigned int>(POSTBOX_BUILD_HASH) * 2654435761u + 0x9E3779B9u;
#else
constexpr unsigned int kMiniSeed = 0x6A09E667u;
#endif

constexpr unsigned char MiniMask(size_t i)
{
    const unsigned char lane =
        static_cast<unsigned char>(kMiniSeed >> ((i & 3u) * 8u));
    return static_cast<unsigned char>(
        static_cast<unsigned char>(lane + static_cast<unsigned char>(i * 0x3Du) + 0x5Bu) | 0x80u);
}

template <size_t N>
struct MiniEnc
{
    unsigned char b[N];
    constexpr explicit MiniEnc(const char (&s)[N]) : b{}
    {
        for (size_t i = 0; i < N; ++i)
            b[i] = static_cast<unsigned char>(static_cast<unsigned char>(s[i]) ^ MiniMask(i));
    }
    void Decode(char (&out)[N]) const
    {
        const volatile unsigned char* p = b;
        for (size_t i = 0; i < N; ++i)
            out[i] = static_cast<char>(p[i] ^ MiniMask(i));
    }
};

template <size_t N>
constexpr MiniEnc<N> MiniMakeEnc(const char (&s)[N])
{
    return MiniEnc<N>(s);
}

using MiniHandle = void*;
using MiniBool = int;
using MiniUlong = unsigned long;
using MiniUshort = unsigned short;
using MiniSize = size_t;

struct MiniUnicodeString
{
    MiniUshort Length;
    MiniUshort MaximumLength;
    wchar_t* Buffer;
};

struct MiniObjectAttributes
{
    MiniUlong Length;
    MiniHandle RootDirectory;
    void* ObjectName;
    MiniUlong Attributes;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
};

struct MiniClientId
{
    MiniHandle UniqueProcess;
    MiniHandle UniqueThread;
};

struct MiniIoStatus
{
    union
    {
        long Status;
        void* Pointer;
    };
    uintptr_t Information;
};

inline void MiniCopy(void* Dst, const void* Src, MiniSize Size)
{
    auto* D = static_cast<unsigned char*>(Dst);
    const auto* S = static_cast<const unsigned char*>(Src);
    for (MiniSize i = 0; i < Size; ++i) D[i] = S[i];
}

inline void MiniZero(void* Dst, MiniSize Size)
{
    auto* D = static_cast<unsigned char*>(Dst);
    for (MiniSize i = 0; i < Size; ++i) D[i] = 0;
}

inline int MiniCompare(const char* A, const char* B)
{
    while (*A && *A == *B) { ++A; ++B; }
    return static_cast<unsigned char>(*A) - static_cast<unsigned char>(*B);
}

inline MiniSize MiniLength(const char* Text)
{
    MiniSize Length = 0;
    while (Text && Text[Length]) ++Length;
    return Length;
}

inline const unsigned char* MiniTeb()
{
    // TEB.Self at gs:[0x30] on x64.
    return reinterpret_cast<const unsigned char*>(
        static_cast<uintptr_t>(__readgsqword(0x30)));
}

inline void* MiniPeb()
{
    void* Peb = nullptr;
    MiniCopy(&Peb, MiniTeb() + 0x60, sizeof(Peb));
    return Peb;
}

inline bool MiniWideNameEquals(const void* Buffer, MiniUshort ByteLength,
                               const char* Name)
{
    if (!Buffer || !Name) return false;
    const auto* Wide = static_cast<const wchar_t*>(Buffer);
    const MiniSize Count = ByteLength / sizeof(wchar_t);
    for (MiniSize i = 0; i < Count; ++i)
    {
        wchar_t A = Wide[i];
        char B = Name[i];
        if (!B) return false;
        if (A >= L'A' && A <= L'Z') A = static_cast<wchar_t>(A + 32);
        if (B >= 'A' && B <= 'Z') B = static_cast<char>(B + 32);
        if (A != static_cast<wchar_t>(static_cast<unsigned char>(B)))
            return false;
    }
    return Name[Count] == 0;
}

inline void* MiniModuleBase(const char* ModuleName)
{
    const auto* Peb = static_cast<const unsigned char*>(MiniPeb());
    if (!Peb || !ModuleName) return nullptr;

    void* Ldr = nullptr;
    MiniCopy(&Ldr, Peb + 0x18, sizeof(Ldr));
    if (!Ldr) return nullptr;

    const auto* Head = reinterpret_cast<const unsigned char*>(Ldr) + 0x10;
    const void* First = nullptr;
    MiniCopy(&First, Head, sizeof(First));

    const void* Cur = First;
    for (unsigned i = 0; i < 256 && Cur && Cur != Head; ++i)
    {
        void* DllBase = nullptr;
        MiniCopy(&DllBase, static_cast<const unsigned char*>(Cur) + 0x30,
                 sizeof(DllBase));
        MiniUshort NameBytes = 0;
        MiniCopy(&NameBytes, static_cast<const unsigned char*>(Cur) + 0x58,
                 sizeof(NameBytes));
        void* NameBuffer = nullptr;
        MiniCopy(&NameBuffer, static_cast<const unsigned char*>(Cur) + 0x60,
                 sizeof(NameBuffer));
        if (DllBase && MiniWideNameEquals(NameBuffer, NameBytes, ModuleName))
            return DllBase;

        const void* Next = nullptr;
        MiniCopy(&Next, Cur, sizeof(Next));
        Cur = Next;
    }
    return nullptr;
}

struct MiniImageDosHeader
{
    MiniUshort e_magic;
    MiniUshort e_cblp;
    MiniUshort e_cp;
    MiniUshort e_crlc;
    MiniUshort e_cparhdr;
    MiniUshort e_minalloc;
    MiniUshort e_maxalloc;
    MiniUshort e_ss;
    MiniUshort e_sp;
    MiniUshort e_csum;
    MiniUshort e_ip;
    MiniUshort e_cs;
    MiniUshort e_lfarlc;
    MiniUshort e_ovno;
    MiniUshort e_res[4];
    MiniUshort e_oemid;
    MiniUshort e_oeminfo;
    MiniUshort e_res2[10];
    long e_lfanew;
};

struct MiniImageExportDirectory
{
    unsigned long Characteristics;
    unsigned long TimeDateStamp;
    MiniUshort MajorVersion;
    MiniUshort MinorVersion;
    unsigned long Name;
    unsigned long Base;
    unsigned long NumberOfFunctions;
    unsigned long NumberOfNames;
    unsigned long AddressOfFunctions;
    unsigned long AddressOfNames;
    unsigned long AddressOfNameOrdinals;
};

inline void* MiniResolveFromBase(void* ModuleBase, const char* Name)
{
    auto* Base = static_cast<unsigned char*>(ModuleBase);
    if (!Base || !Name) return nullptr;

    const auto* Dos = reinterpret_cast<const MiniImageDosHeader*>(Base);
    if (Dos->e_magic != 0x5A4D) return nullptr;

    const auto* Nt = Base + Dos->e_lfanew;
    if (*reinterpret_cast<const unsigned long*>(Nt) != 0x00004550) return nullptr;
    const auto* Optional = Nt + 0x18;
    const unsigned long ExportRva =
        *reinterpret_cast<const unsigned long*>(Optional + 0x70);
    const unsigned long ExportSize =
        *reinterpret_cast<const unsigned long*>(Optional + 0x74);
    if (!ExportRva || !ExportSize) return nullptr;

    const auto* Exp = reinterpret_cast<const MiniImageExportDirectory*>(
        Base + ExportRva);
    const auto* Names = reinterpret_cast<const unsigned long*>(
        Base + Exp->AddressOfNames);
    const auto* Ordinals = reinterpret_cast<const MiniUshort*>(
        Base + Exp->AddressOfNameOrdinals);
    const auto* Functions = reinterpret_cast<const unsigned long*>(
        Base + Exp->AddressOfFunctions);

    for (unsigned long i = 0; i < Exp->NumberOfNames; ++i)
    {
        const char* Candidate = reinterpret_cast<const char*>(Base + Names[i]);
        if (MiniCompare(Candidate, Name) != 0) continue;
        const unsigned long Rva = Functions[Ordinals[i]];
        if (!Rva) return nullptr;
        if (Rva >= ExportRva && Rva < ExportRva + ExportSize) return nullptr;
        return Base + Rva;
    }
    return nullptr;
}

inline void* MiniFindImageBaseForPc(void* Pc, void** BaseOut)
{
    if (BaseOut) *BaseOut = nullptr;
    if (!Pc) return nullptr;

    const auto* Peb = static_cast<const unsigned char*>(MiniPeb());
    if (!Peb) return nullptr;

    void* Ldr = nullptr;
    MiniCopy(&Ldr, Peb + 0x18, sizeof(Ldr));
    if (!Ldr) return nullptr;

    const auto* Head = reinterpret_cast<const unsigned char*>(Ldr) + 0x10;
    const void* First = nullptr;
    MiniCopy(&First, Head, sizeof(First));

    const void* Cur = First;
    const uintptr_t Address = reinterpret_cast<uintptr_t>(Pc);
    for (unsigned i = 0; i < 512 && Cur && Cur != Head; ++i)
    {
        void* DllBase = nullptr;
        MiniCopy(&DllBase, static_cast<const unsigned char*>(Cur) + 0x30,
                 sizeof(DllBase));
        unsigned long ImageSize = 0;
        MiniCopy(&ImageSize, static_cast<const unsigned char*>(Cur) + 0x40,
                 sizeof(ImageSize));

        if (DllBase && ImageSize)
        {
            const uintptr_t Base = reinterpret_cast<uintptr_t>(DllBase);
            if (Address >= Base && Address < Base + ImageSize)
            {
                if (BaseOut) *BaseOut = DllBase;
                return DllBase;
            }
        }

        const void* Next = nullptr;
        MiniCopy(&Next, Cur, sizeof(Next));
        Cur = Next;
    }
    return nullptr;
}

inline void* MiniResolveNtdll(const char* Name)
{
    static void* Ntdll = nullptr;
    if (!Ntdll)
    {
        static constexpr auto kDllEnc = MiniMakeEnc("ntdll.dll");
        char dllName[sizeof(kDllEnc.b)];
        kDllEnc.Decode(dllName);
        Ntdll = MiniModuleBase(dllName);
    }
    return MiniResolveFromBase(Ntdll, Name);
}

// Nt* wrappers resolve through the in-house PEB export walk instead of a
// private direct-syscall stub page.
inline void* MiniResolveSyscall(const char* Name)
{
    return Name ? MiniResolveNtdll(Name) : nullptr;
}

// No private syscall page is allocated; keep the entry-point name as a no-op.
inline void MiniReleaseSyscalls() {}

template <typename T>
inline T MiniProc(const char* Name)
{
    return reinterpret_cast<T>(MiniResolveNtdll(Name));
}

#define MINI_DECODE_STR(name, s) \
    static constexpr auto kMiniLit_##name = MiniMakeEnc(s); \
    char name[sizeof(kMiniLit_##name.b)]; \
    kMiniLit_##name.Decode(name)

#define MINI_PROC_OBF(T, s) ([&]() -> T { \
    static constexpr auto kMiniApiEnc = MiniMakeEnc(s); \
    char kMiniApiBuf[sizeof(kMiniApiEnc.b)]; \
    kMiniApiEnc.Decode(kMiniApiBuf); \
    return MiniProc<T>(kMiniApiBuf); \
}())

inline MiniHandle MiniProcessHeap()
{
    const auto* Peb = static_cast<const unsigned char*>(MiniPeb());
    void* Heap = nullptr;
    if (Peb) MiniCopy(&Heap, Peb + 0x30, sizeof(Heap));
    return Heap;
}

inline void* MiniStdHandle(size_t ParameterOffset)
{
    const auto* Peb = static_cast<const unsigned char*>(MiniPeb());
    if (!Peb) return nullptr;
    void* Parameters = nullptr;
    MiniCopy(&Parameters, Peb + 0x20, sizeof(Parameters));
    if (!Parameters) return nullptr;
    void* Handle = nullptr;
    MiniCopy(&Handle, static_cast<unsigned char*>(Parameters) + ParameterOffset,
             sizeof(Handle));
    return Handle;
}

inline const wchar_t* MiniCommandLine()
{
    const auto* Peb = static_cast<const unsigned char*>(MiniPeb());
    if (!Peb) return nullptr;
    void* Parameters = nullptr;
    MiniCopy(&Parameters, Peb + 0x20, sizeof(Parameters));
    if (!Parameters) return nullptr;
    const auto* Params = static_cast<unsigned char*>(Parameters);
    MiniUshort Length = 0;
    MiniCopy(&Length, Params + 0x70, sizeof(Length));
    void* Buffer = nullptr;
    MiniCopy(&Buffer, Params + 0x78, sizeof(Buffer));
    return (Buffer && Length) ? static_cast<const wchar_t*>(Buffer) : nullptr;
}
