// ---------------------------------------------------------------------------
// mini_crt_imports.cpp - interpose the last static-runtime Win32 import slots
// for the MINI_CRT loader.
//
// The retained static compiler runtime (libcmt/libvcruntime/libcpmt) references
// these through __imp_* slots. Defining the slots here with in-house ntdll/TEB
// implementations removes the final import-table entries without needing the
// Windows import libraries. This TU intentionally includes no O/S headers.
// ---------------------------------------------------------------------------
#include "mini_peb.h"
#include "inhouse_slist.h"
#include "inhouse_lock.h"

using namespace mapload;

// ---------------------------------------------------------------------------
// Ntdll helpers
// ---------------------------------------------------------------------------

static void* NtdllProc(const char* Name)
{
    return MiniResolveNtdll(Name);
}

// U-09: CRT crash paths fail fast instead of resolving the ntdll unwinder.
[[noreturn]] static void MiniSehFail()
{
#if defined(_MSC_VER)
    __fastfail(2);   // FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
#else
    __builtin_trap();
#endif
    for (;;) {}
}

// ---------------------------------------------------------------------------
// Export lookup (named and ordinal) for the CRT's GetProcAddress
// ---------------------------------------------------------------------------

static void* ResolveOrdinal(void* ModuleBase, unsigned long Ordinal)
{
    auto* Base = static_cast<unsigned char*>(ModuleBase);
    if (!Base) return nullptr;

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
    if (Ordinal < Exp->Base || Ordinal - Exp->Base >= Exp->NumberOfFunctions)
        return nullptr;

    const auto* Functions = reinterpret_cast<const unsigned long*>(
        Base + Exp->AddressOfFunctions);
    const unsigned long Rva = Functions[Ordinal - Exp->Base];
    if (!Rva) return nullptr;
    if (Rva >= ExportRva && Rva < ExportRva + ExportSize) return nullptr;
    return Base + Rva;
}

// ---------------------------------------------------------------------------
// TLS through the TEB (64 inline slots, then the expansion table)
// ---------------------------------------------------------------------------

static constexpr unsigned kInlineTlsSlots = 64;
static constexpr size_t kTlsArrayOffset = 0x1480;
static constexpr size_t kTlsExpansionOffset = 0x1780;

static uint64_t g_TlsUsed = 0;

static void* TlsSlot(unsigned Index)
{
    const auto* Teb = MiniTeb();
    if (!Teb) return nullptr;
    if (Index < kInlineTlsSlots)
        return const_cast<unsigned char*>(Teb) + kTlsArrayOffset +
               static_cast<size_t>(Index) * sizeof(void*);

    void* Expansion = nullptr;
    MiniCopy(&Expansion, Teb + kTlsExpansionOffset, sizeof(Expansion));
    if (!Expansion) return nullptr;
    return static_cast<unsigned char*>(Expansion) +
           static_cast<size_t>(Index - kInlineTlsSlots) * sizeof(void*);
}

// ---------------------------------------------------------------------------
// Implementations
// ---------------------------------------------------------------------------

static void* MiniPcToFileHeader(void* Pc, void** BaseOfImage)
{
    return MiniFindImageBaseForPc(Pc, BaseOfImage);
}

static void MiniRaiseException(unsigned long, unsigned long,
                               unsigned long, const uintptr_t*)
{
    MiniSehFail();
}

static void MiniRtlUnwindEx(void*, void*, void*, void*, void*, void*)
{
    MiniSehFail();
}

static int MiniInitializeCriticalSectionAndSpinCount(void* Section,
                                                     unsigned long SpinCount)
{
    if (!Section) return 0;
    inh::CriticalInitialize(Section, static_cast<uint32_t>(SpinCount));
    return 1;
}

static void* MiniInterlockedPushEntrySList(void* ListHead, void* Entry)
{
    return inh::SlistPush(ListHead, Entry);
}

static void* MiniInterlockedFlushSList(void* ListHead)
{
    return inh::SlistFlush(ListHead);
}

static void MiniEnterCriticalSection(void* Section)
{
    inh::CriticalEnter(Section);
}

static void MiniLeaveCriticalSection(void* Section)
{
    inh::CriticalLeave(Section);
}

static void MiniDeleteCriticalSection(void* Section)
{
    inh::CriticalDelete(Section);
}

static void MiniSetLastError(unsigned long Error)
{
    __writegsqword(0x68, static_cast<uintptr_t>(Error));
}

static void* MiniEncodePointer(void* Pointer)
{
    // EncodePointer/DecodePointer are an involution in Windows; identity is a
    // valid pair and the loader never persists the encoded value.
    return Pointer;
}

static unsigned long MiniTlsAlloc()
{
    for (unsigned Index = kInlineTlsSlots; Index-- > 0;)
    {
        const uint64_t Bit = static_cast<uint64_t>(1) << Index;
        if (g_TlsUsed & Bit) continue;

        void* Slot = TlsSlot(Index);
        if (!Slot) continue;
        void* Value = nullptr;
        MiniCopy(&Value, Slot, sizeof(Value));
        if (Value) continue;

        g_TlsUsed |= Bit;
        return Index;
    }
    return 0xFFFFFFFFul;
}

static void* MiniTlsGetValue(unsigned long Index)
{
    void* Slot = TlsSlot(Index);
    if (!Slot) return nullptr;
    void* Value = nullptr;
    MiniCopy(&Value, Slot, sizeof(Value));
    return Value;
}

static int MiniTlsSetValue(unsigned long Index, void* Value)
{
    void* Slot = TlsSlot(Index);
    if (!Slot) return 0;
    MiniCopy(Slot, &Value, sizeof(Value));
    return 1;
}

static int MiniTlsFree(unsigned long Index)
{
    if (Index >= kInlineTlsSlots) return 0;
    const uint64_t Bit = static_cast<uint64_t>(1) << Index;
    if (!(g_TlsUsed & Bit)) return 0;
    g_TlsUsed &= ~Bit;
    void* Slot = TlsSlot(Index);
    if (Slot)
    {
        void* Null = nullptr;
        MiniCopy(Slot, &Null, sizeof(Null));
    }
    return 1;
}

static void* MiniGetProcAddress(void* Module, const char* Name)
{
    if (!Module || !Name) return nullptr;
    const uintptr_t Value = reinterpret_cast<uintptr_t>(Name);
    if ((Value >> 16) == 0)
        return ResolveOrdinal(Module, static_cast<unsigned long>(Value));
    return MiniResolveFromBase(Module, Name);
}

static void* MiniLoadLibraryExW(const wchar_t*, void*, unsigned long)
{
    return nullptr;
}

static int MiniFreeLibrary(void*)
{
    return 1;
}

// ---------------------------------------------------------------------------
// __imp_* slots consumed by libcmt/libvcruntime/libcpmt
// ---------------------------------------------------------------------------

extern "C" {

void* __imp_RtlPcToFileHeader = reinterpret_cast<void*>(&MiniPcToFileHeader);
void* __imp_RaiseException = reinterpret_cast<void*>(&MiniRaiseException);
void* __imp_RtlUnwindEx = reinterpret_cast<void*>(&MiniRtlUnwindEx);
void* __imp_SetLastError = reinterpret_cast<void*>(&MiniSetLastError);
void* __imp_EncodePointer = reinterpret_cast<void*>(&MiniEncodePointer);
void* __imp_InitializeCriticalSectionAndSpinCount =
    reinterpret_cast<void*>(&MiniInitializeCriticalSectionAndSpinCount);
void* __imp_TlsAlloc = reinterpret_cast<void*>(&MiniTlsAlloc);
void* __imp_TlsGetValue = reinterpret_cast<void*>(&MiniTlsGetValue);
void* __imp_TlsSetValue = reinterpret_cast<void*>(&MiniTlsSetValue);
void* __imp_TlsFree = reinterpret_cast<void*>(&MiniTlsFree);
void* __imp_FreeLibrary = reinterpret_cast<void*>(&MiniFreeLibrary);
void* __imp_GetProcAddress = reinterpret_cast<void*>(&MiniGetProcAddress);
void* __imp_LoadLibraryExW = reinterpret_cast<void*>(&MiniLoadLibraryExW);
void* __imp_InterlockedPushEntrySList =
    reinterpret_cast<void*>(&MiniInterlockedPushEntrySList);
void* __imp_InterlockedFlushSList =
    reinterpret_cast<void*>(&MiniInterlockedFlushSList);
void* __imp_EnterCriticalSection =
    reinterpret_cast<void*>(&MiniEnterCriticalSection);
void* __imp_LeaveCriticalSection =
    reinterpret_cast<void*>(&MiniLeaveCriticalSection);
void* __imp_DeleteCriticalSection =
    reinterpret_cast<void*>(&MiniDeleteCriticalSection);

} // extern "C"
