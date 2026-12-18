#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_process.h - process creation through ntdll.
//
// Minimal client-side subset adapted from feat/inhouse-api. The full branch
// header depends on the mini-CRT heap and file layers, which are not present on
// this branch; this version backs every allocation with inhouse_ntdll.h's
// NtAllocateVirtualMemory/NtFreeVirtualMemory wrappers and keeps only the
// process-parameter builder, the NT path conversion, and the handle-list
// NtCreateUserProcess path the client needs. No KERNEL32 CreateProcess* or
// RtlCreateProcessParameters* call remains.
// ---------------------------------------------------------------------------
#include "inhouse_ntdll.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mapload {
namespace inh {

struct InhProcessBasicInformation
{
    InhStatus ExitStatus;
    void* PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};
static_assert(sizeof(InhProcessBasicInformation) == 0x30,
              "PROCESS_BASIC_INFORMATION size changed");

using FnNtResumeThread = InhStatus (WINAPI*)(HANDLE, ULONG*);
using FnNtTerminateProcess = InhStatus (WINAPI*)(HANDLE, InhStatus);
using FnNtCreateUserProcess = InhStatus (WINAPI*)(
    HANDLE*, HANDLE*, ACCESS_MASK, ACCESS_MASK, void*, void*, ULONG, ULONG,
    void*, void*, void*);

constexpr ULONG_PTR kPsAttributeImageName = 0x20005;
constexpr ULONG_PTR kPsAttributeHandleList = 0x2000B;
constexpr ULONG kProcessCreateInheritHandles = 0x4;
constexpr ULONG kThreadCreateSuspended = 0x1;

struct InhPsAttribute
{
    ULONG_PTR Attribute;
    SIZE_T Size;
    union
    {
        ULONG_PTR Value;
        void* ValuePtr;
    };
    SIZE_T* ReturnLength;
};

struct InhPsAttributeList
{
    SIZE_T TotalLength;
    InhPsAttribute Attributes[2];
};

struct InhPsCreateInfo
{
    SIZE_T Size;
    ULONG State;          // PsCreateInitialState = 0
    ULONG Padding;
    BYTE Union[0x48];
};
static_assert(sizeof(InhPsCreateInfo) == 0x58,
              "PS_CREATE_INFO size changed");

inline FnNtResumeThread NtResumeThreadFn()
{
    static FnNtResumeThread Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtResumeThread, "NtResumeThread");
    return Fn;
}

inline FnNtCreateUserProcess NtCreateUserProcessFn()
{
    static FnNtCreateUserProcess Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtCreateUserProcess, "NtCreateUserProcess");
    return Fn;
}

inline FnNtTerminateProcess NtTerminateProcessFn()
{
    static FnNtTerminateProcess Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtTerminateProcess, "NtTerminateProcess");
    return Fn;
}

inline void* ParentProcessParameters()
{
    const auto* Peb = static_cast<const unsigned char*>(PebBase());
    if (!Peb) return nullptr;
    void* Parameters = nullptr;
    std::memcpy(&Parameters, Peb + 0x20, sizeof(Parameters));
    return Parameters;
}

inline const wchar_t* ParentCurrentDirectory(USHORT* LengthOut)
{
    auto* Params = static_cast<unsigned char*>(ParentProcessParameters());
    if (!Params) return nullptr;

    USHORT Length = 0;
    std::memcpy(&Length, Params + 0x38, sizeof(Length));
    void* Buffer = nullptr;
    std::memcpy(&Buffer, Params + 0x40, sizeof(Buffer));
    if (!Buffer || Length < 2 || (Length & 1) || Length > 0x1000)
        return nullptr;
    if (reinterpret_cast<uintptr_t>(Buffer) < 0x10000)
        Buffer = Params + reinterpret_cast<uintptr_t>(Buffer);
    if (LengthOut) *LengthOut = Length;
    return static_cast<const wchar_t*>(Buffer);
}

inline InhUnicodeString AllocUnicodeAscii(const char* Text)
{
    InhUnicodeString Out{};
    if (!Text) return Out;

    const size_t Length = std::strlen(Text);
    if (Length > 0x7FFE) return Out;

    const size_t Bytes = (Length + 1) * sizeof(wchar_t);
    auto* Buffer = static_cast<wchar_t*>(
        AllocVirtual(Bytes, PAGE_READWRITE, false));
    if (!Buffer) return Out;

    for (size_t i = 0; i < Length; ++i)
        Buffer[i] = static_cast<wchar_t>(static_cast<unsigned char>(Text[i]));
    Buffer[Length] = 0;

    Out.Buffer = Buffer;
    Out.Length = static_cast<USHORT>(Length * sizeof(wchar_t));
    Out.MaximumLength = static_cast<USHORT>(Bytes);
    return Out;
}

inline void FreeUnicode(InhUnicodeString* Text)
{
    if (!Text) return;
    if (Text->Buffer) FreeVirtual(Text->Buffer);
    *Text = {};
}

inline bool AsciiStartsWith(const char* Text, const char* Prefix)
{
    if (!Text || !Prefix) return false;
    while (*Prefix)
    {
        if (*Text++ != *Prefix++) return false;
    }
    return true;
}

// U-17 subset: DOS/UNC/device path -> NT object path. The result lives in an
// NtAllocateVirtualMemory block; no RtlDosPathNameToNtPathName_U call.
inline bool DosToNtPath(const char* Path, InhUnicodeString* Out)
{
    if (!Path || !Out) return false;
    *Out = {};

    const size_t PathLength = std::strlen(Path);
    if (PathLength == 0 || PathLength > 0x7FFE) return false;

    constexpr size_t ResultChars = 0x8000;
    auto* Result = static_cast<wchar_t*>(
        AllocVirtual(ResultChars * sizeof(wchar_t), PAGE_READWRITE, false));
    if (!Result) return false;

    size_t Cursor = 0;
    auto AppendAscii = [&](const char* Text, size_t Count) -> bool {
        if (Cursor + Count >= ResultChars) return false;
        for (size_t i = 0; i < Count; ++i)
            Result[Cursor++] =
                static_cast<wchar_t>(static_cast<unsigned char>(Text[i]));
        return true;
    };
    auto AppendWide = [&](const wchar_t* Text, size_t Count) -> bool {
        if (!Text || Cursor + Count >= ResultChars) return false;
        std::memcpy(Result + Cursor, Text, Count * sizeof(wchar_t));
        Cursor += Count;
        return true;
    };

    bool Ok = true;
    MINI_DECODE_STR(pDos, "\\??\\");
    MINI_DECODE_STR(pDevice, "\\Device\\");
    MINI_DECODE_STR(pGlobal, "\\GLOBAL??\\");
    MINI_DECODE_STR(pGlobalRoot, "\\\\?\\GLOBALROOT\\");
    MINI_DECODE_STR(pNt, "\\\\?\\");
    MINI_DECODE_STR(pLocal, "\\\\.\\");
    MINI_DECODE_STR(pUnc, "\\??\\UNC\\");
    if (AsciiStartsWith(Path, pDos) ||
        AsciiStartsWith(Path, pDevice) ||
        AsciiStartsWith(Path, pGlobal))
    {
        Ok = AppendAscii(Path, PathLength);
    }
    else if (AsciiStartsWith(Path, pGlobalRoot))
    {
        Ok = AppendAscii("\\", 1) &&
             AppendAscii(Path + 15, PathLength - 15);
    }
    else if (AsciiStartsWith(Path, pNt))
    {
        Ok = AppendAscii(pDos, 4) &&
             AppendAscii(Path + 4, PathLength - 4);
    }
    else if (AsciiStartsWith(Path, pLocal))
    {
        Ok = AppendAscii(pDos, 4) &&
             AppendAscii(Path + 4, PathLength - 4);
    }
    else if (AsciiStartsWith(Path, "\\\\"))
    {
        Ok = AppendAscii(pUnc, 8) &&
             AppendAscii(Path + 2, PathLength - 2);
    }
    else if (Path[0] && Path[1] == ':')
    {
        Ok = AppendAscii(pDos, 4) &&
             AppendAscii(Path, PathLength);
    }
    else
    {
        USHORT CwdLength = 0;
        const wchar_t* Cwd = ParentCurrentDirectory(&CwdLength);
        if (!Cwd) CwdLength = 0;

        if (Path[0] == '\\')
        {
            // Rooted path: \\??\\ + the current drive + the path.
            Ok = AppendAscii(pDos, 4) &&
                 AppendWide(Cwd, CwdLength >= 4 ? 2 : 0);
            if (CwdLength < 4)
                Ok = Ok && AppendAscii("C:", 2);
            Ok = Ok && AppendAscii(Path, PathLength);
        }
        else
        {
            Ok = AppendAscii(pDos, 4) &&
                 AppendWide(Cwd, CwdLength / sizeof(wchar_t));
            if (Ok && Cursor != 0 && Result[Cursor - 1] != L'\\')
                Ok = AppendAscii("\\", 1);
            Ok = Ok && AppendAscii(Path, PathLength);
        }
    }

    if (!Ok || Cursor == 0 || Cursor >= 0x7FFF)
    {
        FreeVirtual(Result);
        return false;
    }

    Result[Cursor] = 0;
    Out->Buffer = Result;
    Out->Length = static_cast<USHORT>(Cursor * sizeof(wchar_t));
    Out->MaximumLength = static_cast<USHORT>((Cursor + 1) * sizeof(wchar_t));
    return true;
}

inline void FreeNtPath(InhUnicodeString* Path)
{
    FreeUnicode(Path);
}

// ---------------------------------------------------------------------------
// De-normalized RTL_USER_PROCESS_PARAMETERS block (U-22 subset).
// ---------------------------------------------------------------------------
constexpr size_t kParamsHeaderBytes = 0x440;
constexpr size_t kParamsCurrentDirectory = 0x38;
constexpr size_t kParamsStandardInput = 0x20;
constexpr size_t kParamsStandardOutput = 0x28;
constexpr size_t kParamsStandardError = 0x30;
constexpr size_t kParamsImagePathName = 0x60;
constexpr size_t kParamsCommandLine = 0x70;
constexpr size_t kParamsEnvironment = 0x80;
constexpr size_t kParamsWindowTitle = 0xB0;
constexpr size_t kParamsDesktopInfo = 0xC0;
constexpr size_t kParamsShellInfo = 0xD0;
constexpr size_t kParamsEnvironmentSize = 0x3F0;
constexpr size_t kParamsCwdMaximum = 0x208;   // MAX_PATH * sizeof(wchar_t)
constexpr size_t kParamsEmptyMaximum = 2;

inline void ParamsSetUnicode(unsigned char* Block, size_t StructOffset,
                             size_t BufferOffset, USHORT Length,
                             USHORT MaximumLength)
{
    std::memcpy(Block + StructOffset, &Length, sizeof(Length));
    std::memcpy(Block + StructOffset + 2, &MaximumLength,
                sizeof(MaximumLength));
    const ULONG_PTR Padding = 0;
    std::memcpy(Block + StructOffset + 4, &Padding, sizeof(Padding));
    const ULONG_PTR Buffer = static_cast<ULONG_PTR>(BufferOffset);
    std::memcpy(Block + StructOffset + 8, &Buffer, sizeof(Buffer));
}

inline void* BuildProcessParameters(
    const InhUnicodeString* ImageName, const InhUnicodeString* CommandLine,
    const InhUnicodeString* CurrentDirectory, const void* Environment,
    size_t EnvironmentSize, const HANDLE* StdHandles)
{
    if (!ImageName || !CommandLine || !ImageName->Buffer ||
        !CommandLine->Buffer)
        return nullptr;
    if (ImageName->Length > 0xFFFC || CommandLine->Length > 0xFFFC)
        return nullptr;
    if (EnvironmentSize && !Environment) return nullptr;
    if (EnvironmentSize > 0x100000) return nullptr;

    const size_t ImageBytes = static_cast<size_t>(ImageName->Length) + 2;
    const size_t CommandBytes = static_cast<size_t>(CommandLine->Length) + 2;
    size_t Cursor = kParamsHeaderBytes;
    const size_t CwdOffset = Cursor;
    Cursor += kParamsCwdMaximum;
    const size_t ImageOffset = Cursor;
    Cursor += ImageBytes;
    const size_t CommandOffset = Cursor;
    Cursor += CommandBytes;
    const size_t TitleOffset = Cursor;
    Cursor += kParamsEmptyMaximum;
    const size_t DesktopOffset = Cursor;
    Cursor += kParamsEmptyMaximum;
    const size_t ShellOffset = Cursor;
    Cursor += kParamsEmptyMaximum;
    const size_t ParamsLength = (Cursor + 0xF) & ~static_cast<size_t>(0xF);
    if (ParamsLength > 0xFFFFFFFFu - EnvironmentSize) return nullptr;
    const size_t TotalBytes = ParamsLength + EnvironmentSize;

    auto* Block = static_cast<unsigned char*>(
        AllocVirtual(TotalBytes, PAGE_READWRITE, false));
    if (!Block) return nullptr;

    const ULONG MaximumLength = static_cast<ULONG>(ParamsLength);
    std::memcpy(Block, &MaximumLength, sizeof(MaximumLength));
    std::memcpy(Block + 4, &MaximumLength, sizeof(MaximumLength));
    // Flags stays 0: de-normalized, offsets not pointers.

    HANDLE Std[3] = {};
    if (StdHandles)
    {
        Std[0] = StdHandles[0];
        Std[1] = StdHandles[1];
        Std[2] = StdHandles[2];
    }
    std::memcpy(Block + kParamsStandardInput, &Std[0], sizeof(HANDLE));
    std::memcpy(Block + kParamsStandardOutput, &Std[1], sizeof(HANDLE));
    std::memcpy(Block + kParamsStandardError, &Std[2], sizeof(HANDLE));

    USHORT CwdLength = 0;
    if (CurrentDirectory && CurrentDirectory->Buffer &&
        CurrentDirectory->Length)
    {
        CwdLength = CurrentDirectory->Length;
        if (CwdLength > kParamsCwdMaximum - 2)
            CwdLength = static_cast<USHORT>(kParamsCwdMaximum - 2);
        std::memcpy(Block + CwdOffset, CurrentDirectory->Buffer, CwdLength);
    }
    ParamsSetUnicode(Block, kParamsCurrentDirectory, CwdOffset, CwdLength,
                     static_cast<USHORT>(kParamsCwdMaximum));

    std::memcpy(Block + ImageOffset, ImageName->Buffer, ImageName->Length);
    ParamsSetUnicode(Block, kParamsImagePathName, ImageOffset,
                     ImageName->Length,
                     static_cast<USHORT>(ImageName->Length + 2));

    std::memcpy(Block + CommandOffset, CommandLine->Buffer,
                CommandLine->Length);
    ParamsSetUnicode(Block, kParamsCommandLine, CommandOffset,
                     CommandLine->Length,
                     static_cast<USHORT>(CommandLine->Length + 2));

    ParamsSetUnicode(Block, kParamsWindowTitle, TitleOffset, 0,
                     static_cast<USHORT>(kParamsEmptyMaximum));
    ParamsSetUnicode(Block, kParamsDesktopInfo, DesktopOffset, 0,
                     static_cast<USHORT>(kParamsEmptyMaximum));
    ParamsSetUnicode(Block, kParamsShellInfo, ShellOffset, 0,
                     static_cast<USHORT>(kParamsEmptyMaximum));

    ULONG EnvSize = static_cast<ULONG>(EnvironmentSize);
    std::memcpy(Block + kParamsEnvironmentSize, &EnvSize, sizeof(EnvSize));
    if (EnvironmentSize)
    {
        unsigned char* EnvPointer = Block + ParamsLength;
        std::memcpy(Block + kParamsEnvironment, &EnvPointer,
                    sizeof(EnvPointer));
        std::memcpy(EnvPointer, Environment, EnvironmentSize);
    }

    return Block;
}

inline void ParamsNormalizeString(unsigned char* Block, size_t Offset)
{
    ULONG_PTR Buffer = 0;
    std::memcpy(&Buffer, Block + Offset + 8, sizeof(Buffer));
    if (!Buffer) return;
    Buffer += reinterpret_cast<ULONG_PTR>(Block);
    std::memcpy(Block + Offset + 8, &Buffer, sizeof(Buffer));
}

inline void NormalizeProcessParameters(void* Parameters)
{
    if (!Parameters) return;
    auto* Block = static_cast<unsigned char*>(Parameters);
    ULONG Flags = 0;
    std::memcpy(&Flags, Block + 8, sizeof(Flags));
    if (Flags & 1) return;   // already normalized
    Flags |= 1;
    std::memcpy(Block + 8, &Flags, sizeof(Flags));

    const size_t Offsets[] = {
        kParamsCurrentDirectory, 0x50, kParamsImagePathName,
        kParamsCommandLine, kParamsWindowTitle, kParamsDesktopInfo,
        kParamsShellInfo, 0xE0,
    };
    for (size_t Offset : Offsets)
        ParamsNormalizeString(Block, Offset);
    // Environment is already an absolute pointer in both forms.
}

inline void DestroyProcessParameters(void* Parameters)
{
    if (Parameters) FreeVirtual(Parameters);
}

inline bool CreateProcessWithHandleList(
    const char* Application, const char* CommandLine,
    const HANDLE* Inherit, uint32_t InheritCount,
    HANDLE StdInput, HANDLE StdOutput, HANDLE StdError,
    HANDLE* ProcessOut, HANDLE* ThreadOut, uint32_t* PidOut,
    InhStatus* StatusOut = nullptr)
{
    if (ProcessOut) *ProcessOut = nullptr;
    if (ThreadOut) *ThreadOut = nullptr;
    if (PidOut) *PidOut = 0;
    if (StatusOut) *StatusOut = 0;
    if (!Application || !CommandLine || !Inherit || InheritCount == 0)
        return false;

    auto CreateProcess = NtCreateUserProcessFn();
    auto ResumeThread = NtResumeThreadFn();
    if (!CreateProcess || !ResumeThread)
    {
        if (StatusOut) *StatusOut = (InhStatus) 0xC0000135;
        return false;
    }

    InhUnicodeString ImageName = AllocUnicodeAscii(Application);
    InhUnicodeString CommandLineName = AllocUnicodeAscii(CommandLine);
    if (!ImageName.Buffer || !CommandLineName.Buffer)
    {
        FreeUnicode(&ImageName);
        FreeUnicode(&CommandLineName);
        return false;
    }

    InhUnicodeString NtImage{};
    if (!DosToNtPath(Application, &NtImage))
    {
        FreeUnicode(&ImageName);
        FreeUnicode(&CommandLineName);
        if (StatusOut) *StatusOut = (InhStatus) 0xC0000034;
        return false;
    }

    unsigned char* Parent = static_cast<unsigned char*>(ParentProcessParameters());
    auto* CurrentDirectory = Parent
        ? reinterpret_cast<InhUnicodeString*>(Parent + 0x38) : nullptr;
    void* Environment = nullptr;
    size_t EnvironmentSize = 0;
    if (Parent)
    {
        std::memcpy(&Environment, Parent + 0x80, sizeof(Environment));
        std::memcpy(&EnvironmentSize, Parent + 0x3F0, sizeof(ULONG));
    }

    HANDLE Std[3] = { StdInput, StdOutput, StdError };
    void* Parameters = BuildProcessParameters(
        &ImageName, &CommandLineName, CurrentDirectory, Environment,
        EnvironmentSize, Std);
    if (!Parameters)
    {
        FreeNtPath(&NtImage);
        FreeUnicode(&ImageName);
        FreeUnicode(&CommandLineName);
        if (StatusOut) *StatusOut = (InhStatus) 0xC0000017;
        return false;
    }

    // NtCreateUserProcess takes the normalized (absolute-pointer) form.
    NormalizeProcessParameters(Parameters);
    InhStatus Status = 0;

    InhPsAttributeList Attributes{};
    Attributes.TotalLength = sizeof(Attributes);
    Attributes.Attributes[0].Attribute = kPsAttributeImageName;
    Attributes.Attributes[0].Size = NtImage.Length;
    Attributes.Attributes[0].Value =
        reinterpret_cast<ULONG_PTR>(NtImage.Buffer);
    Attributes.Attributes[1].Attribute = kPsAttributeHandleList;
    Attributes.Attributes[1].Size = InheritCount * sizeof(HANDLE);
    Attributes.Attributes[1].ValuePtr = const_cast<HANDLE*>(Inherit);

    InhPsCreateInfo CreateInfo{};
    CreateInfo.Size = sizeof(CreateInfo);
    CreateInfo.State = 0;   // PsCreateInitialState

    HANDLE Process = nullptr;
    HANDLE Thread = nullptr;
    Status = CreateProcess(
        &Process, &Thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        nullptr, nullptr, kProcessCreateInheritHandles, kThreadCreateSuspended,
        Parameters, &CreateInfo, &Attributes);
    DestroyProcessParameters(Parameters);
    FreeNtPath(&NtImage);
    FreeUnicode(&ImageName);
    FreeUnicode(&CommandLineName);

    if (Status != 0 || !Process || !Thread)
    {
        if (StatusOut) *StatusOut = Status;
        if (Thread) CloseNtHandle(Thread);
        if (Process) CloseNtHandle(Process);
        return false;
    }

    ULONG SuspendCount = 0;
    if (ResumeThread(Thread, &SuspendCount) != 0)
    {
        if (NtTerminateProcessFn())
            NtTerminateProcessFn()(Process, (InhStatus) 0xC0000001);
        CloseNtHandle(Thread);
        CloseNtHandle(Process);
        return false;
    }

    if (ProcessOut) *ProcessOut = Process;
    if (ThreadOut) *ThreadOut = Thread;
    if (PidOut)
    {
        // NtCreateUserProcess does not return a CLIENT_ID directly; the caller
        // can query it if needed. Keep the PID zero for this path.
        *PidOut = 0;
    }
    return true;
}

// Append one KEY=VALUE entry to a copy of the parent environment block. The
// block is double-null terminated in UTF-16; the copy exists only until
// NtCreateUserProcess copies it into the child's process parameters.
inline bool BuildEnvironmentWithEntry(const void* Base, size_t BaseSize,
                                      const wchar_t* Entry,
                                      void** Out, size_t* OutSize)
{
    if (!Out || !OutSize || !Entry || !*Entry) return false;
    *Out = nullptr;
    *OutSize = 0;
    if (BaseSize && (!Base || (BaseSize & (sizeof(wchar_t) - 1)))) return false;
    if (BaseSize > 0x80000) return false;
    size_t EntryChars = 0;
    while (Entry[EntryChars]) ++EntryChars;
    if (!EntryChars || EntryChars > 0x1000) return false;

    size_t CopyChars = 0;
    if (BaseSize)
    {
        const auto* Wide = static_cast<const wchar_t*>(Base);
        const size_t TotalChars = BaseSize / sizeof(wchar_t);
        size_t Chars = TotalChars;
        while (Chars > 0 && Wide[Chars - 1] == L'\0') --Chars;
        if (Chars == TotalChars) return false;
        if (Chars > 0) CopyChars = Chars + 1;
    }
    const size_t EntryBytes = (EntryChars + 1) * sizeof(wchar_t);
    const size_t CopyBytes = CopyChars * sizeof(wchar_t);
    const size_t NewSize = CopyBytes + EntryBytes + sizeof(wchar_t);
    if (NewSize > 0x80000) return false;

    auto* Block = static_cast<unsigned char*>(
        AllocVirtual(NewSize, PAGE_READWRITE, false));
    if (!Block) return false;
    if (CopyBytes) std::memcpy(Block, Base, CopyBytes);
    std::memcpy(Block + CopyBytes, Entry, EntryBytes);
    const wchar_t Terminator = 0;
    std::memcpy(Block + CopyBytes + EntryBytes, &Terminator,
                sizeof(Terminator));
    *Out = Block;
    *OutSize = NewSize;
    return true;
}

// CreateProcessA(..., TRUE, ...) equivalent: NtCreateUserProcess with
// InheritHandles, no explicit handle list, and the parent's standard handles
// copied into the child's process parameters. ExtraEnvEntry, when present, is
// added to the child's copy of the environment; the parent block is untouched.
inline bool CreateProcessInHouse(const char* Application, const char* CommandLine,
                                 bool InheritHandles, HANDLE* ProcessOut,
                                 HANDLE* ThreadOut, uint32_t* PidOut,
                                 InhStatus* StatusOut = nullptr,
                                 const wchar_t* ExtraEnvEntry = nullptr)
{
    if (ProcessOut) *ProcessOut = nullptr;
    if (ThreadOut) *ThreadOut = nullptr;
    if (PidOut) *PidOut = 0;
    if (StatusOut) *StatusOut = 0;
    if (!Application || !CommandLine) return false;

    auto CreateProcess = NtCreateUserProcessFn();
    auto ResumeThread = NtResumeThreadFn();
    if (!CreateProcess || !ResumeThread)
    {
        if (StatusOut) *StatusOut = (InhStatus) 0xC0000135;
        return false;
    }

    InhUnicodeString ImageName = AllocUnicodeAscii(Application);
    InhUnicodeString CommandLineName = AllocUnicodeAscii(CommandLine);
    if (!ImageName.Buffer || !CommandLineName.Buffer)
    {
        FreeUnicode(&ImageName);
        FreeUnicode(&CommandLineName);
        return false;
    }

    InhUnicodeString NtImage{};
    if (!DosToNtPath(Application, &NtImage))
    {
        FreeUnicode(&ImageName);
        FreeUnicode(&CommandLineName);
        if (StatusOut) *StatusOut = (InhStatus) 0xC0000034;
        return false;
    }

    unsigned char* Parent = static_cast<unsigned char*>(ParentProcessParameters());
    auto* CurrentDirectory = Parent
        ? reinterpret_cast<InhUnicodeString*>(Parent + 0x38) : nullptr;
    void* Environment = nullptr;
    size_t EnvironmentSize = 0;
    HANDLE Std[3] = {};
    if (Parent)
    {
        std::memcpy(&Environment, Parent + 0x80, sizeof(Environment));
        std::memcpy(&EnvironmentSize, Parent + 0x3F0, sizeof(ULONG));
        std::memcpy(&Std[0], Parent + 0x20, sizeof(HANDLE));
        std::memcpy(&Std[1], Parent + 0x28, sizeof(HANDLE));
        std::memcpy(&Std[2], Parent + 0x30, sizeof(HANDLE));
    }

    void* ChildEnvironment = nullptr;
    size_t ChildEnvironmentSize = 0;
    const void* EnvironmentSource = Environment;
    size_t EnvironmentSourceSize = EnvironmentSize;
    if (ExtraEnvEntry && *ExtraEnvEntry)
    {
        if (!BuildEnvironmentWithEntry(Environment, EnvironmentSize,
                                       ExtraEnvEntry, &ChildEnvironment,
                                       &ChildEnvironmentSize))
        {
            FreeNtPath(&NtImage);
            FreeUnicode(&ImageName);
            FreeUnicode(&CommandLineName);
            if (StatusOut) *StatusOut = (InhStatus) 0xC0000017;
            return false;
        }
        EnvironmentSource = ChildEnvironment;
        EnvironmentSourceSize = ChildEnvironmentSize;
    }

    void* Parameters = BuildProcessParameters(
        &ImageName, &CommandLineName, CurrentDirectory, EnvironmentSource,
        EnvironmentSourceSize, Std);
    if (ChildEnvironment) FreeVirtual(ChildEnvironment);
    if (!Parameters)
    {
        FreeNtPath(&NtImage);
        FreeUnicode(&ImageName);
        FreeUnicode(&CommandLineName);
        if (StatusOut) *StatusOut = (InhStatus) 0xC0000017;
        return false;
    }

    NormalizeProcessParameters(Parameters);

    InhPsAttributeList Attributes{};
    Attributes.TotalLength = sizeof(SIZE_T) + sizeof(InhPsAttribute);
    Attributes.Attributes[0].Attribute = kPsAttributeImageName;
    Attributes.Attributes[0].Size = NtImage.Length;
    Attributes.Attributes[0].Value =
        reinterpret_cast<ULONG_PTR>(NtImage.Buffer);

    InhPsCreateInfo CreateInfo{};
    CreateInfo.Size = sizeof(CreateInfo);
    CreateInfo.State = 0;   // PsCreateInitialState

    HANDLE Process = nullptr;
    HANDLE Thread = nullptr;
    const InhStatus Status = CreateProcess(
        &Process, &Thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        nullptr, nullptr, InheritHandles ? kProcessCreateInheritHandles : 0,
        kThreadCreateSuspended, Parameters, &CreateInfo, &Attributes);
    DestroyProcessParameters(Parameters);
    FreeNtPath(&NtImage);
    FreeUnicode(&ImageName);
    FreeUnicode(&CommandLineName);

    if (Status != 0 || !Process || !Thread)
    {
        if (StatusOut) *StatusOut = Status;
        SetLastErrorValue(NtStatusToDosError(Status));
        if (Thread) CloseNtHandle(Thread);
        if (Process) CloseNtHandle(Process);
        return false;
    }

    ULONG SuspendCount = 0;
    const InhStatus ResumeStatus = ResumeThread(Thread, &SuspendCount);
    if (ResumeStatus != 0)
    {
        if (StatusOut) *StatusOut = ResumeStatus;
        SetLastErrorValue(NtStatusToDosError(ResumeStatus));
        if (NtTerminateProcessFn())
            NtTerminateProcessFn()(Process, (InhStatus) 0xC0000001);
        CloseNtHandle(Thread);
        CloseNtHandle(Process);
        return false;
    }

    if (ProcessOut) *ProcessOut = Process;
    if (ThreadOut) *ThreadOut = Thread;
    if (PidOut)
    {
        // NtCreateUserProcess does not return a CLIENT_ID directly; the caller
        // can query it if needed. Keep the PID zero for this path.
        *PidOut = 0;
    }
    return true;
}

inline InhStatus WaitForProcess(HANDLE Process, uint32_t TimeoutMs)
{
    return WaitForObject(Process, TimeoutMs);
}

inline bool QueryProcessExitStatus(HANDLE Process, uint32_t* ExitCode)
{
    auto Fn = NtQueryInformationProcessFn();
    if (!Fn || !Process || !ExitCode) return false;
    InhProcessBasicInformation Info{};
    ULONG Returned = 0;
    if (Fn(Process, 0 /* ProcessBasicInformation */, &Info, sizeof(Info),
           &Returned) != 0)
        return false;
    *ExitCode = static_cast<uint32_t>(Info.ExitStatus);
    return true;
}

inline void TerminateProcess(HANDLE Process, uint32_t ExitCode)
{
    auto Fn = NtTerminateProcessFn();
    if (Fn && Process) Fn(Process, static_cast<InhStatus>(ExitCode));
}

} // namespace inh
} // namespace mapload
