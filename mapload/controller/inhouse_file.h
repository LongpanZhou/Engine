#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_file.h - regular-file and device I/O through
// ntdll entry points resolved from the PEB.
//
// Removes CreateFileA/W, ReadFile, GetFileSizeEx, GetFileAttributesA,
// DeleteFileA, and GetTempPathA from the loader IAT. The DOS/UNC/device path
// conversion is the same one inhouse_process.h uses for NtCreateUserProcess.
// ---------------------------------------------------------------------------
#include "inhouse_ntdll.h"
#include "inhouse_system.h"
#include "inhouse_process.h"

#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace mapload {
namespace inh {

constexpr ULONG kFileOpen = 1;
constexpr ULONG kObjCaseInsensitive = 0x40;
constexpr ULONG kFileNonDirectory = 0x40;
constexpr ULONG kFileSynchronousIoNonAlert = 0x20;
constexpr ULONG kFileOpenReparsePoint = 0x00200000;
constexpr InhStatus kStatusEndOfFile = (InhStatus) 0xC0000011;
constexpr InhStatus kFileStatusObjectNameNotFound = (InhStatus) 0xC0000034;
constexpr InhStatus kFileStatusPathNotFound = (InhStatus) 0xC000003A;
constexpr InhStatus kFileStatusFileIsDirectory = (InhStatus) 0xC00000BA;
constexpr size_t kMaxReadFile = 16 * 1024 * 1024;

using FnNtCreateFile = InhStatus (WINAPI*)(
    HANDLE*, ACCESS_MASK, InhObjectAttributes*, InhIoStatusBlock*,
    LARGE_INTEGER*, ULONG, ULONG, ULONG, ULONG, void*, ULONG);
using FnNtReadFile = InhStatus (WINAPI*)(
    HANDLE, HANDLE, void*, void*, InhIoStatusBlock*, void*, ULONG,
    LARGE_INTEGER*, ULONG*);
using FnNtQueryInformationFile = InhStatus (WINAPI*)(HANDLE, InhIoStatusBlock*,
                                                     void*, ULONG, ULONG);
using FnNtSetInformationFile = FnNtQueryInformationFile;

constexpr ULONG kFileBasicInformationClass = 4;
constexpr ULONG kFileDispositionInformationClass = 13;

inline FnNtCreateFile NtCreateFileFn()
{
    static FnNtCreateFile Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtCreateFile, "NtCreateFile");
    return Fn;
}

inline FnNtReadFile NtReadFileFn()
{
    static FnNtReadFile Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtReadFile, "NtReadFile");
    return Fn;
}

inline FnNtQueryInformationFile NtQueryInformationFileFn()
{
    static FnNtQueryInformationFile Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtQueryInformationFile, "NtQueryInformationFile");
    return Fn;
}

inline FnNtSetInformationFile NtSetInformationFileFn()
{
    static FnNtSetInformationFile Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtSetInformationFile, "NtSetInformationFile");
    return Fn;
}

inline bool ReadAllFromHandle(HANDLE File, std::vector<uint8_t>& Data)
{
    auto Fn = NtReadFileFn();
    if (!Fn || !File) return false;
    Data.clear();

    bool Ok = true;
    uint8_t Buffer[0x10000];
    for (;;)
    {
        InhIoStatusBlock Io{};
        const InhStatus Status = Fn(File, nullptr, nullptr, nullptr, &Io,
                                    Buffer, sizeof(Buffer), nullptr, nullptr);
        if (Status == 0)
        {
            if (Io.Information == 0) break;
            Data.insert(Data.end(), Buffer, Buffer + Io.Information);
        }
        else if (Status == kStatusEndOfFile)
        {
            if (Io.Information != 0)
                Data.insert(Data.end(), Buffer, Buffer + Io.Information);
            break;
        }
        else
        {
            SetLastErrorValue(NtStatusToDosError(Status));
            Ok = false;
            break;
        }

        if (Data.size() > kMaxReadFile)
        {
            SetLastErrorValue(ERROR_FILE_TOO_LARGE);
            Ok = false;
            break;
        }
    }
    return Ok;
}

// Open Path read-only. On failure OpenStatusOut receives the NtCreateFile
// status when requested, so callers can distinguish absent paths from other
// errors. The caller owns the returned handle.
inline HANDLE OpenReadFile(const char* Path, InhStatus* OpenStatusOut = nullptr)
{
    auto Fn = NtCreateFileFn();
    if (OpenStatusOut) *OpenStatusOut = (InhStatus) 0xC0000001;
    if (!Fn || !Path)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    InhUnicodeString NtPath{};
    if (!DosToNtPath(Path, &NtPath))
    {
        if (OpenStatusOut) *OpenStatusOut = (InhStatus) 0xC000000D;
        SetLastErrorValue(ERROR_INVALID_NAME);
        return nullptr;
    }

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &NtPath;
    Oa.Attributes = kObjCaseInsensitive;
    InhIoStatusBlock Io{};
    HANDLE File = nullptr;
    const InhStatus Status = Fn(
        &File, GENERIC_READ | SYNCHRONIZE, &Oa, &Io, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, kFileOpen,
        kFileNonDirectory | kFileSynchronousIoNonAlert | kFileOpenReparsePoint,
        nullptr, 0);
    FreeNtPath(&NtPath);
    if (OpenStatusOut) *OpenStatusOut = Status;
    if (Status != 0 || !File)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return File;
}

inline bool ReadFileAll(const char* Path, std::vector<uint8_t>& Data)
{
    Data.clear();
    HANDLE File = OpenReadFile(Path);
    if (!File) return false;
    const bool Ok = ReadAllFromHandle(File, Data);
    CloseNtHandle(File);
    return Ok;
}

// Create an image section from an already-open read handle. The section keeps
// the backing file referenced after the caller closes the file handle.
inline HANDLE CreateImageSectionFromHandle(HANDLE File)
{
    auto CreateSection = NtCreateSectionFn();
    if (!CreateSection || !File)
    {
        SetLastErrorValue(ERROR_INVALID_HANDLE);
        return nullptr;
    }

    HANDLE Section = nullptr;
    const InhStatus Status = CreateSection(
        &Section, kSectionQuery | kSectionMapRead | kSectionMapExecute, nullptr,
        nullptr, PAGE_READONLY, kSecImage, File);
    if (Status != 0 || !Section)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return Section;
}

// Convert a Win32 device path to the NT object path NtCreateFile expects.
inline bool DeviceNtPath(const wchar_t* Path, std::wstring& Out)
{
    if (!Path) return false;
    MAPLOAD_DECODE_WSTR(localPrefix, L"\\\\.\\");
    MAPLOAD_DECODE_WSTR(globalRoot, L"\\\\?\\GLOBALROOT\\");
    MAPLOAD_DECODE_WSTR(ntPrefix, L"\\\\?\\");
    MAPLOAD_DECODE_WSTR(ntOutPrefix, L"\\??\\");

    if (std::wcsncmp(Path, globalRoot, std::wcslen(globalRoot)) == 0)
    {
        Out = L"\\";
        Out += Path + std::wcslen(globalRoot);
        return true;
    }
    if (std::wcsncmp(Path, localPrefix, std::wcslen(localPrefix)) == 0)
    {
        Out = ntOutPrefix;
        Out += Path + std::wcslen(localPrefix);
        return true;
    }
    if (std::wcsncmp(Path, ntPrefix, std::wcslen(ntPrefix)) == 0)
    {
        Out = ntOutPrefix;
        Out += Path + std::wcslen(ntPrefix);
        return true;
    }
    Out = Path;
    return true;
}

inline HANDLE OpenDevice(const wchar_t* Win32Path)
{
    auto Fn = NtCreateFileFn();
    if (!Fn || !Win32Path) return nullptr;

    std::wstring NtPathText;
    if (!DeviceNtPath(Win32Path, NtPathText))
    {
        SetLastErrorValue(ERROR_INVALID_NAME);
        return nullptr;
    }

    InhUnicodeString NtPath{};
    NtPath.Buffer = NtPathText.data();
    NtPath.Length = static_cast<USHORT>(NtPathText.size() * sizeof(wchar_t));
    NtPath.MaximumLength = static_cast<USHORT>((NtPathText.size() + 1) * sizeof(wchar_t));

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &NtPath;
    Oa.Attributes = kObjCaseInsensitive;
    InhIoStatusBlock Io{};
    HANDLE Device = nullptr;
    const InhStatus Status = Fn(
        &Device, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &Oa, &Io,
        nullptr, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, kFileOpen,
        kFileNonDirectory | kFileSynchronousIoNonAlert, nullptr, 0);
    if (Status != 0 || !Device)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return Device;
}

// ---------------------------------------------------------------------------
// Win32 file-attribute/file-system helpers through Nt* entry points
// ---------------------------------------------------------------------------

inline HANDLE OpenForAttributes(const char* Path)
{
    auto Fn = NtCreateFileFn();
    if (!Fn || !Path) return nullptr;

    InhUnicodeString NtPath{};
    if (!DosToNtPath(Path, &NtPath))
    {
        SetLastErrorValue(ERROR_INVALID_NAME);
        return nullptr;
    }

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &NtPath;
    Oa.Attributes = kObjCaseInsensitive;
    InhIoStatusBlock Io{};
    HANDLE File = nullptr;
    const InhStatus Status = Fn(
        &File, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &Oa, &Io, nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, kFileOpen,
        kFileSynchronousIoNonAlert | kFileOpenReparsePoint, nullptr, 0);
    FreeNtPath(&NtPath);
    if (Status != 0 || !File)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return nullptr;
    }
    return File;
}

struct InhFileBasicInformation
{
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
    ULONG Reserved;
};
static_assert(sizeof(InhFileBasicInformation) == 0x28,
              "FILE_BASIC_INFORMATION size changed");

inline DWORD GetFileAttributesA(const char* Path)
{
    auto Query = NtQueryInformationFileFn();
    HANDLE File = OpenForAttributes(Path);
    if (!File) return INVALID_FILE_ATTRIBUTES;

    InhFileBasicInformation Basic{};
    InhIoStatusBlock Io{};
    const InhStatus Status = Query
        ? Query(File, &Io, &Basic, sizeof(Basic), kFileBasicInformationClass)
        : (InhStatus) 0xC0000001;
    CloseNtHandle(File);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return INVALID_FILE_ATTRIBUTES;
    }
    return Basic.FileAttributes;
}

// True when the file was deleted or was already absent.
inline bool DeleteFile(const char* Path)
{
    auto Create = NtCreateFileFn();
    auto Set = NtSetInformationFileFn();
    if (!Create || !Set || !Path)
    {
        SetLastErrorValue(ERROR_INVALID_PARAMETER);
        return false;
    }

    InhUnicodeString NtPath{};
    if (!DosToNtPath(Path, &NtPath))
    {
        SetLastErrorValue(ERROR_INVALID_NAME);
        return false;
    }

    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &NtPath;
    Oa.Attributes = kObjCaseInsensitive;
    InhIoStatusBlock Io{};
    HANDLE File = nullptr;
    InhStatus Status = Create(
        &File, DELETE | SYNCHRONIZE, &Oa, &Io, nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, kFileOpen,
        kFileNonDirectory | kFileSynchronousIoNonAlert | kFileOpenReparsePoint,
        nullptr, 0);
    FreeNtPath(&NtPath);
    if (Status == kFileStatusObjectNameNotFound ||
        Status == kFileStatusPathNotFound)
    {
        SetLastErrorValue(ERROR_FILE_NOT_FOUND);
        return true;
    }
    if (Status != 0 || !File)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return false;
    }

    struct { BOOLEAN DeleteFile; } Disposition{ TRUE };
    Io = {};
    Status = Set(File, &Io, &Disposition, sizeof(Disposition),
                 kFileDispositionInformationClass);
    CloseNtHandle(File);
    if (Status != 0)
    {
        SetLastErrorValue(NtStatusToDosError(Status));
        return false;
    }
    return true;
}

inline size_t GetTempPathA(char* Buffer, size_t Size)
{
    if (!Buffer || !Size) return 0;
    Buffer[0] = 0;

    MAPLOAD_DECODE_STR(tmpName, "TMP");
    MAPLOAD_DECODE_STR(tempName, "TEMP");
    const char* Names[] = { tmpName, tempName };
    for (const char* Name : Names)
    {
        const size_t Length = GetEnvironmentVariableA(Name, Buffer, Size);
        if (Length && Length < Size)
        {
            size_t Current = std::strlen(Buffer);
            if (Current && Buffer[Current - 1] != '\\')
            {
                if (Current + 2 > Size) return 0;
                Buffer[Current++] = '\\';
                Buffer[Current] = 0;
            }
            return Current;
        }
    }

    char Root[MAX_PATH] = {};
    MAPLOAD_DECODE_STR(sysRootName, "SystemRoot");
    MAPLOAD_DECODE_STR(winDirName, "WINDIR");
    MAPLOAD_DECODE_STR(winFallback, "C:\\Windows");
    size_t Length = GetEnvironmentVariableA(sysRootName, Root, sizeof(Root));
    if (!Length)
        Length = GetEnvironmentVariableA(winDirName, Root, sizeof(Root));
    if (!Length)
        {
            size_t k = 0;
            while (winFallback[k]) { Root[k] = winFallback[k]; ++k; }
            Root[k] = 0;
        }

    size_t Current = std::strlen(Root);
    while (Current && (Root[Current - 1] == '\\' || Root[Current - 1] == '/'))
        Root[--Current] = 0;
    if (Current + 2 > Size) return 0;
    std::memcpy(Buffer, Root, Current);
    Buffer[Current++] = '\\';
    Buffer[Current] = 0;
    return Current;
}

} // namespace inh
} // namespace mapload
