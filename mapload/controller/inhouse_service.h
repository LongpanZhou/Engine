#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_service.h - kernel-service keys and driver
// load/unload through ntdll, without advapi32 SCM imports.
//
// The service key is created under
//   \Registry\Machine\SYSTEM\CurrentControlSet\Services\<name>
// with an ImagePath value and Type=1 (kernel driver). Start and ErrorControl
// are omitted: NtLoadDriver loads the named service directly, Start is
// service-control bookkeeping, and ErrorControl is only consulted on a failed
// load to decide whether to bugcheck. A single NtCreateKey probe creates a
// fresh volatile key directly or opens an existing key for the exact-path
// adoption check. NtLoadDriver/NtUnloadDriver then do what the SCM would do
// with the same key. This removes OpenSCManagerA/OpenServiceA/CreateServiceA/
// StartServiceA/ControlService/DeleteService/CloseServiceHandle and the
// QueryService* helpers from the loader IAT.
// ---------------------------------------------------------------------------
#include "inhouse_system.h"
#include "obfuscated_literal.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace mapload {
namespace inh {

constexpr ACCESS_MASK kKeyAllAccess = 0xF003F;
constexpr ACCESS_MASK kKeyReadDelete = kKeyRead | 0x00010000;   // DELETE
constexpr ULONG kRegOptionVolatile = 1;
constexpr ULONG kRegSz = 1;
constexpr ULONG kServiceTypeKernelDriver = 1;
constexpr ULONG kRegCreatedNewKey = 1;
constexpr ULONG kRegOpenedExistingKey = 2;
constexpr InhStatus kStatusObjectNameNotFound = (InhStatus) 0xC0000034;
constexpr InhStatus kStatusObjectNameCollision = (InhStatus) 0xC0000035;
constexpr InhStatus kStatusImageAlreadyLoaded = (InhStatus) 0xC000010E;

using FnNtCreateKey = InhStatus (WINAPI*)(HANDLE*, ACCESS_MASK,
                                          InhObjectAttributes*, ULONG,
                                          InhUnicodeString*, ULONG, ULONG*);
using FnNtSetValueKey = InhStatus (WINAPI*)(HANDLE, InhUnicodeString*, ULONG,
                                            ULONG, void*, ULONG);
using FnNtDeleteKey = InhStatus (WINAPI*)(HANDLE);
using FnNtLoadDriver = InhStatus (WINAPI*)(InhUnicodeString*);
using FnNtUnloadDriver = InhStatus (WINAPI*)(InhUnicodeString*);

inline FnNtCreateKey NtCreateKeyFn()
{
    static FnNtCreateKey Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtCreateKey, "NtCreateKey");
    return Fn;
}

inline FnNtSetValueKey NtSetValueKeyFn()
{
    static FnNtSetValueKey Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtSetValueKey, "NtSetValueKey");
    return Fn;
}

inline FnNtDeleteKey NtDeleteKeyFn()
{
    static FnNtDeleteKey Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtDeleteKey, "NtDeleteKey");
    return Fn;
}

inline FnNtLoadDriver NtLoadDriverFn()
{
    static FnNtLoadDriver Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtLoadDriver, "NtLoadDriver");
    return Fn;
}

inline FnNtUnloadDriver NtUnloadDriverFn()
{
    static FnNtUnloadDriver Fn = nullptr;
    if (!Fn) Fn = INH_RESOLVE_OBF(FnNtUnloadDriver, "NtUnloadDriver");
    return Fn;
}

inline size_t WideLength(const wchar_t* Text)
{
    size_t Length = 0;
    if (Text) while (Text[Length]) ++Length;
    return Length;
}

inline bool WidenAscii(const char* Text, std::wstring& Out)
{
    Out.clear();
    if (!Text) return false;
    for (const char* p = Text; *p; ++p)
        Out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    return true;
}

inline bool BuildServiceKeyPath(const char* Name, std::wstring& Out)
{
    if (!Name || !*Name) return false;
    MAPLOAD_OBF_W(kServicesPrefix,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\");
    Out = kServicesPrefix.WStr();
    for (const char* p = Name; *p; ++p)
        Out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    return true;
}

inline InhUnicodeString MakeUnicodeRef(const std::wstring& Text)
{
    InhUnicodeString Out{};
    Out.Buffer = const_cast<wchar_t*>(Text.data());
    Out.Length = static_cast<USHORT>(Text.size() * sizeof(wchar_t));
    Out.MaximumLength = static_cast<USHORT>((Text.size() + 1) * sizeof(wchar_t));
    return Out;
}

inline InhUnicodeString MakeUnicodeRef(const wchar_t* Text)
{
    InhUnicodeString Out{};
    Out.Buffer = const_cast<wchar_t*>(Text);
    const size_t Length = WideLength(Text);
    Out.Length = static_cast<USHORT>(Length * sizeof(wchar_t));
    Out.MaximumLength = static_cast<USHORT>((Length + 1) * sizeof(wchar_t));
    return Out;
}

inline InhStatus OpenServiceKeyStatus(const char* Name, ACCESS_MASK Access,
                                      HANDLE* Key)
{
    if (Key) *Key = nullptr;
    auto OpenKey = NtOpenKeyFn();
    if (!OpenKey || !Key || !Name || !*Name)
        return (InhStatus) 0xC0000001;

    std::wstring Path;
    if (!BuildServiceKeyPath(Name, Path))
        return (InhStatus) 0xC0000001;
    InhUnicodeString KeyName = MakeUnicodeRef(Path);
    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &KeyName;
    const InhStatus Status = OpenKey(Key, Access, &Oa);
    if (Status != 0)
    {
        if (Key) *Key = nullptr;
    }
    return Status;
}

inline bool OpenServiceKey(const char* Name, ACCESS_MASK Access, HANDLE* Key)
{
    return OpenServiceKeyStatus(Name, Access, Key) == 0 && Key && *Key;
}

inline bool ServiceKeyExists(const char* Name)
{
    HANDLE Key = nullptr;
    const bool Exists = OpenServiceKey(Name, kKeyRead, &Key);
    if (Key) CloseNtHandle(Key);
    return Exists;
}

inline bool QueryServiceImagePathFromKey(HANDLE Key, char* Path, size_t PathSize)
{
    auto QueryValue = NtQueryValueKeyFn();
    if (!QueryValue || !Key || !Path || !PathSize) return false;
    Path[0] = 0;

    MAPLOAD_DECODE_WSTR(imagePathName, L"ImagePath");
    InhUnicodeString ValueName = MakeUnicodeRef(imagePathName);
    uint8_t Buffer[0x800] = {};
    ULONG Returned = 0;
    if (QueryValue(Key, &ValueName, kKeyValuePartialInformation, Buffer,
                   sizeof(Buffer), &Returned) != 0)
        return false;

    uint32_t Type = 0, DataLength = 0;
    std::memcpy(&Type, Buffer + 4, sizeof(Type));
    std::memcpy(&DataLength, Buffer + 8, sizeof(DataLength));
    if ((Type != kRegSz && Type != 2 /* REG_EXPAND_SZ */) ||
        DataLength < sizeof(wchar_t) || DataLength > sizeof(Buffer) - 12)
        return false;

    const auto* Wide = reinterpret_cast<const wchar_t*>(Buffer + 12);
    const size_t Count = DataLength / sizeof(wchar_t);
    size_t i = 0;
    for (; i + 1 < PathSize && i < Count && Wide[i]; ++i)
        Path[i] = (Wide[i] >= 0x20 && Wide[i] < 0x7F)
            ? static_cast<char>(Wide[i]) : '?';
    Path[i] = 0;
    return i > 0;
}

inline bool QueryServiceImagePathStatus(const char* Name, char* Path,
                                        size_t PathSize,
                                        InhStatus* OpenStatus = nullptr)
{
    if (OpenStatus) *OpenStatus = 0;
    HANDLE Key = nullptr;
    const InhStatus Status = OpenServiceKeyStatus(Name, kKeyRead, &Key);
    if (OpenStatus) *OpenStatus = Status;
    if (Status != 0 || !Key) return false;
    const bool Ok = QueryServiceImagePathFromKey(Key, Path, PathSize);
    CloseNtHandle(Key);
    return Ok;
}

inline bool QueryServiceImagePath(const char* Name, char* Path, size_t PathSize)
{
    return QueryServiceImagePathStatus(Name, Path, PathSize, nullptr);
}

inline bool SetServiceValue(HANDLE Key, const wchar_t* Name, ULONG Type,
                            const void* Data, ULONG Size)
{
    auto SetValue = NtSetValueKeyFn();
    if (!SetValue || !Key || !Name || !Data || !Size) return false;
    InhUnicodeString ValueName = MakeUnicodeRef(Name);
    return SetValue(Key, &ValueName, 0, Type, const_cast<void*>(Data), Size) == 0;
}

// Create the service key or open an existing one for adoption. A fresh
// volatile key gets ImagePath (NT prefix) and Type=1 written on the create
// handle. An existing key is never modified: its handle is returned through
// ExistingKey for the caller's ImagePath validation, and *Disposition reports
// kRegCreatedNewKey or kRegOpenedExistingKey. A volatile create failure falls
// back to a non-volatile create.
inline bool EnsureServiceKey(const char* Name, const char* ImagePath,
                             ULONG* Disposition, HANDLE* ExistingKey)
{
    if (!Disposition || !ExistingKey) return false;
    *Disposition = 0;
    *ExistingKey = nullptr;
    auto CreateKey = NtCreateKeyFn();
    if (!CreateKey || !Name || !ImagePath) return false;

    std::wstring Path;
    if (!BuildServiceKeyPath(Name, Path)) return false;

    InhUnicodeString KeyName = MakeUnicodeRef(Path);
    InhObjectAttributes Oa{};
    Oa.Length = sizeof(Oa);
    Oa.ObjectName = &KeyName;

    HANDLE Key = nullptr;
    ULONG Disp = 0;
    bool Opened = false;
    InhStatus Status = CreateKey(&Key, kKeyAllAccess, &Oa, 0, nullptr,
                                 kRegOptionVolatile, &Disp);
    if (Status == kStatusObjectNameCollision)
    {
        Status = NtOpenKeyFn()(&Key, kKeyAllAccess, &Oa);
        Opened = Status == 0 && Key;
    }
    if (Status != 0)
    {
        if (Key) CloseNtHandle(Key);
        Key = nullptr;
        Disp = 0;
        Status = CreateKey(&Key, kKeyAllAccess, &Oa, 0, nullptr, 0, &Disp);
        if (Status == kStatusObjectNameCollision)
        {
            Status = NtOpenKeyFn()(&Key, kKeyAllAccess, &Oa);
            Opened = Status == 0 && Key;
        }
    }
    if (Status != 0 || !Key) return false;

    if (Opened || Disp != kRegCreatedNewKey)
    {
        *ExistingKey = Key;
        *Disposition = kRegOpenedExistingKey;
        return true;
    }
    *Disposition = kRegCreatedNewKey;

    std::wstring WideImage;
    WidenAscii(ImagePath, WideImage);
    // NtLoadDriver resolves ImagePath as an NT path; a direct caller must add
    // the \??\ prefix itself.
    if (!WideImage.empty() && WideImage[0] != L'\\' &&
        WideImage[0] != L'/')
    {
        MAPLOAD_DECODE_WSTR(ntPrefix, L"\\??\\");
        WideImage = std::wstring(ntPrefix) + WideImage;
    }

    // NtLoadDriver resolves the image from ImagePath and Type marks the service
    // as a kernel driver. Start and ErrorControl are service-control bookkeeping
    // and are not needed for a direct load; omitting ErrorControl also keeps a
    // failed load off the kernel's critical-error bugcheck path.
    const ULONG Type = kServiceTypeKernelDriver;
    MAPLOAD_DECODE_WSTR(imagePathName, L"ImagePath");
    MAPLOAD_DECODE_WSTR(typeName, L"Type");
    const bool Ok =
        SetServiceValue(Key, imagePathName, kRegSz, WideImage.c_str(),
                        static_cast<ULONG>((WideImage.size() + 1) * sizeof(wchar_t))) &&
        SetServiceValue(Key, typeName, kRegDword, &Type, sizeof(Type));
    if (!Ok)
    {
        // This call created the key; remove it before closing so a failed
        // value write leaves no half-written service key behind.
        auto DeleteKey = NtDeleteKeyFn();
        if (DeleteKey) DeleteKey(Key);
    }
    CloseNtHandle(Key);
    return Ok;
}

inline InhStatus LoadDriverService(const char* Name)
{
    auto Load = NtLoadDriverFn();
    if (!Load) return (InhStatus) 0xC0000001;
    std::wstring Path;
    if (!BuildServiceKeyPath(Name, Path)) return (InhStatus) 0xC0000001;
    InhUnicodeString ServiceName = MakeUnicodeRef(Path);
    return Load(&ServiceName);
}

inline InhStatus UnloadDriverService(const char* Name)
{
    auto Unload = NtUnloadDriverFn();
    if (!Unload) return (InhStatus) 0xC0000001;
    std::wstring Path;
    if (!BuildServiceKeyPath(Name, Path)) return (InhStatus) 0xC0000001;
    InhUnicodeString ServiceName = MakeUnicodeRef(Path);
    return Unload(&ServiceName);
}

inline const char* FileNamePart(const char* Path)
{
    if (!Path) return nullptr;
    const char* Name = Path;
    for (const char* p = Path; *p; ++p)
        if (*p == '\\' || *p == '/') Name = p + 1;
    return Name;
}

// True when the pre-queried module list contains an image whose file name
// matches ImagePath.
inline bool IsDriverPathInModules(
    const std::vector<InhRtlProcessModuleInformation>& Modules,
    const char* ImagePath)
{
    const char* FileName = FileNamePart(ImagePath);
    if (!FileName || !*FileName) return false;
    for (const auto& Module : Modules)
    {
        if (Module.OffsetToFileName >= sizeof(Module.FullPathName)) continue;
        const char* Name = reinterpret_cast<const char*>(
            Module.FullPathName + Module.OffsetToFileName);
        if (AsciiEqualsNoCase(Name, FileName)) return true;
    }
    return false;
}

// True when a loaded kernel module has the same file name as ImagePath.
inline bool IsDriverLoaded(const char* ImagePath)
{
    std::vector<InhRtlProcessModuleInformation> Modules;
    if (!QueryKernelModules(Modules)) return false;
    return IsDriverPathInModules(Modules, ImagePath);
}

inline bool DeleteServiceKey(const char* Name)
{
    HANDLE Key = nullptr;
    const InhStatus OpenStatus = OpenServiceKeyStatus(Name, kKeyAllAccess, &Key);
    if (OpenStatus == kStatusObjectNameNotFound) return true;
    if (OpenStatus != 0 || !Key) return false;

    auto DeleteKey = NtDeleteKeyFn();
    const InhStatus Status = DeleteKey ? DeleteKey(Key) : (InhStatus) 0xC0000001;
    CloseNtHandle(Key);
    if (Status != 0) return false;
    return !ServiceKeyExists(Name);
}

} // namespace inh
} // namespace mapload
