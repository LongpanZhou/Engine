// ---------------------------------------------------------------------------
// mini_crt_io.cpp - console stdio and the C-specific handler for MINI_CRT.
// No windows.h, so the UCRT declarations do not conflict with these symbols.
// ---------------------------------------------------------------------------
#include "mini_peb.h"

#include <vadefs.h>
#include <stdarg.h>

using FnNtWriteFile = long (*)(MiniHandle, MiniHandle, void*, void*,
                               MiniIoStatus*, void*, MiniUlong, long long*,
                               MiniUlong*);
using FnNtReadFile = FnNtWriteFile;

static FnNtWriteFile WriteFileFn()
{
    static FnNtWriteFile Fn = nullptr;
    if (!Fn) Fn = MINI_PROC_OBF(FnNtWriteFile, "NtWriteFile");
    return Fn;
}

static FnNtReadFile ReadFileFn()
{
    static FnNtReadFile Fn = nullptr;
    if (!Fn) Fn = MINI_PROC_OBF(FnNtReadFile, "NtReadFile");
    return Fn;
}

// U-05: in-house formatter. The loader's format strings use integers, strings,
// chars and pointers; floats are not used in the shipped runtime.
struct FormatOut
{
    char* Buffer;
    MiniSize Capacity;
    MiniSize Count;

    void Put(char Value)
    {
        if (Count + 1 < Capacity) Buffer[Count] = Value;
        ++Count;
    }

    void Finish()
    {
        if (Capacity)
            Buffer[Count < Capacity ? Count : Capacity - 1] = 0;
    }
};

static void FormatPutRepeat(FormatOut& Out, char Value, MiniSize Count)
{
    while (Count--) Out.Put(Value);
}

static const char* MiniNullText()
{
    static char buf[7] = {};
    if (!buf[0])
    {
        MINI_DECODE_STR(tmp, "(null)");
        for (MiniSize i = 0; i < sizeof(buf); ++i) buf[i] = tmp[i];
    }
    return buf;
}

static const wchar_t* MiniWideNullText()
{
    static wchar_t buf[7] = {};
    if (!buf[0])
    {
        MINI_DECODE_STR(tmp, "(null)");
        for (MiniSize i = 0; i < 6; ++i)
            buf[i] = static_cast<wchar_t>(static_cast<unsigned char>(tmp[i]));
    }
    return buf;
}

static char MiniDigitChar(unsigned Value, bool Upper)
{
    if (Value < 10) return static_cast<char>('0' + Value);
    return static_cast<char>((Upper ? 'A' : 'a') + (Value - 10));
}

static int FormatString(FormatOut& Out, const char* Text, MiniSize Length,
                        MiniSize Width, MiniSize Precision, bool Left,
                        bool HasPrecision)
{
    (void) Out;
    if (!Text) Text = MiniNullText();
    MiniSize Len = 0;
    while (Len < Length && Text[Len]) ++Len;
    if (HasPrecision && Len > Precision) Len = Precision;
    const MiniSize Pad = Width > Len ? Width - Len : 0;
    if (!Left) FormatPutRepeat(Out, ' ', Pad);
    for (MiniSize i = 0; i < Len; ++i) Out.Put(Text[i]);
    if (Left) FormatPutRepeat(Out, ' ', Pad);
    return 0;
}

static int FormatWideString(FormatOut& Out, const wchar_t* Text,
                            MiniSize Width, MiniSize Precision, bool Left,
                            bool HasPrecision)
{
    (void) Out;
    if (!Text) Text = MiniWideNullText();
    MiniSize Len = 0;
    while (Text[Len]) ++Len;
    if (HasPrecision && Len > Precision) Len = Precision;
    const MiniSize Pad = Width > Len ? Width - Len : 0;
    if (!Left) FormatPutRepeat(Out, ' ', Pad);
    for (MiniSize i = 0; i < Len; ++i)
    {
        const wchar_t W = Text[i];
        Out.Put(W >= 0x20 && W < 0x7F ? static_cast<char>(W) : '?');
    }
    if (Left) FormatPutRepeat(Out, ' ', Pad);
    return 0;
}

static int FormatInteger(FormatOut& Out, unsigned long long Value,
                         bool Negative, unsigned Base, bool Upper,
                         bool Left, bool ZeroPad, bool Alternate,
                         bool Plus, bool Space, MiniSize Width,
                         MiniSize Precision, bool HasPrecision)
{
    const bool NonZero = Value != 0;
    char Raw[32];
    int RawCount = 0;
    if (Value || !HasPrecision || Precision)
    {
        do
        {
            Raw[RawCount++] = MiniDigitChar(static_cast<unsigned>(Value % Base), Upper);
            Value /= Base;
        } while (Value);
    }
    const MiniSize DigitCount =
        Precision > static_cast<MiniSize>(RawCount)
            ? Precision : static_cast<MiniSize>(RawCount);
    const char Sign = Negative ? '-' : (Plus ? '+' : (Space ? ' ' : 0));
    const char* Prefix = "";
    MiniSize PrefixLen = 0;
    if (Alternate && Base == 16 && NonZero)
    {
        Prefix = Upper ? "0X" : "0x";
        PrefixLen = 2;
    }
    if (Alternate && Base == 8 && NonZero)
    {
        Prefix = "0";
        PrefixLen = 1;
    }
    MiniSize Total = (Sign ? 1 : 0) + PrefixLen + DigitCount;
    MiniSize Pad = Width > Total ? Width - Total : 0;
    if (!Left && !(ZeroPad && !HasPrecision))
        FormatPutRepeat(Out, ' ', Pad);
    if (Sign) Out.Put(Sign);
    for (MiniSize i = 0; i < PrefixLen; ++i) Out.Put(Prefix[i]);
    if (!Left && ZeroPad && !HasPrecision)
        FormatPutRepeat(Out, '0', Pad);
    for (MiniSize i = DigitCount; i > static_cast<MiniSize>(RawCount); --i)
        Out.Put('0');
    for (int i = RawCount - 1; i >= 0; --i) Out.Put(Raw[i]);
    if (Left) FormatPutRepeat(Out, ' ', Pad);
    return 0;
}

static int FormatV(char* Buffer, MiniSize Size, const char* Format,
                   va_list Args)
{
    if (!Buffer || !Size || !Format) return -1;
    FormatOut Out{Buffer, Size, 0};

    while (*Format)
    {
        if (*Format != '%')
        {
            Out.Put(*Format++);
            continue;
        }
        ++Format;
        if (*Format == '%') { Out.Put('%'); ++Format; continue; }

        bool Left = false, ZeroPad = false, Alternate = false;
        bool Plus = false, Space = false;
        for (;;)
        {
            if (*Format == '-') Left = true;
            else if (*Format == '0') ZeroPad = true;
            else if (*Format == '#') Alternate = true;
            else if (*Format == '+') Plus = true;
            else if (*Format == ' ') Space = true;
            else break;
            ++Format;
        }

        MiniSize Width = 0;
        bool WidthStar = false;
        if (*Format == '*')
        {
            int Value = va_arg(Args, int);
            if (Value < 0) { Left = true; Value = -Value; }
            Width = static_cast<MiniSize>(Value);
            WidthStar = true;
            ++Format;
        }
        else
        {
            while (*Format >= '0' && *Format <= '9')
                Width = Width * 10 + static_cast<MiniSize>(*Format++ - '0');
        }

        bool HasPrecision = false;
        MiniSize Precision = 0;
        if (*Format == '.')
        {
            ++Format;
            HasPrecision = true;
            if (*Format == '*')
            {
                int Value = va_arg(Args, int);
                if (Value > 0) Precision = static_cast<MiniSize>(Value);
                ++Format;
            }
            else
            {
                while (*Format >= '0' && *Format <= '9')
                    Precision = Precision * 10 +
                                static_cast<MiniSize>(*Format++ - '0');
            }
        }

        enum LengthKind { LN, LH, LHH, L, LL, LZ, LT, LJ, LI64 };
        LengthKind Length = LN;
        if (*Format == 'h') { ++Format; if (*Format == 'h') { ++Format; Length = LHH; } else Length = LH; }
        else if (*Format == 'l') { ++Format; if (*Format == 'l') { ++Format; Length = LL; } else Length = L; }
        else if (*Format == 'z') { ++Format; Length = LZ; }
        else if (*Format == 't') { ++Format; Length = LT; }
        else if (*Format == 'j') { ++Format; Length = LJ; }
        else if (*Format == 'L') { ++Format; Length = LJ; }
        else if (*Format == 'I' && Format[1] == '6' && Format[2] == '4')
        { Format += 3; Length = LI64; }
        else if (*Format == 'I' && Format[1] == '3' && Format[2] == '2')
        { Format += 3; Length = LN; }
        (void) WidthStar;

        const char Conversion = *Format ? *Format++ : 0;
        switch (Conversion)
        {
        case 'd':
        case 'i':
        {
            long long Signed = 0;
            if (Length == LHH || Length == LH) Signed = va_arg(Args, int);
            else if (Length == L) Signed = va_arg(Args, long);
            else if (Length == LL || Length == LZ || Length == LT ||
                     Length == LJ || Length == LI64)
                Signed = va_arg(Args, long long);
            else Signed = va_arg(Args, int);
            const bool Negative = Signed < 0;
            const unsigned long long Value = Negative
                ? static_cast<unsigned long long>(-(Signed + 1)) + 1
                : static_cast<unsigned long long>(Signed);
            FormatInteger(Out, Value, Negative, 10, false, Left, ZeroPad,
                          false, Plus, Space, Width, Precision, HasPrecision);
            break;
        }
        case 'u':
        case 'o':
        case 'x':
        case 'X':
        {
            unsigned long long Value = 0;
            if (Length == LHH || Length == LH)
                Value = va_arg(Args, unsigned int);
            else if (Length == L)
                Value = va_arg(Args, unsigned long);
            else if (Length == LL || Length == LZ || Length == LT ||
                     Length == LJ || Length == LI64)
                Value = va_arg(Args, unsigned long long);
            else Value = va_arg(Args, unsigned int);
            const unsigned Base = Conversion == 'o' ? 8
                : (Conversion == 'u' ? 10 : 16);
            FormatInteger(Out, Value, false, Base, Conversion == 'X', Left,
                          ZeroPad, Alternate, false, false, Width, Precision,
                          HasPrecision);
            break;
        }
        case 'c':
            Out.Put(static_cast<char>(va_arg(Args, int)));
            break;
        case 's':
            if (Length == L || Length == LL)
                FormatWideString(Out, va_arg(Args, const wchar_t*), Width,
                                 Precision, Left, HasPrecision);
            else
                FormatString(Out, va_arg(Args, const char*),
                             static_cast<MiniSize>(-1), Width, Precision, Left,
                             HasPrecision);
            break;
        case 'S':
            FormatWideString(Out, va_arg(Args, const wchar_t*), Width,
                             Precision, Left, HasPrecision);
            break;
        case 'p':
        {
            const unsigned long long Value =
                reinterpret_cast<unsigned long long>(va_arg(Args, void*));
            FormatInteger(Out, Value, false, 16, false, false, true, true,
                          false, false, 16, 0, false);
            break;
        }
        case 'n':
            (void) va_arg(Args, int*);
            break;
        case 0:
            Out.Put('%');
            break;
        default:
            Out.Put('%');
            Out.Put(Conversion);
            break;
        }
    }
    Out.Finish();
    return static_cast<int>(Out.Count);
}

static void WriteStd(const char* Data, MiniSize Size)
{
    if (!Data || !Size) return;
    MiniHandle Handle = MiniStdHandle(0x28);   // StandardOutput
    if (!Handle) return;
    auto Fn = WriteFileFn();
    if (!Fn) return;
    MiniIoStatus Io{};
    Fn(Handle, nullptr, nullptr, nullptr, &Io, const_cast<char*>(Data),
       static_cast<MiniUlong>(Size), nullptr, nullptr);
}

extern "C" {

int fflush(void*) { return 0; }

int getchar()
{
    MiniHandle Handle = MiniStdHandle(0x20);   // StandardInput
    if (!Handle) return -1;
    auto Fn = ReadFileFn();
    if (!Fn) return -1;
    char Byte = 0;
    MiniIoStatus Io{};
    if (Fn(Handle, nullptr, nullptr, nullptr, &Io, &Byte, 1, nullptr,
           nullptr) != 0 ||
        Io.Information != 1)
        return -1;
    return static_cast<unsigned char>(Byte);
}

void* __acrt_iob_func(unsigned Index)
{
    return reinterpret_cast<void*>(static_cast<uintptr_t>(Index + 1));
}

int __stdio_common_vfprintf(unsigned long long Options, void* Stream,
                            const char* Format, void* Locale, va_list Args)
{
    (void) Options; (void) Stream; (void) Locale;
    char Buffer[16384];
    const int Length = FormatV(Buffer, sizeof(Buffer), Format, Args);
    if (Length > 0)
    {
        const MiniSize Written = static_cast<MiniSize>(Length) < sizeof(Buffer)
            ? static_cast<MiniSize>(Length) : sizeof(Buffer) - 1;
        WriteStd(Buffer, Written);
    }
    return Length;
}

int __stdio_common_vsnprintf_s(unsigned long long Options, char* Buffer,
                               MiniSize Size, MiniSize Count,
                               const char* Format, void* Locale, va_list Args)
{
    (void) Options; (void) Locale;
    if (!Buffer || !Size) return -1;
    const MiniSize Limit = Count < Size ? Count : Size;
    return FormatV(Buffer, Limit, Format, Args);
}

int __stdio_common_vsprintf(unsigned long long Options, char* Buffer,
                            MiniSize Size, const char* Format, void* Locale,
                            va_list Args)
{
    (void) Options; (void) Locale;
    if (!Buffer || !Size) return -1;
    return FormatV(Buffer, Size, Format, Args);
}
int __stdio_common_vsprintf_s(unsigned long long Options, char* Buffer,
                              MiniSize Size, const char* Format, void* Locale,
                              va_list Args)
{
    (void) Options; (void) Locale;
    if (!Buffer || !Size) return -1;
    return FormatV(Buffer, Size, Format, Args);
}

} // extern "C"
