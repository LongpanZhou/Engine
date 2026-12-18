#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_format.h - in-house printf subset.
//
// Replaces the loader's sprintf_s/_snprintf_s(_TRUNCATE) formatter call sites
// without going through the CRT formatter. Supported conversions: d, i, u, o,
// x, X, c, s, p and %%. Integer length modifiers h, hh, l, ll, z, t, j and
// MSVC's I32/I64 are understood. Floating-point conversions are not supported
// and are echoed verbatim.
//
// FormatV/Format follow vsnprintf: at most Size-1 characters plus a NUL are
// written, and the full would-be length is returned. FormatS follows
// sprintf_s: truncation returns -1 and clears the buffer. FormatTruncate
// follows _snprintf_s(..., _TRUNCATE, ...): truncation returns -1 and leaves
// the NUL-terminated prefix in place.
//
// Header-only so the host tests can include controller fragments directly.
// ---------------------------------------------------------------------------
#include <climits>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include "obfuscated_literal.h"

namespace mapload {
namespace inh {

namespace format_detail {

struct Sink
{
    char*  Buffer;
    size_t Capacity;    // bytes, including the terminating NUL
    size_t Count;       // characters the format would produce

    void Put(char Value)
    {
        if (Capacity && Count < Capacity - 1) Buffer[Count] = Value;
        if (Count != static_cast<size_t>(-1)) ++Count;
    }

    void Repeat(char Value, size_t Times)
    {
        while (Times--) Put(Value);
    }

    void Finish()
    {
        if (Capacity)
            Buffer[Count < Capacity ? Count : Capacity - 1] = '\0';
    }
};

inline const char* NullText()
{
    static constexpr auto kEnc = mapload::obf::Make("(null)");
    static char buf[sizeof(kEnc.b)] = {};
    if (!buf[0]) kEnc.Decode(buf);
    return buf;
}

inline char DigitChar(unsigned Value, bool Upper)
{
    if (Value < 10) return static_cast<char>('0' + Value);
    return static_cast<char>((Upper ? 'A' : 'a') + (Value - 10));
}

inline void PutString(Sink& Out, const char* Text, size_t Width,
                      size_t Precision, bool HasPrecision, bool Left)
{
    if (!Text) Text = NullText();

    size_t Length = 0;
    while (Text[Length]) ++Length;
    if (HasPrecision && Length > Precision) Length = Precision;

    const size_t Pad = Width > Length ? Width - Length : 0;
    if (!Left) Out.Repeat(' ', Pad);
    for (size_t i = 0; i < Length; ++i) Out.Put(Text[i]);
    if (Left) Out.Repeat(' ', Pad);
}

inline void PutChar(Sink& Out, char Value, size_t Width, bool Left)
{
    const size_t Pad = Width > 1 ? Width - 1 : 0;
    if (!Left) Out.Repeat(' ', Pad);
    Out.Put(Value);
    if (Left) Out.Repeat(' ', Pad);
}

inline void PutInteger(Sink& Out, unsigned long long Value, bool Negative,
                       unsigned Base, bool Upper, bool Left, bool ZeroPad,
                       bool Alternate, bool Plus, bool Space, size_t Width,
                       size_t Precision, bool HasPrecision)
{
    const bool NonZero = Value != 0;

    char Raw[32];
    size_t RawCount = 0;
    if (Value || !HasPrecision || Precision != 0)
    {
        do
        {
            Raw[RawCount++] = DigitChar(static_cast<unsigned>(Value % Base), Upper);
            Value /= Base;
        } while (Value);
    }

    const size_t DigitCount = Precision > RawCount ? Precision : RawCount;
    const char Sign = Negative ? '-' : (Plus ? '+' : (Space ? ' ' : 0));

    const char* Prefix = "";
    size_t PrefixLength = 0;
    if (Alternate && Base == 16 && NonZero)
    {
        Prefix = Upper ? "0X" : "0x";
        PrefixLength = 2;
    }
    else if (Alternate && Base == 8 && NonZero)
    {
        Prefix = "0";
        PrefixLength = 1;
    }

    const size_t Total = (Sign ? 1 : 0) + PrefixLength + DigitCount;
    const size_t Pad = Width > Total ? Width - Total : 0;

    if (!Left && !(ZeroPad && !HasPrecision)) Out.Repeat(' ', Pad);
    if (Sign) Out.Put(Sign);
    for (size_t i = 0; i < PrefixLength; ++i) Out.Put(Prefix[i]);
    if (!Left && ZeroPad && !HasPrecision) Out.Repeat('0', Pad);
    for (size_t i = DigitCount; i > RawCount; --i) Out.Put('0');
    for (size_t i = RawCount; i > 0; --i) Out.Put(Raw[i - 1]);
    if (Left) Out.Repeat(' ', Pad);
}

} // namespace format_detail

inline int FormatV(char* Buffer, size_t Size, const char* Format,
                   va_list Args)
{
    if (!Buffer || !Size || !Format)
    {
        if (Buffer && Size) Buffer[0] = '\0';
        return -1;
    }

    format_detail::Sink Out{Buffer, Size, 0};
    const size_t MaxSize = static_cast<size_t>(-1);

    while (*Format)
    {
        if (*Format != '%')
        {
            Out.Put(*Format++);
            continue;
        }
        ++Format;
        if (*Format == '%')
        {
            Out.Put('%');
            ++Format;
            continue;
        }

        bool Left = false;
        bool ZeroPad = false;
        bool Alternate = false;
        bool Plus = false;
        bool Space = false;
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

        size_t Width = 0;
        if (*Format == '*')
        {
            const int Value = va_arg(Args, int);
            if (Value < 0)
            {
                Left = true;
                Width = static_cast<size_t>(0) - static_cast<size_t>(Value);
            }
            else
            {
                Width = static_cast<size_t>(Value);
            }
            ++Format;
        }
        else
        {
            while (*Format >= '0' && *Format <= '9')
            {
                const size_t Digit = static_cast<size_t>(*Format - '0');
                if (Width <= (MaxSize - Digit) / 10) Width = Width * 10 + Digit;
                ++Format;
            }
        }

        bool HasPrecision = false;
        size_t Precision = 0;
        if (*Format == '.')
        {
            ++Format;
            HasPrecision = true;
            if (*Format == '*')
            {
                const int Value = va_arg(Args, int);
                if (Value > 0) Precision = static_cast<size_t>(Value);
                ++Format;
            }
            else
            {
                while (*Format >= '0' && *Format <= '9')
                {
                    const size_t Digit = static_cast<size_t>(*Format - '0');
                    if (Precision <= (MaxSize - Digit) / 10)
                        Precision = Precision * 10 + Digit;
                    ++Format;
                }
            }
        }

        enum LengthKind { LN, LHH, LH, L, LL, LZ, LT, LJ, LI64, LI32 };
        LengthKind Length = LN;
        if (*Format == 'h')
        {
            ++Format;
            if (*Format == 'h') { ++Format; Length = LHH; }
            else Length = LH;
        }
        else if (*Format == 'l')
        {
            ++Format;
            if (*Format == 'l') { ++Format; Length = LL; }
            else Length = L;
        }
        else if (*Format == 'z') { ++Format; Length = LZ; }
        else if (*Format == 't') { ++Format; Length = LT; }
        else if (*Format == 'j') { ++Format; Length = LJ; }
        else if (*Format == 'I' && Format[1] == '6' && Format[2] == '4')
        {
            Format += 3;
            Length = LI64;
        }
        else if (*Format == 'I' && Format[1] == '3' && Format[2] == '2')
        {
            Format += 3;
            Length = LI32;
        }

        const char Conversion = *Format ? *Format++ : 0;
        switch (Conversion)
        {
        case 'd':
        case 'i':
        {
            long long Signed = 0;
            switch (Length)
            {
            case LHH: Signed = static_cast<signed char>(va_arg(Args, int)); break;
            case LH:  Signed = static_cast<short>(va_arg(Args, int)); break;
            case L:   Signed = va_arg(Args, long); break;
            case LL:
            case LI64: Signed = va_arg(Args, long long); break;
            case LZ:  Signed = static_cast<long long>(va_arg(Args, size_t)); break;
            case LT:  Signed = static_cast<long long>(va_arg(Args, ptrdiff_t)); break;
            case LJ:  Signed = static_cast<long long>(va_arg(Args, std::intmax_t)); break;
            case LI32: Signed = va_arg(Args, int); break;
            default:  Signed = va_arg(Args, int); break;
            }

            const bool Negative = Signed < 0;
            const unsigned long long Value = Negative
                ? static_cast<unsigned long long>(-(Signed + 1)) + 1
                : static_cast<unsigned long long>(Signed);
            format_detail::PutInteger(Out, Value, Negative, 10, false, Left,
                                      ZeroPad, false, Plus, Space, Width,
                                      Precision, HasPrecision);
            break;
        }
        case 'u':
        case 'o':
        case 'x':
        case 'X':
        {
            unsigned long long Value = 0;
            switch (Length)
            {
            case LHH:  Value = static_cast<unsigned char>(va_arg(Args, unsigned int)); break;
            case LH:   Value = static_cast<unsigned short>(va_arg(Args, unsigned int)); break;
            case L:    Value = va_arg(Args, unsigned long); break;
            case LL:
            case LI64: Value = va_arg(Args, unsigned long long); break;
            case LZ:   Value = va_arg(Args, size_t); break;
            case LT:   Value = static_cast<unsigned long long>(va_arg(Args, size_t)); break;
            case LJ:   Value = static_cast<unsigned long long>(va_arg(Args, std::uintmax_t)); break;
            case LI32: Value = va_arg(Args, unsigned int); break;
            default:   Value = va_arg(Args, unsigned int); break;
            }

            const unsigned Base = Conversion == 'o' ? 8
                                 : (Conversion == 'u' ? 10 : 16);
            format_detail::PutInteger(Out, Value, false, Base, Conversion == 'X',
                                      Left, ZeroPad, Alternate, false, false,
                                      Width, Precision, HasPrecision);
            break;
        }
        case 'c':
            format_detail::PutChar(Out, static_cast<char>(va_arg(Args, int)),
                                   Width, Left);
            break;
        case 's':
            format_detail::PutString(Out, va_arg(Args, const char*), Width,
                                     Precision, HasPrecision, Left);
            break;
        case 'p':
        {
            const std::uintptr_t Pointer =
                reinterpret_cast<std::uintptr_t>(va_arg(Args, void*));
            format_detail::PutInteger(
                Out, static_cast<unsigned long long>(Pointer), false, 16, true,
                Left, false, false, false, false, Width,
                sizeof(void*) * 2, true);
            break;
        }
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
    return Out.Count > static_cast<size_t>(INT_MAX)
        ? INT_MAX
        : static_cast<int>(Out.Count);
}

inline int Format(char* Buffer, size_t Size, const char* Format, ...)
{
    va_list Args;
    va_start(Args, Format);
    const int Result = FormatV(Buffer, Size, Format, Args);
    va_end(Args);
    return Result;
}

inline int FormatS(char* Buffer, size_t Size, const char* Format, ...)
{
    va_list Args;
    va_start(Args, Format);
    const int Result = FormatV(Buffer, Size, Format, Args);
    va_end(Args);

    if (Result < 0 || static_cast<size_t>(Result) >= Size)
    {
        if (Buffer && Size) Buffer[0] = '\0';
        return -1;
    }
    return Result;
}

inline int FormatTruncate(char* Buffer, size_t Size, const char* Format, ...)
{
    va_list Args;
    va_start(Args, Format);
    const int Result = FormatV(Buffer, Size, Format, Args);
    va_end(Args);

    if (Result < 0)
    {
        if (Buffer && Size) Buffer[0] = '\0';
        return -1;
    }
    if (static_cast<size_t>(Result) >= Size) return -1;
    return Result;
}

} // namespace inh
} // namespace mapload
