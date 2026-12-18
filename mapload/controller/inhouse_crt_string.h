#pragma once
// ---------------------------------------------------------------------------
// inhouse_crt_string.h - in-house C string/memory primitives.
//
// Header-free so the MINI_CRT translation units and host tests can use the
// same implementations without pulling in the UCRT declarations.
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>

namespace mapload {
namespace inh {

constexpr int kCrtEinval = 22;   // EINVAL
constexpr int kCrtErange = 34;   // ERANGE

inline void* MemCopy(void* Dst, const void* Src, size_t Size)
{
    auto* D = static_cast<unsigned char*>(Dst);
    const auto* S = static_cast<const unsigned char*>(Src);
    for (size_t i = 0; i < Size; ++i) D[i] = S[i];
    return Dst;
}

inline void* MemMove(void* Dst, const void* Src, size_t Size)
{
    auto* D = static_cast<unsigned char*>(Dst);
    const auto* S = static_cast<const unsigned char*>(Src);
    if (D == S || Size == 0) return Dst;
    if (D < S || D >= S + Size)
    {
        for (size_t i = 0; i < Size; ++i) D[i] = S[i];
    }
    else
    {
        for (size_t i = Size; i > 0; --i) D[i - 1] = S[i - 1];
    }
    return Dst;
}

inline void* MemSet(void* Dst, int Value, size_t Size)
{
    auto* D = static_cast<unsigned char*>(Dst);
    const unsigned char Byte = static_cast<unsigned char>(Value);
    for (size_t i = 0; i < Size; ++i) D[i] = Byte;
    return Dst;
}

inline int MemCmp(const void* A, const void* B, size_t Size)
{
    const auto* X = static_cast<const unsigned char*>(A);
    const auto* Y = static_cast<const unsigned char*>(B);
    for (size_t i = 0; i < Size; ++i)
    {
        if (X[i] != Y[i]) return X[i] < Y[i] ? -1 : 1;
    }
    return 0;
}

inline void* MemChr(const void* Memory, int Value, size_t Size)
{
    const auto* P = static_cast<const unsigned char*>(Memory);
    const unsigned char Byte = static_cast<unsigned char>(Value);
    for (size_t i = 0; i < Size; ++i)
    {
        if (P[i] == Byte) return const_cast<unsigned char*>(P + i);
    }
    return nullptr;
}

inline size_t StrLen(const char* Text)
{
    if (!Text) return 0;
    size_t Length = 0;
    while (Text[Length]) ++Length;
    return Length;
}

inline int StrCmp(const char* A, const char* B)
{
    const auto* X = reinterpret_cast<const unsigned char*>(A);
    const auto* Y = reinterpret_cast<const unsigned char*>(B);
    while (*X && *X == *Y) { ++X; ++Y; }
    return static_cast<int>(*X) - static_cast<int>(*Y);
}

inline int StrNCmp(const char* A, const char* B, size_t Size)
{
    const auto* X = reinterpret_cast<const unsigned char*>(A);
    const auto* Y = reinterpret_cast<const unsigned char*>(B);
    for (size_t i = 0; i < Size; ++i)
    {
        if (X[i] != Y[i]) return static_cast<int>(X[i]) - static_cast<int>(Y[i]);
        if (!X[i]) return 0;
    }
    return 0;
}

inline char* StrRChr(const char* Text, int Character)
{
    if (!Text) return nullptr;
    const char Ch = static_cast<char>(Character);
    const char* Found = nullptr;
    for (const char* P = Text; ; ++P)
    {
        if (*P == Ch) Found = P;
        if (!*P) break;
    }
    return const_cast<char*>(Found);
}

// MSVC semantics: 0 on success, EINVAL for a bad argument, ERANGE when the
// destination is too small. On ERANGE the destination becomes an empty string.
inline int StrCpyS(char* Dst, size_t Size, const char* Src)
{
    if (!Dst || !Src || Size == 0) return kCrtEinval;
    size_t i = 0;
    for (; Src[i]; ++i)
    {
        if (i + 1 >= Size)
        {
            Dst[0] = 0;
            return kCrtErange;
        }
        Dst[i] = Src[i];
    }
    Dst[i] = 0;
    return 0;
}

inline int StrCatS(char* Dst, size_t Size, const char* Src)
{
    if (!Dst || !Src || Size == 0) return kCrtEinval;
    size_t Length = 0;
    while (Length < Size && Dst[Length]) ++Length;
    if (Length == Size) return kCrtEinval;
    for (size_t i = 0; Src[i]; ++i)
    {
        if (Length + i + 1 >= Size)
        {
            Dst[0] = 0;
            return kCrtErange;
        }
        Dst[Length + i] = Src[i];
    }
    Dst[Length + StrLen(Src)] = 0;
    return 0;
}

inline int StrICmp(const char* A, const char* B)
{
    const auto* X = reinterpret_cast<const unsigned char*>(A);
    const auto* Y = reinterpret_cast<const unsigned char*>(B);
    for (;;)
    {
        unsigned char a = *X++;
        unsigned char b = *Y++;
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
        if (a != b) return static_cast<int>(a) - static_cast<int>(b);
        if (!a) return 0;
    }
}

inline int StrNICmp(const char* A, const char* B, size_t Size)
{
    const auto* X = reinterpret_cast<const unsigned char*>(A);
    const auto* Y = reinterpret_cast<const unsigned char*>(B);
    for (size_t i = 0; i < Size; ++i)
    {
        unsigned char a = X[i];
        unsigned char b = Y[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
        if (a != b) return static_cast<int>(a) - static_cast<int>(b);
        if (!a) return 0;
    }
    return 0;
}

inline size_t WcsLen(const wchar_t* Text)
{
    if (!Text) return 0;
    size_t Length = 0;
    while (Text[Length]) ++Length;
    return Length;
}

inline int WcsNCmp(const wchar_t* A, const wchar_t* B, size_t Size)
{
    for (size_t i = 0; i < Size; ++i)
    {
        if (A[i] != B[i]) return A[i] < B[i] ? -1 : 1;
        if (!A[i]) return 0;
    }
    return 0;
}

inline int IsDigit(int Character)
{
    return Character >= '0' && Character <= '9';
}

inline int IsXDigit(int Character)
{
    return (Character >= '0' && Character <= '9') ||
           (Character >= 'a' && Character <= 'f') ||
           (Character >= 'A' && Character <= 'F');
}

} // namespace inh
} // namespace mapload
