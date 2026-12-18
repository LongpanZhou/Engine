#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/obfuscated_literal.h - build-keyed static string encoding.
//
// Sensitive literals (provider file, service and device names, hash pins,
// registry paths) are stored XOR-masked in the image and decoded into a stack
// or heap buffer only at the point of use. The mask varies with the per-build
// driver hash so two builds do not share a byte pattern. Decode reads the
// stored bytes through volatile pointers to stop the optimizer from folding
// a decoded plaintext literal back into the binary.
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>
#include <string>

namespace mapload { namespace obf {

#ifdef POSTBOX_BUILD_HASH
inline constexpr uint32_t kSeed =
    static_cast<uint32_t>(POSTBOX_BUILD_HASH) * 2654435761u + 0x9E3779B9u;
#else
inline constexpr uint32_t kSeed = 0x6A09E667u;
#endif

inline constexpr uint8_t Mask(size_t i)
{
    const uint8_t lane = static_cast<uint8_t>(kSeed >> ((i & 3u) * 8u));
    return static_cast<uint8_t>(
        static_cast<uint8_t>(lane + static_cast<uint8_t>(i * 0x3Du) + 0x5Bu) | 0x80u);
}

template <size_t N>
struct Ascii
{
    uint8_t b[N];

    constexpr explicit Ascii(const char (&s)[N]) : b{}
    {
        for (size_t i = 0; i < N; ++i)
            b[i] = static_cast<uint8_t>(static_cast<uint8_t>(s[i]) ^ Mask(i));
    }

    void Decode(char (&out)[N]) const
    {
        const volatile uint8_t* p = b;
        for (size_t i = 0; i < N; ++i)
            out[i] = static_cast<char>(p[i] ^ Mask(i));
    }

    std::string Str() const
    {
        char buf[N];
        Decode(buf);
        return std::string(buf, N - 1);
    }
};

template <size_t N>
struct Wide
{
    uint16_t b[N];

    constexpr explicit Wide(const wchar_t (&s)[N]) : b{}
    {
        for (size_t i = 0; i < N; ++i)
        {
            const uint16_t m = static_cast<uint16_t>(
                Mask(i * 2) | (static_cast<uint16_t>(Mask(i * 2 + 1)) << 8));
            b[i] = static_cast<uint16_t>(static_cast<uint16_t>(s[i]) ^ m);
        }
    }

    void Decode(wchar_t (&out)[N]) const
    {
        const volatile uint16_t* p = b;
        for (size_t i = 0; i < N; ++i)
        {
            const uint16_t m = static_cast<uint16_t>(
                Mask(i * 2) | (static_cast<uint16_t>(Mask(i * 2 + 1)) << 8));
            out[i] = static_cast<wchar_t>(p[i] ^ m);
        }
    }

    std::wstring WStr() const
    {
        wchar_t buf[N];
        Decode(buf);
        return std::wstring(buf, N - 1);
    }
};

template <size_t N>
struct Bytes
{
    uint8_t b[N];

    constexpr explicit Bytes(const uint8_t (&s)[N]) : b{}
    {
        for (size_t i = 0; i < N; ++i)
            b[i] = static_cast<uint8_t>(s[i] ^ Mask(i));
    }

    void Decode(uint8_t (&out)[N]) const
    {
        const volatile uint8_t* p = b;
        for (size_t i = 0; i < N; ++i)
            out[i] = static_cast<uint8_t>(p[i] ^ Mask(i));
    }
};

template <uint32_t V>
struct Dword
{
    static constexpr uint32_t Mask = kSeed * 0x85EBCA6Bu + 0xC2B2AE35u;
    static constexpr uint32_t Encoded = V ^ Mask;

    static uint32_t Value()
    {
        const volatile uint32_t* p = &Encoded;
        return p[0] ^ Mask;
    }
};

template <size_t N>
constexpr Ascii<N> Make(const char (&s)[N])
{
    return Ascii<N>(s);
}

template <size_t N>
constexpr Wide<N> MakeWide(const wchar_t (&s)[N])
{
    return Wide<N>(s);
}

template <size_t N>
constexpr Bytes<N> MakeBytes(const uint8_t (&s)[N])
{
    return Bytes<N>(s);
}

} } // namespace mapload::obf

// The encoded object must be a static constexpr variable so the compiler
// materializes only the masked bytes; calling Make() on a temporary can keep
// the original plaintext literal in the image for runtime construction.
#define MAPLOAD_OBF(name, s) static constexpr auto name = mapload::obf::Make(s)
#define MAPLOAD_OBF_W(name, s) static constexpr auto name = mapload::obf::MakeWide(s)
#define MAPLOAD_DECODE_STR(name, s) \
    static constexpr auto kObfLit_##name = mapload::obf::Make(s); \
    char name[sizeof(kObfLit_##name.b)]; \
    kObfLit_##name.Decode(name)
#define MAPLOAD_DECODE_WSTR(name, s) \
    static constexpr auto kObfWide_##name = mapload::obf::MakeWide(s); \
    wchar_t name[sizeof(kObfWide_##name.b) / sizeof(kObfWide_##name.b[0])]; \
    kObfWide_##name.Decode(name)
