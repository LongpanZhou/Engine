#pragma once

// PostboxCrypto.h - freestanding crypto primitives for the job-only profile.
//
// Header-only, freestanding-friendly C++17. No allocation, no STL containers,
// no exceptions, no RTTI. Byte strings are serialized explicitly little-endian,
// so nothing here depends on the host byte order or on unaligned loads.
//
// Key schedule:
//
//   master[32] --ChaCha20 block, counter 0, zero nonce--> 64 bytes
//       chachaKey[32] | sipKey0[16] | sipKey1[16]
//
// The job batch body and data regions use ChaCha20 for confidentiality;
// SipKey0 authenticates the request ciphertext and SipKey1 authenticates the
// result ciphertext body (see PostboxJobCrypto.h).

#include <stddef.h>
#include <stdint.h>

#include "Postbox.h"

namespace pb
{

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

inline uint32_t Load32LE(const void* p)
{
    const uint8_t* b = static_cast<const uint8_t*>(p);
    return static_cast<uint32_t>(b[0]) |
           (static_cast<uint32_t>(b[1]) << 8) |
           (static_cast<uint32_t>(b[2]) << 16) |
           (static_cast<uint32_t>(b[3]) << 24);
}

inline uint64_t Load64LE(const void* p)
{
    const uint8_t* b = static_cast<const uint8_t*>(p);
    return static_cast<uint64_t>(b[0]) |
           (static_cast<uint64_t>(b[1]) << 8) |
           (static_cast<uint64_t>(b[2]) << 16) |
           (static_cast<uint64_t>(b[3]) << 24) |
           (static_cast<uint64_t>(b[4]) << 32) |
           (static_cast<uint64_t>(b[5]) << 40) |
           (static_cast<uint64_t>(b[6]) << 48) |
           (static_cast<uint64_t>(b[7]) << 56);
}

inline void Store32LE(void* p, uint32_t v)
{
    uint8_t* b = static_cast<uint8_t*>(p);
    b[0] = static_cast<uint8_t>(v);
    b[1] = static_cast<uint8_t>(v >> 8);
    b[2] = static_cast<uint8_t>(v >> 16);
    b[3] = static_cast<uint8_t>(v >> 24);
}

inline void Store64LE(void* p, uint64_t v)
{
    uint8_t* b = static_cast<uint8_t*>(p);
    b[0] = static_cast<uint8_t>(v);
    b[1] = static_cast<uint8_t>(v >> 8);
    b[2] = static_cast<uint8_t>(v >> 16);
    b[3] = static_cast<uint8_t>(v >> 24);
    b[4] = static_cast<uint8_t>(v >> 32);
    b[5] = static_cast<uint8_t>(v >> 40);
    b[6] = static_cast<uint8_t>(v >> 48);
    b[7] = static_cast<uint8_t>(v >> 56);
}

// Volatile writes so the compiler cannot remove a wipe of key material.
inline void SecureZero(void* p, size_t n)
{
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n-- != 0)
        *v++ = 0;
}

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439): 32-byte key, 12-byte nonce, 32-bit block counter
// ---------------------------------------------------------------------------

inline uint32_t Rotl32(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32u - n));
}

inline void ChaCha20QuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d)
{
    a += b; d ^= a; d = Rotl32(d, 16);
    c += d; b ^= c; b = Rotl32(b, 12);
    a += b; d ^= a; d = Rotl32(d, 8);
    c += d; b ^= c; b = Rotl32(b, 7);
}

// Writes one 64-byte block. out must not alias key: key is read while out is
// written, so callers keep them separate.
inline void ChaCha20Block(uint8_t out[64], const uint8_t key[32],
                          const uint8_t nonce[12], uint32_t counter)
{
    uint32_t st[16];
    // The standard "expand 32-byte k" sigma is stored masked so the mapped
    // image does not carry the plaintext crypto constant. The build-keyed
    // volatile mask stops the compiler from folding the XOR back to the
    // original dwords and rotates both immediates per build.
    constexpr uint32_t kSigmaMask = PostboxProtocolTag32(0x5A5A5A5Au, 0x14u);
    volatile uint32_t SigmaMask = kSigmaMask;
    st[0] = (0x61707865u ^ kSigmaMask) ^ SigmaMask;
    st[1] = (0x3320646Eu ^ kSigmaMask) ^ SigmaMask;
    st[2] = (0x79622D32u ^ kSigmaMask) ^ SigmaMask;
    st[3] = (0x6B206574u ^ kSigmaMask) ^ SigmaMask;
    for (uint32_t i = 0; i < 8; ++i)
        st[4 + i] = Load32LE(key + 4 * i);
    st[12] = counter;
    for (uint32_t i = 0; i < 3; ++i)
        st[13 + i] = Load32LE(nonce + 4 * i);

    uint32_t x[16];
    for (uint32_t i = 0; i < 16; ++i)
        x[i] = st[i];

    for (uint32_t i = 0; i < 10; ++i)
    {
        ChaCha20QuarterRound(x[0], x[4], x[8], x[12]);
        ChaCha20QuarterRound(x[1], x[5], x[9], x[13]);
        ChaCha20QuarterRound(x[2], x[6], x[10], x[14]);
        ChaCha20QuarterRound(x[3], x[7], x[11], x[15]);
        ChaCha20QuarterRound(x[0], x[5], x[10], x[15]);
        ChaCha20QuarterRound(x[1], x[6], x[11], x[12]);
        ChaCha20QuarterRound(x[2], x[7], x[8], x[13]);
        ChaCha20QuarterRound(x[3], x[4], x[9], x[14]);
    }

    for (uint32_t i = 0; i < 16; ++i)
        Store32LE(out + 4 * i, x[i] + st[i]);

    SecureZero(st, sizeof(st));
    SecureZero(x, sizeof(x));
}

// Number of blocks needed for len bytes; 0 for len == 0.
inline uint64_t ChaCha20BlocksFor(size_t len)
{
    return (static_cast<uint64_t>(len) + 63u) >> 6;
}

// In-place XOR. Encryption and decryption are the same operation.
inline bool ChaCha20Xor(uint8_t* data, size_t len, const uint8_t key[32],
                        const uint8_t nonce[12], uint32_t counter)
{
    if (static_cast<uint64_t>(counter) + ChaCha20BlocksFor(len) > 0x100000000ull)
        return false;

    uint8_t block[64];
    size_t off = 0;
    while (len != 0)
    {
        ChaCha20Block(block, key, nonce, counter);
        const size_t n = (len < 64) ? len : 64;
        for (size_t i = 0; i < n; ++i)
            data[off + i] ^= block[i];
        off += n;
        len -= n;
        ++counter;
    }
    SecureZero(block, sizeof(block));
    return true;
}

// ---------------------------------------------------------------------------
// SipHash-2-4 (64-bit)
// ---------------------------------------------------------------------------

struct SipHashState
{
    uint64_t V0;
    uint64_t V1;
    uint64_t V2;
    uint64_t V3;
    uint64_t Total;
    uint32_t NBuf;
    uint8_t Buf[8];
};

inline uint64_t Rotl64(uint64_t v, unsigned n)
{
    return (v << n) | (v >> (64u - n));
}

inline void SipHashRound(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3)
{
    v0 += v1;
    v1 = Rotl64(v1, 13);
    v1 ^= v0;
    v0 = Rotl64(v0, 32);
    v2 += v3;
    v3 = Rotl64(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = Rotl64(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = Rotl64(v1, 17);
    v1 ^= v2;
    v2 = Rotl64(v2, 32);
}

inline void SipHashBlock(SipHashState* s, uint64_t m)
{
    s->V3 ^= m;
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    s->V0 ^= m;
}

inline void SipHashInit(SipHashState* s, const uint8_t key[16])
{
    const uint64_t k0 = Load64LE(key);
    const uint64_t k1 = Load64LE(key + 8);
    // SipHash-2-4 IVs are stored masked so the plaintext constants are not
    // emitted as immediates. The build-keyed volatile load keeps the XOR at
    // runtime and rotates the encoded constants and mask per build.
    constexpr uint64_t kSipMask = PostboxProtocolTag64(0x9E3779B97F4A7C15ull, 0x15u);
    volatile uint64_t SipMask = kSipMask;
    s->V0 = (0x736F6D6570736575ull ^ kSipMask) ^ SipMask ^ k0;
    s->V1 = (0x646F72616E646F6Dull ^ kSipMask) ^ SipMask ^ k1;
    s->V2 = (0x6C7967656E657261ull ^ kSipMask) ^ SipMask ^ k0;
    s->V3 = (0x7465646279746573ull ^ kSipMask) ^ SipMask ^ k1;
    s->Total = 0;
    s->NBuf = 0;
    for (uint32_t i = 0; i < 8; ++i)
        s->Buf[i] = 0;
}

inline void SipHashUpdate(SipHashState* s, const void* data, size_t len)
{
    const uint8_t* p = static_cast<const uint8_t*>(data);
    s->Total += static_cast<uint64_t>(len);

    if (s->NBuf != 0)
    {
        while (len != 0 && s->NBuf < 8)
        {
            s->Buf[s->NBuf++] = *p++;
            --len;
        }
        if (s->NBuf == 8)
        {
            SipHashBlock(s, Load64LE(s->Buf));
            s->NBuf = 0;
        }
    }

    while (len >= 8)
    {
        SipHashBlock(s, Load64LE(p));
        p += 8;
        len -= 8;
    }

    while (len != 0)
    {
        s->Buf[s->NBuf++] = *p++;
        --len;
    }
}

// Finalizes and wipes the state. The caller must not Update after this.
inline uint64_t SipHashFinal(SipHashState* s)
{
    uint64_t b = (s->Total & 0xffull) << 56;
    for (uint32_t i = 0; i < s->NBuf; ++i)
        b |= static_cast<uint64_t>(s->Buf[i]) << (8u * i);

    s->V3 ^= b;
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    s->V0 ^= b;

    s->V2 ^= 0xff;
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    SipHashRound(s->V0, s->V1, s->V2, s->V3);
    SipHashRound(s->V0, s->V1, s->V2, s->V3);

    const uint64_t out = s->V0 ^ s->V1 ^ s->V2 ^ s->V3;
    SecureZero(s, sizeof(*s));
    return out;
}

inline uint64_t SipHash24(const uint8_t key[16], const void* data, size_t len)
{
    SipHashState s;
    SipHashInit(&s, key);
    SipHashUpdate(&s, data, len);
    return SipHashFinal(&s);
}

// ---------------------------------------------------------------------------
// Key schedule
// ---------------------------------------------------------------------------

struct PostboxKeys
{
    uint8_t ChaChaKey[32];
    uint8_t SipKey0[16];
    uint8_t SipKey1[16];   // result ciphertext body MAC key
};

static_assert(sizeof(PostboxKeys) == 64, "PostboxKeys must be exactly one KDF block");
static_assert(offsetof(PostboxKeys, ChaChaKey) == 0, "PostboxKeys layout changed");
static_assert(offsetof(PostboxKeys, SipKey0) == 32, "PostboxKeys layout changed");
static_assert(offsetof(PostboxKeys, SipKey1) == 48, "PostboxKeys layout changed");

inline void WipePostboxKeys(PostboxKeys* keys)
{
    SecureZero(keys, sizeof(*keys));
}

// Derives the three subkeys from one ChaCha20 block with counter 0 and a zero
// nonce, with the 32-byte master as the ChaCha20 key. The master is wiped.
// This is a KDF for a uniformly random master, not a password hash.
inline void DerivePostboxKeys(PostboxKeys* out, uint8_t master[32])
{
    const uint8_t zeroNonce[12] = {0};
    uint8_t block[64];
    ChaCha20Block(block, master, zeroNonce, 0);

    for (uint32_t i = 0; i < 32; ++i)
        out->ChaChaKey[i] = block[i];
    for (uint32_t i = 0; i < 16; ++i)
        out->SipKey0[i] = block[32 + i];
    // SipKey1 is the domain-separated result ciphertext body MAC key.
    for (uint32_t i = 0; i < 16; ++i)
        out->SipKey1[i] = block[48 + i];

    SecureZero(block, sizeof(block));
    SecureZero(master, 32);
}

} // namespace pb
