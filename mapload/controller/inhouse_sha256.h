#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_sha256.h - self-contained SHA-256.
// Replaces BCryptHash/BCryptOpenAlgorithmProvider/BCryptCloseAlgorithmProvider
// in the provider-hash path. No Win32/BCrypt calls.
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mapload {
namespace inh {

inline uint32_t Rotr32(uint32_t Value, int Shift)
{
    return (Value >> Shift) | (Value << (32 - Shift));
}

inline uint32_t Sha256Ch(uint32_t X, uint32_t Y, uint32_t Z)
{
    return (X & Y) ^ (~X & Z);
}

inline uint32_t Sha256Maj(uint32_t X, uint32_t Y, uint32_t Z)
{
    return (X & Y) ^ (X & Z) ^ (Y & Z);
}

inline uint32_t Sha256Sigma0(uint32_t X)
{
    return Rotr32(X, 2) ^ Rotr32(X, 13) ^ Rotr32(X, 22);
}

inline uint32_t Sha256Sigma1(uint32_t X)
{
    return Rotr32(X, 6) ^ Rotr32(X, 11) ^ Rotr32(X, 25);
}

inline uint32_t Sha256Small0(uint32_t X)
{
    return Rotr32(X, 7) ^ Rotr32(X, 18) ^ (X >> 3);
}

inline uint32_t Sha256Small1(uint32_t X)
{
    return Rotr32(X, 17) ^ Rotr32(X, 19) ^ (X >> 10);
}

inline uint32_t LoadBe32(const uint8_t* P)
{
    return (static_cast<uint32_t>(P[0]) << 24) |
           (static_cast<uint32_t>(P[1]) << 16) |
           (static_cast<uint32_t>(P[2]) << 8) |
           static_cast<uint32_t>(P[3]);
}

inline void Sha256Block(uint32_t State[8], const uint8_t Block[64])
{
    static constexpr uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };

    uint32_t W[64];
    for (int i = 0; i < 16; ++i)
        W[i] = LoadBe32(Block + i * 4);
    for (int i = 16; i < 64; ++i)
        W[i] = Sha256Small1(W[i - 2]) + W[i - 7] +
               Sha256Small0(W[i - 15]) + W[i - 16];

    uint32_t A = State[0], B = State[1], C = State[2], D = State[3];
    uint32_t E = State[4], F = State[5], G = State[6], H = State[7];

    for (int i = 0; i < 64; ++i)
    {
        const uint32_t T1 = H + Sha256Sigma1(E) + Sha256Ch(E, F, G) + K[i] + W[i];
        const uint32_t T2 = Sha256Sigma0(A) + Sha256Maj(A, B, C);
        H = G; G = F; F = E; E = D + T1;
        D = C; C = B; B = A; A = T1 + T2;
    }

    State[0] += A; State[1] += B; State[2] += C; State[3] += D;
    State[4] += E; State[5] += F; State[6] += G; State[7] += H;
}

inline void Sha256(const void* Data, size_t Size, uint8_t Digest[32])
{
    uint32_t State[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };

    const auto* Bytes = static_cast<const uint8_t*>(Data);
    size_t Offset = 0;
    while (Size - Offset >= 64)
    {
        Sha256Block(State, Bytes + Offset);
        Offset += 64;
    }

    uint8_t Tail[128] = {};
    const size_t Remaining = Size - Offset;
    if (Remaining) std::memcpy(Tail, Bytes + Offset, Remaining);
    Tail[Remaining] = 0x80;

    const size_t TailBlocks = Remaining < 56 ? 1 : 2;
    const uint64_t BitLength = static_cast<uint64_t>(Size) * 8;
    uint8_t* Length = Tail + TailBlocks * 64 - 8;
    for (int i = 7; i >= 0; --i)
    {
        Length[i] = static_cast<uint8_t>(BitLength >> ((7 - i) * 8));
    }

    for (size_t i = 0; i < TailBlocks; ++i)
        Sha256Block(State, Tail + i * 64);

    for (int i = 0; i < 8; ++i)
    {
        Digest[i * 4 + 0] = static_cast<uint8_t>(State[i] >> 24);
        Digest[i * 4 + 1] = static_cast<uint8_t>(State[i] >> 16);
        Digest[i * 4 + 2] = static_cast<uint8_t>(State[i] >> 8);
        Digest[i * 4 + 3] = static_cast<uint8_t>(State[i]);
    }
}

} // namespace inh
} // namespace mapload
