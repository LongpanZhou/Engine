#pragma once
// ---------------------------------------------------------------------------
// mapload/controller/inhouse_crypto.h - ChaCha20 DRBG.
//
// U-12: the 32-byte key and 12-byte nonce are derived in-house from hardware
// entropy (RDSEED, or RDRAND when RDSEED is unavailable), TSC, and the
// process/thread IDs. SHA-256 whitens the samples; ChaCha20 generates every
// output block. No ProcessPrng/bcryptprimitives/LdrLoadDll call remains.
// ---------------------------------------------------------------------------
#include "inhouse_ntdll.h"
#include "inhouse_sha256.h"
#include "../../Common/PostboxCrypto.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#if defined(_MSC_VER) || defined(__clang__)
#include <intrin.h>
#include <immintrin.h>
#endif

namespace mapload {
namespace inh {

inline void WipeBytes(void* Data, size_t Size)
{
    volatile uint8_t* P = static_cast<volatile uint8_t*>(Data);
    while (Size--) *P++ = 0;
}

inline bool CpuHasRdseed()
{
#if defined(_MSC_VER) || defined(__clang__)
    int Cpu[4] = {};
    __cpuidex(Cpu, 7, 0);
    return (Cpu[1] & (1 << 18)) != 0;   // CPUID.07H:EBX.RDSEED
#else
    return false;
#endif
}

inline bool HardwareRandom64(uint64_t* Out, bool UseRdseed)
{
#if defined(_MSC_VER) || defined(__clang__)
    if (!Out) return false;
    for (int i = 0; i < 64; ++i)
    {
        unsigned long long Value = 0;
        const int Ok = UseRdseed ? _rdseed64_step(&Value)
                                 : _rdrand64_step(&Value);
        if (Ok)
        {
            *Out = static_cast<uint64_t>(Value);
            WipeBytes(&Value, sizeof(Value));
            return true;
        }
    }
#else
    (void) Out;
    (void) UseRdseed;
#endif
    return false;
}

// OS CSPRNG fallback for hosts where both RDSEED and RDRAND fail. The DLLs are
// resolved through the PEB export path (or loaded with PEB-resolved
// LdrLoadDll) only on that failure path, so clean runs keep zero extra module
// loads and no static IAT import. Loading bcrypt/advapi32 is observable process
// telemetry, hence hardware entropy remains the first choice; if neither OS
// export is available the caller still fails closed.
inline bool OsRandomBytes(void* Buffer, size_t Size)
{
    if (!Buffer || !Size || Size > 0xFFFFFFFFull) return false;

    auto LoadByName = [](const char* Name) -> void*
    {
        void* Base = ModuleBase(Name);
        if (Base) return Base;
        wchar_t Wide[64] = {};
        size_t i = 0;
        for (; Name && Name[i] && i + 1 < sizeof(Wide) / sizeof(Wide[0]); ++i)
            Wide[i] = static_cast<wchar_t>(static_cast<unsigned char>(Name[i]));
        Base = LoadModule(Wide);
        WipeBytes(Wide, sizeof(Wide));
        return Base;
    };

    // 1) bcrypt!BCryptGenRandom with the system preferred RNG.
    static constexpr auto kBcryptDllEnc = MiniMakeEnc("bcrypt.dll");
    char BcryptDll[sizeof(kBcryptDllEnc.b)];
    kBcryptDllEnc.Decode(BcryptDll);
    void* Bcrypt = LoadByName(BcryptDll);
    WipeBytes(BcryptDll, sizeof(BcryptDll));
    if (Bcrypt)
    {
        static constexpr auto kGenRandomEnc = MiniMakeEnc("BCryptGenRandom");
        char GenRandom[sizeof(kGenRandomEnc.b)];
        kGenRandomEnc.Decode(GenRandom);
        using FnBCryptGenRandom = LONG (WINAPI*)(void*, unsigned char*, ULONG, ULONG);
        auto GenRandomFn = reinterpret_cast<FnBCryptGenRandom>(
            ResolveExportFromBase(Bcrypt, GenRandom));
        WipeBytes(GenRandom, sizeof(GenRandom));
        constexpr ULONG kUseSystemPreferredRng = 0x00000002u;
        if (GenRandomFn &&
            GenRandomFn(nullptr, static_cast<unsigned char*>(Buffer),
                        static_cast<ULONG>(Size), kUseSystemPreferredRng) >= 0)
            return true;
    }

    // 2) advapi32!SystemFunction036 (RtlGenRandom).
    static constexpr auto kAdvapiDllEnc = MiniMakeEnc("advapi32.dll");
    char AdvapiDll[sizeof(kAdvapiDllEnc.b)];
    kAdvapiDllEnc.Decode(AdvapiDll);
    void* Advapi = LoadByName(AdvapiDll);
    WipeBytes(AdvapiDll, sizeof(AdvapiDll));
    if (Advapi)
    {
        static constexpr auto kGenRandomLegacyEnc = MiniMakeEnc("SystemFunction036");
        char GenRandomLegacy[sizeof(kGenRandomLegacyEnc.b)];
        kGenRandomLegacyEnc.Decode(GenRandomLegacy);
        using FnSystemFunction036 = BOOLEAN (WINAPI*)(void*, ULONG);
        auto GenRandomLegacyFn = reinterpret_cast<FnSystemFunction036>(
            ResolveExportFromBase(Advapi, GenRandomLegacy));
        WipeBytes(GenRandomLegacy, sizeof(GenRandomLegacy));
        if (GenRandomLegacyFn &&
            GenRandomLegacyFn(Buffer, static_cast<ULONG>(Size)) != FALSE)
            return true;
    }
    return false;
}

inline bool ChaChaSeed(uint32_t Key[8], uint32_t Nonce[3])
{
    const bool UseRdseed = CpuHasRdseed();
    uint64_t Samples[8] = {};
    bool HardwareOk = true;
    for (int i = 0; i < 8; ++i)
    {
        bool Got = HardwareRandom64(&Samples[i], UseRdseed);
        if (!Got && UseRdseed)
            Got = HardwareRandom64(&Samples[i], false);
        if (!Got)
        {
            HardwareOk = false;
            break;
        }
    }
    if (!HardwareOk)
    {
        WipeBytes(Samples, sizeof(Samples));
        if (!OsRandomBytes(Samples, sizeof(Samples)))
        {
            WipeBytes(Samples, sizeof(Samples));
            return false;
        }
    }

    uint8_t Seed[80] = {};
    std::memcpy(Seed, Samples, sizeof(Samples));
    const uint64_t Tsc = static_cast<uint64_t>(__rdtsc());
    std::memcpy(Seed + 64, &Tsc, sizeof(Tsc));
    const uint32_t ProcessId = CurrentProcessId();
    const uint32_t ThreadId = CurrentThreadId();
    std::memcpy(Seed + 72, &ProcessId, sizeof(ProcessId));
    std::memcpy(Seed + 76, &ThreadId, sizeof(ThreadId));

    uint8_t DigestA[32] = {};
    uint8_t DigestB[32] = {};
    Sha256(Seed, sizeof(Seed), DigestA);
    Seed[0] ^= 0xA5;
    Sha256(Seed, sizeof(Seed), DigestB);
    std::memcpy(Key, DigestA, 32);
    std::memcpy(Nonce, DigestB, 12);

    WipeBytes(Samples, sizeof(Samples));
    WipeBytes(Seed, sizeof(Seed));
    WipeBytes(DigestA, sizeof(DigestA));
    WipeBytes(DigestB, sizeof(DigestB));
    return true;
}

inline bool RandomBytes(void* Buffer, size_t Size)
{
    if (!Buffer || !Size) return false;
    // One call uses at most 2^32 ChaCha20 blocks.
    if (static_cast<uint64_t>(Size) > (1ull << 38)) return false;

    uint32_t Key[8] = {};
    uint32_t Nonce[3] = {};
    uint32_t Counter = 0;
    const bool Seeded = ChaChaSeed(Key, Nonce);
    if (Seeded)
    {
        auto* Out = static_cast<uint8_t*>(Buffer);
        size_t Remaining = Size;
        while (Remaining)
        {
            uint8_t Block[64] = {};
            pb::ChaCha20Block(Block,
                              reinterpret_cast<const uint8_t*>(Key),
                              reinterpret_cast<const uint8_t*>(Nonce),
                              Counter++);
            const size_t Chunk = Remaining < sizeof(Block) ? Remaining : sizeof(Block);
            std::memcpy(Out, Block, Chunk);
            Out += Chunk;
            Remaining -= Chunk;
            WipeBytes(Block, sizeof(Block));
        }
    }
    WipeBytes(Key, sizeof(Key));
    WipeBytes(Nonce, sizeof(Nonce));
    return Seeded;
}

inline bool RandomU64(uint64_t* Out)
{
    if (!Out) return false;
    uint8_t Bytes[8] = {};
    if (!RandomBytes(Bytes, sizeof(Bytes))) return false;
    uint64_t Value = 0;
    std::memcpy(&Value, Bytes, sizeof(Value));
    WipeBytes(Bytes, sizeof(Bytes));
    *Out = Value;
    return true;
}

} // namespace inh
} // namespace mapload
