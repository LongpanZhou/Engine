#pragma once
// ---------------------------------------------------------------------------
// inhouse_cpu.h - CPUID-based IsProcessorFeaturePresent.
//
// Covers the PF_* values the MSVC/mini CRT and libc++ query on x86/x64.
// Unsupported or ARM-only features return 0. No Windows API is used.
// ---------------------------------------------------------------------------
#include <cstdint>
#include <intrin.h>

namespace mapload {
namespace inh {

inline void CpuId(int Leaf, int SubLeaf, int Regs[4])
{
    __cpuidex(Regs, Leaf, SubLeaf);
}

inline bool CpuIdBit(int Leaf, int SubLeaf, int Reg, int Bit)
{
    int R[4] = {};
    CpuId(Leaf, SubLeaf, R);
    return ((static_cast<unsigned>(R[Reg]) >> Bit) & 1u) != 0;
}

inline uint64_t Xcr0()
{
    return _xgetbv(0);
}

inline bool OsXsave()
{
    return CpuIdBit(1, 0, 2, 27);
}

inline bool AvxEnabled()
{
    if (!CpuIdBit(1, 0, 2, 28) || !OsXsave()) return false;
    return (Xcr0() & 0x6) == 0x6;
}

inline bool Avx512Enabled()
{
    if (!AvxEnabled() || !CpuIdBit(7, 0, 1, 16)) return false;
    return (Xcr0() & 0xE6) == 0xE6;
}

inline int IsProcessorFeaturePresent(unsigned Feature)
{
    switch (Feature)
    {
    case 0:  return 0;                                   // FP errata
    case 1:  return 0;                                   // FP emulated
    case 2:  return 1;                                   // CMPXCHG8B (x64)
    case 3:  return CpuIdBit(1, 0, 3, 23) ? 1 : 0;       // MMX
    case 6:  return CpuIdBit(1, 0, 3, 25) ? 1 : 0;       // SSE
    case 7:  return 0;                                   // 3DNow
    case 8:  return CpuIdBit(1, 0, 3, 4) ? 1 : 0;        // RDTSC
    case 9:  return 1;                                   // PAE (x64)
    case 10: return CpuIdBit(1, 0, 3, 26) ? 1 : 0;       // SSE2
    case 11: return CpuIdBit(1, 0, 3, 25) ? 1 : 0;       // DAZ
    case 12: return 1;                                   // NX
    case 13: return CpuIdBit(1, 0, 2, 0) ? 1 : 0;        // SSE3
    case 14: return CpuIdBit(1, 0, 2, 13) ? 1 : 0;       // CMPXCHG16B
    case 15: return 0;                                   // CMPXCHG8B on x86
    case 16: return 0;                                   // channels
    case 17:                                             // XSAVE
        return (CpuIdBit(1, 0, 2, 26) && OsXsave()) ? 1 : 0;
    case 18: case 19: case 20: case 21: return 0;        // ARM/virt
    case 22: return CpuIdBit(7, 0, 1, 0) ? 1 : 0;        // RDWRFSGSBASE
    case 23: return 1;                                   // FASTFAIL
    case 24: case 25: case 26: case 27: return 0;        // ARM
    case 28: return CpuIdBit(1, 0, 2, 30) ? 1 : 0;       // RDRAND
    case 29: case 30: case 31: return 0;                 // ARM
    case 32: return CpuIdBit(0x80000001, 0, 3, 27) ? 1 : 0; // RDTSCP
    case 33: return CpuIdBit(7, 0, 1, 22) ? 1 : 0;       // RDPID
    case 34: case 35: return 0;                          // ARM/monitorx
    case 36: return CpuIdBit(1, 0, 2, 9) ? 1 : 0;        // SSSE3
    case 37: return CpuIdBit(1, 0, 2, 19) ? 1 : 0;       // SSE4.1
    case 38: return CpuIdBit(1, 0, 2, 20) ? 1 : 0;       // SSE4.2
    case 39: return AvxEnabled() ? 1 : 0;                // AVX
    case 40:                                             // AVX2
        return (AvxEnabled() && CpuIdBit(7, 0, 1, 5)) ? 1 : 0;
    case 41: return Avx512Enabled() ? 1 : 0;             // AVX512F
    case 42: return CpuIdBit(7, 0, 1, 9) ? 1 : 0;        // ERMS
    case 43: case 44: case 45: return 0;                 // ARM
    case 46: case 47: case 48: return 0;                 // ARM SVE
    default: return 0;
    }
}

} // namespace inh
} // namespace mapload
