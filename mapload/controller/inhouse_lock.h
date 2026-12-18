#pragma once
// ---------------------------------------------------------------------------
// inhouse_lock.h - recursive critical section without an ntdll call (U-07).
//
// CRITICAL_SECTION is 40 bytes on x64. The CRT does not inspect its private
// fields, so this layout stores a recursive spinlock in place:
//   0x00 volatile long Lock
//   0x08 uint64_t OwnerThreadId
//   0x10 uint32_t Recursion
//   0x14 uint32_t SpinCount
//   0x18..0x27 reserved (zero)
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>
#include <intrin.h>

namespace mapload {
namespace inh {

struct InhCriticalSection
{
    volatile long Lock;
    uint32_t Reserved0;
    uint64_t OwnerThreadId;
    uint32_t Recursion;
    uint32_t SpinCount;
    uint64_t Reserved1[2];
};
static_assert(sizeof(InhCriticalSection) == 40,
              "CRITICAL_SECTION layout changed");

inline uint64_t CriticalThreadId()
{
#if defined(_MSC_VER)
    return __readgsqword(0x48);   // TEB.ClientId.UniqueThread
#else
    uint64_t Value = 0;
    __asm__ __volatile__("movq %%gs:0x48, %0" : "=r"(Value));
    return Value;
#endif
}

inline void CriticalInitialize(void* Section, uint32_t SpinCount = 0)
{
    auto* C = static_cast<InhCriticalSection*>(Section);
    if (!C) return;
    C->Lock = 0;
    C->Reserved0 = 0;
    C->OwnerThreadId = 0;
    C->Recursion = 0;
    C->SpinCount = SpinCount;
    C->Reserved1[0] = 0;
    C->Reserved1[1] = 0;
}

inline void CriticalEnter(void* Section)
{
    auto* C = static_cast<InhCriticalSection*>(Section);
    if (!C) return;
    const uint64_t Self = CriticalThreadId();
    if (C->OwnerThreadId == Self)
    {
        ++C->Recursion;
        return;
    }
    while (_InterlockedCompareExchange(&C->Lock, 1, 0) != 0)
        _mm_pause();
    C->OwnerThreadId = Self;
    C->Recursion = 1;
}

inline void CriticalLeave(void* Section)
{
    auto* C = static_cast<InhCriticalSection*>(Section);
    if (!C) return;
    const uint64_t Self = CriticalThreadId();
    if (C->OwnerThreadId != Self) return;
    if (C->Recursion > 1)
    {
        --C->Recursion;
        return;
    }
    C->Recursion = 0;
    C->OwnerThreadId = 0;
    _InterlockedExchange(&C->Lock, 0);
}

inline void CriticalDelete(void* Section)
{
    CriticalInitialize(Section, 0);
}

} // namespace inh
} // namespace mapload
