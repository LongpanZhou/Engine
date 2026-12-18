#pragma once
// ---------------------------------------------------------------------------
// inhouse_slist.h - in-house singly-linked list primitives.
//
// The 16-byte SLIST_HEADER is private to the process. We use a small global
// spinlock because the CRT lists are low-contention and this keeps the ABI
// (16-byte header, entry->Next at offset 0) without relying on the ntdll
// implementation. No kernel object is created.
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>
#include <intrin.h>

namespace mapload {
namespace inh {

inline volatile long g_SlistLock = 0;

inline void SlistInitialize(void* Head)
{
    auto* H = static_cast<unsigned char*>(Head);
    if (!H) return;
    for (size_t i = 0; i < 16; ++i) H[i] = 0;
}

inline void SlistLockAcquire()
{
    while (_InterlockedCompareExchange(const_cast<volatile long*>(&g_SlistLock),
                                       1, 0) != 0)
        _mm_pause();
}

inline void SlistLockRelease()
{
    _InterlockedExchange(const_cast<volatile long*>(&g_SlistLock), 0);
}

// Header layout: [0..7] count, [8..15] first entry.
inline void* SlistPush(void* Head, void* Entry)
{
    if (!Head || !Entry) return nullptr;
    auto* H = static_cast<uint64_t*>(Head);
    SlistLockAcquire();
    void* Old = reinterpret_cast<void*>(H[1]);
    *static_cast<void**>(Entry) = Old;
    H[1] = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Entry));
    ++H[0];
    SlistLockRelease();
    return Old;
}

inline void* SlistFlush(void* Head)
{
    if (!Head) return nullptr;
    auto* H = static_cast<uint64_t*>(Head);
    SlistLockAcquire();
    void* Old = reinterpret_cast<void*>(H[1]);
    H[0] = 0;
    H[1] = 0;
    SlistLockRelease();
    return Old;
}

} // namespace inh
} // namespace mapload
