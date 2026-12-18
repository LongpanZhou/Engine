#pragma once
// ---------------------------------------------------------------------------
// inhouse_heap.h - small in-house heap for the MINI_CRT loader/client (U-06).
//
// Backing pages come from one NtAllocateVirtualMemory reservation at a time
// (ACCEPT: the page allocator is still a Windows service). All suballocation,
// free-list reuse, splitting, realloc, and locking are ours. A 16-byte header
// precedes every returned block; payloads are 16-byte aligned.
// ---------------------------------------------------------------------------
#include "mini_peb.h"
#include "inhouse_lock.h"

namespace mapload {
namespace inh {

constexpr size_t kHeapAlignment = 16;
constexpr size_t kHeapChunkBytes = 1u << 20;   // 1 MiB backing chunks
constexpr uint32_t kHeapMagic = 0x48504D31;    // "HPM1"
constexpr uint32_t kHeapMemCommitReserve = 0x3000;
constexpr uint32_t kHeapPageReadWrite = 0x04;
constexpr uint32_t kHeapUsed = 0x1;
constexpr uint32_t kHeapFree = 0x2;

struct HeapBlock
{
    size_t Size;          // total block size, including this header
    uint32_t Magic;
    uint32_t Flags;
    HeapBlock* NextFree;
    uint64_t Reserved;    // keeps payload 16-byte aligned
};
static_assert(sizeof(HeapBlock) == 32, "heap header layout changed");

struct HeapState
{
    uint8_t* Current;
    size_t Remaining;
    HeapBlock* FreeList;
    InhCriticalSection Lock;
};

inline HeapState g_Heap{};

using FnHeapNtAllocateVirtualMemory = long (*)(MiniHandle, void**, uintptr_t,
                                           size_t*, uint32_t, uint32_t);

inline FnHeapNtAllocateVirtualMemory HeapAllocateVirtualMemory()
{
    static FnHeapNtAllocateVirtualMemory Fn = nullptr;
    if (!Fn) Fn = MINI_PROC_OBF(FnHeapNtAllocateVirtualMemory, "NtAllocateVirtualMemory");
    return Fn;
}

inline size_t HeapAlign(size_t Value)
{
    return (Value + (kHeapAlignment - 1)) & ~(kHeapAlignment - 1);
}

inline bool HeapNewChunk(size_t Minimum)
{
    auto Fn = HeapAllocateVirtualMemory();
    if (!Fn) return false;

    size_t ChunkSize = Minimum > kHeapChunkBytes ? Minimum : kHeapChunkBytes;
    ChunkSize = (ChunkSize + 0xFFF) & ~static_cast<size_t>(0xFFF);
    if (ChunkSize < Minimum) return false;

    void* Base = nullptr;
    const MiniHandle Process = reinterpret_cast<MiniHandle>(
        static_cast<intptr_t>(-1));
    const long Status = Fn(Process, &Base, 0, &ChunkSize,
                           kHeapMemCommitReserve, kHeapPageReadWrite);
    if (Status != 0 || !Base || ChunkSize < Minimum) return false;

    g_Heap.Current = static_cast<uint8_t*>(Base);
    g_Heap.Remaining = ChunkSize;
    return true;
}

inline HeapBlock* HeapTakeFree(size_t Need)
{
    HeapBlock** Link = &g_Heap.FreeList;
    while (*Link)
    {
        HeapBlock* Block = *Link;
        if (Block->Size >= Need)
        {
            *Link = Block->NextFree;
            return Block;
        }
        Link = &Block->NextFree;
    }
    return nullptr;
}

inline void HeapPushFree(HeapBlock* Block)
{
    if (!Block) return;
    Block->Magic = kHeapMagic;
    Block->Flags = kHeapFree;
    Block->NextFree = g_Heap.FreeList;
    g_Heap.FreeList = Block;
}

inline void* HeapAlloc(size_t Size)
{
    if (!Size) return nullptr;
    if (Size > static_cast<size_t>(-1) - sizeof(HeapBlock) - kHeapAlignment)
        return nullptr;

    const size_t Need = HeapAlign(Size + sizeof(HeapBlock));
    CriticalEnter(&g_Heap.Lock);

    HeapBlock* Block = HeapTakeFree(Need);
    if (!Block)
    {
        if (g_Heap.Remaining < Need)
        {
            if (!HeapNewChunk(Need))
            {
                CriticalLeave(&g_Heap.Lock);
                return nullptr;
            }
        }
        Block = reinterpret_cast<HeapBlock*>(g_Heap.Current);
        Block->Size = Need;
        Block->Magic = kHeapMagic;
        Block->Flags = kHeapUsed;
        Block->NextFree = nullptr;
        g_Heap.Current += Need;
        g_Heap.Remaining -= Need;
    }
    else
    {
        // Split a larger free block so the remainder stays reusable.
        if (Block->Size >= Need + sizeof(HeapBlock) + kHeapAlignment)
        {
            auto* Tail = reinterpret_cast<HeapBlock*>(
                reinterpret_cast<uint8_t*>(Block) + Need);
            Tail->Size = Block->Size - Need;
            Block->Size = Need;
            HeapPushFree(Tail);
        }
        Block->Magic = kHeapMagic;
        Block->Flags = kHeapUsed;
        Block->NextFree = nullptr;
    }

    CriticalLeave(&g_Heap.Lock);
    return Block + 1;
}

inline void HeapFree(void* Memory)
{
    if (!Memory) return;
    auto* Block = reinterpret_cast<HeapBlock*>(Memory) - 1;
    if (Block->Magic != kHeapMagic) return;

    CriticalEnter(&g_Heap.Lock);
    if (Block->Flags == kHeapUsed)
        HeapPushFree(Block);
    CriticalLeave(&g_Heap.Lock);
}

inline void* HeapReAlloc(void* Memory, size_t Size)
{
    if (!Memory) return HeapAlloc(Size);
    if (!Size)
    {
        HeapFree(Memory);
        return nullptr;
    }

    auto* Block = reinterpret_cast<HeapBlock*>(Memory) - 1;
    if (Block->Magic != kHeapMagic) return nullptr;
    const size_t Capacity = Block->Size - sizeof(HeapBlock);
    if (Size <= Capacity) return Memory;

    void* NewMemory = HeapAlloc(Size);
    if (!NewMemory) return nullptr;
    MiniCopy(NewMemory, Memory, Capacity);
    HeapFree(Memory);
    return NewMemory;
}

inline void* HeapCalloc(size_t Count, size_t Size)
{
    if (!Count || !Size || Count > static_cast<size_t>(-1) / Size)
        return nullptr;
    const size_t Total = Count * Size;
    void* Memory = HeapAlloc(Total);
    if (Memory) MiniZero(Memory, Total);
    return Memory;
}

} // namespace inh
} // namespace mapload
