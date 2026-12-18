#pragma once

// PostboxJobCrypto.h - sealed batch/data helpers for the job-only profile.
//
// The job section is the batch transport: header, PostboxJobBatch body, the
// plaintext result MAC trailer, and the per-job data regions. It seals the
// batch body and data with ChaCha20; the request ciphertext body is
// authenticated with SipKey0 and the result ciphertext body with SipKey1 so a
// memory scanner sees no plaintext target VAs, job sizes, or read/write data.
//
// Key schedule: the loader derives the schedule with pb::DerivePostboxKeys on
// its own stack, wipes the master there, and puts only the derived schedule in
// the loader config/API entry block. The driver copies the block to its stack,
// zeroes the loader block immediately, and wipes the stack copy on every return
// path.
//
// Nonces are domain-separated 12-byte values built from the 64-bit batch nonce:
//   request batch  -> kJobBatchRequestDomain
//   result batch   -> kJobBatchResultDomain
//   job data       -> JobDataDomain(index, op)
// Each data region uses the job's nonce and a block counter derived from the
// byte offset, so chunked copies continue one keystream without reuse.
//
// Per-job data MACs are streaming SipHash-2-4 over
//   nonce64 | index | op | size | sealed data region bytes.
// Request write regions use SipKey0; result read regions use SipKey1. The
// loader stores the write MAC in PostboxJobRecord.Reserved and the driver
// stores the read MAC there in the result batch.

#include <stddef.h>
#include <stdint.h>

#include "Postbox.h"
#include "PostboxCrypto.h"

namespace pb
{

// Build-keyed non-ASCII domain tags; a scanner must not find a plaintext
// "JOB1" signature or a fixed protocol constant across builds.
constexpr uint32_t kJobBatchRequestDomain = PostboxProtocolTag32(0x93B7C4E1u, 0x05u);
constexpr uint32_t kJobBatchResultDomain  = PostboxProtocolTag32(0x86A2D75Fu, 0x06u);
constexpr uint32_t kJobDataDomainBase     = PostboxProtocolTag32(0xC5E30000u, 0x07u);

constexpr uint32_t kDomainMask32 = PostboxProtocolTag32(0x6C8E9CF5u, 0x13u);
inline uint32_t JobBatchRequestDomain()
{ return MaskedTag32(kJobBatchRequestDomain ^ kDomainMask32, kDomainMask32); }
inline uint32_t JobBatchResultDomain()
{ return MaskedTag32(kJobBatchResultDomain ^ kDomainMask32, kDomainMask32); }
inline uint32_t JobDataDomainBase()
{ return MaskedTag32(kJobDataDomainBase ^ kDomainMask32, kDomainMask32); }

inline void MakeJobNonce(uint8_t out[12], uint32_t domain, uint64_t nonce64)
{
    Store32LE(out, domain);
    Store64LE(out + 4, nonce64);
}

inline uint32_t JobDataDomain(uint32_t index, uint32_t op)
{
    // index is 0..PostboxJobMax-1 and op is one of the small pb_job values, so
    // the low domain bits are unique per (job, direction).
    return JobDataDomainBase() ^ ((index & 0x1Fu) << 8) ^ (op & 0xFFu);
}

// MAC over the sealed request ciphertext. Callers encrypt first, then MAC the
// sealed bytes; a verifier checks the tag before decrypting or trusting any
// field. ResultMac is the zero trailer in a request.
inline uint64_t JobBatchMac(const PostboxKeys& keys, const PostboxJobBatch& ciphertext)
{
    return SipHash24(keys.SipKey0, &ciphertext, sizeof(ciphertext));
}

// MAC over the sealed result body, excluding the plaintext ResultMac trailer.
// The driver stores this value in ResultMac after sealing; the loader checks it
// before decrypting or trusting the body.
inline uint64_t JobResultMac(const PostboxKeys& keys, const PostboxJobBatch& ciphertext)
{
    return SipHash24(keys.SipKey1, &ciphertext, PostboxJobBatchBodySize);
}

// Per-job data MAC metadata: nonce64 | index | op | size (little-endian).
// Direction domain separation comes from the key: request write regions use
// SipKey0 and result read regions use SipKey1.
constexpr uint32_t kJobDataMacMetadataSize = 20;

inline bool JobDataMacInit(SipHashState* state, const uint8_t key[16],
                           uint64_t nonce64, uint32_t index, uint32_t op,
                           uint32_t size)
{
    if (!state || !key) return false;
    uint8_t metadata[kJobDataMacMetadataSize];
    Store64LE(metadata, nonce64);
    Store32LE(metadata + 8, index);
    Store32LE(metadata + 12, op);
    Store32LE(metadata + 16, size);
    SipHashInit(state, key);
    SipHashUpdate(state, metadata, sizeof(metadata));
    SecureZero(metadata, sizeof(metadata));
    return true;
}

inline void JobDataMacUpdate(SipHashState* state, const void* data, size_t size)
{
    if (!state || !data || !size) return;
    SipHashUpdate(state, data, size);
}

inline uint64_t JobDataMacFinish(SipHashState* state)
{
    return state ? SipHashFinal(state) : 0;
}

inline void JobDataMacAbort(SipHashState* state)
{
    if (state) SecureZero(state, sizeof(*state));
}

// Seals or opens the batch body with ChaCha20. ResultMac is a plaintext trailer
// outside the encrypted body and is not modified by this call.
inline bool JobCryptBatch(PostboxJobBatch* batch, const PostboxKeys& keys,
                          uint64_t nonce64, bool result)
{
    if (!batch) return false;

    uint8_t nonce[12];
    MakeJobNonce(nonce, result ? JobBatchResultDomain() : JobBatchRequestDomain(),
                 nonce64);
    const bool ok = ChaCha20Xor(reinterpret_cast<uint8_t*>(batch),
                                PostboxJobBatchBodySize,
                                keys.ChaChaKey, nonce, 0);
    SecureZero(nonce, sizeof(nonce));
    return ok;
}

// Encrypt or decrypt one chunk of a job data region. `offset` is the byte
// offset inside that region; it must be 64-byte aligned so the block counter is
// exact. ChaCha20 is symmetric, so the same call seals and opens.
inline bool JobCryptData(uint8_t* data, size_t size, const PostboxKeys& keys,
                         uint64_t nonce64, uint32_t index, uint32_t op,
                         size_t offset)
{
    if (!data || !size) return true;
    if (offset & 63u) return false;

    const uint64_t block = offset / 64u;
    if (block > 0xFFFFFFFFull) return false;

    uint8_t nonce[12];
    MakeJobNonce(nonce, JobDataDomain(index, op), nonce64);
    const bool ok = ChaCha20Xor(data, size, keys.ChaChaKey, nonce,
                                static_cast<uint32_t>(block));
    SecureZero(nonce, sizeof(nonce));
    return ok;
}

} // namespace pb
