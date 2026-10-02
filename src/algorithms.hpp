#pragma once

#include <charconv>
#include <cstdint>
#include <string>
#include <vector>

#include <openssl/evp.h>

#include "../include/altcha/altcha.hpp"

namespace altcha::algorithms {

// ---------------------------------------------------------------------------
// Cached algorithm type – avoids per-iteration string operations
// ---------------------------------------------------------------------------

enum class AlgType {
    SHA256, SHA384, SHA512,
    PBKDF2_256, PBKDF2_384, PBKDF2_512,
    SCRYPT,
    ARGON2
};

AlgType parseAlgorithm(const std::string& alg);

// Returns the EVP_MD* for SHA/PBKDF2 algorithms, nullptr otherwise.
const EVP_MD* evpMdForAlg(AlgType type);

// ---------------------------------------------------------------------------
// In-place KDF  – no heap allocation on the hot path
//
//   passwordBuf  : nonce_bytes || big-endian-uint32(counter), pre-allocated
//   passwordLen  : total size (nonceSize + 4)
//   salt/saltLen : decoded salt bytes, pre-decoded
//   outBuf       : pre-allocated buffer of params.keyLength bytes
//
//   SHA only:
//   scratchBuf   : pre-allocated buffer of (saltLen + passwordLen) bytes,
//                  used to hold salt||password for the first round
//
//   Returns the derived key length written to outBuf: outLen, except for
//   SHA where it is min(outLen, digest size) (no zero padding).
// ---------------------------------------------------------------------------

size_t deriveKeyInPlace(
    AlgType             algType,
    const EVP_MD*       md,          // non-null for SHA/PBKDF2
    EVP_MD_CTX*         ctx,         // pre-allocated, reused across iterations
    const uint8_t*      salt,
    size_t              saltLen,
    const uint8_t*      password,
    size_t              passwordLen,
    uint32_t            cost,
    uint32_t            memoryCost,
    uint32_t            parallelism,
    uint8_t*            outBuf,
    size_t              outLen,
    uint8_t*            scratchBuf,  // SHA only (salt||password scratch), may be null
    size_t              scratchLen);

// ---------------------------------------------------------------------------
// Build the password buffer in-place:
//   buf[0..nonceSize-1] = nonce  (already set at init; caller keeps it)
//   Uint32: buf[nonceSize..+3] = big-endian uint32(counter)
//   String: buf[nonceSize..]   = decimal digits of counter
// Only writes the counter bytes; caller must have copied nonce once and sized
// buf to at least nonceSize + kMaxCounterBytes. Returns the password length.
// ---------------------------------------------------------------------------

constexpr size_t kMaxCounterBytes = 20;  // digits of UINT64_MAX

inline size_t writePasswordCounter(uint8_t* buf, size_t nonceSize,
                                   uint64_t counter, CounterMode mode) {
    if (mode == CounterMode::String) {
        char* first = reinterpret_cast<char*>(buf + nonceSize);
        auto r = std::to_chars(first, first + kMaxCounterBytes, counter);
        return nonceSize + static_cast<size_t>(r.ptr - first);
    }
    const uint32_t ctr = static_cast<uint32_t>(counter);
    buf[nonceSize + 0] = static_cast<uint8_t>((ctr >> 24) & 0xFF);
    buf[nonceSize + 1] = static_cast<uint8_t>((ctr >> 16) & 0xFF);
    buf[nonceSize + 2] = static_cast<uint8_t>((ctr >>  8) & 0xFF);
    buf[nonceSize + 3] = static_cast<uint8_t>( ctr        & 0xFF);
    return nonceSize + 4;
}

// ---------------------------------------------------------------------------
// Convenience wrappers used by createChallenge and verifySolution
// (single call, may allocate)
// ---------------------------------------------------------------------------

std::vector<uint8_t> makePassword(const std::vector<uint8_t>& nonce,
                                  uint64_t counter, CounterMode mode);

std::vector<uint8_t> deriveKey(
    const ChallengeParameters& params,
    const std::vector<uint8_t>& salt,
    const std::vector<uint8_t>& password);

} // namespace altcha::algorithms
