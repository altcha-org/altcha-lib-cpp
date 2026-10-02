#include "algorithms.hpp"
#include "helpers.hpp"

#include <openssl/evp.h>
#include <openssl/sha.h>

#include <argon2.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <stdexcept>
#include <string>

namespace altcha::algorithms {

// ---------------------------------------------------------------------------
// Algorithm parsing
// ---------------------------------------------------------------------------

AlgType parseAlgorithm(const std::string& alg) {
    // Case-insensitive compare
    std::string a = alg;
    for (char& c : a) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

    if (a == "SHA-256")       return AlgType::SHA256;
    if (a == "SHA-384")       return AlgType::SHA384;
    if (a == "SHA-512")       return AlgType::SHA512;
    if (a == "PBKDF2" ||
        a == "PBKDF2/SHA-256") return AlgType::PBKDF2_256;
    if (a == "PBKDF2/SHA-384") return AlgType::PBKDF2_384;
    if (a == "PBKDF2/SHA-512") return AlgType::PBKDF2_512;
    if (a == "SCRYPT")         return AlgType::SCRYPT;
    if (a == "ARGON2ID" ||
        a == "ARGON2")         return AlgType::ARGON2;

    throw std::invalid_argument("Unsupported algorithm: " + alg);
}

const EVP_MD* evpMdForAlg(AlgType type) {
    switch (type) {
        case AlgType::SHA256:
        case AlgType::PBKDF2_256: return EVP_sha256();
        case AlgType::SHA384:
        case AlgType::PBKDF2_384: return EVP_sha384();
        case AlgType::SHA512:
        case AlgType::PBKDF2_512: return EVP_sha512();
        default:                  return nullptr;
    }
}

// ---------------------------------------------------------------------------
// In-place KDF hot path
// ---------------------------------------------------------------------------

size_t deriveKeyInPlace(
        AlgType         algType,
        const EVP_MD*   md,
        EVP_MD_CTX*     ctx,
        const uint8_t*  salt,
        size_t          saltLen,
        const uint8_t*  password,
        size_t          passwordLen,
        uint32_t        cost,
        uint32_t        memoryCost,
        uint32_t        parallelism,
        uint8_t*        outBuf,
        size_t          outLen,
        uint8_t*        scratchBuf,
        size_t          /*scratchLen*/) {

    switch (algType) {

    // ── SHA iterative ────────────────────────────────────────────────────
    case AlgType::SHA256:
    case AlgType::SHA384:
    case AlgType::SHA512: {
        // scratchBuf holds salt || password (pre-filled by caller for salt part;
        // password part must be refreshed each call since counter changes)
        std::memcpy(scratchBuf + saltLen, password, passwordLen);

        // Chain full digests in a stack buffer; outBuf may be shorter than
        // the digest. Like altcha-lib (JS), the result is the final digest
        // truncated to outLen, never padded past the digest size.
        uint8_t digest[EVP_MAX_MD_SIZE];
        unsigned int hashLen = 0;
        uint32_t iters = cost > 0 ? cost : 1;

        // Round 0: hash(salt || password)
        EVP_DigestInit_ex(ctx, md, nullptr);
        EVP_DigestUpdate(ctx, scratchBuf, saltLen + passwordLen);
        EVP_DigestFinal_ex(ctx, digest, &hashLen);

        // Rounds 1..cost-1: hash(prev)
        for (uint32_t i = 1; i < iters; ++i) {
            EVP_DigestInit_ex(ctx, md, nullptr);
            EVP_DigestUpdate(ctx, digest, hashLen);
            EVP_DigestFinal_ex(ctx, digest, &hashLen);
        }

        const size_t n = std::min<size_t>(outLen, hashLen);
        std::memcpy(outBuf, digest, n);
        return n;
    }

    // ── PBKDF2 ───────────────────────────────────────────────────────────
    case AlgType::PBKDF2_256:
    case AlgType::PBKDF2_384:
    case AlgType::PBKDF2_512: {
        int rc = PKCS5_PBKDF2_HMAC(
            reinterpret_cast<const char*>(password), static_cast<int>(passwordLen),
            salt, static_cast<int>(saltLen),
            static_cast<int>(cost > 0 ? cost : 1),
            md,
            static_cast<int>(outLen),
            outBuf);
        if (rc != 1) throw std::runtime_error("PKCS5_PBKDF2_HMAC failed");
        break;
    }

    // ── Scrypt ───────────────────────────────────────────────────────────
    case AlgType::SCRYPT: {
        uint64_t N = cost       > 0 ? cost       : 16384;
        uint32_t r = memoryCost  > 0 ? memoryCost  : 8;
        uint32_t p = parallelism > 0 ? parallelism : 1;
        uint64_t maxmem = 2ULL * 128ULL * N * r;
        if (maxmem < 32ULL * 1024 * 1024) maxmem = 32ULL * 1024 * 1024;

        int rc = EVP_PBE_scrypt(
            reinterpret_cast<const char*>(password), passwordLen,
            salt, saltLen,
            N, r, p, maxmem,
            outBuf, outLen);
        if (rc != 1) throw std::runtime_error("EVP_PBE_scrypt failed");
        break;
    }

    // ── Argon2id ─────────────────────────────────────────────────────────
    case AlgType::ARGON2: {
        uint32_t tCost   = cost        > 0 ? cost        : 3;
        uint32_t mCost   = memoryCost  > 0 ? memoryCost  : 65536;
        uint32_t threads = parallelism > 0 ? parallelism : 1;

        int rc = argon2id_hash_raw(
            tCost, mCost, threads,
            password, passwordLen,
            salt, saltLen,
            outBuf, outLen);
        if (rc != ARGON2_OK)
            throw std::runtime_error(std::string("Argon2id: ") + argon2_error_message(rc));
        break;
    }

    default:
        throw std::invalid_argument("deriveKeyInPlace: unknown algorithm type");
    }
    return outLen;
}

// ---------------------------------------------------------------------------
// Convenience wrappers (allocating, used outside the hot path)
// ---------------------------------------------------------------------------

std::vector<uint8_t> makePassword(const std::vector<uint8_t>& nonce, uint64_t counter) {
    uint32_t ctr = static_cast<uint32_t>(counter);
    std::vector<uint8_t> pw;
    pw.reserve(nonce.size() + 4);
    pw.insert(pw.end(), nonce.begin(), nonce.end());
    pw.push_back(static_cast<uint8_t>((ctr >> 24) & 0xFF));
    pw.push_back(static_cast<uint8_t>((ctr >> 16) & 0xFF));
    pw.push_back(static_cast<uint8_t>((ctr >>  8) & 0xFF));
    pw.push_back(static_cast<uint8_t>( ctr        & 0xFF));
    return pw;
}

std::vector<uint8_t> deriveKey(
        const ChallengeParameters& params,
        const std::vector<uint8_t>& salt,
        const std::vector<uint8_t>& password) {

    AlgType       algType = parseAlgorithm(params.algorithm);
    const EVP_MD* md      = evpMdForAlg(algType);
    uint32_t      keyLen  = params.keyLength > 0 ? params.keyLength : 32;

    std::vector<uint8_t> out(keyLen);

    // SHA needs a scratch buffer for salt||password
    std::vector<uint8_t> scratch;
    uint8_t* scratchPtr = nullptr;
    if (algType == AlgType::SHA256 || algType == AlgType::SHA384 || algType == AlgType::SHA512) {
        scratch.resize(salt.size() + password.size());
        std::memcpy(scratch.data(), salt.data(), salt.size());
        scratchPtr = scratch.data();
    }

    EVP_MD_CTX* ctx = nullptr;
    if (md && (algType == AlgType::SHA256 || algType == AlgType::SHA384 || algType == AlgType::SHA512)) {
        ctx = EVP_MD_CTX_new();
        if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    }

    size_t n = 0;
    try {
        n = deriveKeyInPlace(
            algType, md, ctx,
            salt.data(), salt.size(),
            password.data(), password.size(),
            params.cost, params.memoryCost.value_or(0), params.parallelism.value_or(0),
            out.data(), keyLen,
            scratchPtr, scratch.size());
    } catch (...) {
        if (ctx) EVP_MD_CTX_free(ctx);
        throw;
    }

    if (ctx) EVP_MD_CTX_free(ctx);
    out.resize(n);
    return out;
}

} // namespace altcha::algorithms
