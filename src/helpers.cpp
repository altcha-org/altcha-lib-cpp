#include "helpers.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <cassert>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace altcha::helpers {

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

static constexpr char kHexChars[] = "0123456789abcdef";

std::string bufferToHex(const std::vector<uint8_t>& buf) {
    std::string out;
    out.reserve(buf.size() * 2);
    for (uint8_t b : buf) {
        out.push_back(kHexChars[(b >> 4) & 0xF]);
        out.push_back(kHexChars[b & 0xF]);
    }
    return out;
}

static int hexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<uint8_t> hexToBuffer(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("hexToBuffer: odd-length hex string");
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hexNibble(hex[i]);
        int lo = hexNibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            throw std::invalid_argument("hexToBuffer: invalid hex character");
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

bool hexStartsWith(const std::string& data, const std::string& prefix) {
    if (prefix.empty()) return true;
    if (prefix.size() > data.size()) return false;
    // Compare prefix.size() bytes of the hex strings directly (both lowercase)
    for (size_t i = 0; i < prefix.size(); ++i) {
        char d = (data[i] >= 'A' && data[i] <= 'F') ? data[i] + 32 : data[i];
        char p = (prefix[i] >= 'A' && prefix[i] <= 'F') ? prefix[i] + 32 : prefix[i];
        if (d != p) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Constant-time comparison
// ---------------------------------------------------------------------------

bool constantTimeEqual(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
    }
    return diff == 0;
}

// ---------------------------------------------------------------------------
// HMAC-SHA256
// ---------------------------------------------------------------------------

std::string hmacSHA256(const std::string& key, const std::string& data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned int  len = SHA256_DIGEST_LENGTH;

    HMAC(EVP_sha256(),
         key.data(),  static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()),
         static_cast<int>(data.size()),
         digest, &len);

    return bufferToHex({digest, digest + len});
}

// ---------------------------------------------------------------------------
// Random bytes
// ---------------------------------------------------------------------------

std::vector<uint8_t> randomBytes(size_t n) {
    std::vector<uint8_t> buf(n);
    if (RAND_bytes(buf.data(), static_cast<int>(n)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    return buf;
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

int64_t nowSeconds() {
    return static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
        .count());
}

double nowMs() {
    return static_cast<double>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
        .count()) / 1000.0;
}

// ---------------------------------------------------------------------------
// SHA hash
// ---------------------------------------------------------------------------

static const EVP_MD* evpMdForName(const std::string& algorithm) {
    if (algorithm == "SHA-256") return EVP_sha256();
    if (algorithm == "SHA-384") return EVP_sha384();
    if (algorithm == "SHA-512") return EVP_sha512();
    throw std::invalid_argument("Unsupported hash algorithm: " + algorithm);
}

std::vector<uint8_t> sha(const std::string& algorithm, const std::string& data) {
    const EVP_MD* md = evpMdForName(algorithm);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int  len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    EVP_DigestInit_ex(ctx, md, nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinal_ex(ctx, digest, &len);
    EVP_MD_CTX_free(ctx);

    return {digest, digest + len};
}

// ---------------------------------------------------------------------------
// HMAC over raw bytes
// ---------------------------------------------------------------------------

std::string hmacHex(const std::string& algorithm,
                    const std::string& key,
                    const std::vector<uint8_t>& data) {
    const EVP_MD*  md = evpMdForName(algorithm);
    unsigned char  digest[EVP_MAX_MD_SIZE];
    unsigned int   len = EVP_MAX_MD_SIZE;

    HMAC(md,
         key.data(),  static_cast<int>(key.size()),
         data.data(), data.size(),
         digest, &len);

    return bufferToHex({digest, digest + len});
}

} // namespace altcha::helpers
