#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace altcha::helpers {

// Hex encoding / decoding
std::string              bufferToHex(const std::vector<uint8_t>& buf);
std::vector<uint8_t>     hexToBuffer(const std::string& hex);

// Check if hex string `data` starts with hex string `prefix`
bool hexStartsWith(const std::string& data, const std::string& prefix);

// Constant-time string comparison (both must be same length to return true)
bool constantTimeEqual(const std::string& a, const std::string& b);

// SHA hash of a UTF-8 string – returns raw bytes.
// algorithm: "SHA-256", "SHA-384", or "SHA-512"
std::vector<uint8_t> sha(const std::string& algorithm, const std::string& data);

// HMAC over raw bytes / a UTF-8 string, returns hex-encoded digest.
// algorithm: "SHA-256", "SHA-384", or "SHA-512"
std::string hmacHex(const std::string& algorithm,
                    const std::string& key,
                    const std::vector<uint8_t>& data);
std::string hmacHex(const std::string& algorithm,
                    const std::string& key,
                    const std::string& data);

// Random bytes
std::vector<uint8_t> randomBytes(size_t n);

// Current time as unix timestamp in seconds
int64_t nowSeconds();

// Current time in milliseconds (monotonic)
double nowMs();

} // namespace altcha::helpers
