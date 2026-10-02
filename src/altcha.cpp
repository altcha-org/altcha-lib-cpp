#include "../include/altcha/altcha.hpp"

#include "algorithms.hpp"
#include "helpers.hpp"
#include "json_utils.hpp"

#include "../third_party/json.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <thread>
#include <vector>

using json = nlohmann::json;

namespace altcha {

// ---------------------------------------------------------------------------
// createChallenge
// ---------------------------------------------------------------------------

Challenge createChallenge(const CreateChallengeOptions& opts) {
    Challenge ch;
    ChallengeParameters& p = ch.parameters;

    p.algorithm  = opts.algorithm.empty() ? "PBKDF2/SHA-256" : opts.algorithm;
    p.cost       = opts.cost;
    p.keyLength  = opts.keyLength > 0 ? opts.keyLength : 32;
    if (opts.memoryCost  > 0) p.memoryCost  = opts.memoryCost;
    if (opts.parallelism > 0) p.parallelism = opts.parallelism;
    if (opts.expiresAt  != 0) p.expiresAt   = static_cast<double>(opts.expiresAt);
    if (opts.data) {
        // ordered_json: keep the caller's member order (signed for objects
        // inside arrays)
        auto data = nlohmann::ordered_json::parse(*opts.data);
        if (!data.is_object())
            throw std::invalid_argument("createChallenge: data must be a JSON object");
        p.data = data.dump();
    }

    // Generate random 16-byte nonce and salt
    p.nonce = helpers::bufferToHex(helpers::randomBytes(16));
    p.salt  = helpers::bufferToHex(helpers::randomBytes(16));

    // As in altcha-lib: a counter always wins over keyPrefix
    if (opts.counter.has_value()) {
        // Deterministic mode: derive the key at the given counter and publish
        // only its first keyPrefixLength bytes. Publishing the whole key (or
        // nothing) would let a client pass without any work, so such a
        // keyPrefixLength is rejected. Bounds use the actual key size: SHA
        // keys are truncated to the digest size, not padded to keyLength.
        auto salt     = helpers::hexToBuffer(p.salt);
        auto nonce    = helpers::hexToBuffer(p.nonce);
        auto password = algorithms::makePassword(nonce, opts.counter.value(), opts.counterMode);
        auto key      = algorithms::deriveKey(p, salt, password);

        const size_t prefixLen = opts.keyPrefixLength.value_or(key.size() / 2);
        if (prefixLen == 0 || prefixLen >= key.size()) {
            throw std::invalid_argument(
                "createChallenge: keyPrefixLength must be between 1 and " +
                std::to_string(key.size() - 1) + " (derived key is " +
                std::to_string(key.size()) + " bytes)");
        }

        // As in altcha-lib, keySignature is only issued on signed challenges
        if (!opts.hmacSignatureSecret.empty() && !opts.hmacKeySignatureSecret.empty()) {
            // Sign the full raw derived key, not the published prefix
            p.keySignature = helpers::hmacHex(
                opts.hmacAlgorithm, opts.hmacKeySignatureSecret, key);
        }

        key.resize(prefixLen);
        p.keyPrefix = helpers::bufferToHex(key);
    } else {
        p.keyPrefix = opts.keyPrefix;
    }

    // Sign the challenge parameters
    if (!opts.hmacSignatureSecret.empty()) {
        ch.signature = helpers::hmacHex(
            opts.hmacAlgorithm,
            opts.hmacSignatureSecret,
            json_utils::canonicalJson(p));
    }

    return ch;
}

// ---------------------------------------------------------------------------
// Prefix check on raw bytes – avoids converting the full key to hex.
// Mirrors altcha-lib (JS) exactly:
//   even length: bufferStartsWith(key, hexToBuffer(keyPrefix)), where each
//                pair is setUint8(parseInt(pair, 16)) – lenient, NaN → 0
//   odd length:  bufferToHex(key).startsWith(keyPrefix) – case-sensitive
//                against lowercase hex, so any char outside [0-9a-f] never
//                matches
// ---------------------------------------------------------------------------

static int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// setUint8(parseInt(a + b, 16)) for ASCII input: optional leading
// whitespace, sign and "0x", then the longest run of hex digits; no digits
// (NaN) → 0; negative values wrap modulo 256 like ToUint8.
static uint8_t jsParseHexPair(char a, char b) {
    const char s[2] = {a, b};
    size_t i = 0;
    while (i < 2 && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r'))) ++i;
    int sign = 1;
    if (i < 2 && (s[i] == '+' || s[i] == '-')) sign = s[i++] == '-' ? -1 : 1;
    if (i == 0 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) i = 2;
    int value = 0;
    for (int d; i < 2 && (d = hexDigit(s[i])) >= 0; ++i) value = value * 16 + d;
    return static_cast<uint8_t>(sign * value);
}

static int lowerHexDigit(char c) {
    return (c >= 'A' && c <= 'F') ? -1 : hexDigit(c);
}

struct PrefixCheck {
    std::vector<uint8_t> fullBytes;           // leading bytes to compare
    uint8_t              partialHigh = 0;     // high nibble of the next byte, if odd
    bool                 hasPartial  = false; // true if keyPrefix had odd length
    bool                 never       = false; // odd prefix with a non-[0-9a-f] char

    explicit PrefixCheck(const std::string& keyPrefix) {
        const size_t len = keyPrefix.size();
        if (len % 2 == 0) {
            fullBytes.reserve(len / 2);
            for (size_t i = 0; i < len; i += 2)
                fullBytes.push_back(jsParseHexPair(keyPrefix[i], keyPrefix[i + 1]));
            return;
        }
        for (char c : keyPrefix) {
            if (lowerHexDigit(c) < 0) { never = true; return; }
        }
        fullBytes.reserve(len / 2);
        for (size_t i = 0; i + 1 < len; i += 2)
            fullBytes.push_back(static_cast<uint8_t>(
                (lowerHexDigit(keyPrefix[i]) << 4) | lowerHexDigit(keyPrefix[i + 1])));
        hasPartial  = true;
        partialHigh = static_cast<uint8_t>(lowerHexDigit(keyPrefix[len - 1]) << 4);
    }

    bool matches(const uint8_t* key, size_t keyLen) const {
        if (never) return false;
        if (fullBytes.size() > keyLen) return false;
        if (std::memcmp(key, fullBytes.data(), fullBytes.size()) != 0) return false;
        if (hasPartial) {
            if (fullBytes.size() >= keyLen) return false;
            if ((key[fullBytes.size()] & 0xF0) != partialHigh) return false;
        }
        return true;
    }
};

// ---------------------------------------------------------------------------
// Internal solver (one worker) – zero heap allocations in the hot loop
// ---------------------------------------------------------------------------

static std::optional<Solution> solveWorker(
        const ChallengeParameters&   params,
        algorithms::AlgType          algType,
        const EVP_MD*                md,
        const std::vector<uint8_t>&  salt,
        const std::vector<uint8_t>&  nonce,
        const PrefixCheck&           prefix,
        uint64_t                     counterStart,
        uint32_t                     counterStep,
        uint32_t                     timeoutMs,
        CounterMode                  counterMode,
        const volatile bool*         abort,
        const std::atomic<bool>*     externalStop) {

    double startMs = helpers::nowMs();

    const size_t nonceSize  = nonce.size();
    const size_t pwCapacity = nonceSize + algorithms::kMaxCounterBytes;
    const uint32_t keyLen   = params.keyLength > 0 ? params.keyLength : 32;

    // Pre-allocate password buffer: [nonce | counter (4 bytes or digits)]
    std::vector<uint8_t> passwordBuf(pwCapacity);
    std::memcpy(passwordBuf.data(), nonce.data(), nonceSize);

    // Pre-allocate derived key output
    std::vector<uint8_t> keyBuf(keyLen);

    // SHA scratch: salt || password (salt part pre-filled once)
    std::vector<uint8_t> scratch;
    uint8_t* scratchPtr = nullptr;
    if (algType == algorithms::AlgType::SHA256 ||
        algType == algorithms::AlgType::SHA384 ||
        algType == algorithms::AlgType::SHA512) {
        scratch.resize(salt.size() + pwCapacity);
        std::memcpy(scratch.data(), salt.data(), salt.size());
        scratchPtr = scratch.data();
    }

    // EVP context for SHA (reused across all iterations)
    EVP_MD_CTX* ctx = nullptr;
    if (md && scratchPtr) {
        ctx = EVP_MD_CTX_new();
        if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    }

    std::optional<Solution> result;

    for (uint64_t ctr = counterStart; ; ctr += counterStep) {
        if (abort && *abort) break;
        if (externalStop && externalStop->load(std::memory_order_relaxed)) break;

        // Timeout check every 200 iterations
        if (timeoutMs > 0 && (ctr - counterStart) % 200 == 0 && ctr > counterStart) {
            if ((helpers::nowMs() - startMs) >= timeoutMs) break;
        }

        // Update only the counter bytes – no allocation
        const size_t pwLen = algorithms::writePasswordCounter(
            passwordBuf.data(), nonceSize, ctr, counterMode);

        const size_t n = algorithms::deriveKeyInPlace(
            algType, md, ctx,
            salt.data(), salt.size(),
            passwordBuf.data(), pwLen,
            params.cost, params.memoryCost.value_or(0), params.parallelism.value_or(0),
            keyBuf.data(), keyLen,
            scratchPtr, scratch.size());

        if (prefix.matches(keyBuf.data(), n)) {
            double elapsedMs = helpers::nowMs() - startMs;
            keyBuf.resize(n);
            result = Solution{ctr, helpers::bufferToHex(keyBuf), elapsedMs};
            break;
        }
    }

    if (ctx) EVP_MD_CTX_free(ctx);
    return result;
}

// ---------------------------------------------------------------------------
// Shared setup before launching workers
// ---------------------------------------------------------------------------

struct SolveSetup {
    algorithms::AlgType  algType;
    const EVP_MD*        md;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> nonce;
    PrefixCheck          prefix;
};

// Minimum valid cost for a one-shot warmup call (scrypt requires N ≥ 2).
static uint32_t warmupCost(algorithms::AlgType t) {
    return (t == algorithms::AlgType::SCRYPT) ? 2 : 1;
}

static SolveSetup makeSolveSetup(const Challenge& challenge) {
    const auto& p = challenge.parameters;
    SolveSetup s{
        algorithms::parseAlgorithm(p.algorithm),
        nullptr,
        helpers::hexToBuffer(p.salt),
        helpers::hexToBuffer(p.nonce),
        PrefixCheck{p.keyPrefix}
    };
    s.md = algorithms::evpMdForAlg(s.algType);
    return s;
}

// ---------------------------------------------------------------------------
// solveChallenge (single-threaded)
// ---------------------------------------------------------------------------

std::optional<Solution> solveChallenge(
        const Challenge&             challenge,
        const SolveChallengeOptions& opts,
        const volatile bool*         abort) {

    auto s = makeSolveSetup(challenge);

    // Pre-warm OpenSSL provider store before the timed worker starts.
    // Same reason as in solveChallengeWorkers: the first KDF call is cold
    // (~2 ms) due to lazy EVP provider initialisation.  Running one cheap
    // dummy call here means startMs (captured inside solveWorker) sees only
    // the warm path.
    {
        ChallengeParameters warmup = challenge.parameters;
        warmup.cost = warmupCost(s.algType);
        std::vector<uint8_t> dummyPw(s.nonce.size() + 4, 0);
        algorithms::deriveKey(warmup, s.salt, dummyPw);
    }

    return solveWorker(challenge.parameters,
                       s.algType, s.md, s.salt, s.nonce, s.prefix,
                       opts.counterStart,
                       opts.counterStep > 0 ? opts.counterStep : 1,
                       opts.timeout,
                       opts.counterMode,
                       abort, nullptr);
}

// ---------------------------------------------------------------------------
// solveChallengeWorkers (multi-threaded)
// ---------------------------------------------------------------------------

std::optional<Solution> solveChallengeWorkers(
        const Challenge&             challenge,
        uint32_t                     numThreads,
        const SolveChallengeOptions& opts,
        const volatile bool*         abort) {

    if (numThreads == 0) {
        numThreads = std::max(1u, std::thread::hardware_concurrency());
    }
    numThreads = std::min(numThreads, 64u);

    auto s = makeSolveSetup(challenge);
    const auto& p = challenge.parameters;

    std::atomic<bool>                    stopFlag{false};
    std::vector<std::optional<Solution>> results(numThreads);
    std::vector<std::thread>             threads;
    threads.reserve(numThreads);

    // Pre-warm OpenSSL on the calling thread.
    // PKCS5_PBKDF2_HMAC (and similar) lazily fetch their KDF/digest from
    // OpenSSL's provider store on the very first call.  If N worker threads
    // all trigger that fetch simultaneously they serialise on the store's
    // internal lock, adding ~2 ms per thread.  One cheap dummy call here
    // completes the initialisation before any thread is spawned.
    {
        ChallengeParameters warmup = p;
        warmup.cost = warmupCost(s.algType);  // minimal cost (scrypt requires N≥2)
        std::vector<uint8_t> dummyPw(s.nonce.size() + 4, 0);
        algorithms::deriveKey(warmup, s.salt, dummyPw);
    }

    for (uint32_t i = 0; i < numThreads; ++i) {
        threads.emplace_back([&, i]() {
            uint64_t start = opts.counterStart + i;
            results[i] = solveWorker(p,
                                     s.algType, s.md, s.salt, s.nonce, s.prefix,
                                     start,
                                     numThreads,
                                     opts.timeout,
                                     opts.counterMode,
                                     abort, &stopFlag);
            if (results[i].has_value())
                stopFlag.store(true, std::memory_order_relaxed);
        });
    }

    for (auto& t : threads) t.join();

    // Pick smallest counter among simultaneous finds
    std::optional<Solution> best;
    for (auto& r : results) {
        if (!r.has_value()) continue;
        if (!best.has_value() || r->counter < best->counter)
            best = r;
    }

    return best;
}

// ---------------------------------------------------------------------------
// verifySolution
// ---------------------------------------------------------------------------

VerifyResult verifySolution(
        const Challenge&             challenge,
        const Solution&              solution,
        const std::string&           hmacSignatureSecret,
        const std::string&           hmacKeySignatureSecret,
        const VerifySolutionOptions& opts) {

    VerifyResult result;
    double startMs = helpers::nowMs();

    const auto& p = challenge.parameters;

    // 1. Check expiry. As in altcha-lib: any non-zero expiresAt (including
    //    negative) is compared against fractional seconds.
    if (p.expiresAt && *p.expiresAt != 0 && *p.expiresAt < helpers::nowUnixSeconds()) {
        result.expired = true;
        result.time    = helpers::nowMs() - startMs;
        return result;
    }

    // 2. Verify challenge signature (required)
    if (challenge.signature.empty()) {
        result.invalidSignature = true;
        result.time = helpers::nowMs() - startMs;
        return result;
    }

    std::string expectedSig = helpers::hmacHex(
        opts.hmacAlgorithm, hmacSignatureSecret, json_utils::canonicalJson(p));

    if (!helpers::constantTimeEqual(challenge.signature, expectedSig)) {
        result.invalidSignature = true;
        result.time = helpers::nowMs() - startMs;
        return result;
    }
    result.invalidSignature = false;

    // 3. Verify derived key
    if (!p.keySignature.empty() && !hmacKeySignatureSecret.empty()) {
        // Fast path: verify HMAC(hmacKeySignatureSecret, raw derived key bytes).
        // solution.derivedKey is client-supplied; malformed hex is an invalid
        // solution, not an error.
        std::vector<uint8_t> derivedKey;
        try {
            derivedKey = helpers::hexToBuffer(solution.derivedKey);
        } catch (const std::invalid_argument&) {
            result.invalidSolution = true;
            result.time = helpers::nowMs() - startMs;
            return result;
        }
        std::string expectedKeySig = helpers::hmacHex(
            opts.hmacAlgorithm, hmacKeySignatureSecret, derivedKey);
        if (!helpers::constantTimeEqual(p.keySignature, expectedKeySig)) {
            result.invalidSolution = true;
            result.time = helpers::nowMs() - startMs;
            return result;
        }
    } else {
        // Slow path: re-derive and compare
        auto salt     = helpers::hexToBuffer(p.salt);
        auto nonce    = helpers::hexToBuffer(p.nonce);
        auto password = algorithms::makePassword(nonce, solution.counter, opts.counterMode);
        auto key      = algorithms::deriveKey(p, salt, password);
        auto hexKey   = helpers::bufferToHex(key);

        if (!helpers::constantTimeEqual(hexKey, solution.derivedKey)) {
            result.invalidSolution = true;
            result.time = helpers::nowMs() - startMs;
            return result;
        }

        // Also confirm the derived key matches the required prefix
        if (!PrefixCheck{p.keyPrefix}.matches(key.data(), key.size())) {
            result.invalidSolution = true;
            result.time = helpers::nowMs() - startMs;
            return result;
        }
    }

    result.invalidSolution = false;
    result.verified        = true;
    result.time            = helpers::nowMs() - startMs;
    return result;
}

// ---------------------------------------------------------------------------
// URL decoding helper (RFC 3986 + application/x-www-form-urlencoded)
// ---------------------------------------------------------------------------

static int urlNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static std::string urlDecode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out += ' ';
        } else if (s[i] == '%' && i + 2 < s.size()) {
            int hi = urlNibble(s[i + 1]);
            int lo = urlNibble(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out += static_cast<char>((hi << 4) | lo);
                i += 2;
            } else {
                out += s[i];
            }
        } else {
            out += s[i];
        }
    }
    return out;
}

// Split a string by a single-character delimiter
static std::vector<std::string> splitString(const std::string& s, char delim) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : s) {
        if (c == delim) {
            parts.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    parts.push_back(cur);
    return parts;
}

// Trim leading/trailing whitespace
static std::string trimString(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

// ---------------------------------------------------------------------------
// parseVerificationData
// ---------------------------------------------------------------------------

ServerSignatureVerificationData parseVerificationData(const std::string& data) {
    ServerSignatureVerificationData vd;

    // Fields that should be split into string arrays
    static const std::vector<std::string> kArrayFields = {"fields", "reasons"};

    auto isArrayField = [&](const std::string& key) {
        for (const auto& f : kArrayFields)
            if (f == key) return true;
        return false;
    };

    // Parse URL-encoded key=value pairs
    for (const auto& pair : splitString(data, '&')) {
        auto eqPos = pair.find('=');
        if (eqPos == std::string::npos) continue;

        std::string key   = urlDecode(pair.substr(0, eqPos));
        std::string value = urlDecode(pair.substr(eqPos + 1));
        value = trimString(value);

        // Detect type
        bool isBool  = (value == "true" || value == "false");
        bool isInt   = !value.empty() && std::all_of(value.begin(), value.end(),
                           [](char c){ return c >= '0' && c <= '9'; });
        bool isFloat = false;
        if (!isBool && !isInt && !value.empty()) {
            auto dot = value.find('.');
            if (dot != std::string::npos && dot > 0 &&
                std::all_of(value.begin(), value.end(),
                    [](char c){ return (c >= '0' && c <= '9') || c == '.'; }) &&
                value.find('.', dot + 1) == std::string::npos) {
                isFloat = true;
            }
        }

        // Map known fields
        if (key == "classification") {
            vd.classification = value;
        } else if (key == "email") {
            vd.email = value;
        } else if (key == "expire") {
            if (isInt) vd.expire = static_cast<int64_t>(std::stoll(value));
        } else if (key == "fields") {
            if (!value.empty())
                vd.fields = splitString(value, ',');
            else
                vd.fields = std::vector<std::string>{};
        } else if (key == "fieldsHash") {
            vd.fieldsHash = value;
        } else if (key == "id") {
            vd.id = value;
        } else if (key == "ipAddress") {
            vd.ipAddress = value;
        } else if (key == "reasons") {
            if (!value.empty())
                vd.reasons = splitString(value, ',');
            else
                vd.reasons = std::vector<std::string>{};
        } else if (key == "score") {
            if (isFloat)       vd.score = std::stod(value);
            else if (isInt)    vd.score = static_cast<double>(std::stoll(value));
        } else if (key == "time") {
            if (isInt)         vd.time = static_cast<int64_t>(std::stoll(value));
            else if (isFloat)  vd.time = static_cast<int64_t>(std::stod(value));
        } else if (key == "verified") {
            if (isBool) vd.verified = (value == "true");
        } else {
            // Unknown field: store as string
            if (!isArrayField(key)) {
                vd.extra[key] = value;
            }
        }
    }

    return vd;
}

// ---------------------------------------------------------------------------
// verifyFieldsHash
// ---------------------------------------------------------------------------

bool verifyFieldsHash(
        const std::map<std::string, std::string>& formData,
        const std::vector<std::string>&           fields,
        const std::string&                        fieldsHash,
        const std::string&                        algorithm) {

    std::string joined;
    for (size_t i = 0; i < fields.size(); ++i) {
        if (i > 0) joined += '\n';
        auto it = formData.find(fields[i]);
        joined += (it != formData.end()) ? it->second : std::string{};
    }

    auto digest = helpers::sha(algorithm, joined);
    return helpers::constantTimeEqual(helpers::bufferToHex(digest), fieldsHash);
}

// ---------------------------------------------------------------------------
// verifyServerSignature
// ---------------------------------------------------------------------------

VerifyServerSignatureResult verifyServerSignature(
        const ServerSignaturePayload& payload,
        const std::string&            hmacSecret) {

    VerifyServerSignatureResult result;
    double startMs = helpers::nowMs();

    // Compute expected signature:
    //   sig = hex(HMAC_<alg>(key=hmacSecret, data=hash_<alg>(verificationData)))
    auto hashBytes = helpers::sha(payload.algorithm, payload.verificationData);
    std::string expectedSig = helpers::hmacHex(payload.algorithm, hmacSecret, hashBytes);

    // Parse the verification data
    auto vd = parseVerificationData(payload.verificationData);
    result.hasVerificationData = true;
    result.verificationData    = vd;

    // Check expiry
    if (vd.expire.has_value() && *vd.expire < helpers::nowSeconds()) {
        result.expired = true;
        result.time    = helpers::nowMs() - startMs;
        return result;
    }

    // Verify signature (constant-time)
    if (!helpers::constantTimeEqual(payload.signature, expectedSig)) {
        result.invalidSignature = true;
        result.time = helpers::nowMs() - startMs;
        return result;
    }
    result.invalidSignature = false;

    // Check that the payload itself is marked verified and the parsed data agrees
    bool payloadVerified = payload.verified &&
                           vd.verified.has_value() &&
                           *vd.verified == true;
    if (!payloadVerified) {
        result.invalidSolution = true;
        result.time = helpers::nowMs() - startMs;
        return result;
    }
    result.invalidSolution = false;

    result.verified = true;
    result.time     = helpers::nowMs() - startMs;
    return result;
}

// ---------------------------------------------------------------------------
// JSON serialisation
// ---------------------------------------------------------------------------

Challenge challengeFromJson(const std::string& s) {
    auto j = nlohmann::ordered_json::parse(s);
    Challenge ch;
    ch.parameters = json_utils::parametersFromJson(j.at("parameters"));
    ch.signature  = j.value("signature", std::string{});
    return ch;
}

std::string challengeToJson(const Challenge& ch, bool pretty) {
    nlohmann::ordered_json j = nlohmann::ordered_json::object();
    j["parameters"] = json_utils::parametersToJson(ch.parameters);
    if (!ch.signature.empty()) j["signature"] = ch.signature;
    return pretty ? j.dump(2) : j.dump();
}

Solution solutionFromJson(const std::string& s) {
    auto j = json::parse(s);
    Solution sol;
    sol.counter    = j.at("counter").get<uint64_t>();
    sol.derivedKey = j.at("derivedKey").get<std::string>();
    sol.time       = j.value("time", 0.0);
    return sol;
}

std::string solutionToJson(const Solution& sol, bool pretty) {
    std::map<std::string, json> m;
    m["counter"]    = sol.counter;
    m["derivedKey"] = sol.derivedKey;
    m["time"]       = sol.time;
    json j(m);
    return pretty ? j.dump(2) : j.dump();
}

ServerSignaturePayload serverSignaturePayloadFromJson(const std::string& s) {
    auto j = json::parse(s);
    ServerSignaturePayload p;
    p.algorithm        = j.value("algorithm",        std::string{});
    p.apiKey           = j.value("apiKey",           std::string{});
    p.id               = j.value("id",               std::string{});
    p.signature        = j.value("signature",        std::string{});
    p.verificationData = j.value("verificationData", std::string{});
    p.verified         = j.value("verified",         false);
    return p;
}

} // namespace altcha
