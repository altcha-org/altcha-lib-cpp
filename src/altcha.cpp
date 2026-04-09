#include "../include/altcha/altcha.hpp"

#include "algorithms.hpp"
#include "helpers.hpp"
#include "json_utils.hpp"

#include "../third_party/json.hpp"

#include <openssl/crypto.h>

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
    p.memoryCost  = opts.memoryCost;
    p.parallelism = opts.parallelism;
    p.expiresAt   = opts.expiresAt;

    // Generate random 16-byte nonce and salt
    p.nonce = helpers::bufferToHex(helpers::randomBytes(16));
    p.salt  = helpers::bufferToHex(helpers::randomBytes(16));

    if (!opts.keyPrefix.empty()) {
        // Forced key prefix (e.g. for testing)
        p.keyPrefix = opts.keyPrefix;
    } else if (opts.counter.has_value()) {
        // Deterministic mode: solve once to derive the keyPrefix
        auto salt     = helpers::hexToBuffer(p.salt);
        auto nonce    = helpers::hexToBuffer(p.nonce);
        auto password = algorithms::makePassword(nonce, opts.counter.value());
        auto key      = algorithms::deriveKey(p, salt, password);
        p.keyPrefix   = helpers::bufferToHex(key);

        if (!opts.hmacKeySignatureSecret.empty()) {
            p.keySignature = helpers::hmacSHA256(
                opts.hmacKeySignatureSecret, p.keyPrefix);
        }
    } else {
        // Default: empty prefix → every solution matches immediately
        // (useful only for tests; real usage should set a non-trivial prefix)
        p.keyPrefix = "";
    }

    // Sign the challenge parameters
    if (!opts.hmacSignatureSecret.empty()) {
        ch.signature = helpers::hmacSHA256(
            opts.hmacSignatureSecret,
            json_utils::canonicalJson(p));
    }

    return ch;
}

// ---------------------------------------------------------------------------
// Prefix check on raw bytes – avoids converting the full key to hex
//
// keyPrefix is a lowercase hex string, e.g. "bb88101a".
// We compare the leading bytes of derivedKey directly against the decoded
// prefix bytes, and handle an odd-length prefix (half-byte) as well.
// ---------------------------------------------------------------------------

struct PrefixCheck {
    std::vector<uint8_t> fullBytes;   // decoded full bytes of keyPrefix
    uint8_t              partialHigh; // high nibble of the next byte, if odd
    bool                 hasPartial;  // true if keyPrefix had odd length

    explicit PrefixCheck(const std::string& hexPrefix) {
        size_t len = hexPrefix.size();
        size_t fullByteCount = len / 2;
        fullBytes = helpers::hexToBuffer(hexPrefix.substr(0, fullByteCount * 2));
        hasPartial = (len % 2) != 0;
        if (hasPartial) {
            char c = hexPrefix[len - 1];
            int  n = (c >= '0' && c <= '9') ? c - '0' :
                     (c >= 'a' && c <= 'f') ? c - 'a' + 10 :
                     (c >= 'A' && c <= 'F') ? c - 'A' + 10 : 0;
            partialHigh = static_cast<uint8_t>(n << 4);
        } else {
            partialHigh = 0;
        }
    }

    bool matches(const uint8_t* key, size_t keyLen) const {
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
        const volatile bool*         abort,
        const std::atomic<bool>*     externalStop) {

    double startMs = helpers::nowMs();

    const size_t nonceSize  = nonce.size();
    const size_t pwSize     = nonceSize + 4;
    const uint32_t keyLen   = params.keyLength > 0 ? params.keyLength : 32;

    // Pre-allocate password buffer: [nonce | counter(4)]
    std::vector<uint8_t> passwordBuf(pwSize);
    std::memcpy(passwordBuf.data(), nonce.data(), nonceSize);

    // Pre-allocate derived key output
    std::vector<uint8_t> keyBuf(keyLen);

    // SHA scratch: salt || password (salt part pre-filled once)
    std::vector<uint8_t> scratch;
    uint8_t* scratchPtr = nullptr;
    if (algType == algorithms::AlgType::SHA256 ||
        algType == algorithms::AlgType::SHA384 ||
        algType == algorithms::AlgType::SHA512) {
        scratch.resize(salt.size() + pwSize);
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

        // Update only the 4 counter bytes – no allocation
        algorithms::updatePasswordCounter(passwordBuf.data(), nonceSize, ctr);

        algorithms::deriveKeyInPlace(
            algType, md, ctx,
            salt.data(), salt.size(),
            passwordBuf.data(), pwSize,
            params.cost, params.memoryCost, params.parallelism,
            keyBuf.data(), keyLen,
            scratchPtr, scratch.size());

        if (prefix.matches(keyBuf.data(), keyLen)) {
            double elapsedMs = helpers::nowMs() - startMs;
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
        const Challenge&   challenge,
        const Solution&    solution,
        const std::string& hmacSignatureSecret,
        const std::string& hmacKeySignatureSecret) {

    VerifyResult result;
    double startMs = helpers::nowMs();

    const auto& p = challenge.parameters;

    // 1. Check expiry
    if (p.expiresAt > 0 && p.expiresAt < helpers::nowSeconds()) {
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

    std::string expectedSig = helpers::hmacSHA256(
        hmacSignatureSecret, json_utils::canonicalJson(p));

    if (!helpers::constantTimeEqual(challenge.signature, expectedSig)) {
        result.invalidSignature = true;
        result.time = helpers::nowMs() - startMs;
        return result;
    }
    result.invalidSignature = false;

    // 3. Verify derived key
    if (!p.keySignature.empty() && !hmacKeySignatureSecret.empty()) {
        // Fast path: verify HMAC(derivedKey, hmacKeySignatureSecret)
        std::string expectedKeySig = helpers::hmacSHA256(
            hmacKeySignatureSecret, solution.derivedKey);
        if (!helpers::constantTimeEqual(p.keySignature, expectedKeySig)) {
            result.invalidSolution = true;
            result.time = helpers::nowMs() - startMs;
            return result;
        }
    } else {
        // Slow path: re-derive and compare
        auto salt     = helpers::hexToBuffer(p.salt);
        auto nonce    = helpers::hexToBuffer(p.nonce);
        auto password = algorithms::makePassword(nonce, solution.counter);
        auto key      = algorithms::deriveKey(p, salt, password);
        auto hexKey   = helpers::bufferToHex(key);

        if (!helpers::constantTimeEqual(hexKey, solution.derivedKey)) {
            result.invalidSolution = true;
            result.time = helpers::nowMs() - startMs;
            return result;
        }

        // Also confirm the derived key matches the required prefix
        if (!helpers::hexStartsWith(hexKey, p.keyPrefix)) {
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
// JSON serialisation
// ---------------------------------------------------------------------------

Challenge challengeFromJson(const std::string& s) {
    auto j = json::parse(s);
    Challenge ch;
    ch.parameters = json_utils::parametersFromJson(j.at("parameters"));
    ch.signature  = j.value("signature", std::string{});
    return ch;
}

std::string challengeToJson(const Challenge& ch, bool pretty) {
    std::map<std::string, json> m;
    m["parameters"] = json_utils::parametersToJson(ch.parameters);
    if (!ch.signature.empty()) m["signature"] = ch.signature;
    json j(m);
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

} // namespace altcha
