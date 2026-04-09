#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace altcha {

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

struct ChallengeParameters {
    std::string algorithm;   // e.g. "PBKDF2/SHA-256", "SHA-256", "SCRYPT", "ARGON2ID"
    std::string nonce;       // hex-encoded random bytes
    std::string salt;        // hex-encoded random bytes
    uint32_t    cost        = 50000;
    uint32_t    keyLength   = 32;
    std::string keyPrefix;           // required hex prefix for derived key
    std::string keySignature;        // optional HMAC of derived key (deterministic mode)
    uint32_t    memoryCost  = 0;
    uint32_t    parallelism = 0;
    int64_t     expiresAt   = 0;     // unix timestamp (seconds), 0 = no expiry
};

struct Challenge {
    ChallengeParameters parameters;
    std::string         signature;   // optional HMAC-SHA-256 of canonical parameters JSON
};

struct Solution {
    uint64_t    counter    = 0;
    std::string derivedKey;          // hex-encoded derived key
    double      time       = 0.0;    // solve time in milliseconds
};

// ---------------------------------------------------------------------------
// Options for challenge creation
// ---------------------------------------------------------------------------

struct CreateChallengeOptions {
    std::string algorithm   = "PBKDF2/SHA-256";
    uint32_t    cost        = 50000;
    uint32_t    keyLength   = 32;

    // Optional: force a specific key prefix (e.g. for testing)
    std::string keyPrefix;

    // Optional: create a deterministic challenge pre-solved at this counter
    std::optional<uint64_t> counter;

    // HMAC secret for signing the challenge (required for verifySolution)
    std::string hmacSignatureSecret;

    // HMAC secret for signing the derived key (enables fast-path verification)
    std::string hmacKeySignatureSecret;

    // Algorithm-specific parameters
    uint32_t memoryCost  = 0;
    uint32_t parallelism = 0;

    // Optional expiry (unix timestamp in seconds, 0 = no expiry)
    int64_t expiresAt = 0;
};

// ---------------------------------------------------------------------------
// Options for solving a challenge
// ---------------------------------------------------------------------------

struct SolveChallengeOptions {
    uint64_t counterStart = 0;
    uint32_t counterStep  = 1;
    uint32_t timeout      = 90000;  // milliseconds, 0 = no timeout
};

// ---------------------------------------------------------------------------
// Result of verifying a solution
// ---------------------------------------------------------------------------

struct VerifyResult {
    bool verified        = false;
    bool expired         = false;
    bool invalidSignature = false;
    bool invalidSolution  = false;
    double time          = 0.0;   // verification time in milliseconds
};

// ---------------------------------------------------------------------------
// Core library API
// ---------------------------------------------------------------------------

/**
 * Create a new PoW v2 challenge.
 *
 * If opts.hmacSignatureSecret is non-empty the challenge.signature field is
 * populated with an HMAC-SHA-256 over the canonical JSON of the parameters.
 *
 * If opts.counter is set the challenge is created in deterministic mode: the
 * key prefix is derived by solving for that exact counter value so the
 * challenge is already solved.
 */
Challenge createChallenge(const CreateChallengeOptions& opts);

/**
 * Solve a challenge on the calling thread.
 *
 * Returns the solution if found before the timeout, or std::nullopt.
 * Pass a pointer to a bool that will be set to true to abort early.
 */
std::optional<Solution> solveChallenge(
    const Challenge&              challenge,
    const SolveChallengeOptions&  opts    = {},
    const volatile bool*          abort   = nullptr);

/**
 * Solve a challenge using multiple worker threads.
 *
 * numThreads == 0 means use hardware_concurrency().
 * Threads share the counter space with stride = numThreads.
 */
std::optional<Solution> solveChallengeWorkers(
    const Challenge&             challenge,
    uint32_t                     numThreads = 0,
    const SolveChallengeOptions& opts       = {},
    const volatile bool*         abort      = nullptr);

/**
 * Verify a solution against a challenge.
 *
 * hmacSignatureSecret   – required to check challenge.signature
 * hmacKeySignatureSecret – used for fast-path key verification when
 *                          parameters.keySignature is set
 */
VerifyResult verifySolution(
    const Challenge&   challenge,
    const Solution&    solution,
    const std::string& hmacSignatureSecret,
    const std::string& hmacKeySignatureSecret = "");

// ---------------------------------------------------------------------------
// JSON serialisation helpers (uses nlohmann/json internally)
// ---------------------------------------------------------------------------

Challenge   challengeFromJson(const std::string& json);
std::string challengeToJson(const Challenge& challenge, bool pretty = false);
Solution    solutionFromJson(const std::string& json);
std::string solutionToJson(const Solution& solution, bool pretty = false);

} // namespace altcha
