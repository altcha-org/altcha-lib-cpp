#pragma once

#include <cstdint>
#include <functional>
#include <map>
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

    // Optional fields: nullopt = absent from the JSON. A present 0 is kept and
    // signed, as altcha-lib (JS) does.
    std::optional<uint32_t> memoryCost;
    std::optional<uint32_t> parallelism;
    std::optional<double>   expiresAt;   // unix timestamp (seconds); 0 = no expiry

    // Raw JSON value of the "data" parameter (e.g. R"({"a":1})"), if present
    std::optional<std::string> data;

    // Unknown parameter keys → raw JSON values. Preserved so they are covered
    // by the challenge signature. Keys of the named fields above are ignored.
    std::map<std::string, std::string> extra;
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
// Counter encoding appended to the nonce to form the KDF password
//   Uint32: 4-byte big-endian uint32 (counter mod 2^32), v2 default
//   String: decimal ASCII digits, e.g. "42" (v1 compatibility)
// ---------------------------------------------------------------------------

enum class CounterMode { Uint32, String };

// ---------------------------------------------------------------------------
// Options for challenge creation
// ---------------------------------------------------------------------------

struct CreateChallengeOptions {
    std::string algorithm   = "PBKDF2/SHA-256";
    uint32_t    cost        = 50000;
    uint32_t    keyLength   = 32;

    // Prefix the solver must match (hex). Ignored when counter is set.
    // An empty string disables the proof of work (any key matches).
    std::string keyPrefix = "00";

    // Optional: create a deterministic challenge pre-solved at this counter
    std::optional<uint64_t> counter;

    // Deterministic mode only: number of derived-key bytes published as
    // keyPrefix (default: half the derived key). Must be in
    // [1, derived key size - 1], else createChallenge throws
    // std::invalid_argument. The derived key size is keyLength, except for
    // SHA where it is min(keyLength, digest size).
    std::optional<uint32_t> keyPrefixLength;

    // Counter encoding used to derive the prefix in deterministic mode
    CounterMode counterMode = CounterMode::Uint32;

    // HMAC secret for signing the challenge (required for verifySolution)
    std::string hmacSignatureSecret;

    // HMAC secret for signing the derived key (enables fast-path verification)
    std::string hmacKeySignatureSecret;

    // HMAC digest for the challenge signature and keySignature:
    // "SHA-256" (default), "SHA-384" or "SHA-512"
    std::string hmacAlgorithm = "SHA-256";

    // Algorithm-specific parameters
    uint32_t memoryCost  = 0;
    uint32_t parallelism = 0;

    // Optional expiry (unix timestamp in seconds, 0 = no expiry)
    int64_t expiresAt = 0;

    // Optional metadata embedded in (and signed with) the parameters:
    // a JSON object, e.g. R"({"userId":"42"})"
    std::optional<std::string> data;
};

// ---------------------------------------------------------------------------
// Options for solving a challenge
// ---------------------------------------------------------------------------

struct SolveChallengeOptions {
    uint64_t    counterStart = 0;
    uint32_t    counterStep  = 1;
    uint32_t    timeout      = 90000;  // milliseconds, 0 = no timeout
    CounterMode counterMode  = CounterMode::Uint32;
};

// ---------------------------------------------------------------------------
// Options for verifying a solution (must match the issuing createChallenge)
// ---------------------------------------------------------------------------

struct VerifySolutionOptions {
    std::string hmacAlgorithm = "SHA-256";  // "SHA-256", "SHA-384" or "SHA-512"
    CounterMode counterMode   = CounterMode::Uint32;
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
// Server signature data structures
// ---------------------------------------------------------------------------

struct ServerSignatureVerificationData {
    std::optional<std::string>              classification;
    std::optional<std::string>              email;
    std::optional<int64_t>                  expire;
    std::optional<std::vector<std::string>> fields;
    std::optional<std::string>              fieldsHash;
    std::optional<std::string>              id;
    std::optional<std::string>              ipAddress;
    std::optional<std::vector<std::string>> reasons;
    std::optional<double>                   score;
    std::optional<int64_t>                  time;
    std::optional<bool>                     verified;
    std::map<std::string, std::string>      extra;  // unknown fields
};

struct ServerSignaturePayload {
    std::string algorithm;
    std::string apiKey;
    std::string id;
    std::string signature;
    std::string verificationData;  // URL-encoded query string
    bool        verified = false;
};

struct VerifyServerSignatureResult {
    bool    verified            = false;
    bool    expired             = false;
    bool    invalidSignature    = false;
    bool    invalidSolution     = false;
    double  time                = 0.0;
    bool    hasVerificationData = false;
    ServerSignatureVerificationData verificationData;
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
 * opts                   – hmacAlgorithm / counterMode used by the issuer
 */
VerifyResult verifySolution(
    const Challenge&             challenge,
    const Solution&              solution,
    const std::string&           hmacSignatureSecret,
    const std::string&           hmacKeySignatureSecret = "",
    const VerifySolutionOptions& opts                   = {});

/**
 * Parse a URL-encoded verificationData string into typed fields.
 * Fields "fields" and "reasons" are split on commas into string vectors.
 * Boolean, integer, and float values are detected automatically.
 * Unknown keys are stored in ServerSignatureVerificationData::extra.
 */
ServerSignatureVerificationData parseVerificationData(const std::string& data);

/**
 * Verify that the SHA hash of the named form fields matches fieldsHash.
 * Each field value is converted to a string (missing fields become "");
 * values are joined with '\n' before hashing.
 *
 * algorithm defaults to "SHA-256"; accepts "SHA-384" or "SHA-512" too.
 */
bool verifyFieldsHash(
    const std::map<std::string, std::string>& formData,
    const std::vector<std::string>&           fields,
    const std::string&                        fieldsHash,
    const std::string&                        algorithm = "SHA-256");

/**
 * Verify a ServerSignaturePayload returned by the ALTCHA cloud API.
 *
 * The hmacSecret must match the one configured on the ALTCHA server side.
 * Returns VerifyServerSignatureResult::verified == true on success.
 */
VerifyServerSignatureResult verifyServerSignature(
    const ServerSignaturePayload& payload,
    const std::string&            hmacSecret);

// ---------------------------------------------------------------------------
// JSON serialisation helpers (uses nlohmann/json internally)
// ---------------------------------------------------------------------------

Challenge               challengeFromJson(const std::string& json);
std::string             challengeToJson(const Challenge& challenge, bool pretty = false);
Solution                solutionFromJson(const std::string& json);
std::string             solutionToJson(const Solution& solution, bool pretty = false);
ServerSignaturePayload  serverSignaturePayloadFromJson(const std::string& json);

} // namespace altcha
