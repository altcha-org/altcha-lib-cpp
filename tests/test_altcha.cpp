/**
 * Basic tests for altcha-lib-cpp.
 * Compile and run: ctest --test-dir build -V
 *
 * Tests:
 *   1. SHA-256 solve + verify
 *   2. PBKDF2/SHA-256 solve + verify with HMAC signing
 *   3. Deterministic challenge creation
 *   4. Multi-threaded solver correctness
 *   5. Expired challenge rejected
 *   6. Tampered signature detected
 */

#include "../include/altcha/altcha.hpp"

#include <cassert>
#include <chrono>
#include <iostream>
#include <stdexcept>

using namespace altcha;

static int passCount = 0;
static int failCount = 0;

#define TEST(name) \
    std::cout << "[TEST] " << name << " ... "; \
    try {

#define END_TEST \
    ++passCount; \
    std::cout << "PASS\n"; \
    } catch (const std::exception& e) { \
        ++failCount; \
        std::cout << "FAIL: " << e.what() << "\n"; \
    } catch (...) { \
        ++failCount; \
        std::cout << "FAIL (unknown exception)\n"; \
    }

#define ASSERT(cond) \
    if (!(cond)) throw std::runtime_error("Assertion failed: " #cond)

// ---------------------------------------------------------------------------

static void testSHA256SolveVerify() {
    TEST("SHA-256 solve + verify")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 100;      // very cheap for testing
    opts.hmacSignatureSecret = "test-secret";

    auto ch  = createChallenge(opts);
    ASSERT(!ch.parameters.nonce.empty());
    ASSERT(!ch.parameters.salt.empty());
    ASSERT(!ch.signature.empty());

    SolveChallengeOptions solveOpts;
    solveOpts.timeout = 30000;

    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());
    ASSERT(sol->counter >= 0);
    ASSERT(!sol->derivedKey.empty());

    auto res = verifySolution(ch, *sol, "test-secret");
    ASSERT(res.verified);
    ASSERT(!res.expired);
    ASSERT(!res.invalidSignature);
    ASSERT(!res.invalidSolution);

    END_TEST
}

static void testPBKDF2SolveVerify() {
    TEST("PBKDF2/SHA-256 solve + verify")

    CreateChallengeOptions opts;
    opts.algorithm  = "PBKDF2/SHA-256";
    opts.cost       = 500;
    opts.hmacSignatureSecret = "my-secret";

    auto ch  = createChallenge(opts);
    auto sol = solveChallengeWorkers(ch, 2);
    ASSERT(sol.has_value());

    auto res = verifySolution(ch, *sol, "my-secret");
    ASSERT(res.verified);

    END_TEST
}

static void testDeterministicChallenge() {
    TEST("Deterministic challenge creation")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 10;
    opts.counter    = 42;
    opts.hmacSignatureSecret = "secret";

    auto ch = createChallenge(opts);

    // The key prefix is the full derived key for counter 42
    ASSERT(!ch.parameters.keyPrefix.empty());

    // Solving should find counter == 42 immediately (prefix is the full key)
    SolveChallengeOptions solveOpts;
    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());
    ASSERT(sol->counter == 42);

    auto res = verifySolution(ch, *sol, "secret");
    ASSERT(res.verified);

    END_TEST
}

static void testMultiThreadedSolver() {
    TEST("Multi-threaded solver")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 50;
    opts.hmacSignatureSecret = "secret";

    auto ch  = createChallenge(opts);
    auto sol = solveChallengeWorkers(ch, 4);
    ASSERT(sol.has_value());

    auto res = verifySolution(ch, *sol, "secret");
    ASSERT(res.verified);

    END_TEST
}

static void testExpiredChallenge() {
    TEST("Expired challenge rejected")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 10;
    opts.expiresAt  = 1; // Far in the past
    opts.counter    = 0;
    opts.hmacSignatureSecret = "secret";

    auto ch  = createChallenge(opts);

    // Solve it (should succeed since we pre-seeded the counter)
    SolveChallengeOptions solveOpts;
    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());

    auto res = verifySolution(ch, *sol, "secret");
    ASSERT(!res.verified);
    ASSERT(res.expired);

    END_TEST
}

static void testTamperedSignatureDetected() {
    TEST("Tampered challenge signature detected")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 10;
    opts.counter    = 0;
    opts.hmacSignatureSecret = "real-secret";

    auto ch = createChallenge(opts);
    ch.signature = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    SolveChallengeOptions solveOpts;
    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());

    auto res = verifySolution(ch, *sol, "real-secret");
    ASSERT(!res.verified);
    ASSERT(res.invalidSignature);

    END_TEST
}

static void testJsonRoundtrip() {
    TEST("JSON serialisation round-trip")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 10;
    opts.counter    = 7;
    opts.hmacSignatureSecret = "secret";

    auto ch  = createChallenge(opts);
    auto sol = solveChallenge(ch);
    ASSERT(sol.has_value());

    // Round-trip challenge
    auto chJson = challengeToJson(ch);
    auto ch2    = challengeFromJson(chJson);
    ASSERT(ch2.parameters.algorithm == ch.parameters.algorithm);
    ASSERT(ch2.parameters.nonce     == ch.parameters.nonce);
    ASSERT(ch2.signature            == ch.signature);

    // Round-trip solution
    auto solJson = solutionToJson(*sol);
    auto sol2    = solutionFromJson(solJson);
    ASSERT(sol2.counter    == sol->counter);
    ASSERT(sol2.derivedKey == sol->derivedKey);

    END_TEST
}

static void testKeySignatureFastPath() {
    TEST("keySignature fast-path verification")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 10;
    opts.counter    = 5;
    opts.hmacSignatureSecret    = "sig-secret";
    opts.hmacKeySignatureSecret = "key-secret";

    auto ch = createChallenge(opts);
    ASSERT(!ch.parameters.keySignature.empty());

    SolveChallengeOptions solveOpts;
    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());

    auto res = verifySolution(ch, *sol, "sig-secret", "key-secret");
    ASSERT(res.verified);

    END_TEST
}

// ---------------------------------------------------------------------------

int main() {
    std::cout << "=== altcha-lib-cpp tests ===\n\n";

    testSHA256SolveVerify();
    testPBKDF2SolveVerify();
    testDeterministicChallenge();
    testMultiThreadedSolver();
    testExpiredChallenge();
    testTamperedSignatureDetected();
    testJsonRoundtrip();
    testKeySignatureFastPath();

    std::cout << "\n=== Results: " << passCount << " passed, " << failCount << " failed ===\n";
    return failCount > 0 ? 1 : 0;
}
