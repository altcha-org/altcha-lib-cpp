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

    // The key prefix is the first keyLength/2 bytes of the derived key
    ASSERT(ch.parameters.keyPrefix.size() == 32);

    // Solving should find counter == 42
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

static void testExpirySemanticsMatchJs() {
    TEST("Expiry: fractional seconds, negative expires, 0 means no expiry")

    CreateChallengeOptions opts;
    opts.algorithm = "SHA-256";
    opts.cost      = 10;
    opts.counter   = 0;
    opts.hmacSignatureSecret = "secret";

    auto ch  = createChallenge(opts);
    auto sol = solveChallenge(ch);
    ASSERT(sol.has_value());

    const double nowUnix = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    // 10 ms ago, usually within the current whole second: still expired
    ch.parameters.expiresAt = nowUnix - 0.01;
    ASSERT(verifySolution(ch, *sol, "secret").expired);

    // Negative timestamps are expired (JS: truthy and in the past)
    opts.expiresAt = -5;
    auto neg = createChallenge(opts);
    ASSERT(neg.parameters.expiresAt == -5.0);
    auto res = verifySolution(neg, *sol, "secret");
    ASSERT(res.expired);
    ASSERT(!res.verified);

    // A present 0 skips the expiry check; it was not signed, so the
    // signature check fails instead
    ch.parameters.expiresAt = 0.0;
    res = verifySolution(ch, *sol, "secret");
    ASSERT(!res.expired);
    ASSERT(res.invalidSignature);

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

static void testDeterministicPrefixNotForgeable() {
    TEST("Deterministic challenge: keyPrefix is not a valid derivedKey")

    CreateChallengeOptions opts;
    opts.algorithm  = "SHA-256";
    opts.cost       = 10;
    opts.counter    = 42;
    opts.hmacSignatureSecret    = "sig-secret";
    opts.hmacKeySignatureSecret = "key-secret";

    auto ch = createChallenge(opts);

    // Zero-work forgery: submit the published prefix as the derived key
    Solution forged;
    forged.counter    = 0;
    forged.derivedKey = ch.parameters.keyPrefix;

    auto fast = verifySolution(ch, forged, "sig-secret", "key-secret");
    ASSERT(!fast.verified);
    ASSERT(fast.invalidSolution);

    auto slow = verifySolution(ch, forged, "sig-secret");
    ASSERT(!slow.verified);
    ASSERT(slow.invalidSolution);

    END_TEST
}

static void testUnsignedChallengeHasNoKeySignature() {
    TEST("createChallenge: no hmacSignatureSecret means no keySignature")

    CreateChallengeOptions opts;
    opts.algorithm = "SHA-256";
    opts.cost      = 10;
    opts.counter   = 42;
    opts.hmacKeySignatureSecret = "key-secret";

    auto ch = createChallenge(opts);
    ASSERT(ch.signature.empty());
    ASSERT(ch.parameters.keySignature.empty());
    ASSERT(challengeToJson(ch).find("ignature") == std::string::npos);

    // Still solvable at the deterministic counter
    auto sol = solveChallenge(ch);
    ASSERT(sol.has_value());
    ASSERT(sol->counter == 42);

    END_TEST
}

static void testCreateKeyPrefixDefaultAndPrecedence() {
    TEST("createChallenge: keyPrefix defaults to '00', counter overrides it")

    CreateChallengeOptions opts;
    opts.algorithm = "SHA-256";
    opts.cost      = 10;
    opts.hmacSignatureSecret    = "sig-secret";
    opts.hmacKeySignatureSecret = "key-secret";

    // Default: '00' prefix, so solving requires work (no counter-0 freebie
    // unless the key at counter 0 happens to start with 00)
    auto ch = createChallenge(opts);
    ASSERT(ch.parameters.keyPrefix == "00");
    auto sol = solveChallenge(ch);
    ASSERT(sol.has_value());
    ASSERT(sol->derivedKey.compare(0, 2, "00") == 0);
    ASSERT(verifySolution(ch, *sol, "sig-secret").verified);

    // An explicit keyPrefix is ignored when counter is set: the prefix is
    // derived at the counter and keySignature is issued
    opts.keyPrefix = "00";
    opts.counter   = 42;
    ch = createChallenge(opts);
    ASSERT(ch.parameters.keyPrefix.size() == 32);
    ASSERT(!ch.parameters.keySignature.empty());
    sol = solveChallenge(ch);
    ASSERT(sol.has_value());
    ASSERT(sol->counter == 42);
    ASSERT(verifySolution(ch, *sol, "sig-secret", "key-secret").verified);

    END_TEST
}

static void testKeyPrefixLength() {
    TEST("keyPrefixLength controls published prefix size")

    CreateChallengeOptions opts;
    opts.algorithm       = "SHA-256";
    opts.cost            = 10;
    opts.counter         = 3;
    opts.keyPrefixLength = 2;
    opts.hmacSignatureSecret = "secret";

    auto ch = createChallenge(opts);
    ASSERT(ch.parameters.keyPrefix.size() == 4);

    auto sol = solveChallenge(ch);
    ASSERT(sol.has_value());
    ASSERT(sol->derivedKey.compare(0, 4, ch.parameters.keyPrefix) == 0);
    ASSERT(verifySolution(ch, *sol, "secret").verified);

    END_TEST
}

static void testKeyPrefixLengthBounds() {
    TEST("keyPrefixLength: 0 or >= derived key size throws; SHA default is safe")

    auto throws = [](CreateChallengeOptions o) {
        try { createChallenge(o); } catch (const std::invalid_argument&) { return true; }
        return false;
    };

    CreateChallengeOptions opts;
    opts.algorithm = "PBKDF2/SHA-256";
    opts.cost      = 10;
    opts.counter   = 3;
    opts.hmacSignatureSecret = "secret";

    opts.keyPrefixLength = 0;
    ASSERT(throws(opts));
    opts.keyPrefixLength = 32;   // == keyLength: whole key
    ASSERT(throws(opts));
    opts.keyPrefixLength = 31;
    ASSERT(createChallenge(opts).parameters.keyPrefix.size() == 62);

    // SHA-256 with keyLength 64: the derived key is only the 32-byte digest
    opts.algorithm = "SHA-256";
    opts.keyLength = 64;
    opts.keyPrefixLength = 32;   // < keyLength but == actual key size
    ASSERT(throws(opts));

    // Default is half the actual key (16 bytes), not keyLength / 2 (whole key)
    opts.keyPrefixLength.reset();
    auto ch = createChallenge(opts);
    ASSERT(ch.parameters.keyPrefix.size() == 32);

    // Forging with the published prefix still fails
    Solution forged;
    forged.counter    = 3;
    forged.derivedKey = ch.parameters.keyPrefix;
    ASSERT(verifySolution(ch, forged, "secret").invalidSolution);

    END_TEST
}

// Challenge and solution issued by altcha-lib (JS) v2 createChallenge with
// PBKDF2/SHA-256, cost 1000, counter 42, hmacSignatureSecret "sig-secret",
// hmacKeySignatureSecret "key-secret". keySignature is HMAC over the raw key.
static const char* kJsChallenge =
    R"({"parameters":{"algorithm":"PBKDF2/SHA-256","cost":1000,"keyLength":32,)"
    R"("keyPrefix":"08d1e13f35faa45ea45ebf574d309e94",)"
    R"("keySignature":"abb013e859d38fdf122367e27b03d4027f52c556b5fd92d5b9f7ea979fbbabca",)"
    R"("nonce":"85fa5082d2e92b08e0b92ce3caa7aa8f","salt":"83ea274ee9aeb4c9273013582da7f008"},)"
    R"("signature":"adbf6cd9faf04556e46ab815380aea779eff875a5cbece02be09dff2f6d3f2b4"})";
static const char* kJsDerivedKey =
    "08d1e13f35faa45ea45ebf574d309e94369d795fba0bdc363b1cad9e8df57179";

static void testKeySignatureJsInterop() {
    TEST("keySignature: JS-issued challenge verifies on the fast path")

    auto ch = challengeFromJson(kJsChallenge);

    Solution sol;
    sol.counter    = 42;
    sol.derivedKey = kJsDerivedKey;

    auto res = verifySolution(ch, sol, "sig-secret", "key-secret");
    ASSERT(res.verified);
    ASSERT(!res.invalidSolution);

    // Fast path does not re-derive: a wrong key with the right counter fails
    sol.derivedKey[0] = sol.derivedKey[0] == '0' ? '1' : '0';
    res = verifySolution(ch, sol, "sig-secret", "key-secret");
    ASSERT(!res.verified);
    ASSERT(res.invalidSolution);

    END_TEST
}

static void testKeySignatureMalformedDerivedKey() {
    TEST("keySignature: malformed derivedKey is an invalid solution")

    auto ch = challengeFromJson(kJsChallenge);

    for (const char* bad : {"abc", "zz", ""}) {
        Solution sol;
        sol.counter    = 42;
        sol.derivedKey = bad;
        auto res = verifySolution(ch, sol, "sig-secret", "key-secret");
        ASSERT(!res.verified);
        ASSERT(res.invalidSolution);
    }

    END_TEST
}

// SHA-256 challenges issued and solved by altcha-lib (JS) v2 (cost 10,
// keyPrefix "00", hmacSignatureSecret "sig-secret"). JS truncates the final
// digest to keyLength and never pads past the digest size.
struct ShaFixture { const char* challenge; uint64_t counter; const char* derivedKey; };
static const ShaFixture kJsShaFixtures[] = {
    // keyLength 16 < digest size: derivedKey is the first 16 digest bytes
    {R"({"parameters":{"algorithm":"SHA-256","cost":10,"keyLength":16,"keyPrefix":"00",)"
     R"("nonce":"c774801f8b77dcd6b4ac5af3ddef4bf7","salt":"ec872e86862dfbfba12711690a373e1d"},)"
     R"("signature":"bcad8c3ea1183d39b499149640de11d9f8af6adb2002320d824562806247bbc0"})",
     555, "0024229df5acd9a8f2cd4dfe0b074369"},
    // keyLength 64 > digest size: derivedKey is the 32-byte digest, unpadded
    {R"({"parameters":{"algorithm":"SHA-256","cost":10,"keyLength":64,"keyPrefix":"00",)"
     R"("nonce":"ac5fa4c58c5be6dd7fbbcdb01faf140f","salt":"b377aecf2fde853036e46a3a68cfb71a"},)"
     R"("signature":"ba767dc7a99e79fadb5a30a5a491629eb92b89b71a9e3db76514942af9ef83de"})",
     791, "0095329f2cd9eb0d8dce7c2a2f91a626275529c3bcbe56e0a6dafe8c83abf941"},
};

static void testShaKeyLengthMatchesJs() {
    TEST("SHA derivation: keyLength below/above digest size matches JS")

    for (const auto& f : kJsShaFixtures) {
        auto ch = challengeFromJson(f.challenge);

        auto sol = solveChallenge(ch);
        ASSERT(sol.has_value());
        ASSERT(sol->counter == f.counter);
        ASSERT(sol->derivedKey == f.derivedKey);

        Solution jsSol;
        jsSol.counter    = f.counter;
        jsSol.derivedKey = f.derivedKey;
        ASSERT(verifySolution(ch, jsSol, "sig-secret").verified);
    }

    END_TEST
}

// One base challenge (SHA-256, cost 10, fixed nonce/salt) signed by
// altcha-lib (JS) signChallenge with "sig-secret" under each keyPrefix.
// jsSolves: JS solveChallenge finds counter/derivedKey. Otherwise JS never
// matches (times out), and counter/derivedKey is a sibling prefix's solution
// that JS verifySolution rejects with invalidSolution.
struct PrefixFixture {
    const char* keyPrefix; const char* signature;
    bool jsSolves; uint64_t counter; const char* derivedKey;
};
static const PrefixFixture kJsPrefixFixtures[] = {
    // Even length: each pair is setUint8(parseInt(pair, 16)); NaN → 0
    {"zz", "50b26e32bf2b28df4f6c1d4c14525d2da702d84386d5dc7168845a01c8d67fb5",
     true, 102, "00ecf138ef2772fc4f9f139fb881e46df73b05aafd5f8a6f6673549e6bea8711"},
    {"az", "d21d1c24697ef6da4dc3efb945c9a522dae4e4f903f21e586072adca061906ff",
     true, 298, "0a9dc324fb7952c212464b3aa655834ddcad5a2a18b006145b47cf147df03443"},
    {"-f", "74b013a28613c02c2c38fe5ffd6cb32bc63d7c934fddcfc3767e21050fc7c28c",
     true, 89,  "f15ad163e74bf60120aaae9bc2dc852eb158eeab848fdfe6908a25dcac9b341e"},
    {" f", "23a5e854e620adbf402782e705952bfdbe44488317bcb58fb887eeeebe206905",
     true, 139, "0fbdb96230594a4e8738265cb619e0799a37580a636463caf5b55a9378ee0b97"},
    {"0x", "906268f03931a843cf587585a1dc8a0b4d7a565dd6f27f38f63ffc5da639891e",
     true, 102, "00ecf138ef2772fc4f9f139fb881e46df73b05aafd5f8a6f6673549e6bea8711"},
    {"F2", "9c15b29d8edced88d693e8c5f6009f23900d76b7d5e4a458ef249b0f14a2b283",
     true, 91,  "f2bd18445353f1e28da90acaf1f6e021c40a4f9928f7ad383cdf77a19ab5ce8f"},
    // Odd length: lowercase-hex(key).startsWith(keyPrefix), case-sensitive
    {"abc", "9f720a57b10286d133750c5b21257ae1fc27c7a83058e2a6a01cbcf000cdc7df",
     true, 274, "abcd817d12b8d7d90f1dcde9212c6def70ab0927f69d4762d4d702637578ca43"},
    {"ABC", "9c611ebef0e827dc6c6af579fc39aadf742a6e1185423c92d8302d283a0b0c04",
     false, 274, "abcd817d12b8d7d90f1dcde9212c6def70ab0927f69d4762d4d702637578ca43"},
    {"z", "c7544dd0b5e8ead40afd8868c5515451a582e47ce10562db7b685b96d69e1bc7",
     false, 24, "04e9126559555aaff4afa1af0db86179dd5ddb32ebe083eef975d614c4056b85"},
};

static void testKeyPrefixEdgeCasesMatchJs() {
    TEST("keyPrefix: odd/uppercase/invalid chars match JS solve + verify")

    for (const auto& f : kJsPrefixFixtures) {
        auto ch = challengeFromJson(
            std::string(R"({"parameters":{"algorithm":"SHA-256","cost":10,"keyLength":32,"keyPrefix":")")
            + f.keyPrefix
            + R"(","nonce":"0123456789abcdef0123456789abcdef","salt":"fedcba9876543210fedcba9876543210"},"signature":")"
            + f.signature + "\"}");

        SolveChallengeOptions solveOpts;
        solveOpts.timeout = 300;
        auto sol = solveChallenge(ch, solveOpts);

        Solution jsSol;
        jsSol.counter    = f.counter;
        jsSol.derivedKey = f.derivedKey;
        auto res = verifySolution(ch, jsSol, "sig-secret");

        if (f.jsSolves) {
            ASSERT(sol.has_value());
            ASSERT(sol->counter == f.counter);
            ASSERT(sol->derivedKey == f.derivedKey);
            ASSERT(res.verified);
        } else {
            ASSERT(!sol.has_value());
            ASSERT(res.invalidSolution);
        }
    }

    END_TEST
}

// Challenge issued by altcha-lib (JS) v2 createChallenge (PBKDF2/SHA-256,
// cost 100, keyPrefix "0", hmacSignatureSecret "sig-secret") with data,
// memoryCost 0, parallelism 0 and fractional expiresAt. The transport text is
// deliberately non-canonical (key order, 1.0, 0.10, 1E21, 1e-6, 0.0000001,
// 2^53+1); JS signs JSON.stringify(sortKeys(JSON.parse(...))) and verifies it.
static const char* kJsDataChallenge =
    R"({"parameters":{"algorithm":"PBKDF2/SHA-256","cost":100,"data":{"z":1.0,)"
    R"("a":"é ✓ \"q\"\n\u0001","big":1E21,"bigint":9007199254740993,"f":0.10,)"
    R"("large":123456789012345680000,"n":null,"neg":-1.5e-10,"small":1e-6,)"
    R"("t":true,"tiny":0.0000001},"expiresAt":4102444800.25,"keyLength":32,)"
    R"("keyPrefix":"0","memoryCost":0,"nonce":"57312ed519136aeef42e5ae620ddf2d2",)"
    R"("parallelism":0,"salt":"4613e8def9ae0baae983c5f76d2dc370"},)"
    R"("signature":"45a6d72a473362265637f68a61759e8cbce7d2aea11ba68a811c2c7ad61d9cc4"})";

// Same parameters plus an unknown key, re-signed by JS signChallenge
static const char* kJsExtraKeyChallenge =
    R"({"parameters":{"algorithm":"PBKDF2/SHA-256","cost":100,)"
    R"("custom":{"b":[1,2.5],"a":"x"},"data":{"a":"é ✓ \"q\"\n\u0001","big":1e+21,)"
    R"("bigint":9007199254740992,"f":0.1,"large":123456789012345680000,"n":null,)"
    R"("neg":-1.5e-10,"small":0.000001,"t":true,"tiny":1e-7,"z":1},)"
    R"("expiresAt":4102444800.25,"keyLength":32,"keyPrefix":"0","memoryCost":0,)"
    R"("nonce":"57312ed519136aeef42e5ae620ddf2d2","parallelism":0,)"
    R"("salt":"4613e8def9ae0baae983c5f76d2dc370"},)"
    R"("signature":"104bc438c41fe78f76fe9f0e901abeed7831a9eb541ea18b837e594770b3d97a"})";

// Issued by altcha-lib (JS) v2 createChallenge (SHA-256, cost 10, keyPrefix
// "0", "sig-secret"). JSON.stringify emits array-index keys first ("2" before
// "10"; "01" and "4294967295" are not indices), sorts the rest by UTF-16 code
// units (U+1F600 before U+FB01), and sortKeys leaves objects inside arrays in
// insertion order. Top-level data keys are shuffled here; JS verifies it.
static const char* kJsMemberOrderChallenge =
    R"({"parameters":{"algorithm":"SHA-256","cost":10,"data":{"\ufb01":1,"b":1,)"
    R"("list":[{"z":1,"7":0,"a":{"y":1,"x":2}}],"4294967295":4,"01":3,"10":1,"2":2,)"
    R"("\ud83d\ude00":2},"keyLength":32,"keyPrefix":"0",)"
    R"("nonce":"3239687137492b1427545e185407dc8d","salt":"29ce7b981fe2820716c37a214d032ab0"},)"
    R"("signature":"2fb52909925dce9260e8267f5b364da2980b4d5ebedbb178cabb25497ac9b01a"})";

static void testCanonicalJsonMemberOrderMatchesJs() {
    TEST("Canonical JSON: index keys, UTF-16 order, objects in arrays match JS")

    Solution sol;
    sol.counter    = 21;
    sol.derivedKey = "0f39af33c42e506b59b9572a051e93fde1028349a1598f9c7aec232e4cb6cba2";

    auto ch = challengeFromJson(kJsMemberOrderChallenge);
    ASSERT(verifySolution(ch, sol, "sig-secret").verified);

    // Survives a C++ serialization round trip
    auto ch2 = challengeFromJson(challengeToJson(ch));
    ASSERT(verifySolution(ch2, sol, "sig-secret").verified);

    // Member order inside arrays is signed (sortKeys does not reorder it)
    auto swapped = std::string(kJsMemberOrderChallenge);
    swapped.replace(swapped.find(R"({"y":1,"x":2})"), 13, R"({"x":2,"y":1})");
    auto res = verifySolution(challengeFromJson(swapped), sol, "sig-secret");
    ASSERT(!res.verified);
    ASSERT(res.invalidSignature);

    END_TEST
}

static void testCanonicalJsonMatchesJs() {
    TEST("Canonical JSON: data, zero fields, extra keys match JS signature")

    Solution sol;
    sol.counter    = 15;
    sol.derivedKey = "0a28aca6e67151122037b75499e3a1fbf353c503da728673f4779d11c2c37244";

    for (const char* text : {kJsDataChallenge, kJsExtraKeyChallenge}) {
        auto ch = challengeFromJson(text);
        ASSERT(verifySolution(ch, sol, "sig-secret").verified);

        // Survives a C++ serialization round trip
        auto ch2 = challengeFromJson(challengeToJson(ch));
        ASSERT(verifySolution(ch2, sol, "sig-secret").verified);

        // A present memoryCost 0 is signed: dropping it breaks the signature
        ch2.parameters.memoryCost.reset();
        auto res = verifySolution(ch2, sol, "sig-secret");
        ASSERT(!res.verified);
        ASSERT(res.invalidSignature);
    }

    auto ch = challengeFromJson(kJsExtraKeyChallenge);
    ch.parameters.extra["custom"] = R"({"a":"y","b":[1,2.5]})";
    ASSERT(verifySolution(ch, sol, "sig-secret").invalidSignature);

    ch = challengeFromJson(kJsDataChallenge);
    ch.parameters.data = R"({"z":2})";
    ASSERT(verifySolution(ch, sol, "sig-secret").invalidSignature);

    END_TEST
}

// Issued by altcha-lib (JS) v2 createChallenge: PBKDF2/SHA-256, cost 1000,
// counter 42, counterMode 'string', keyPrefixLength 4, hmacAlgorithm SHA-512,
// secrets "sig-secret"/"key-secret", data {userId:"42",score:0.5}. Solved by
// JS solveChallenge with counterMode 'string'.
static const char* kJsOptionsChallenge =
    R"({"parameters":{"algorithm":"PBKDF2/SHA-256","cost":1000,)"
    R"("data":{"score":0.5,"userId":"42"},"keyLength":32,"keyPrefix":"14e1e72c",)"
    R"("keySignature":"745a728a82d730c0e7946e92f76a7bd6f2abf91ec161fd16c9bf409206e845b2)"
    R"(d6774bfb5f96c72bd57def4fca6f22a3f69be3e4101b8152053a93a1fe24ee1c",)"
    R"("nonce":"ed0fb93c73349a7f2a3b000ad1c97ddf","salt":"5db7c2a226fb9f6d2713cde710c52e1b"},)"
    R"("signature":"657aaebebd3215798db9ac1b34f5c7f928505b4b73f12f1e3171532ba92380d2)"
    R"(fd34c05a340605b7ddb68ae4985effe67eb5fe8e84198b2b233b302bc330c11e"})";
static const char* kJsOptionsDerivedKey =
    "14e1e72c48f696279d384a19d1f66f6ad4eb1be176676e43d7b4dd7b8ffe524a";

static void testJsOptionsInterop() {
    TEST("hmacAlgorithm + counterMode 'string': JS challenge solves/verifies")

    auto ch = challengeFromJson(kJsOptionsChallenge);

    SolveChallengeOptions solveOpts;
    solveOpts.counterMode = CounterMode::String;
    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());
    ASSERT(sol->counter == 42);
    ASSERT(sol->derivedKey == kJsOptionsDerivedKey);

    VerifySolutionOptions verifyOpts;
    verifyOpts.hmacAlgorithm = "SHA-512";
    verifyOpts.counterMode   = CounterMode::String;

    // Fast path (SHA-512 keySignature) and slow path (string-mode re-derive)
    ASSERT(verifySolution(ch, *sol, "sig-secret", "key-secret", verifyOpts).verified);
    ASSERT(verifySolution(ch, *sol, "sig-secret", "", verifyOpts).verified);

    // Wrong HMAC algorithm: signature mismatch
    VerifySolutionOptions wrongHmac;
    wrongHmac.counterMode = CounterMode::String;
    ASSERT(verifySolution(ch, *sol, "sig-secret", "", wrongHmac).invalidSignature);

    // Wrong counter mode: re-derived key differs
    VerifySolutionOptions wrongMode;
    wrongMode.hmacAlgorithm = "SHA-512";
    ASSERT(verifySolution(ch, *sol, "sig-secret", "", wrongMode).invalidSolution);

    END_TEST
}

static void testCreateWithOptions() {
    TEST("createChallenge: data, hmacAlgorithm, counterMode round trip")

    CreateChallengeOptions opts;
    opts.algorithm     = "SHA-256";
    opts.cost          = 10;
    opts.counter       = 7;
    opts.counterMode   = CounterMode::String;
    opts.hmacAlgorithm = "SHA-384";
    opts.hmacSignatureSecret    = "sig-secret";
    opts.hmacKeySignatureSecret = "key-secret";
    opts.data = R"({"userId":"42","tags":["a","b"]})";

    auto ch = challengeFromJson(challengeToJson(createChallenge(opts)));
    ASSERT(ch.signature.size() == 96);               // SHA-384 hex
    ASSERT(ch.parameters.keySignature.size() == 96);
    ASSERT(ch.parameters.data == std::string(R"({"userId":"42","tags":["a","b"]})"));

    SolveChallengeOptions solveOpts;
    solveOpts.counterMode = CounterMode::String;
    auto sol = solveChallenge(ch, solveOpts);
    ASSERT(sol.has_value());
    ASSERT(sol->counter == 7);

    VerifySolutionOptions verifyOpts;
    verifyOpts.hmacAlgorithm = "SHA-384";
    verifyOpts.counterMode   = CounterMode::String;
    ASSERT(verifySolution(ch, *sol, "sig-secret", "key-secret", verifyOpts).verified);
    ASSERT(verifySolution(ch, *sol, "sig-secret", "", verifyOpts).verified);

    // data is signed
    ch.parameters.data = R"({"userId":"43"})";
    ASSERT(verifySolution(ch, *sol, "sig-secret", "", verifyOpts).invalidSignature);

    // data must be a JSON object; hmacAlgorithm must be supported
    bool threw = false;
    try { opts.data = "[1]"; createChallenge(opts); }
    catch (const std::invalid_argument&) { threw = true; }
    ASSERT(threw);

    threw = false;
    opts.data.reset();
    opts.hmacAlgorithm = "MD5";
    try { createChallenge(opts); }
    catch (const std::invalid_argument&) { threw = true; }
    ASSERT(threw);

    END_TEST
}

// ---------------------------------------------------------------------------
// Helper: build a minimal ServerSignaturePayload signed with hmacSecret
// The verificationData is a URL-encoded string; we sign it the same way
// verifyServerSignature expects:
//   sig = hex(HMAC_SHA256(key, SHA256(verificationData)))
// ---------------------------------------------------------------------------

#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <iomanip>
#include <sstream>

static std::string hexBuf(const unsigned char* buf, unsigned int len) {
    std::ostringstream oss;
    for (unsigned int i = 0; i < len; ++i)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)buf[i];
    return oss.str();
}

static std::string makeServerSig(const std::string& hmacSecret,
                                 const std::string& verificationData) {
    // step 1: SHA-256(verificationData)
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(verificationData.data()),
           verificationData.size(), hash);
    // step 2: HMAC-SHA256(hmacSecret, hash_bytes)
    unsigned char sig[SHA256_DIGEST_LENGTH];
    unsigned int  sigLen = SHA256_DIGEST_LENGTH;
    HMAC(EVP_sha256(),
         hmacSecret.data(), static_cast<int>(hmacSecret.size()),
         hash, SHA256_DIGEST_LENGTH,
         sig, &sigLen);
    return hexBuf(sig, sigLen);
}

static void testParseVerificationData() {
    TEST("parseVerificationData")

    std::string data = "verified=true&expire=9999999999&score=1.5"
                       "&fields=email%2Cname&reasons=ok&classification=GOOD"
                       "&email=test%40example.com&id=abc123&extra=hello";

    auto vd = altcha::parseVerificationData(data);

    ASSERT(vd.verified.has_value() && *vd.verified == true);
    ASSERT(vd.expire.has_value()   && *vd.expire == 9999999999LL);
    ASSERT(vd.score.has_value()    && *vd.score  == 1.5);
    ASSERT(vd.classification.has_value() && *vd.classification == "GOOD");
    ASSERT(vd.email.has_value()    && *vd.email == "test@example.com");
    ASSERT(vd.id.has_value()       && *vd.id    == "abc123");
    ASSERT(vd.fields.has_value()   && vd.fields->size() == 2);
    ASSERT(vd.fields.has_value()   && (*vd.fields)[0] == "email");
    ASSERT(vd.fields.has_value()   && (*vd.fields)[1] == "name");
    ASSERT(vd.reasons.has_value()  && vd.reasons->size() == 1);
    ASSERT(vd.reasons.has_value()  && (*vd.reasons)[0] == "ok");
    ASSERT(vd.extra.count("extra") && vd.extra.at("extra") == "hello");

    END_TEST
}

static void testVerifyFieldsHash() {
    TEST("verifyFieldsHash")

    // Build expected hash manually: SHA-256("alice\nhello world")
    std::string input = "alice\nhello world";
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()),
           input.size(), digest);
    std::string expectedHex = hexBuf(digest, SHA256_DIGEST_LENGTH);

    std::map<std::string, std::string> form;
    form["name"]    = "alice";
    form["message"] = "hello world";

    ASSERT(altcha::verifyFieldsHash(form, {"name", "message"}, expectedHex));
    ASSERT(!altcha::verifyFieldsHash(form, {"name", "message"}, "badhash"));

    // Missing field treated as empty string
    std::string input2 = "alice\n";
    SHA256(reinterpret_cast<const unsigned char*>(input2.data()),
           input2.size(), digest);
    std::string expectedHex2 = hexBuf(digest, SHA256_DIGEST_LENGTH);
    ASSERT(altcha::verifyFieldsHash(form, {"name", "missing"}, expectedHex2));

    END_TEST
}

static void testVerifyServerSignature() {
    TEST("verifyServerSignature – valid payload")

    const std::string secret = "my-hmac-secret";
    const std::string vdata  = "verified=true&expire=9999999999&score=2";

    altcha::ServerSignaturePayload payload;
    payload.algorithm        = "SHA-256";
    payload.verificationData = vdata;
    payload.verified         = true;
    payload.signature        = makeServerSig(secret, vdata);

    auto res = altcha::verifyServerSignature(payload, secret);
    ASSERT(res.verified);
    ASSERT(!res.expired);
    ASSERT(!res.invalidSignature);
    ASSERT(!res.invalidSolution);
    ASSERT(res.hasVerificationData);
    ASSERT(res.verificationData.verified.has_value() && *res.verificationData.verified);

    END_TEST
}

static void testVerifyServerSignatureBadSig() {
    TEST("verifyServerSignature – wrong secret rejected")

    const std::string secret  = "correct-secret";
    const std::string vdata   = "verified=true&expire=9999999999";

    altcha::ServerSignaturePayload payload;
    payload.algorithm        = "SHA-256";
    payload.verificationData = vdata;
    payload.verified         = true;
    payload.signature        = makeServerSig("wrong-secret", vdata);

    auto res = altcha::verifyServerSignature(payload, secret);
    ASSERT(!res.verified);
    ASSERT(res.invalidSignature);

    END_TEST
}

static void testVerifyServerSignatureExpired() {
    TEST("verifyServerSignature – expired payload rejected")

    const std::string secret = "my-hmac-secret";
    const std::string vdata  = "verified=true&expire=1"; // far in the past

    altcha::ServerSignaturePayload payload;
    payload.algorithm        = "SHA-256";
    payload.verificationData = vdata;
    payload.verified         = true;
    payload.signature        = makeServerSig(secret, vdata);

    auto res = altcha::verifyServerSignature(payload, secret);
    ASSERT(!res.verified);
    ASSERT(res.expired);

    END_TEST
}

static void testVerifyServerSignatureJsonRoundtrip() {
    TEST("serverSignaturePayloadFromJson round-trip")

    const std::string json =
        R"({"algorithm":"SHA-256","apiKey":"key1","id":"id1",)"
        R"("signature":"abc","verificationData":"verified=true","verified":true})";

    auto payload = altcha::serverSignaturePayloadFromJson(json);
    ASSERT(payload.algorithm        == "SHA-256");
    ASSERT(payload.apiKey           == "key1");
    ASSERT(payload.id               == "id1");
    ASSERT(payload.signature        == "abc");
    ASSERT(payload.verificationData == "verified=true");
    ASSERT(payload.verified         == true);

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
    testExpirySemanticsMatchJs();
    testTamperedSignatureDetected();
    testJsonRoundtrip();
    testKeySignatureFastPath();
    testDeterministicPrefixNotForgeable();
    testCreateKeyPrefixDefaultAndPrecedence();
    testUnsignedChallengeHasNoKeySignature();
    testKeyPrefixLength();
    testKeyPrefixLengthBounds();
    testKeySignatureJsInterop();
    testKeySignatureMalformedDerivedKey();
    testShaKeyLengthMatchesJs();
    testKeyPrefixEdgeCasesMatchJs();
    testCanonicalJsonMatchesJs();
    testCanonicalJsonMemberOrderMatchesJs();
    testJsOptionsInterop();
    testCreateWithOptions();
    testParseVerificationData();
    testVerifyFieldsHash();
    testVerifyServerSignature();
    testVerifyServerSignatureBadSig();
    testVerifyServerSignatureExpired();
    testVerifyServerSignatureJsonRoundtrip();

    std::cout << "\n=== Results: " << passCount << " passed, " << failCount << " failed ===\n";
    return failCount > 0 ? 1 : 0;
}
