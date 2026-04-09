/**
 * altcha CLI
 *
 * Usage:
 *   altcha <challenge.json> [threads] [--verify <solution.json> --secret <hmac_secret>]
 *
 * Modes:
 *   Solve:   altcha challenge.json [threads]
 *   Verify:  altcha challenge.json --verify solution.json --secret SECRET [--key-secret KEY_SECRET]
 *   Create:  altcha --create --algorithm PBKDF2/SHA-256 --cost 50000 --secret SECRET
 */

#include "../include/altcha/altcha.hpp"

#include <charconv>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

static int64_t currentUnixSeconds() {
    return static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

// ---------------------------------------------------------------------------
// File reading helper
// ---------------------------------------------------------------------------

static std::string readFile(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) {
        throw std::runtime_error("Cannot open file: " + path);
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// ---------------------------------------------------------------------------
// Argument parsing helpers
// ---------------------------------------------------------------------------

static std::optional<std::string> getArg(int argc, char* argv[],
                                          std::string_view flag) {
    for (int i = 1; i < argc - 1; ++i) {
        if (argv[i] == flag) {
            return std::string(argv[i + 1]);
        }
    }
    return std::nullopt;
}

static bool hasFlag(int argc, char* argv[], std::string_view flag) {
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == flag) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

static void printUsage(const char* prog) {
    std::cerr <<
        "Usage:\n"
        "  Solve:   " << prog << " <challenge.json> [threads]\n"
        "  Verify:  " << prog << " <challenge.json> --verify <solution.json> --secret <hmac_secret> [--key-secret <key_secret>]\n"
        "  Create:  " << prog << " --create [--algorithm ALGO] [--cost N] [--key-length N]\n"
        "                         [--memory-cost N] [--parallelism N] [--expires-in N]\n"
        "                         [--secret HMAC_SECRET] [--key-secret KEY_SECRET]\n"
        "                         [--counter N] [--threads N]\n"
        "\n"
        "Algorithms: SHA-256, SHA-384, SHA-512, PBKDF2/SHA-256 (default),\n"
        "            PBKDF2/SHA-384, PBKDF2/SHA-512, SCRYPT, ARGON2ID\n";
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main(int argc, char* argv[]) {
    try {
        if (argc < 2) {
            printUsage(argv[0]);
            return 1;
        }

        // ── CREATE mode ──────────────────────────────────────────────────
        if (hasFlag(argc, argv, "--create")) {
            altcha::CreateChallengeOptions opts;

            if (auto v = getArg(argc, argv, "--algorithm"))   opts.algorithm  = *v;
            if (auto v = getArg(argc, argv, "--cost"))        opts.cost       = static_cast<uint32_t>(std::stoul(*v));
            if (auto v = getArg(argc, argv, "--key-length"))  opts.keyLength  = static_cast<uint32_t>(std::stoul(*v));
            if (auto v = getArg(argc, argv, "--memory-cost")) opts.memoryCost = static_cast<uint32_t>(std::stoul(*v));
            if (auto v = getArg(argc, argv, "--parallelism")) opts.parallelism= static_cast<uint32_t>(std::stoul(*v));
            if (auto v = getArg(argc, argv, "--secret"))      opts.hmacSignatureSecret    = *v;
            if (auto v = getArg(argc, argv, "--key-secret"))  opts.hmacKeySignatureSecret = *v;
            if (auto v = getArg(argc, argv, "--counter"))     opts.counter    = std::stoull(*v);

            if (auto v = getArg(argc, argv, "--expires-in")) {
                opts.expiresAt = currentUnixSeconds() + static_cast<int64_t>(std::stoul(*v));
            }

            auto challenge = altcha::createChallenge(opts);
            std::cout << altcha::challengeToJson(challenge, true) << "\n";
            return 0;
        }

        // First positional argument: challenge file
        std::string challengeFile = argv[1];

        // ── VERIFY mode ──────────────────────────────────────────────────
        if (hasFlag(argc, argv, "--verify")) {
            auto solFile = getArg(argc, argv, "--verify");
            if (!solFile) {
                std::cerr << "Error: --verify requires a solution file path\n";
                return 1;
            }
            auto secret = getArg(argc, argv, "--secret");
            if (!secret) {
                std::cerr << "Error: --verify requires --secret\n";
                return 1;
            }
            std::string keySecret;
            if (auto v = getArg(argc, argv, "--key-secret")) keySecret = *v;

            auto challenge = altcha::challengeFromJson(readFile(challengeFile));
            auto solution  = altcha::solutionFromJson(readFile(*solFile));
            auto result    = altcha::verifySolution(challenge, solution, *secret, keySecret);

            std::cout << "{\n"
                      << "  \"verified\": "         << (result.verified         ? "true" : "false") << ",\n"
                      << "  \"expired\": "          << (result.expired          ? "true" : "false") << ",\n"
                      << "  \"invalidSignature\": " << (result.invalidSignature ? "true" : "false") << ",\n"
                      << "  \"invalidSolution\": "  << (result.invalidSolution  ? "true" : "false") << ",\n"
                      << "  \"time\": "             << result.time              << "\n"
                      << "}\n";

            return result.verified ? 0 : 1;
        }

        // ── SOLVE mode ───────────────────────────────────────────────────
        auto challenge = altcha::challengeFromJson(readFile(challengeFile));

        uint32_t threads = 0; // 0 = hardware_concurrency
        if (argc >= 3) {
            char* end;
            long n = std::strtol(argv[2], &end, 10);
            if (*end == '\0' && n > 0) threads = static_cast<uint32_t>(n);
        }

        altcha::SolveChallengeOptions solveOpts;

        std::optional<altcha::Solution> solution;

        if (threads == 1) {
            solution = altcha::solveChallenge(challenge, solveOpts);
        } else {
            solution = altcha::solveChallengeWorkers(challenge, threads, solveOpts);
        }

        if (!solution.has_value()) {
            std::cerr << "No solution found (timeout or aborted)\n";
            return 1;
        }

        std::cout << altcha::solutionToJson(*solution, true) << "\n";
        return 0;

    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
