#include "json_utils.hpp"

#include "../third_party/json.hpp"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <stdexcept>
#include <string>

using json = nlohmann::json;

namespace altcha::json_utils {

namespace {

// Parameter keys with a named field in ChallengeParameters
bool isKnownKey(const std::string& k) {
    return k == "algorithm" || k == "nonce" || k == "salt" || k == "cost" ||
           k == "keyLength" || k == "keyPrefix" || k == "keySignature" ||
           k == "memoryCost" || k == "parallelism" || k == "expiresAt" ||
           k == "data";
}

// Number formatting identical to ECMAScript Number::toString (what
// JSON.stringify emits): shortest round-trip digits, plain notation for
// 1e-7 < |x| < 1e21, exponent form ("1e+21", "1.5e-7") otherwise.
void appendJsNumber(double d, std::string& out) {
    if (!std::isfinite(d)) throw std::invalid_argument("non-finite number in JSON");
    if (d == 0) { out += '0'; return; }  // also -0

    char buf[32];
    auto r = std::to_chars(buf, buf + sizeof buf, d, std::chars_format::scientific);
    if (r.ec != std::errc{}) throw std::runtime_error("to_chars failed");

    // buf = [-]D[.DDD]e(+|-)XX
    const char* p = buf;
    if (*p == '-') { out += '-'; ++p; }
    std::string digits;
    for (; *p != 'e'; ++p) if (*p != '.') digits += *p;
    const int exp = std::atoi(p + 1);

    const int k = static_cast<int>(digits.size());
    const int n = exp + 1;  // value = 0.digits × 10^n
    if (k <= n && n <= 21) {
        out += digits;
        out.append(static_cast<size_t>(n - k), '0');
    } else if (0 < n && n <= 21) {
        out.append(digits, 0, static_cast<size_t>(n));
        out += '.';
        out.append(digits, static_cast<size_t>(n), std::string::npos);
    } else if (-6 < n && n <= 0) {
        out += "0.";
        out.append(static_cast<size_t>(-n), '0');
        out += digits;
    } else {
        out += digits[0];
        if (k > 1) { out += '.'; out.append(digits, 1, std::string::npos); }
        out += 'e';
        out += exp >= 0 ? '+' : '-';
        out += std::to_string(std::abs(exp));
    }
}

// JSON.stringify(sortKeys(v)): compact, object keys sorted recursively.
// nlohmann::json objects are std::map-backed, so iteration is already sorted.
void appendCanonical(const json& v, std::string& out) {
    switch (v.type()) {
    case json::value_t::object: {
        out += '{';
        bool first = true;
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (!first) out += ',';
            first = false;
            out += json(it.key()).dump();
            out += ':';
            appendCanonical(it.value(), out);
        }
        out += '}';
        break;
    }
    case json::value_t::array: {
        out += '[';
        bool first = true;
        for (const auto& e : v) {
            if (!first) out += ',';
            first = false;
            appendCanonical(e, out);
        }
        out += ']';
        break;
    }
    case json::value_t::number_integer:
    case json::value_t::number_unsigned:
    case json::value_t::number_float:
        // JS numbers are doubles: integers above 2^53 lose precision there too
        appendJsNumber(v.get<double>(), out);
        break;
    default:  // string, boolean, null; escaping matches JSON.stringify
        out += v.dump();
        break;
    }
}

json numberToJson(double d) {
    // Emit integral values as integers so transport JSON reads "1700000000",
    // not "1700000000.0"
    if (std::trunc(d) == d &&
        d >= static_cast<double>(std::numeric_limits<int64_t>::min()) &&
        d <  static_cast<double>(std::numeric_limits<int64_t>::max())) {
        return static_cast<int64_t>(d);
    }
    return d;
}

} // namespace

// ---------------------------------------------------------------------------
// Serialize ChallengeParameters → nlohmann::json
// Optional fields are emitted only when present; extra keys are merged in.
// ---------------------------------------------------------------------------

json parametersToJson(const ChallengeParameters& p) {
    json j = json::object();

    for (const auto& [key, raw] : p.extra) {
        if (!isKnownKey(key)) j[key] = json::parse(raw);
    }

    j["algorithm"]  = p.algorithm;
    j["cost"]       = p.cost;
    j["keyLength"]  = p.keyLength;
    j["keyPrefix"]  = p.keyPrefix;
    j["nonce"]      = p.nonce;
    j["salt"]       = p.salt;

    if (!p.keySignature.empty()) j["keySignature"] = p.keySignature;
    if (p.memoryCost)            j["memoryCost"]   = *p.memoryCost;
    if (p.parallelism)           j["parallelism"]  = *p.parallelism;
    if (p.expiresAt)             j["expiresAt"]    = numberToJson(*p.expiresAt);
    if (p.data)                  j["data"]         = json::parse(*p.data);

    return j;
}

// ---------------------------------------------------------------------------
// Deserialize nlohmann::json → ChallengeParameters
// ---------------------------------------------------------------------------

ChallengeParameters parametersFromJson(const json& j) {
    ChallengeParameters p;

    p.algorithm  = j.at("algorithm").get<std::string>();
    p.nonce      = j.at("nonce").get<std::string>();
    p.salt       = j.at("salt").get<std::string>();
    p.cost       = j.at("cost").get<uint32_t>();
    p.keyLength  = j.value("keyLength",  32u);
    p.keyPrefix  = j.value("keyPrefix",  std::string{});
    p.keySignature = j.value("keySignature", std::string{});

    if (j.contains("memoryCost"))  p.memoryCost  = j["memoryCost"].get<uint32_t>();
    if (j.contains("parallelism")) p.parallelism = j["parallelism"].get<uint32_t>();
    if (j.contains("expiresAt"))   p.expiresAt   = j["expiresAt"].get<double>();
    if (j.contains("data"))        p.data        = j["data"].dump();

    for (auto it = j.begin(); it != j.end(); ++it) {
        if (!isKnownKey(it.key())) p.extra.emplace(it.key(), it.value().dump());
    }

    return p;
}

// ---------------------------------------------------------------------------
// Canonical JSON: byte-identical to altcha-lib's
// JSON.stringify(sortKeys(parameters))
// ---------------------------------------------------------------------------

std::string canonicalJson(const ChallengeParameters& p) {
    std::string out;
    appendCanonical(parametersToJson(p), out);
    return out;
}

} // namespace altcha::json_utils
