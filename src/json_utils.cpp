#include "json_utils.hpp"

#include "../third_party/json.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

// ordered_json keeps parsed member order: JS sortKeys leaves objects inside
// arrays untouched, so their order is part of the signed string
using json = nlohmann::ordered_json;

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

// Canonical array index ("0", "42"; not "01", "-1" or >= 2^32 - 1). JS
// enumerates such keys before all others, in ascending numeric order.
bool isArrayIndex(const std::string& k) {
    if (k.empty() || k.size() > 10 || (k.size() > 1 && k[0] == '0')) return false;
    uint64_t v = 0;
    for (char c : k) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    return v < 4294967295ULL;
}

// UTF-16 code units of a UTF-8 string (Array.prototype.sort compares these)
std::u16string toUtf16(const std::string& s) {
    std::u16string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        uint32_t cp;
        size_t   n;
        if      (c < 0x80) { cp = c;        n = 1; }
        else if (c < 0xE0) { cp = c & 0x1F; n = 2; }
        else if (c < 0xF0) { cp = c & 0x0F; n = 3; }
        else               { cp = c & 0x07; n = 4; }
        for (size_t k = 1; k < n && i + k < s.size(); ++k)
            cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3F);
        i += n;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out += static_cast<char16_t>(0xD800 + (cp >> 10));
            out += static_cast<char16_t>(0xDC00 + (cp & 0x3FF));
        } else {
            out += static_cast<char16_t>(cp);
        }
    }
    return out;
}

// Member order JSON.stringify emits: array-index keys ascending, then the
// rest in insertion order. sortKeys inserts in UTF-16 code unit order;
// unsorted objects keep their parsed order.
std::vector<json::const_iterator> jsMemberOrder(const json& obj, bool sorted) {
    std::vector<json::const_iterator> its;
    its.reserve(obj.size());
    if (sorted) {
        std::vector<std::pair<std::u16string, json::const_iterator>> keyed;
        keyed.reserve(obj.size());
        for (auto it = obj.begin(); it != obj.end(); ++it) keyed.emplace_back(toUtf16(it.key()), it);
        std::sort(keyed.begin(), keyed.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        for (auto& [k, it] : keyed) its.push_back(it);
    } else {
        for (auto it = obj.begin(); it != obj.end(); ++it) its.push_back(it);
    }
    auto mid = std::stable_partition(its.begin(), its.end(),
                                     [](const auto& it) { return isArrayIndex(it.key()); });
    std::sort(its.begin(), mid, [](const auto& a, const auto& b) {
        const auto& x = a.key();
        const auto& y = b.key();
        return x.size() != y.size() ? x.size() < y.size() : x < y;
    });
    return its;
}

// JSON.stringify(sortKeys(v)): compact; object keys sorted recursively, but
// sortKeys returns arrays as-is, so nothing below an array is sorted.
void appendCanonical(const json& v, std::string& out, bool sortKeys) {
    switch (v.type()) {
    case json::value_t::object: {
        out += '{';
        bool first = true;
        for (const auto& it : jsMemberOrder(v, sortKeys)) {
            if (!first) out += ',';
            first = false;
            out += json(it.key()).dump();
            out += ':';
            appendCanonical(it.value(), out, sortKeys);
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
            appendCanonical(e, out, false);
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
// Serialize ChallengeParameters → nlohmann::ordered_json
// Optional fields are emitted only when present; extra keys are merged in.
// Top-level keys are emitted sorted; nested values keep their stored order.
// ---------------------------------------------------------------------------

json parametersToJson(const ChallengeParameters& p) {
    std::map<std::string, json> m;

    for (const auto& [key, raw] : p.extra) {
        if (!isKnownKey(key)) m[key] = json::parse(raw);
    }

    m["algorithm"]  = p.algorithm;
    m["cost"]       = p.cost;
    m["keyLength"]  = p.keyLength;
    m["keyPrefix"]  = p.keyPrefix;
    m["nonce"]      = p.nonce;
    m["salt"]       = p.salt;

    if (!p.keySignature.empty()) m["keySignature"] = p.keySignature;
    if (p.memoryCost)            m["memoryCost"]   = *p.memoryCost;
    if (p.parallelism)           m["parallelism"]  = *p.parallelism;
    if (p.expiresAt)             m["expiresAt"]    = numberToJson(*p.expiresAt);
    if (p.data)                  m["data"]         = json::parse(*p.data);

    json j = json::object();
    for (auto& [key, value] : m) j[key] = std::move(value);
    return j;
}

// ---------------------------------------------------------------------------
// Deserialize nlohmann::ordered_json → ChallengeParameters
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
    appendCanonical(parametersToJson(p), out, true);
    return out;
}

} // namespace altcha::json_utils
