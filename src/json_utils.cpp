#include "json_utils.hpp"

#include "../third_party/json.hpp"

#include <map>
#include <stdexcept>
#include <string>

using json = nlohmann::json;

namespace altcha::json_utils {

// ---------------------------------------------------------------------------
// Serialize ChallengeParameters → nlohmann::json
// Fields with zero/empty values that are optional are omitted.
// ---------------------------------------------------------------------------

json parametersToJson(const ChallengeParameters& p) {
    // Use std::map so keys are always sorted (alphabetical order)
    std::map<std::string, json> m;

    m["algorithm"]  = p.algorithm;
    m["cost"]       = p.cost;
    m["keyLength"]  = p.keyLength;
    m["keyPrefix"]  = p.keyPrefix;
    m["nonce"]      = p.nonce;
    m["salt"]       = p.salt;

    if (!p.keySignature.empty())  m["keySignature"]  = p.keySignature;
    if (p.memoryCost  > 0)        m["memoryCost"]    = p.memoryCost;
    if (p.parallelism > 0)        m["parallelism"]   = p.parallelism;
    if (p.expiresAt   > 0)        m["expiresAt"]     = p.expiresAt;

    return json(m);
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
    p.memoryCost  = j.value("memoryCost",  0u);
    p.parallelism = j.value("parallelism", 0u);
    p.expiresAt   = j.value("expiresAt",   int64_t{0});

    return p;
}

// ---------------------------------------------------------------------------
// Canonical JSON: sorted keys, no extra whitespace
// ---------------------------------------------------------------------------

std::string canonicalJson(const ChallengeParameters& p) {
    return parametersToJson(p).dump();
}

} // namespace altcha::json_utils
