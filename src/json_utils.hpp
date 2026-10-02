#pragma once

#include "../include/altcha/altcha.hpp"
#include "../third_party/json.hpp"
#include <string>

namespace altcha::json_utils {

// ordered_json preserves nested member order, which is part of the signed
// canonical string for objects inside arrays.

// Serialize ChallengeParameters (top-level keys sorted)
nlohmann::ordered_json parametersToJson(const ChallengeParameters& p);

// Deserialize ChallengeParameters; data/unknown keys keep their member order
ChallengeParameters parametersFromJson(const nlohmann::ordered_json& j);

// Canonical JSON: byte-identical to altcha-lib's
// JSON.stringify(sortKeys(parameters)), used for HMAC computation
std::string canonicalJson(const ChallengeParameters& p);

} // namespace altcha::json_utils
