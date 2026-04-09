#pragma once

#include "../include/altcha/altcha.hpp"
#include "../third_party/json.hpp"
#include <string>

namespace altcha::json_utils {

// Serialize ChallengeParameters to nlohmann::json with sorted keys
nlohmann::json parametersToJson(const ChallengeParameters& p);

// Deserialize ChallengeParameters from nlohmann::json
ChallengeParameters parametersFromJson(const nlohmann::json& j);

// Canonical JSON string (sorted keys, no whitespace) for HMAC computation
std::string canonicalJson(const ChallengeParameters& p);

} // namespace altcha::json_utils
