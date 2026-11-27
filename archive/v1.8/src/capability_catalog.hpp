#pragma once
#include "model.hpp"

namespace aura {
// Installed descriptors are trusted data and pure checks. No dispatch or OS handles here.
struct CapabilityDescriptor {
    Text adapter, operation;
    std::map<Text, Text> requestFields, resultFields;
    Text limitName;
    std::int64_t maxLimit;
    Text retry, guarantee;
    std::vector<Text> errorCodes;
    Text (*checkRequest)(const Capability&, const Value::Object&);
    Text (*checkResult)(const Capability&, const Text&, const Value::Object&);
};
const CapabilityDescriptor& capability_descriptor(const Text& adapter, const Text& operation);
Value describe_capability_catalog();
bool portable_file_name(const Text& path);

// Structural typing has already checked cap.result. The status is the public
// status delivered to the application (an absent query remains unknown).
Text outcome_violation(const Capability& cap, const Text& status, const Value& result);
} // namespace aura
