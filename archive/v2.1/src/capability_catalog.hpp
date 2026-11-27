#pragma once
#include "model.hpp"

namespace aura {
void validate_adapter_manifest(const Value&);
OperationDescriptor read_descriptor(const Value& manifest, const Text& operation);
std::int64_t capability_limit(const Capability&);
Text outcome_violation(const Capability&,const Text& status,const Value& result);
Value neutral_result(const OperationDescriptor&,const Text& code);
void validate_capability_limit(const OperationDescriptor&,std::int64_t);
}
