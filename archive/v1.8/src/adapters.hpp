#pragma once
#include "model.hpp"

namespace aura {
struct AdapterReply {
    Text status;
    Value result;
};

Value bind_adapter(const Capability&, const Value& ownerConfig);
AdapterReply invoke_adapter(const Capability&, const Value& binding, const Text& id,
                            const Value& request, bool query);
// Pure: accept either the live binding or its public_scope snapshot. No credentials or OS calls.
Text authorize_request(const Capability&, const Value& bindingOrPublicScope, const Value& request);
Value public_scope(const Capability&, const Value& binding);
bool retry_permitted(const Capability&, const Value& binding);
bool supports_query(const Capability&);
Value empty_adapter_result(const Capability&, const Text& code);
}
