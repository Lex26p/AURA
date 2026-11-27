#pragma once
#include "model.hpp"
namespace aura {
struct AdapterReply { Text status; Value result; };
Value bind_adapter(const Capability&, const Value& ownerConfig);
AdapterReply validate_reply(const Capability&,const Value& scope,bool query,AdapterReply);
AdapterReply invoke_adapter(const Capability&,const Value& installation,const Value& manifest,const Value& binding,
                            const Text& id,const Value& request,bool query);
Text authorize_request(const Capability&,const Value& bindingOrPublicScope,const Value& request);
Value public_scope(const Capability&,const Value& binding);
bool retry_permitted(const Capability&,const Value& binding);
bool supports_query(const Capability&);
Value empty_adapter_result(const Capability&,const Text& code);
}
