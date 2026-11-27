#include "adapters.hpp"
#include "capability_catalog.hpp"
#include "process_adapter.hpp"
#include "development.hpp"
#include <algorithm>
namespace aura {
namespace {
using Object=Value::Object;
using Int=std::int64_t;
const Object& obj(const Value& v){return std::get<Object>(v.data);}
Int byte_limit(const Object& o){return std::get<Int>(o.at("maxBytes").data);}
}
Value bind_adapter(const Capability& cap,const Value& config) {
    const auto& o=obj(config);
    need(o.size()==3 && o.count("resource") && o.count("allowWrite") && o.count("maxBytes"),"grant requires resource, allowWrite and maxBytes");
    const bool write=cap.descriptor.access=="write";
    need(std::get<bool>(o.at("allowWrite").data)==write,"grant access disagrees with operation");
    auto n=byte_limit(o);
    need(n<=capability_limit(cap),"grant exceeds model limit");
    validate_capability_limit(cap.descriptor,n);
    return pin_resource(config,write);
}
Text authorize_request(const Capability& cap,const Value& scope,const Value& request) {
    const auto& o=obj(scope);
    if(std::get<bool>(o.at("allowWrite").data)!=(cap.descriptor.access=="write"))return "operation access outside grant";
    const Int n=byte_limit(o);
    if(n<1 || n>capability_limit(cap) ||
       static_cast<Int>(json(request).size())>std::min(cap.descriptor.maxRequestBytes,n))
        return "request outside byte limit";
    return {};
}
Value public_scope(const Capability&,const Value& bound) {
    const auto& o=obj(bound);
    return Value(Object{{"maxBytes",o.at("maxBytes")},{"allowWrite",o.at("allowWrite")}});
}
bool retry_permitted(const Capability& c,const Value&) {
    // A descriptor's promise of deduplication is not evidence that a write did not commit.
    return c.descriptor.access=="read" && c.descriptor.retry=="read-only";
}
bool supports_query(const Capability& c) {return c.descriptor.query;}
Value empty_adapter_result(const Capability& c,const Text& code) {return neutral_result(c.descriptor,code);}
AdapterReply validate_reply(const Capability& cap,const Value& scope,bool query,AdapterReply reply) {
    App schema;
    schema.types.emplace("Outcome",cap.descriptor.resultFields);
    auto scoped=cap;
    scoped.limits.at("maxBytes")=obj(scope).at("maxBytes");
    const Text effective=reply.status=="absent"?"unknown":reply.status;
    if(conforms(schema,"Outcome",reply.result) && outcome_violation(scoped,effective,reply.result).empty()) {
        const auto& code=std::get<Text>(obj(reply.result).at("code").data);
        if(reply.status=="absent" ? (query && code=="absent") : code!="absent") return reply;
    }
    return {"unknown",empty_adapter_result(cap,"unknown")};
}
AdapterReply invoke_adapter(const Capability& cap,const Value& installation,const Value& manifest,const Value& binding,
                            const Text& id,const Value& request,bool query) {
    need(!query || supports_query(cap),"operation has no status lookup");
    need(authorize_request(cap,binding,request).empty(),"request outside grant");
    try {
        auto reply=call_process(installation,manifest,cap.operation,id,request,query,binding);
        return validate_reply(cap,binding,query,std::move(reply));
    } catch(const std::exception&) {
        // An interrupted process may already have published its change.
        return {"unknown",empty_adapter_result(cap,"unknown")};
    }
}
}
