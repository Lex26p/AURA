#include "capability_catalog.hpp"
#include <algorithm>
#include <set>
#include <stdexcept>

namespace aura {
namespace {
using Object=Value::Object;
using Int=std::int64_t;
void require(bool ok,const Text& why) {
    if(!ok) throw std::runtime_error(why);
}
const Object& fields(const Value& v) {
    const auto* o=std::get_if<Object>(&v.data);
    require(o!=nullptr,"adapter descriptor requires an object");
    return *o;
}
const Text& string(const Value& v) {
    const auto* s=std::get_if<Text>(&v.data);
    require(s!=nullptr,"adapter descriptor requires text");
    return *s;
}
void exact(const Object& o,std::initializer_list<const char*> keys) {
    require(o.size()==keys.size(),"unexpected adapter descriptor fields");
    for(auto k:keys) require(o.count(k)!=0,"adapter descriptor missing "+Text(k));
}
void identifier(const Text& s) {
    require(s.size()>=1 && s.size()<=64 && s!="-" &&
        s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")==Text::npos,
        "invalid descriptor identifier");
}
bool schema_type(Text type) {
    for(unsigned depth=0;depth<=4;++depth) {
        if(type=="Int" || type=="Bool" || type=="Text") return true;
        if(type.compare(0,5,"List:")==0) type.erase(0,5);
        else if(type.compare(0,4,"Map:")==0) type.erase(0,4);
        else return false;
    }
    return false;
}
std::map<Text,Text> schema(const Value& value) {
    auto& o=fields(value);
    require(o.size()<=64,"adapter schema field limit");
    std::map<Text,Text> out;
    for(const auto& [k,v]:o) {
        identifier(k);const auto& t=string(v);
        require(schema_type(t),"unsupported adapter field type "+t);
        out.emplace(k,t);
    }
    return out;
}
Int wire_limit(const Value& value) {
    auto n=std::get_if<Int>(&value.data);
    require(n && *n>=2 && *n<=65536,"adapter wire limit outside 2..65536");
    return *n;
}
OperationDescriptor operation(const Value& value) {
    const auto& o=fields(value);
    exact(o,{"requestFields","resultFields","access","retry","query","errors","maxRequestBytes","maxResultBytes"});
    OperationDescriptor d;
    d.requestFields=schema(o.at("requestFields"));d.resultFields=schema(o.at("resultFields"));
    require(d.resultFields.count("code") && d.resultFields.at("code")=="Text","adapter result requires code:Text");
    d.access=string(o.at("access"));d.retry=string(o.at("retry"));
    auto q=std::get_if<bool>(&o.at("query").data);
    require(q!=nullptr,"adapter query must be a boolean");d.query=*q;
    require(d.access=="read" || d.access=="write","invalid adapter access");
    require(d.retry=="never" || (d.access=="read" && d.retry=="read-only") ||
            (d.access=="write" && d.retry=="deduplicated"),"inconsistent adapter retry/access");
    auto codes=std::get_if<Value::List>(&o.at("errors").data);
    require(codes && codes->size()<=64,"invalid adapter error list");
    std::set<Text> seen{"ok","absent","unknown"};
    for(const auto& v:*codes) {
        const auto& code=string(v);identifier(code);
        require(seen.insert(code).second,"reserved or duplicate adapter error");
        d.errors.push_back(code);
    }
    d.maxRequestBytes=wire_limit(o.at("maxRequestBytes"));
    d.maxResultBytes=wire_limit(o.at("maxResultBytes"));
    validate_capability_limit(d,std::max(d.maxRequestBytes,d.maxResultBytes));
    return d;
}
Value zero(const Text& type) {
    if(type=="Text") return Value("");
    if(type=="Int") return Value(Int{0});
    if(type=="Bool") return Value(false);
    if(type.compare(0,5,"List:")==0) return Value(Value::List{});
    if(type.compare(0,4,"Map:")==0) return Value(Object{});
    throw std::logic_error("invalid adapter schema type");
}
Value neutral(const std::map<Text,Text>& schema) {
    Object out;
    for(const auto& [k,t]:schema) out.emplace(k,zero(t));
    return Value(std::move(out));
}
}
void validate_adapter_manifest(const Value& manifest) {
    const auto& o=fields(manifest);exact(o,{"protocol","adapter","operations"});
    require(string(o.at("protocol"))=="AURA-ADAPTER/1","unsupported adapter protocol");
    identifier(string(o.at("adapter")));
    const auto& operations=fields(o.at("operations"));
    require(!operations.empty() && operations.size()<=32,"expected 1..32 adapter operations");
    for(const auto& [k,v]:operations) {identifier(k);(void)operation(v);}
    require(json(manifest).size()<=65536,"adapter manifest byte limit");
}
OperationDescriptor read_descriptor(const Value& manifest,const Text& name) {
    const auto& ops=fields(fields(manifest).at("operations"));
    const auto it=ops.find(name);
    require(it!=ops.end(),"unregistered adapter operation "+name);
    return operation(it->second);
}
Value neutral_result(const OperationDescriptor& d,const Text& code) {
    Value v=neutral(d.resultFields);
    std::get<Object>(v.data).at("code")=Value(code);
    return v;
}
void validate_capability_limit(const OperationDescriptor& d,Int limit) {
    require(limit>=2 && limit<=std::max(d.maxRequestBytes,d.maxResultBytes),"capability byte limit out of range");
    const auto minReq=static_cast<Int>(json(neutral(d.requestFields)).size());
    require(minReq<=std::min(limit,d.maxRequestBytes),"byte limit cannot encode request schema");
    auto longest=Text("unknown");
    for(const auto& code:d.errors) if(code.size()>longest.size()) longest=code;
    const auto minResult=static_cast<Int>(json(neutral_result(d,longest)).size());
    require(minResult<=std::min(limit,d.maxResultBytes),"byte limit cannot encode error outcome");
}
Int capability_limit(const Capability& c) {return std::get<Int>(c.limits.at("maxBytes").data);}
Text intent_violation(const Capability& c,const Value::List& intents) {
    if(intents.size()>1)return "reject:intent-count";
    if(!intents.empty() && static_cast<Int>(json(intents.front()).size())>std::min(c.descriptor.maxRequestBytes,capability_limit(c)))
        return "reject:intent-size";
    return {};
}
Text outcome_violation(const Capability& c,const Text& status,const Value& result) {
    const auto& d=c.descriptor;
    if(static_cast<Int>(json(result).size())>std::min(d.maxResultBytes,capability_limit(c)))return "reject:result-size";
    const auto& code=string(fields(result).at("code"));
    if(status=="success")return code=="ok"?"":"reject:result-code";
    if(status=="refused") {
        if(std::find(d.errors.begin(),d.errors.end(),code)==d.errors.end())return "reject:result-code";
    } else if(status=="unknown") {
        if(code!="unknown" && !(code=="absent" && d.query))return "reject:result-code";
    } else return "reject:result-status";
    return result==neutral_result(d,code)?"":"reject:result-payload";
}
}
