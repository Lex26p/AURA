#include "adapters.hpp"
#include "capability_catalog.hpp"
#include <functional>
#include <iostream>
#include <stdexcept>

using namespace aura;
namespace {
using Object=Value::Object;
using Int=std::int64_t;
int checks=0;
void check(bool condition,const Text& message) {
    if(!condition)throw std::runtime_error(message);
    ++checks;
}
void rejects(const std::function<void()>& action,const Text& why) {
    try {action();} catch(const std::exception&) {++checks;return;}
    throw std::runtime_error(why);
}
Object& obj(Value& v) {return std::get<Object>(v.data);}
Value op() {
    return parse_json(R"({"access":"read","errors":["empty"],"maxRequestBytes":256,"maxResultBytes":512,
        "query":false,"requestFields":{"pixels":"List:Int"},"resultFields":{"channels":"Map:Int","code":"Text"},
        "retry":"read-only"})");
}
Value manifest() {
    return Value(Object{{"adapter",Value("palette-external")},{"protocol",Value("AURA-ADAPTER/1")},
        {"operations",Value(Object{{"summarize",op()}})}});
}
Value& operation(Value& m) {return obj(obj(m).at("operations")).at("summarize");}
void changed(const Text& key,Value replacement) {
    auto m=manifest();
    obj(operation(m)).at(key)=std::move(replacement);
    rejects([&]{validate_adapter_manifest(m);},key+" unexpectedly passed");
}
}
int main() {
    try {
        auto m=manifest();
        validate_adapter_manifest(m);
        auto d=read_descriptor(m,"summarize");
        check(d.requestFields.at("pixels")=="List:Int" && d.resultFields.at("channels")=="Map:Int","unrelated adapter data schema");
        rejects([&]{(void)read_descriptor(m,"send");},"undeclared operation accepted");
        auto wrong=m;
        obj(wrong).at("protocol")=Value("unknown");
        rejects([&]{validate_adapter_manifest(wrong);},"protocol mismatch accepted");
        changed("retry",Value("deduplicated"));
        changed("access",Value("write"));
        changed("query",Value("yes"));
        changed("requestFields",parse_json(R"({"pixels":"Shell"})"));
        changed("resultFields",parse_json(R"({"channels":"Int"})"));
        changed("errors",parse_json(R"(["ok"])"));
        changed("errors",parse_json(R"(["unknown"])"));
        changed("errors",parse_json(R"(["absent"])"));
        changed("errors",parse_json(R"(["empty","empty"])"));
        changed("maxResultBytes",Value(Int{2}));
        changed("maxRequestBytes",Value(Int{65537}));
        Capability cap{"palette-external","summarize","Req","Out","done",{{"maxBytes",Value(Int{300})}},d,"hash"};
        auto req=parse_json(R"({"pixels":[1,3,5]})");
        check(intent_violation(cap,{req}).empty(),"ordinary request");
        check(intent_violation(cap,{req,req})=="reject:intent-count","multiple intentions");
        rejects([&]{validate_capability_limit(d,18);},"unrepresentable fallback");
        const Value scope=parse_json(R"({"allowWrite":false,"maxBytes":64})");
        check(authorize_request(cap,scope,req).empty(),"grant scope refused");
        auto huge=parse_json(R"({"pixels":[10,20,30]})");
        obj(huge).at("pixels")=Value(Value::List(200,Value(Int{77})));
        check(intent_violation(cap,{huge})=="reject:intent-size","request descriptor limit");
        check(!authorize_request(cap,scope,huge).empty(),"request grant limit");
        auto ok=parse_json(R"({"channels":{"a":2},"code":"ok"})");
        auto unknown=neutral_result(d,"unknown");
        check(validate_reply(cap,scope,false,{"success",ok}).result==ok,"success changed");
        auto empty=neutral_result(d,"empty");
        check(validate_reply(cap,scope,false,{"refused",empty}).status=="refused","declared refusal rejected");
        auto blocked=[&](const Text& status,const Value& result) {
            auto r=validate_reply(cap,scope,false,{status,result});
            check(r.status=="unknown" && r.result==unknown,"invalid wire response was trusted: "+status);
        };
        blocked("success",Value("not-record"));
        blocked("success",parse_json(R"({"code":"ok","channels":[]})"));
        blocked("success",parse_json(R"({"code":"not-ok","channels":{}})"));
        blocked("refused",parse_json(R"({"code":"empty","channels":{"hidden":1}})"));
        blocked("refused",neutral_result(d,"unlisted"));
        blocked("absent",neutral_result(d,"absent"));
        blocked("alien",ok);
        auto longResult=ok;
        obj(obj(longResult).at("channels")).emplace(Text(80,'x'),Value(Int{0}));
        blocked("success",longResult);
        check(retry_permitted(cap,scope),"read retry");
        cap.descriptor.access="write";cap.descriptor.retry="deduplicated";cap.descriptor.query=true;
        check(!retry_permitted(cap,scope),"writer replayed on declaration alone");
        check(supports_query(cap),"registered lookup missing");
        check(!authorize_request(cap,scope,req).empty(),"readonly scope used to write");
        auto absent=neutral_result(cap.descriptor,"absent");
        check(validate_reply(cap,scope,true,{"absent",absent}).status=="absent","authoritative absence lost");
        check(validate_reply(cap,scope,false,{"absent",absent}).result==unknown,"absence admitted on submission");
        std::cout<<checks<<" generic descriptor, authority and wire-outcome checks passed\n";
        return 0;
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<"\n";return 1;
    }
}
