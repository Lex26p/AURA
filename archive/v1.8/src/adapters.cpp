#include "adapters.hpp"
#include "capability_catalog.hpp"
#include "file_adapter.hpp"
#include "payment_adapter.hpp"
#include "development.hpp"
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <set>

namespace aura {
namespace {
using Object = Value::Object;
using List = Value::List;
const Object& fields(const Value& v) { return std::get<Object>(v.data); }
const Text& str(const Object& o,const char* k) { return std::get<Text>(o.at(k).data); }
std::int64_t num(const Object& o,const char* k) { return std::get<std::int64_t>(o.at(k).data); }
void shape(const Object& o,std::initializer_list<const char*> names) {
    need(o.size()==names.size(),"unexpected owner configuration fields");
    for (auto k : names) need(o.count(k)!=0,"incomplete owner configuration");
}
bool hex(const Text& s,size_t n) {
    return s.size()==n && s.find_first_not_of("0123456789abcdef")==Text::npos;
}
bool absolute_path(const Text& s) {
    return !s.empty() && s.find('\0')==Text::npos && std::filesystem::u8path(s).is_absolute();
}
Text read_secret(const Text& path) {
    const auto native=std::filesystem::u8path(path);
    need(absolute_path(path) && std::filesystem::is_regular_file(std::filesystem::symlink_status(native)),
         "unavailable owner key file");
    std::ifstream in(native,std::ios::binary);
    std::array<char,66> data{};
    in.read(data.data(),data.size());
    const auto n=in.gcount();
    need(!in.bad() && (n==64 || (n==65 && data[64]=='\n')),"unavailable owner key");
    Text key(data.data(),64);
    need(hex(key,64),"invalid owner key format");
    return key;
}
Value bind_payment(const Capability& cap,const Value& config) {
    auto o=fields(config);
    shape(o,{"port","service","policy","keyFile","maxAmount"});
    const auto& svc=str(o,"service");
    need(svc.size()==36 && svc.substr(0,4)=="svc-" && hex(svc.substr(4),32),"invalid ledger identity");
    need(num(o,"port")>0 && num(o,"port")<=65535,"invalid loopback port");
    need(str(o,"policy")=="idempotent" || str(o,"policy")=="manual","unrecognized payment policy");
    need(num(o,"maxAmount")>0 && num(o,"maxAmount")<=num(cap.limits,"maxAmount"),"payment grant exceeds B");
    o.emplace("keyDigest",Value(hash_text(read_secret(str(o,"keyFile")))));
    return Value(std::move(o));
}
Value bind_file(const Capability& cap,const Value& config) {
    auto o=fields(config);
    shape(o,{"root","files","maxBytes"});
    const auto& files=std::get<List>(o.at("files").data);
    need(!files.empty() && files.size()<=64,"file grant needs 1..64 file names");
    std::set<Text> names;
    for (const auto& v : files) {
        const auto& name=std::get<Text>(v.data);
        need(portable_file_name(name) && names.insert(name).second,"invalid or repeated grant filename");
    }
    need(num(o,"maxBytes")>0 && num(o,"maxBytes")<=num(cap.limits,"maxBytes"),"file grant exceeds B");
    need(absolute_path(str(o,"root")),"file grant requires absolute root");
    o.emplace("rootIdentity",Value(file_root_identity(str(o,"root"))));
    return Value(std::move(o));
}
Value charge_scope(const Object& b) {
    return Value(Object{{"policy",b.at("policy")},{"maxAmount",b.at("maxAmount")}});
}
Value file_scope(const Object& b) {
    return Value(Object{{"files",b.at("files")},{"maxBytes",b.at("maxBytes")}});
}
Text file_authority(const Object& b,const Object& req) {
    const auto& names=std::get<List>(b.at("files").data);
    const auto& file=str(req,"path");
    if (!portable_file_name(file) || std::find(names.begin(),names.end(),req.at("path"))==names.end())
        return "file outside grant";
    return {};
}
Text payment_authority(const Object& b,const Object& req) {
    const auto amount=num(req,"amount");
    return amount>0 && amount<=num(b,"maxAmount") && !str(req,"order").empty()
        ? Text{} : "payment outside grant";
}
Value payment_empty(const Text& code) {
    return Value(Object{{"code",Value(code)},{"receipt",Value("")}});
}
Value file_empty(const Text& code) { return file_reply("unknown",code).result; }
AdapterReply payment(const Capability&,const Object& b,const Text& id,const Value& req,bool query) {
    try {
        const Text key=read_secret(str(b,"keyFile"));
        if (hash_text(key)!=str(b,"keyDigest")) return {"unknown",payment_empty("unknown")};
        const auto reply=exchange_payment({str(b,"service"),static_cast<int>(num(b,"port")),str(b,"policy"),key},
                                          id,req,query);
        const Text code=reply.status=="success"?"ok":reply.status=="refused"?"declined":reply.status;
        return {reply.status,Value(Object{{"receipt",Value(reply.receipt)},{"code",Value(code)}})};
    } catch (const std::exception&) {
        return {"unknown",payment_empty("unknown")};
    }
}
AdapterReply file(const Capability& cap,const Object& b,const Text&,const Value& req,bool query) {
    need(!query,"file adapter has no previous-result lookup");
    return access_file(str(b,"root"),str(b,"rootIdentity"),str(fields(req),"path"),cap.operation=="stat",
                       static_cast<size_t>(num(b,"maxBytes")));
}
bool safe_charge(const Object& b) { return str(b,"policy")=="idempotent"; }
bool safe_read(const Object&) { return true; }
struct Adapter {
    const char* kind;
    const char* operation;
    Value (*bind)(const Capability&,const Value&);
    Text (*authorize)(const Object&,const Object&);
    Value (*scope)(const Object&);
    bool (*retry)(const Object&);
    bool query;
    Value (*empty)(const Text&);
    AdapterReply (*invoke)(const Capability&,const Object&,const Text&,const Value&,bool);
};
const Adapter& implementation(const Capability& cap) {
    static const Adapter registry[]={
        {"payment-v1","charge",bind_payment,payment_authority,charge_scope,safe_charge,true,payment_empty,payment},
        {"file-v1","read",bind_file,file_authority,file_scope,safe_read,false,file_empty,file},
        {"file-v1","stat",bind_file,file_authority,file_scope,safe_read,false,file_empty,file}
    };
    for (const auto& a:registry) if (cap.adapter==a.kind && cap.operation==a.operation) return a;
    throw std::runtime_error("adapter implementation unavailable");
}
}
Value bind_adapter(const Capability& cap,const Value& config) {
    return implementation(cap).bind(cap,config);
}
Text authorize_request(const Capability& cap,const Value& binding,const Value& request) {
    return implementation(cap).authorize(fields(binding),fields(request));
}
Value public_scope(const Capability& cap,const Value& binding) {
    return implementation(cap).scope(fields(binding));
}
bool retry_permitted(const Capability& cap,const Value& binding) {
    return implementation(cap).retry(fields(binding));
}
bool supports_query(const Capability& cap) { return implementation(cap).query; }
Value empty_adapter_result(const Capability& cap,const Text& code) { return implementation(cap).empty(code); }
AdapterReply invoke_adapter(const Capability& cap,const Value& binding,const Text& id,const Value& request,bool query) {
    const auto& physical=implementation(cap);
    need(!query || physical.query,"adapter has no previous-result lookup");
    need(physical.authorize(fields(binding),fields(request)).empty(),"request outside grant");
    return physical.invoke(cap,fields(binding),id,request,query);
}
}
