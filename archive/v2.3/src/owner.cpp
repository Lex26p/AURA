#include "owner.hpp"
#include "development.hpp"
#include "lifecycle.hpp"
#include "resolution.hpp"
#include <climits>

namespace aura {
namespace {
using O=Value::Object;
using L=Value::List;
const O& object(const Value& v){return std::get<O>(v.data);}
const Text& str(const O& o,const char* k){return std::get<Text>(o.at(k).data);}
bool is_hex(const Text& s,size_t length){
    return s.size()==length && s.find_first_not_of("0123456789abcdef")==Text::npos;
}
bool useful(const Text& s,size_t max){
    return !s.empty() && s.size()<=max && s.find_first_not_of(" \t\r\n")!=Text::npos &&
           s.find('\0')==Text::npos;
}
Text consequence(const Text& choice){
    if(choice=="decline")return "leave-open";
    if(choice=="evidence")return "attach-materials";
    if(choice=="writeoff")return "consume-held-stock-as-internal-loss";
    if(choice=="retry-compensation")return "authorize-one-local-release-attempt";
    throw std::runtime_error("owner: unrecognized internal action");
}
void check_time(const Text& s){
    need(s.size()==20 && s[4]=='-' && s[7]=='-' && s[10]=='T' && s[13]==':' && s[16]==':' && s[19]=='Z',
         "owner: expected UTC time YYYY-MM-DDTHH:MM:SSZ");
    auto num=[&](size_t start,size_t n){auto v=s.substr(start,n);
        need(v.find_first_not_of("0123456789")==Text::npos,"owner: invalid time");return std::stoi(v);};
    int y=num(0,4),m=num(5,2),day=num(8,2);
    int days[]={0,31,28,31,30,31,30,31,31,30,31,30,31};
    if(y%4==0 && (y%100!=0 || y%400==0))days[2]=29;
    need(y>=1970 && m>=1 && m<=12 && day>=1 && day<=days[m] && num(11,2)<24 && num(14,2)<60 && num(17,2)<60,
         "owner: invalid UTC calendar time");
}
Text signed_digest(const O& body){
    return hash_text(json(Value(L{Value("AURA23-OWNER-SIGNED-V1"),Value(body)})));
}
Value sign(const Project& p,O body,const Value& key){
    need(str(object(key),"n")==p.at("owner/modulus"),"owner: key does not match enrolled authority");
    body.emplace("signature",Value(owner_signature(key,signed_digest(body))));
    return Value(std::move(body));
}
void verify(const Project& p,const O& envelope){
    auto body=envelope;const auto sig=str(body,"signature");body.erase("signature");
    need(is_hex(sig,512) && owner_verify(p.at("owner/modulus"),signed_digest(body),sig),"owner: invalid signature");
}
void verify_grant(const Project& p,const Text& inst,const Text& op,const Text& sid,const Value& grant){
    const auto& g=object(grant);
    need(g.size()==9 && str(g,"kind")=="delegate-query" && str(g,"instance")==inst &&
         str(g,"operation")==op && str(g,"session")==sid && str(g,"owner")==p.at("owner/identity") &&
         str(g,"deployment")==p.at("external/instance") && is_hex(str(g,"revisionHash"),64),"owner: delegation scope mismatch");
    auto gen=std::get<std::int64_t>(g.at("generation").data);
    need(gen>0 && p.at("owner/delegation/"+std::to_string(gen))==json(grant),"owner: unissued delegation");
    verify(p,g);
}
}
Text owner_hex(const unsigned char* data,std::size_t n){
    constexpr char alphabet[]="0123456789abcdef";
    Text out;out.reserve(2*n);
    for(size_t i=0;i<n;++i){out+=alphabet[data[i]>>4];out+=alphabet[data[i]&15];}return out;
}
Bytes owner_bytes(const Text& s){
    need(!s.empty() && s.size()<=1024 && s.size()%2==0 && is_hex(s,s.size()),"owner: invalid key or digest encoding");
    auto digit=[](char c){return c>='a'?c-'a'+10:c-'0';};
    Bytes out;out.reserve(s.size()/2);
    for(size_t i=0;i<s.size();i+=2)out.push_back(static_cast<unsigned char>(digit(s[i])*16+digit(s[i+1])));
    return out;
}
void owner_bind(Project& p,const Text& identity,const Value& publicKey){
    const auto& k=object(publicKey);
    need(!p.count("owner/identity") && !p.count("service/instance") && p.count("external/instance"),
         "owner: enrollment requires a deployed project before service start");
    need(k.size()==1 && is_hex(str(k,"n"),512) && str(k,"n").front()>='8' &&
         Text("13579bdf").find(str(k,"n").back())!=Text::npos,"owner: expected a public RSA-2048 modulus");
    p["owner/identity"]=name(identity);p["owner/modulus"]=str(k,"n");
}
void verify_owner_decision(const Project& p,const Text& inst,const Value& decision){
    const auto& d=object(decision);
    need(d.size()==16 && str(d,"kind")=="owner" && str(d,"actor")==p.at("owner/identity") &&
         str(d,"instance")==inst && str(d,"deployment")==p.at("external/instance") &&
         is_hex(str(d,"revisionHash"),64) && is_hex(str(d,"operation"),64) && is_hex(str(d,"basis"),64) &&
         std::get<std::int64_t>(d.at("originSegment").data)>0 &&
         str(d,"consequences")==consequence(str(d,"choice")),"owner: decision context or consequences mismatch");
    name(str(d,"id"));name(str(d,"revision"));check_time(str(d,"time"));
    need(useful(str(d,"reason"),512),"owner: missing or oversized reason");
    const auto& refs=std::get<L>(d.at("materials").data);
    need(!refs.empty() && refs.size()<=8,"owner: expected one to eight evidence references");
    for(const auto& ref:refs)need(useful(std::get<Text>(ref.data),384),"owner: empty or oversized evidence reference");
    verify(p,d);
}
Value sign_owner_decision(const Project& p,const LifeRuntime& m,const Text& operation,const Value& draft,const Value& key){
    O d=object(draft);
    need(d.size()==5 && d.count("id") && d.count("choice") && d.count("reason") && d.count("materials") && d.count("time"),
         "owner: decision draft requires id, choice, reason, materials and time");
    const auto record=resolution_case(p,m,operation);const auto& c=object(record);
    d["kind"]=Value("owner");d["actor"]=Value(p.at("owner/identity"));d["operation"]=Value(operation);
    d["instance"]=Value(m.instance);d["deployment"]=Value(m.deployment);d["revision"]=c.at("revision");
    d["revisionHash"]=c.at("revisionHash");d["originSegment"]=c.at("originSegment");
    d["basis"]=Value(hash_text(json(record)));d["consequences"]=Value(consequence(str(d,"choice")));
    auto signedCommand=sign(p,std::move(d),key);verify_owner_decision(p,m.instance,signedCommand);return signedCommand;
}
Value enable_query_actor(Project& p,const LifeRuntime& m,const Text& sid,const Text& op,const Value& key){
    name(sid);need(p.count("session/"+sid+"/actor"),"owner: unknown AI session");
    const auto record=resolution_case(p,m,op);const auto& c=object(record);
    need(str(c,"phase")=="review","owner: only an unresolved review can be delegated");
    const int seq=p.count("owner/delegation-count")?integer(p.at("owner/delegation-count"),INT_MAX):0;
    need(seq<INT_MAX,"owner: delegation counter exhausted");const auto n=std::to_string(seq+1);
    O g{{"kind",Value("delegate-query")},{"owner",Value(p.at("owner/identity"))},{"session",Value(sid)},
        {"operation",Value(op)},{"instance",Value(m.instance)},{"deployment",Value(m.deployment)},
        {"revisionHash",c.at("revisionHash")},{"generation",Value(static_cast<std::int64_t>(seq+1))}};
    auto grant=sign(p,std::move(g),key);p["owner/delegation/"+n]=json(grant);
    verify_grant(p,m.instance,op,sid,grant);p["owner/delegation-count"]=p["owner/query-active"]=n;return grant;
}
Value current_query_grant(const Project& p,const Text& inst,const Text& sid,const Text& op){
    need(p.count("owner/query-active"),"owner: no active AI query grant");
    auto grant=parse_json(p.at("owner/delegation/"+p.at("owner/query-active")));
    verify_grant(p,inst,op,sid,grant);return grant;
}
void verify_query_actor(const Project& p,const Text& inst,const Text& op,const Value& command){
    const auto& q=object(command);const auto& actor=str(q,"actor");
    const auto grant=q.find("delegation");
    if(actor=="owner-cli"){
        need(grant==q.end() || grant->second==Value(false),"owner: unexpected delegation for local operator");
        return;
    }
    need(actor.compare(0,3,"ai/")==0 && grant!=q.end(),"owner: unauthorized query actor");
    verify_grant(p,inst,op,name(actor.substr(3)),grant->second);
}
}
