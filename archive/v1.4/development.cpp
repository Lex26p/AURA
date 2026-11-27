#include "development.hpp"
#include "validation.hpp"
#include <sstream>
namespace aura {
namespace {
Text prefix(const Text& sid) {return "session/"+name(sid)+"/";}
Value::Object& fields(Value& v) {return std::get<Value::Object>(v.data);}
Text read_word(const Text& line,size_t& pos) {
    pos=line.find_first_not_of(' ',pos);
    if(pos==Text::npos) return {};
    const auto end=line.find(' ',pos);
    auto word=line.substr(pos,end-pos);
    pos=end;
    return word;
}
Text read_target(const Text& line, size_t& pos) {
    pos = line.find_first_not_of(' ',pos);
    need(pos != Text::npos,"expected model target");
    if (line[pos] != '"') return read_word(line,pos);
    const size_t begin = pos++;
    // Find just the boundary; the common value parser validates and decodes the string.
    while (pos < line.size()) {
        const char c = line[pos++];
        if (c == '\\' && pos < line.size()) {
            ++pos;
        } else if (c == '"') {
            need(pos < line.size() && line[pos] == ' ',"expected space after quoted target");
            auto value = parse_json(line.substr(begin,pos-begin));
            auto target = std::get<Text>(std::move(value.data));
            need(!target.empty(),"expected nonempty model target");
            return target;
        }
    }
    throw std::runtime_error("unterminated quoted target");
}
Text id_for(const Project& p,const Text& k) {
    return hash_text(json(Value(Value::List{Value("AURA14"),Value(p.at(k+"base")),Value(p.at(k+"basehash")),Value(p.at(k+"draft"))})));
}
void log(Project& p,const Text& k,const Text& actor,const Text& action,const Text& result) {
    p.at(k+"history")+=json(Value(Value::Object{{"actor",Value(actor)},{"action",Value(action)},{"result",Value(result)}}))+"\n";
}
Text respond(Project& p,const Text& k,const Text& request) {
    size_t i=0;
    const auto cmd=read_word(request,i);
    if(cmd=="GET" || cmd=="STATUS" || cmd=="CHECK") {
        need(read_word(request,i).empty(),"unexpected arguments");
        if(cmd=="GET") return "goal="+p.at(k+"goal")+"\nbase="+p.at(k+"base")+"\nmodel="+p.at(k+"draft")+
            "\ncommands=GET | STATUS | DEFINE function {params,returns} | BODY function expression | NEXT event expression | OUT event expression | CHECK";
        if(cmd=="STATUS") return "status="+p.at(k+"status")+" candidate="+p.at(k+"verified");
        need(p.at(k+"status")!="ACCEPTED","session already accepted");
        auto check=assess(parse_json(p.at(k+"draft")));
        p.at(k+"verified")=check.admissible?id_for(p,k):"";
        p.at(k+"status")=check.admissible?"READY":"REJECTED";
        return check.report+"\n"+p.at(k+"status")+(check.admissible?" candidate="+p.at(k+"verified"):"");
    }
    need(cmd=="DEFINE" || cmd=="BODY" || cmd=="NEXT" || cmd=="OUT","unavailable development operation");
    need(p.at(k+"status")!="ACCEPTED","session already accepted");
    const auto target=read_target(request,i);
    need(i!=Text::npos,"expected JSON payload");
    auto patch=parse_json(request.substr(i));
    auto draft=parse_json(p.at(k+"draft"));
    if(cmd=="DEFINE" || cmd=="BODY") {
        auto& functions=fields(fields(draft).at("functions"));
        if(cmd=="DEFINE") {
            auto& sig=fields(patch);
            need(sig.size()==2 && sig.count("params") && sig.count("returns"),"expected params and returns");
            if(functions.count(target)) {
                auto old=functions.at(target); fields(old).erase("body");
                need(old==patch,"function already defined with different signature");
            } else functions.emplace(target,std::move(patch));
        } else fields(functions.at(target))["body"]=std::move(patch);
    } else {
        auto& event=fields(fields(fields(draft).at("events")).at(target));
        event[cmd=="NEXT"?"next":"out"]=std::move(patch);
    }
    auto wire=json(draft);
    if(wire!=p.at(k+"draft")) {
        p.at(k+"draft")=std::move(wire);
        p.at(k+"verified").clear(); p.at(k+"status")="DRAFT";
    }
    return "draft="+hash_text(p.at(k+"draft"))+" status="+p.at(k+"status");
}
}
void new_session(Project& p,const Text& sid,const Text& provider,const Text& goal,const Value* target) {
    const auto k=prefix(sid);
    need(!p.count(k+"base") && !provider.empty() && !goal.empty(),"expected new session, provider and goal");
    const auto base=p.at("head");
    const auto& source=base=="-"?p.at("catalog"):p.at("rev/"+base);
    auto draft=parse_json(source);
    if(target) fields(draft).at("contract")=*target;
    p[k+"base"]=base; p[k+"basehash"]=hash_text(source); p[k+"goal"]=goal; p[k+"actor"]=provider;
    p[k+"draft"]=json(draft);p[k+"status"]="DRAFT";p[k+"verified"]="";p[k+"history"]="";
    log(p,k,"owner","OPEN",json(Value(Value::Object{{"goal",Value(goal)},{"provider",Value(provider)},{"base",Value(base)},
        {"basehash",Value(p.at(k+"basehash"))},{"contract",fields(draft).at("contract")}})));
}
Text development_history(const Project& p,const Text& sid) {return p.at(prefix(sid)+"history");}
Text development_request(Project& p,const Text& sid,const Text& request) {
    const auto k=prefix(sid);const auto& actor=p.at(k+"actor");
    Text reply;
    try {reply=respond(p,k,request);} catch(const std::exception& e){reply="DENIED "+Text(e.what());}
    log(p,k,actor,request,reply);
    return reply;
}
Text accept(Project& p,const Text& sid,const Text& hash,const Text& revision) {
    const auto k=prefix(sid), rev=name(revision);
    need(p.at(k+"base")==p.at("head"),"stale base");
    need(!p.count("rev/"+rev),"revision already exists");
    need(p.at(k+"status")=="READY" && hash==p.at(k+"verified") && hash==id_for(p,k),"expected checked candidate hash");
    const auto& wire=p.at(k+"draft");
    const auto check=assess(parse_json(wire));
    need(check.admissible,"independent recheck failed");
    p["rev/"+rev]=wire;p["parent/"+rev]=p.at(k+"base");p["origin/"+rev]=sid;
    p["assessment/"+rev]=check.report;p.at("head")=p.at("active")=rev;p.at(k+"status")="ACCEPTED";
    log(p,k,"owner","ADMIT "+hash,rev);
    return "accepted="+rev+" candidate="+hash;
}
}
