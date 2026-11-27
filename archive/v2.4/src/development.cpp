#include "development.hpp"
#include "data_api.hpp"
#include "validation.hpp"
#include "inspection.hpp"
#include "run.hpp"
#include "registry.hpp"
#include "lifecycle.hpp"
#include "owner.hpp"
#include "resolution.hpp"
#include "late_query.hpp"
#include <climits>
#include <algorithm>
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
    return hash_text(json(Value(Value::List{Value("AURA23"),Value(p.at(k+"base")),Value(p.at(k+"basehash")),Value(p.at(k+"registered")),Value(p.at(k+"draft"))})));
}
void log(Project& p,const Text& k,const Text& actor,const Text& action,const Text& result) {
    p.at(k+"history")+=json(Value(Value::Object{{"actor",Value(actor)},{"action",Value(action)},{"result",Value(result)}}))+"\n";
}
Text respond(Store& store,Project& p,const Text& k,const Text& request) {
    size_t i=0;
    const auto cmd=read_word(request,i);
    if(cmd.compare(0,5,"DATA-")==0)
        return adf::data_development(store,p,k.substr(8,k.size()-9),request);
    need(!p.count(k+"dataOnly"),"use the data development interface for this session");
    if(cmd=="CASES" || cmd=="RECONCILE"){
        const auto sid=k.substr(8,k.size()-9);
        auto instance=read_word(request,i);
        if(cmd=="CASES"){
            need(read_word(request,i).empty(),"expected CASES instance");
            Value::List result;
            Text delegated;
            if(p.count("owner/query-active")){
                auto grant=parse_json(p.at("owner/delegation/"+p.at("owner/query-active")));
                const auto& fields=std::get<Value::Object>(grant.data);
                if(fields.at("session")==Value(sid) && fields.at("instance")==Value(instance))
                    delegated=std::get<Text>(fields.at("operation").data);
            }
            const auto cases=resolution_cases(p,life_runtime(p,instance));
            for(const auto& [op,record]:cases){
                const auto& c=std::get<Value::Object>(record.data);
                const auto& cause=std::get<Value::Object>(c.at("cause").data);
                if(delegated!=op && (!cause.count("producer") || cause.at("producer")!=Value(sid)))continue;
                result.emplace_back(Value::Object{{"operation",Value(op)},{"order",c.at("order")},{"financial",c.at("financial")},{"phase",c.at("phase")}});
            }
            return json(Value(std::move(result)));
        }
        const auto op=read_word(request,i), attempt=read_word(request,i);
        need(!attempt.empty() && read_word(request,i).empty(),"expected RECONCILE instance operation attempt");
        auto grant=current_query_grant(p,instance,sid,op);
        return run_late_query(store,p,instance,op,attempt,"ai/"+sid,grant);
    }
    if(cmd=="SIGNAL"){
        need(p.count("service/aiProducer"),"no owner-issued event producer grant");
        const auto permission=parse_json(p.at("service/aiProducer"));
        const auto& grant=std::get<Value::Object>(permission.data);
        const auto app=read_word(request,i), seq=read_word(request,i), entry=read_word(request,i);
        need(prefix(std::get<Text>(grant.at("session").data))==k && grant.at("instance")==Value(app) && grant.at("entry")==Value(entry)
            && grant.at("revision")==Value(life_runtime(p,app).revision),"outside event producer grant");
        need(i!=Text::npos,"expected event payload");
        auto candidate=p;
        auto reply=life_submit(candidate,app,"ai",integer(seq,INT_MAX),entry,parse_json(request.substr(i)));
        p=std::move(candidate);
        return reply;
    }
    if(cmd=="CATALOG"){
        need(read_word(request,i).empty(),"unexpected arguments");
        return p.at(k+"registered");
    }
    if(cmd=="ACCESS") {
        need(read_word(request,i).empty(),"unexpected arguments");
        return grants(p,p.at(k+"base"));
    }
    if(cmd=="COMPARE") {
        need(i!=Text::npos,"expected a JSON trace");
        const auto trace=parse_json(request.substr(i));
        const auto mark=p.find(k+"mark");
        const auto base=p.at(k+"base");
        need(mark!=p.end() || base!="-","MARK a typed alternative first");
        const auto& baseline=mark!=p.end()?mark->second:p.at("rev/"+base);
        auto catalog=parse_json(p.at(k+"registered"));
        return compare(checked_model(parse_json(baseline),catalog),checked_model(parse_json(p.at(k+"draft")),catalog),trace);
    }
    if(cmd=="GUIDE" || cmd=="ANALYZE" || cmd=="MARK") {
        need(read_word(request,i).empty(),"unexpected arguments");
        if(cmd=="GUIDE") return computation_guide();
        const auto& wire=p.at(k+"draft");
        auto app=checked_model(parse_json(wire),parse_json(p.at(k+"registered")));
        if(cmd=="ANALYZE") return analyze(app);
        need(p.at(k+"status")!="ACCEPTED","session already accepted");
        p[k+"mark"]=wire;
        return "MARKED model-sha256="+hash_text(wire);
    }
    if(cmd=="GET" || cmd=="STATUS" || cmd=="CHECK") {
        need(read_word(request,i).empty(),"unexpected arguments");
        if(cmd=="GET") return "goal="+p.at(k+"goal")+"\nbase="+p.at(k+"base")+"\nmodel="+p.at(k+"draft")+
            "\ncommands=GET | CATALOG | ACCESS | LINK alias {adapter,operation} | USE event \"capability\" | STATUS | DEFINE function {\"params\":[[\"name\",\"Int\"]],\"returns\":\"Int\"} | BODY function expression | NEXT event expression | OUT event expression | INTENTS event expression | ROUTES route-object | PLAN tasks-array | GUIDE | ANALYZE | MARK | COMPARE trace | CHECK";
        if(cmd=="STATUS") return "status="+p.at(k+"status")+" candidate="+p.at(k+"verified");
        need(p.at(k+"status")!="ACCEPTED","session already accepted");
        auto check=assess(parse_json(p.at(k+"draft")),parse_json(p.at(k+"registered")));
        p.at(k+"verified")=check.admissible?id_for(p,k):"";
        p.at(k+"status")=check.admissible?"READY":"REJECTED";
        return check.report+"\n"+p.at(k+"status")+(check.admissible?" candidate="+p.at(k+"verified"):"");
    }
    if(cmd=="ROUTES"){
        need(i!=Text::npos && p.at(k+"status")!="ACCEPTED","expected editable service routes");
        auto routes=parse_json(request.substr(i));
        need(std::holds_alternative<Value::Object>(routes.data),"ROUTES expects a route dictionary");
        auto draft=parse_json(p.at(k+"draft"));
        fields(fields(draft).at("service")).at("routes")=std::move(routes);
        const auto wire=json(draft);
        if(wire!=p.at(k+"draft")) {
            p.at(k+"draft")=wire;p.at(k+"verified").clear();p.at(k+"status")="DRAFT";
        }
        return "draft="+hash_text(wire)+" status="+p.at(k+"status");
    }
    if(cmd=="PLAN"){
        need(i!=Text::npos && p.at(k+"status")!="ACCEPTED","expected editable task plan");
        const auto tasks=parse_json(request.substr(i));
        need(std::holds_alternative<Value::List>(tasks.data),"PLAN expects a JSON array of tasks");
        auto draft=parse_json(p.at(k+"draft"));
        auto& policy=fields(fields(draft).at("parallel"));
        const auto limit=std::get<std::int64_t>(policy.at("pending").data);
        need(limit>=1 && limit<=128 && std::get<Value::List>(tasks.data).size()<=static_cast<size_t>(limit),"pending task limit");
        policy.at("tasks")=tasks;
        const auto wire=json(draft);
        if(wire!=p.at(k+"draft")){
            p.at(k+"draft")=wire;p.at(k+"verified").clear();p.at(k+"status")="DRAFT";
        }
        return "draft="+hash_text(wire)+" status="+p.at(k+"status");
    }
    need(cmd=="DEFINE" || cmd=="BODY" || cmd=="NEXT" || cmd=="OUT" || cmd=="INTENTS" || cmd=="USE" || cmd=="LINK","unavailable development operation");
    need(p.at(k+"status")!="ACCEPTED","session already accepted");
    const auto target=read_target(request,i);
    need(i!=Text::npos,"expected JSON payload");
    auto patch=parse_json(request.substr(i));
    auto draft=parse_json(p.at(k+"draft"));
    if(cmd=="LINK"){
        need(p.at(k+"base")=="-","accepted capability declarations are immutable");
        const auto original=parse_json(p.at("catalog"));
        const auto& slot=std::get<Value::Object>(std::get<Value::Object>(
            std::get<Value::Object>(original.data).at("capabilities").data).at(target).data);
        need(slot.at("adapter")==Value("") && slot.at("operation")==Value(""),"owner did not leave this slot open");
        const auto& selection=fields(patch);
        need(selection.size()==2 && selection.count("adapter") && selection.count("operation"),
             "LINK expects adapter and operation");
        const auto id=std::get<Text>(selection.at("adapter").data);
        const auto op=std::get<Text>(selection.at("operation").data);
        auto registered=parse_json(p.at(k+"registered"));
        auto& adapters=fields(registered);
        need(adapters.count(id) && fields(fields(adapters.at(id)).at("operations")).count(op),
             "unregistered operation");
        auto& declaration=fields(fields(fields(draft).at("capabilities")).at(target));
        declaration.at("adapter")=Value(id);
        declaration.at("operation")=Value(op);
    } else if(cmd=="DEFINE" || cmd=="BODY") {
        auto& functions=fields(fields(draft).at("functions"));
        if(cmd=="DEFINE") {
            check_signature(patch,fields(draft).at("types"));
            auto found=functions.find(target);
            if(found!=functions.end()) {
                const auto& old=fields(found->second);
                if(old.count("body")) fields(patch).emplace("body",old.at("body"));
            }
            functions.insert_or_assign(target,std::move(patch));
        } else fields(functions.at(target))["body"]=std::move(patch);
    } else {
        auto& event=fields(fields(fields(draft).at("events")).at(target));
        if(cmd=="USE"){
            need(event.count("choices")!=0,"event has no owner-declared choices");
            const auto& choices=std::get<Value::List>(event.at("choices").data);
            need(std::holds_alternative<Text>(patch.data) &&
                 std::find(choices.begin(),choices.end(),patch)!=choices.end(),"capability outside event choices");
            need(fields(fields(draft).at("capabilities")).count(std::get<Text>(patch.data))!=0,"undeclared capability");
            event["capability"]=std::move(patch);
        } else {
            if(cmd=="INTENTS") need(event.count("capability")!=0,"select an owner-declared capability first");
            event[cmd=="NEXT"?"next":cmd=="OUT"?"out":"intents"]=std::move(patch);
        }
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
    if(source.empty()){
        need(!target && base=="-","data-only development requires a fresh project");
        p[k+"base"]=base;p[k+"actor"]=provider;p[k+"goal"]=goal;p[k+"dataOnly"]="1";p[k+"history"]="";
        log(p,k,"owner","OPEN",json(Value(Value::Object{{"goal",Value(goal)},{"provider",Value(provider)},{"domain",Value("data")}})));
        return;
    }
    auto draft=parse_json(source);
    if(target) fields(draft).at("contract")=*target;
    p[k+"registered"]=json(registered_catalog(p));
    p[k+"base"]=base; p[k+"basehash"]=hash_text(source); p[k+"goal"]=goal; p[k+"actor"]=provider;
    p[k+"draft"]=json(draft);p[k+"status"]="DRAFT";p[k+"verified"]="";p[k+"history"]="";
    log(p,k,"owner","OPEN",json(Value(Value::Object{{"goal",Value(goal)},{"provider",Value(provider)},{"base",Value(base)},
        {"basehash",Value(p.at(k+"basehash"))},{"contract",fields(draft).at("contract")}})));
}
Text development_history(const Project& p,const Text& sid) {
    const auto k=prefix(sid);
    const auto recent=p.find(k+"signals");
    return p.at(k+"history")+(recent==p.end()?Text{}:recent->second);
}
Text development_request(Store& store,Project& p,const Text& sid,const Text& request) {
    const auto k=prefix(sid);const auto actor=p.at(k+"actor");
    Text reply;
    try {reply=respond(store,p,k,request);} catch(const std::exception& e){reply="DENIED "+Text(e.what());}
    size_t pos=0;
    const Text runtimeCommand=read_word(request,pos);
    if(runtimeCommand=="SIGNAL" || runtimeCommand=="RECONCILE" || runtimeCommand=="CASES"){
        // Service receipts keep accepted events. Repeated ingress must not fill the design audit.
        auto& recent=p[k+"signals"];
        const auto action=request.size()<=8192?request:"SIGNAL sha256="+hash_text(request);
        recent+=json(Value(Value::Object{{"actor",Value(actor)},{"action",Value(action)},{"result",Value(reply)}}))+"\n";
        if(std::count(recent.begin(),recent.end(),'\n')>32)recent.erase(0,recent.find('\n')+1);
    } else if(runtimeCommand.compare(0,5,"DATA-")==0){
        const Text trace=reply.size()>8192?"sha256="+hash_text(reply):reply;
        log(p,k,actor,request,trace);
    } else log(p,k,actor,request,reply);
    return reply;
}
Text accept(Project& p,const Text& sid,const Text& hash,const Text& revision) {
    const auto k=prefix(sid), rev=name(revision);
    need(p.at(k+"base")==p.at("head"),"stale base");
    need(!p.count("rev/"+rev),"revision already exists");
    need(p.at(k+"status")=="READY" && hash==p.at(k+"verified") && hash==id_for(p,k),"expected checked candidate hash");
    const auto& wire=p.at(k+"draft");
    const auto check=assess(parse_json(wire),parse_json(p.at(k+"registered")));
    need(check.admissible,"independent recheck failed");
    p["revcatalog/"+rev]=p.at(k+"registered");
    p["rev/"+rev]=wire;p["parent/"+rev]=p.at(k+"base");p["origin/"+rev]=sid;
    p["assessment/"+rev]=check.report;p.at("head")=p.at("active")=rev;p.at(k+"status")="ACCEPTED";
    log(p,k,"owner","ADMIT "+hash,rev);
    return "accepted="+rev+" candidate="+hash;
}
}
