#include "lifecycle.hpp"
#include "obligation_validation.hpp"
#include "resolution.hpp"
#include "late_query.hpp"
#include "resolution_validation.hpp"
#include "adapters.hpp"
#include "effects.hpp"
#include "parallel_validation.hpp"
#include "registry.hpp"
#include <algorithm>
#include <climits>
#include <set>
#include <tuple>

namespace aura {
namespace {
using Obj=Value::Object;
using List=Value::List;
using Int=std::int64_t;
constexpr int history_limit=256;
Text checkpoint_digest(const Project&,const LifeRuntime&);
const Obj& obj(const Value& v){return std::get<Obj>(v.data);}
const Text& str(const Obj& o,const char* k){return std::get<Text>(o.at(k).data);}
int num(const Obj& o,const char* k){
    const auto n=std::get<Int>(o.at(k).data);need(n>=0 && n<=INT_MAX,"invalid service counter");
    return static_cast<int>(n);
}
Value nval(int n){return Value(static_cast<Int>(n));}
bool flag(const Obj& o,const char* k){return std::get<bool>(o.at(k).data);}
Text key(const Text& inst){return "live/"+name(inst)+"/";}
Obj get(const Project& p,const Text& k){return obj(parse_json(p.at(k)));}
void put(Project& p,const Text& k,const Obj& o){p[k]=json(Value(o));}
int integer_at(const Project& p,const Text& k){return integer(p.at(k),INT_MAX);}
void writable(const Project& p){need(!p.count("offline"),"offline project is read-only");}
void exists(const Project& p,const Text& inst){
    need(p.at("service/instance")==inst && p.count(key(inst)+"rev"),"unknown service instance");
}
bool source_ok(const Text& src){return src=="user" || src=="ai" || src=="component";}
Text hash_list(List list){return hash_text(json(Value(std::move(list))));}
Text event_id(const LifeRuntime& m,const Text& source,int seq,const Text& route,const Value& input,const Text& producer){
    List identity{Value("AURA23-INPUT"),Value(m.deployment),Value(m.instance),Value(m.revision),
                  Value(m.revisionHash),Value(source),nval(seq),Value(route),input};
    if(source=="ai")identity.emplace_back(name(producer));
    return hash_list(std::move(identity));
}
Text result_id(const Text& task){return hash_list({Value("AURA23-RESULT"),Value(task)});}
Value neutral(){return Value(false);}
Obj status(const Text& s){return {{"status",Value(s)}};}
Text bounded_error(const std::exception& e){
    Text message=e.what();
    return message.size()<=256 ? message : "resource-limit";
}
Text task_key(const Text& k,const Text& id){return k+"task/"+name(id);}
Text root_key(const Text& k,int root){return k+"root/"+std::to_string(root);}
Text pub_key(const Text& k,int pos){return k+"pub/"+std::to_string(pos);}
Obj snapshot_grants(const Project& p,const LifeRuntime& m,const Text& entry) {
    Obj claims;
    std::set<Text> seen;
    std::vector<Text> visit{entry};
    while(!visit.empty()){
        auto route=visit.back();visit.pop_back();
        if(!seen.insert(route).second)continue;
        const auto& def=m.service.routes.at(route);
        if(!def.call.empty() && !claims.count(def.call)){
            const bool current=p.count(authority_prefix(m.revision,def.call)+"active")>0;
            claims.emplace(def.call,current?current_authority(p,m.revision,def.call):neutral());
        }
        for(const auto& edge:def.emit)visit.push_back(edge.second);
    }
    need(json(Value(claims)).size()<=8192,"service: grant snapshot limit");
    return claims;
}
void verify_claims(const Project& p,const LifeRuntime& m,const Obj& record){
    const auto& claims=obj(record.at("grants"));
    for(const auto& [alias,grant]:claims){
        const auto& cap=m.app.capabilities.at(alias);
        if(grant==neutral())continue;
        const auto& proof=obj(grant);
        auto generation=num(proof,"generation");
        need(generation>0 && p.at(authority_prefix(m.revision,alias)+"issued/"+std::to_string(generation))==json(grant) &&
             str(proof,"revision")==m.revision && str(proof,"revisionHash")==m.revisionHash &&
             str(proof,"capability")==alias && str(proof,"adapter")==cap.adapter &&
             str(proof,"operation")==cap.operation && str(proof,"manifestHash")==cap.manifestHash,
             "service: invalid historical grant");
    }
}
Obj make_task(const LifeRuntime& m,const Obj& root,const Text& route,const Text& path,const Text& parent,
              const Text& field,const Value& input,int depth){
    const auto& def=m.service.routes.at(route);
    const auto& event=str(root,"event");
    const auto id=hash_list({Value("AURA23-TASK"),Value(event),Value(path),Value(route),
                            Value(parent),Value(field),input});
    Value auth=def.call.empty()?neutral():obj(root.at("grants")).at(def.call);
    return {{"id",Value(id)},{"event",Value(event)},{"root",root.at("root")},{"route",Value(route)},
            {"path",Value(path)},{"depth",nval(depth)},{"parent",Value(parent)},{"field",Value(field)},
            {"cause",Value(parent.empty()?event:result_id(parent))},{"input",input},{"authority",std::move(auth)},
            {"phase",Value("queued")},{"uncertain",Value(false)},{"started",Value(false)}};
}
LifeTask task_from(const Obj& o){
    LifeTask t;t.id=str(o,"id");t.route=str(o,"route");t.phase=str(o,"phase");t.path=str(o,"path");t.parent=str(o,"parent");
    t.root=num(o,"root");t.depth=num(o,"depth");t.input=o.at("input");t.authority=o.at("authority");t.uncertain=flag(o,"uncertain");
    return t;
}
struct Counts {int pending=0,active=0,roots=0,reserved=0,used=0,heldHistory=0;};
Counts counts(const LifeRuntime& m,const std::vector<LifeTask>& tasks){
    Counts c;
    struct Use{int total=0,published=0,weight=0;};std::map<int,Use> byRoot;
    for(const auto& t:tasks){
        auto& r=byRoot[t.root];++r.total;++c.used;
        if(t.depth==0)r.weight=static_cast<int>(m.service.worstCase.at(t.route));
        if(t.phase=="published")++r.published;else ++c.pending;
        if(t.phase=="started")++c.active;
    }
    c.heldHistory=c.used;
    for(const auto& [ordinal,r]:byRoot){
        (void)ordinal;
        need(r.total<=r.weight,"service: root reservation exceeded");
        if(r.total!=r.published){++c.roots;c.reserved+=r.weight-r.published;c.heldHistory+=r.weight-r.total;}
    }
    return c;
}
Obj cursor_map(){return {{"ai",nval(0)},{"component",nval(0)},{"user",nval(0)}};}
} // namespace

LifeRuntime life_runtime(const Project& p,const Text& inst){
    exists(p,inst);
    const auto k=key(inst);
    LifeRuntime m;m.instance=inst;m.revision=p.at(k+"rev");m.revisionHash=p.at(k+"hash");
    m.deployment=p.at("external/instance");m.mode=p.at(k+"mode");m.stopGeneration=integer_at(p,k+"stop");
    const auto& wire=p.at("rev/"+name(m.revision));need(hash_text(wire)==m.revisionHash,"service: revision mismatch");
    m.catalog=revision_catalog(p,m.revision);
    const auto model=parse_json(wire);
    m.app=decode(model,m.catalog);m.service=check_service_model(m.app,obj(model).at("service"));return m;
}
std::vector<LifeTask> life_tasks(const Project& p,const LifeRuntime& m){
    const auto start=key(m.instance)+"task/";std::vector<LifeTask> result;
    for(auto it=p.lower_bound(start);it!=p.end() && it->first.compare(0,start.size(),start)==0;++it)
        result.push_back(task_from(obj(parse_json(it->second))));
    std::sort(result.begin(),result.end(),[](const LifeTask& a,const LifeTask& b){
        return std::tie(a.root,a.depth,a.path)<std::tie(b.root,b.depth,b.path);
    });
    return result;
}
Text life_start(Project& p,const Text& inst,const Text& rev){
    writable(p);name(inst);name(rev);
    need(!p.count("service/instance") && !p.count("scheduler/pending"),"project already has a service or pending schedule");
    need(p.count("external/instance"),"deploy before opening a service");
    const auto k=key(inst);p["service/instance"]=inst;p[k+"rev"]=rev;p[k+"hash"]=hash_text(p.at("rev/"+rev));
    p[k+"mode"]="running";p[k+"stop"]="0";p[k+"segment"]="1";p[k+"floor"]="0";p[k+"last"]="0";p[k+"pubcount"]="0";
    p[k+"parent"]="-";put(p,k+"water",cursor_map());put(p,k+"baseWater",cursor_map());
    p[k+"baseCases"]="{}";p[k+"lateCount"]="0";
    const auto m=life_runtime(p,inst);p[k+"state"]=p[k+"baseState"]=json(m.app.initial);
    p[k+"baseProof"]=checkpoint_digest(p,m);
    return json(Value(Obj{{"instance",Value(inst)},{"mode",Value("running")},{"revision",Value(rev)}}));
}
Text life_submit(Project& p,const Text& inst,const Text& src,int serial,const Text& entry,const Value& input){
    writable(p);const auto m=life_runtime(p,inst);const auto k=key(inst);
    need(source_ok(src) && serial>0,"service: invalid source or sequence");
    const auto found=m.service.ingress.find(entry);need(found!=m.service.ingress.end(),"service: closed ingress");
    need(parallel_value_fits(input) && conforms(m.app,found->second,input),"service: invalid ingress value");
    auto water=get(p,k+"water");const int previous=num(water,src.c_str());
    Text producer;
    if(src=="ai"){
        const auto permission=get(p,"service/aiProducer");
        producer=name(str(permission,"session"));
        need(str(permission,"instance")==inst && str(permission,"revision")==m.revision &&
             str(permission,"entry")==entry && p.count("session/"+producer+"/actor"),
             "service: incompatible AI ingress grant");
    }
    const auto eid=event_id(m,src,serial,entry,input,producer);const auto dupkey=k+"dedup/"+src+"/"+std::to_string(serial);
    auto reply=[](const Text& what,const Obj& r){return json(Value(Obj{{"status",Value(what)},{"root",r.at("root")},
                              {"event",r.at("event")},{"task",r.at("task")}}));};
    if(serial<=previous){
        auto dup=p.find(dupkey);if(dup==p.end())return json(Value(status("stale")));
        const auto r=get(p,root_key(k,integer(dup->second,INT_MAX)));
        need(str(r,"event")==eid,"service: duplicate identity conflicts with original input");return reply("duplicate",r);
    }
    need(previous<INT_MAX && serial==previous+1,"service: source sequence gap");
    if(m.mode!="running")return json(Value(status(m.mode)));
    if(!resolution_admission(p,m,entry))return json(Value(status("case-full")));
    const auto c=counts(m,life_tasks(p,m));
    const int weight=static_cast<int>(m.service.worstCase.at(entry));
    if(c.roots>=static_cast<int>(m.service.maxEvents) || c.reserved+weight>static_cast<int>(m.service.pending))
        return json(Value(status("queue-full")));
    if(c.heldHistory+weight>history_limit)return json(Value(status("history-full")));
    const int last=integer_at(p,k+"last");need(last<INT_MAX,"service: ordinal exhausted");
    Obj root{{"root",nval(last+1)},{"source",Value(src)},{"sequence",nval(serial)},{"event",Value(eid)},
             {"route",Value(entry)},{"input",input},{"grants",Value(snapshot_grants(p,m,entry))}};
    if(src=="ai")root["producer"]=Value(producer);
    root["grantHash"]=Value(hash_text(json(root.at("grants"))));
    const auto task=make_task(m,root,entry,"r","","",input,0);root["task"]=task.at("id");
    need(!p.count(task_key(k,str(task,"id"))),"service: task identity collision");
    put(p,root_key(k,last+1),root);put(p,task_key(k,str(task,"id")),task);
    water[src]=nval(serial);put(p,k+"water",water);p[k+"last"]=std::to_string(last+1);
    p[dupkey]=std::to_string(last+1);
    return reply("accepted",root);
}

namespace {
Value computed(const LifeRuntime& m,const ServiceRoute& r,const Value& input){
    try{
        auto step=execute(m.app,m.app.initial,r.compute,input);
        need(step.intents.empty() && step.state==m.app.initial,"pure computation changed its boundary");
        need(parallel_value_fits(step.output),"resource-limit");
        return Value(Obj{{"status",Value("success")},{"value",std::move(step.output)}});
    }catch(const std::runtime_error& e){
        Value reason{Text(e.what())};if(!parallel_value_fits(reason))reason=Value("resource-limit");
        return Value(Obj{{"status",Value("error")},{"error",std::move(reason)}});
    }
}
void check_outcome(const LifeRuntime& m,const Obj& row,const Value& outcome,const Text& evidence,bool replay){
    const auto& def=m.service.routes.at(str(row,"route"));
    const auto& o=obj(outcome);const auto& statusName=str(o,"status");
    const bool started=flag(row,"started"), uncertain=flag(row,"uncertain");
    if(!started){
        need(!uncertain && o.size()==1 && ((statusName=="cancelled" && evidence=="owner") ||
             (statusName=="revoked" && evidence=="authority" && !def.call.empty())),"invalid unstarted outcome");
        return;
    }
    if(def.call.empty()){
        need(!uncertain && evidence=="compute" && o.size()==2,"invalid computation evidence");
        if(statusName=="success"){
            const auto& output=o.at("value");need(conforms(m.app,m.app.events.at(def.compute).result,output) &&
                                                    parallel_value_fits(output),"service: unexpected computation output");
        }else need(statusName=="error" && std::holds_alternative<Text>(o.at("error").data) &&
                    parallel_value_fits(o.at("error")),"service: unexpected computation error");
        if(replay)need(computed(m,def,row.at("input"))==outcome,"service: computation mismatch");
        return;
    }
    const auto& cap=m.app.capabilities.at(def.call);
    const auto& proof=obj(row.at("authority"));
    need(authorize_request(cap,proof.at("scope"),row.at("input")).empty(),"service: external input outside issuance");
    const bool query=evidence=="query" || evidence=="query-absent";
    need(o.size()==2 && (statusName=="success" || statusName=="refused" || statusName=="unknown"),"service: invalid adapter outcome");
    need((!uncertain && evidence=="submit" && statusName!="unknown") ||
         (uncertain && ((query && supports_query(cap)) || (evidence=="recovery" && statusName=="unknown"))),
         "service: invalid external observation source");
    need(evidence!="query-absent" || statusName=="unknown","service: unexpected receipt lookup result");
    const Text wireStatus=evidence=="query-absent"?"absent":statusName;
    const auto& value=o.at("value");
    need(parallel_value_fits(value),"service: external result size");
    const auto valid=validate_reply(cap,proof.at("scope"),query,{wireStatus,value});
    need(valid.status==wireStatus && valid.result==value,"service: invalid typed external observation");
}
bool tracked(const LifeRuntime& m,const Text& route){
    return m.service.obligation && m.service.obligation->callRoute==route;
}
Text business_id(const Text& kind,const Text& payment){
    const char* domain=kind=="release"?"AURA23-COMPENSATE":kind=="repair"?"AURA23-REPAIR":"AURA23-DELIVER";
    return hash_list({Value(domain),Value(payment)});
}
List prior_actions(const Obj& row){
    auto it=row.find("businessActions");
    return it==row.end()?List{}:std::get<List>(it->second.data);
}
bool needs_release(const Text& outcome){
    return outcome=="refused" || outcome=="cancelled" || outcome=="revoked";
}
Obj release_event(const Obj& row){
    const auto& payment=str(row,"id");
    const auto& reason=str(obj(row.at("outcome")),"status");
    need(needs_release(reason),"business: release is not authorized by the recorded outcome");
    return {{"id",Value(business_id("release",payment))},{"operation",Value(payment)},{"reason",Value(reason)}};
}
bool queue_release(Obj& row,const Value& event){
    need(event==Value(release_event(row)),"business: invalid compensation event");
    auto inserted=row.emplace("releaseEvent",event);
    need(inserted.second || inserted.first->second==event,"business: conflicting compensation event");
    return inserted.second;
}
struct Publication{
    Value state;
    Obj record;
    std::vector<Obj> children;
    Obj action;
    bool retry=false;
};
Publication reduce(const LifeRuntime& m,const Obj& root,const Obj& row,const Value& current,std::size_t prior=0){
    const auto& rid=str(row,"route");const auto& r=m.service.routes.at(rid);
    const auto& outcome=obj(row.at("outcome"));const auto& statusName=str(outcome,"status");
    const Text id=str(row,"id");
    Publication staged{current,{{"task",Value(id)},{"root",row.at("root")},{"event",Value(result_id(id))},
                               {"parent",row.at("parent")},{"path",row.at("path")},{"route",Value(rid)},
                               {"origin",Value(r.call.empty()?"compute":"adapter:"+m.app.capabilities.at(r.call).adapter)},
                               {"status",Value(statusName)},{"evidence",row.at("evidence")},{"uncertain",row.at("uncertain")}}, {},{},false};
    if(outcome.count("value"))staged.record.emplace("result",outcome.at("value"));
    if(outcome.count("error"))staged.record.emplace("error",outcome.at("error"));
    const bool business=tracked(m,rid);
    Obj delivery=status("skipped");
    if(business || statusName=="success" || (!r.call.empty() && (statusName=="refused" || statusName=="unknown"))){
        Text handler=r.publish,kind;
        int attempt=0;
        if(business){
            const auto& rule=*m.service.obligation;
            if(needs_release(statusName)){
                need(row.at("releaseEvent")==Value(release_event(row)),"business: release event mismatch");
                kind="release";handler=rule.release;attempt=static_cast<int>(prior+1);
            }else if(prior){
                need(statusName=="success","business: cannot repair an unresolved external operation");
                kind="repair";handler=rule.repair;attempt=static_cast<int>(prior);
            }else kind="publish";
            need(static_cast<std::size_t>(attempt)<=rule.maxAttempts,"business: attempt limit");
            staged.action={{"id",Value(business_id(kind,id))},{"kind",Value(kind)},{"attempt",nval(attempt)},{"handler",Value(handler)}};
        }
        try{
            Value arg;
            if(r.call.empty())arg=outcome.at("value");
            else{
                const auto& cap=m.app.capabilities.at(r.call);
                const Value result=outcome.count("value")?outcome.at("value"):empty_adapter_result(cap,statusName);
                if(business && statusName=="success")validate_obligation_receipt(*m.service.obligation,row.at("input"),result);
                arg=Value(Obj{{"operation",Value(id)},{"status",Value(statusName)},{"request",row.at("input")},{"result",result}});
                if(business && kind!="publish")arg=Value(Obj{{"attempt",nval(attempt)},{"notice",std::move(arg)}});
            }
            auto step=execute(m.app,current,handler,arg);
            need(step.intents.empty() && parallel_state_fits(step.state) && parallel_value_fits(step.output),"resource-limit");
            check_service_state(m.service,step.state);
            auto emit=service_children(m.app,m.service,rid,step.output);
            int ix=0;
            for(const auto& ch:emit){
                const Text path=str(row,"path")+"/"+std::to_string(ix++);
                staged.children.push_back(make_task(m,root,ch.route,path,id,ch.field,ch.input,num(row,"depth")+1));
            }
            if(m.service.obligation){
                const auto& rule=*m.service.obligation;
                bool opened=false;
                for(auto& child:staged.children){
                    if(str(child,"route")!=rule.callRoute)continue;
                    need(!opened && rid==rule.openRoute,"business: invalid acquisition edge");
                    validate_obligation_open(rule,current,step.state,child.at("input"));
                    const auto& orderId=std::get<Text>(obj(child.at("input")).at(rule.key).data);
                    const auto& order=obj(obj(obj(step.state).at(rule.orders)).at(orderId));
                    child["businessTerms"]=Value(Obj{{"sku",order.at(rule.sku)},{"qty",order.at(rule.qty)}});
                    opened=true;
                }
                if(business)validate_obligation_effect(rule,current,step.state,row.at("input"),statusName);
                else if(!opened)validate_obligation_passive(rule,current,step.state,rid==rule.openRoute);
            }
            delivery={{"status",Value("ok")},{"output",std::move(step.output)}};
            staged.state=std::move(step.state);
            if(business)staged.action["outcome"]=Value("applied");
        }catch(const std::runtime_error& e){
            const auto reason=bounded_error(e);
            staged.children.clear();delivery={{"status",Value("error")},{"error",Value(reason)}};
            if(business){
                const bool ambiguous=kind=="release" && reason=="reject:compensation-unknown";
                staged.action["outcome"]=Value(ambiguous?"unknown":"error");
                staged.action["error"]=Value(reason);
                staged.retry=!ambiguous && statusName!="unknown" &&
                    static_cast<std::size_t>(attempt)<m.service.obligation->maxAttempts;
            }
        }
    }
    List children;for(const auto& child:staged.children)children.push_back(child.at("id"));
    staged.record.emplace("children",Value(std::move(children)));staged.record.emplace("delivery",Value(std::move(delivery)));
    if(m.service.obligation)
        staged.record.emplace("businessDelta",obligation_order_delta(*m.service.obligation,current,staged.state));
    staged.record.emplace("stateHash",Value(hash_text(json(staged.state))));
    return staged;
}
} // namespace

Value life_compute(const LifeRuntime& m,const ServiceRoute& route,const Value& input){return computed(m,route,input);}
void life_started(Project& p,const LifeRuntime& m,const Text& id){
    writable(p);const auto k=key(m.instance);
    need(p.at(k+"mode")=="running","service: starts are suspended");
    const auto at=task_key(k,id);auto row=get(p,at);
    need(str(row,"phase")=="queued","service: task already started");
    const auto& def=m.service.routes.at(str(row,"route"));
    if(!def.call.empty()){
        need(row.at("authority")!=neutral() && current_authority(p,m.revision,def.call)==row.at("authority"),
             "service: stale authority");
        need(authorize_request(m.app.capabilities.at(def.call),current_binding(p,m.revision,def.call),row.at("input")).empty(),
             "service: input outside active issuance");
    }
    row["phase"]=Value("started");row["started"]=Value(true);put(p,at,row);
}
void life_reset_compute(Project& p,const LifeRuntime& m,const Text& id){
    writable(p);const auto at=task_key(key(m.instance),id);auto row=get(p,at);
    need(str(row,"phase")=="started" && m.service.routes.at(str(row,"route")).call.empty(),"service: cannot reset external action");
    row["phase"]=Value("queued");row["started"]=Value(false);put(p,at,row);
}
void life_uncertain(Project& p,const LifeRuntime& m,const Text& id){
    writable(p);const auto at=task_key(key(m.instance),id);auto row=get(p,at);
    need(str(row,"phase")=="started" && !m.service.routes.at(str(row,"route")).call.empty(),"service: invalid uncertain operation");
    row["uncertain"]=Value(true);put(p,at,row);
}
void life_observe(Project& p,const LifeRuntime& m,const Text& id,const Value& outcome,const Text& evidence){
    writable(p);const auto at=task_key(key(m.instance),id);auto row=get(p,at);
    const bool launched=flag(row,"started");
    if(row.count("outcome")){
        need(row.at("outcome")==outcome && row.at("evidence")==Value(evidence),"service: conflicting duplicate observation");
        return;
    }
    need(str(row,"phase")== (launched?"started":"queued"),"service: invalid observation phase");
    check_outcome(m,row,outcome,evidence,false);
    row["phase"]=Value("observed");row["outcome"]=outcome;row["evidence"]=Value(evidence);
    if(tracked(m,str(row,"route")) && needs_release(str(obj(outcome),"status")))queue_release(row,Value(release_event(row)));
    put(p,at,row);
}
std::size_t life_publish(Project& p,const LifeRuntime& m){
    writable(p);const auto k=key(m.instance);std::size_t numPublished=0;
    for(;;){
        const auto all=life_tasks(p,m);
        const auto ready=std::find_if(all.begin(),all.end(),[](const auto& t){return t.phase!="published";});
        if(ready==all.end() || ready->phase!="observed")return numPublished;
        finish_interrupted_query(p,m.instance);
        const Text at=task_key(k,ready->id);auto row=get(p,at);
        auto actions=prior_actions(row);
        auto result=reduce(m,get(p,root_key(k,ready->root)),row,parse_json(p.at(k+"state")),actions.size());
        if(!result.action.empty()){
            actions.emplace_back(result.action);
            row["businessActions"]=Value(actions);
            if(result.retry){
                // A failed action changes only the journal. Persist it before another attempt.
                put(p,at,row);
                return numPublished+1;
            }
            result.record["businessActions"]=Value(std::move(actions));
        }
        for(const auto& child:result.children){
            const auto born=task_key(k,str(child,"id"));need(!p.count(born),"service: duplicate child");
            put(p,born,child);
        }
        const int idx=integer_at(p,k+"pubcount");
        need(idx<history_limit && !p.count(pub_key(k,idx)),"service: publication capacity exceeded");
        put(p,pub_key(k,idx),result.record);row["phase"]=Value("published");put(p,at,row);
        p[k+"state"]=json(result.state);p[k+"pubcount"]=std::to_string(idx+1);++numPublished;
    }
}
Text life_control(Project& p,const Text& inst,bool pause){
    writable(p);exists(p,inst);const auto k=key(inst);
    if(pause && p.at(k+"mode")=="stopped")return json(Value(status("stopped")));
    p[k+"mode"]=pause?"paused":"running";return json(Value(status(p.at(k+"mode"))));
}
Text life_stop(Project& p,const Text& inst){
    writable(p);exists(p,inst);const auto k=key(inst);const auto gen=integer_at(p,k+"stop");
    if(p.at(k+"mode")!="stopped"){
        need(gen<INT_MAX,"service stop generation exhausted");
        p[k+"stop"]=std::to_string(gen+1);p[k+"mode"]="stopped";
    }
    return json(Value(Obj{{"status",Value("stopped")},{"stopGeneration",nval(integer_at(p,k+"stop"))}}));
}
Text life_cancel(Project& p,const Text& inst,const Text& id){
    writable(p);const auto m=life_runtime(p,inst);const auto at=task_key(key(inst),id);const auto row=get(p,at);
    if(row.count("outcome") && str(obj(row.at("outcome")),"status")=="cancelled")return json(Value(status("cancelled")));
    if(str(row,"phase")!="queued" && tracked(m,str(row,"route"))){
        auto decision=row;
        decision["cancelDecision"]=Value("too-late");
        put(p,at,decision);
        return json(Value(status("too-late")));
    }
    need(str(row,"phase")=="queued","service: too late to cancel");
    life_observe(p,m,id,Value(status("cancelled")),"owner");
    if(m.mode=="running")life_publish(p,m);
    return json(Value(status("cancelled")));
}
Text business_phase(const Obj& row){
    const Text phase=str(row,"phase");
    if(phase=="queued" || phase=="started")return phase;
    const Text external=str(obj(row.at("outcome")),"status");
    if(phase=="observed"){
        if(needs_release(external))return "compensation-pending";
        return external=="success"?"confirmed-pending":"review";
    }
    const auto actions=prior_actions(row);
    need(!actions.empty(),"business: closed operation lacks an action");
    if(str(obj(actions.back()),"outcome")!="applied")return "owner-required";
    if(needs_release(external))return "compensated";
    return external=="success"?"paid":"review";
}
Text life_obligations(const Project& p,const Text& inst){
    const auto m=life_runtime(p,inst);
    List result;
    if(m.service.obligation){
        const auto& policy=*m.service.obligation;
        auto resolved=resolution_cases(p,m);
        auto overlay=[](Obj& item,const Value& cv){
            const auto& c=obj(cv);
            item["phase"]=c.at("phase");item["financial"]=c.at("financial");
            item["resolutionHistory"]=c.at("history");item["originSegment"]=c.at("originSegment");
        };
        for(const auto& t:life_tasks(p,m)){
            if(t.route!=policy.callRoute)continue;
            const auto row=get(p,task_key(key(inst),t.id));
            Obj item{{"operation",Value(t.id)},{"compensation",Value(business_id("release",t.id))},
                     {"order",obj(t.input).at(policy.key)},{"terms",row.at("businessTerms")},
                     {"phase",Value(business_phase(row))},{"history",Value(prior_actions(row))},
                     {"external",row.count("outcome")?row.at("outcome"):neutral()},
                     {"evidence",row.count("evidence")?row.at("evidence"):Value("")},
                     {"root",nval(t.root)},{"request",t.input},{"parent",Value(t.parent)}};
            if(row.count("cancelDecision"))item["cancelDecision"]=row.at("cancelDecision");
            if(auto it=resolved.find(t.id);it!=resolved.end()){overlay(item,it->second);resolved.erase(it);}
            result.emplace_back(std::move(item));
        }
        for(const auto& [id,cv]:resolved){
            const auto& c=obj(cv);
            Obj item{{"operation",Value(id)},{"compensation",c.at("compensation")},{"order",c.at("order")},
                     {"terms",c.at("terms")},{"history",c.at("originActions")},{"external",c.at("originExternal")},
                     {"evidence",c.at("originEvidence")},{"root",c.at("root")},{"request",c.at("request")},{"parent",c.at("parent")}};
            overlay(item,cv);result.emplace_back(std::move(item));
        }
    }
    return json(Value(std::move(result)));
}
Text life_redeliver(Project& p,const Text& inst,const Text& id,bool compensation){
    writable(p);const auto m=life_runtime(p,inst);
    const auto cases=resolution_cases(p,m);
    for(const auto& [op,cv]:cases){
        const auto& c=obj(cv);
        if((compensation?str(c,"compensation"):op)!=id)continue;
        if(!std::get<List>(c.at("history").data).empty() || num(c,"originSegment")!=integer_at(p,key(inst)+"segment")){
            if(compensation)need(str(c,"financial")=="refused" || str(c,"financial")=="not-sent",
                                 "resolution: compensation not authorized");
            return json(Value(Obj{{"status",Value(!compensation || str(c,"phase")=="compensated"?"duplicate":"pending")},
                                  {"id",Value(id)},{"phase",c.at("phase")}}));
        }
    }
    for(const auto& task:life_tasks(p,m)){
        if(!tracked(m,task.route) || (compensation?business_id("release",task.id):task.id)!=id)continue;
        auto row=get(p,task_key(key(inst),task.id));
        need(row.count("outcome"),"business: no recorded external outcome");
        if(compensation){
            auto event=release_event(row);
            event["id"]=Value(id);
            need(!queue_release(row,Value(std::move(event))),"business: missing original compensation event");
            const auto history=prior_actions(row);
            const bool applied=!history.empty() && str(obj(history.back()),"outcome")=="applied";
            return json(Value(Obj{{"status",Value(applied?"duplicate":"pending")},{"id",Value(id)},
                                  {"phase",Value(business_phase(row))}}));
        }
        // Feed the identical observed payload through the normal ingress guard.
        life_observe(p,m,task.id,row.at("outcome"),str(row,"evidence"));
        return json(Value(Obj{{"status",Value("duplicate")},{"id",Value(id)},{"phase",Value(business_phase(row))}}));
    }
    throw std::runtime_error("business: unknown operation identity in this segment");
}
Text life_status(const Project& p,const Text& inst){
    const auto m=life_runtime(p,inst);const auto k=key(inst);const auto c=counts(m,life_tasks(p,m));
    return json(Value(Obj{{"instance",Value(inst)},{"revision",Value(m.revision)},{"mode",Value(m.mode)},
        {"segment",nval(integer_at(p,k+"segment"))},{"parentSeal",Value(p.at(k+"parent"))},{"through",nval(integer_at(p,k+"last"))},
        {"stopGeneration",nval(m.stopGeneration)},{"state",parse_json(p.at(k+"state"))},{"watermarks",Value(get(p,k+"water"))},
        {"pending",nval(c.pending)},{"active",nval(c.active)},{"roots",nval(c.roots)},{"reserved",nval(c.reserved)},
        {"published",nval(integer_at(p,k+"pubcount"))}}));
}
Text life_results(const Project& p,const Text& inst,int from,int count){
    exists(p,inst);need(from>=0 && count>=1 && count<=32,"service page size outside 1..32");
    const auto k=key(inst);int end=integer_at(p,k+"pubcount");List rows;
    for(int i=from;i<end && static_cast<int>(rows.size())<count;++i)rows.emplace_back(get(p,pub_key(k,i)));
    return json(Value(std::move(rows)));
}
Text life_inspect(const Project& p,const Text& inst,int from,int count){
    need(from>=0 && count>=1 && count<=32,"service page size outside 1..32");
    const auto m=life_runtime(p,inst);const auto k=key(inst);auto tasks=life_tasks(p,m);List rows;
    for(std::size_t i=static_cast<std::size_t>(from);i<tasks.size() && static_cast<int>(rows.size())<count;++i)
        rows.emplace_back(get(p,task_key(k,tasks[i].id)));
    return json(Value(std::move(rows)));
}

namespace {
Text checkpoint_digest(const Project& p,const LifeRuntime& m){
    const auto k=key(m.instance);
    return hash_list({Value("AURA23-CHECKPOINT"),Value(m.deployment),Value(m.instance),Value(m.revision),Value(m.revisionHash),
                      Value(p.at(k+"segment")),Value(p.at(k+"parent")),Value(p.at(k+"floor")),
                      parse_json(p.at(k+"baseWater")),parse_json(p.at(k+"baseState")),parse_json(p.at(k+"baseCases")),
                      Value(p.count("owner/identity")?p.at("owner/identity"):""),Value(p.count("owner/modulus")?p.at("owner/modulus"):"")});
}
bool hash_form(const Text& h){return h.size()==64 && h.find_first_not_of("0123456789abcdef")==Text::npos;}
void same_boundary(const Project& p,const Text& oldRev,const Text& newRev){
    if(oldRev==newRev)return;
    need(p.at("parent/"+name(newRev))==oldRev,"service: upgrade requires a directly derived admitted revision");
    const auto oldModel=parse_json(p.at("rev/"+oldRev));const auto nextModel=parse_json(p.at("rev/"+newRev));
    const auto& a=obj(oldModel);const auto& b=obj(nextModel);
    for(const auto field:{"format","stateType","types","initial","capabilities"}){
        need(a.count(field)==b.count(field) && (!a.count(field) || a.at(field)==b.at(field)),"service: incompatible model boundary");
    }
    const auto& ae=obj(a.at("events"));const auto& be=obj(b.at("events"));
    need(ae.size()==be.size(),"service: event set changed");
    for(const auto& [id,decl]:ae){
        const auto& x=obj(decl);const auto& y=obj(be.at(id));
        for(const auto field:{"input","result","choices","capability"})
            need(x.count(field)==y.count(field) && (!x.count(field) || x.at(field)==y.at(field)),"service: event boundary changed");
    }
    auto x=obj(a.at("service"));auto y=obj(b.at("service"));x.erase("routes");y.erase("routes");
    need(x==y,"service: owner admission policy changed");
}
std::size_t collection_size(const Project& p,const Text& prefix){
    std::size_t n=0;
    for(auto i=p.lower_bound(prefix);i!=p.end() && i->first.compare(0,prefix.size(),prefix)==0;++i)++n;
    return n;
}
void check_rejection(const Project& p,const LifeRuntime& m,const Obj& task){
    const auto& capname=m.service.routes.at(str(task,"route")).call;
    if(task.at("authority")==neutral())return;
    const auto& grant=obj(task.at("authority"));const auto& cap=m.app.capabilities.at(capname);
    const auto generation=std::to_string(num(grant,"generation"));
    need(p.count(authority_prefix(m.revision,capname)+"revoked/"+generation) ||
         !authorize_request(cap,grant.at("scope"),task.at("input")).empty(),"service: unexplained grant rejection");
}
}
Text life_replay(const Project& p,const Text& inst){
    const auto m=life_runtime(p,inst);const auto k=key(inst);
    need(m.mode=="running" || m.mode=="paused" || m.mode=="stopped","service: invalid control state");
    const int floor=integer_at(p,k+"floor"),last=integer_at(p,k+"last"),segment=integer_at(p,k+"segment");
    need(last>=floor && last-floor<=history_limit && segment>0,"service: invalid segment range");
    auto water=get(p,k+"baseWater");Value state=parse_json(p.at(k+"baseState"));
    need(water.size()==3 && std::get<Int>(water.at("ai").data)>=0 && std::get<Int>(water.at("user").data)>=0 &&
         std::get<Int>(water.at("component").data)>=0 && conforms(m.app,m.app.stateType,state) && parallel_state_fits(state),
         "service: invalid base state or source watermarks");
    check_service_state(m.service,state);
    Int total=0;for(const auto& [id,v]:water){(void)v;total+=num(water,id.c_str());}
    need(total==floor,"service: base source checkpoint mismatch");
    need(p.at(k+"baseProof")==checkpoint_digest(p,m),"service: checkpoint fingerprint mismatch");
    if(segment==1)need(floor==0 && state==m.app.initial && p.at(k+"baseCases")=="{}" && p.at(k+"parent")=="-",
                       "service: genesis mismatch");
    else need(hash_form(p.at(k+"parent")),"service: parent seal format mismatch");

    std::map<Text,Obj> expected;
    std::map<int,Obj> roots;
    for(int n=floor;n<last;){
        ++n;auto root=get(p,root_key(k,n));
        const auto& source=str(root,"source");const auto& entry=str(root,"route");
        need(source_ok(source) && num(root,"root")==n && m.service.ingress.count(entry),"service: invalid ingress metadata");
        int seq=num(root,"sequence");int prev=num(water,source.c_str());need(prev<INT_MAX && seq==prev+1,"service: source sequence mismatch");
        need(parallel_value_fits(root.at("input")) && conforms(m.app,m.service.ingress.at(entry),root.at("input")),
             "service: input no longer matches boundary");
        Text producer;
        if(source=="ai"){
            producer=name(str(root,"producer"));
            need(p.count("session/"+producer+"/actor")!=0,"service: missing AI producer session");
        } else need(!root.count("producer"),"service: unexpected AI producer");
        const auto eid=event_id(m,source,seq,entry,root.at("input"),producer);
        need(str(root,"event")==eid && p.at(k+"dedup/"+source+"/"+std::to_string(seq))==std::to_string(n),
             "service: event identity / receipt mismatch");
        verify_claims(p,m,root);
        auto draft=make_task(m,root,entry,"r","","",root.at("input"),0);
        need(root.at("task")==draft.at("id") && str(root,"grantHash")==hash_text(json(root.at("grants"))),
             "service: ingress grant or task identity mismatch");
        need(expected.emplace(str(draft,"id"),draft).second,"service: duplicated root task");
        roots.emplace(n,std::move(root));water[source]=nval(seq);
    }
    need(water==get(p,k+"water") && collection_size(p,k+"root/")==roots.size() &&
         collection_size(p,k+"dedup/")==roots.size(),"service: ingress index mismatch");
    auto resolutions=resolution_begin(p,m);
    if(segment==1)need(resolutions.cases.empty(),"resolution: invalid genesis cases");
    bool prefixOpen=true;int pos=0;
    const auto all=life_tasks(p,m);
    for(const auto& t:all){
        resolution_interleave(p,m,resolutions,pos,state);
        auto generated=expected.find(t.id);need(generated!=expected.end(),"service: orphan or invalid task");
        const auto row=get(p,task_key(k,t.id));const auto& base=generated->second;
        for(const auto& [field,value]:base)
            if(field!="phase" && field!="started" && field!="uncertain")
                need(row.at(field)==value,"service: generated task metadata mismatch");
        const bool launched=flag(row,"started"),uncertain=flag(row,"uncertain");
        need(!uncertain || (launched && !m.service.routes.at(t.route).call.empty()),"service: invalid uncertainty marker");
        const auto phase=t.phase;
        need(phase=="queued" || phase=="started" || phase=="observed" || phase=="published","service: invalid phase");
        const bool answered=phase=="observed" || phase=="published";
        need((phase!="queued" || !launched) && (phase!="started" || launched) &&
             bool(row.count("outcome"))==answered && bool(row.count("evidence"))==answered,"service: inconsistent task phase");
        if(launched && !m.service.routes.at(t.route).call.empty()){
            const auto& cap=m.app.capabilities.at(m.service.routes.at(t.route).call);
            need(t.authority!=neutral() && authorize_request(cap,obj(t.authority).at("scope"),t.input).empty(),
                 "service: missing or insufficient external authority");
        }
        if(answered){
            check_outcome(m,row,row.at("outcome"),str(row,"evidence"),true);
            if(str(obj(row.at("outcome")),"status")=="revoked")check_rejection(p,m,row);
        }
        const auto actions=prior_actions(row);
        const bool business=tracked(m,t.route);
        const bool release=business && answered && needs_release(str(obj(row.at("outcome")),"status"));
        need(release==bool(row.count("releaseEvent")) && (!release || row.at("releaseEvent")==Value(release_event(row))),
             "business: compensation registration mismatch");
        if(row.count("cancelDecision"))need(business && phase!="queued" && row.at("cancelDecision")==Value("too-late") &&
             (!answered || str(obj(row.at("outcome")),"status")!="cancelled"),"business: invalid retained cancellation decision");
        need(business==bool(row.count("businessTerms")) && (!row.count("businessActions") ||
             (business && answered && !actions.empty())),"business: unexpected journal fields");
        std::optional<Publication> lastAttempt;
        if(business){
            need(actions.size()<=m.service.obligation->maxAttempts+1,"business: recovery budget mismatch");
            for(std::size_t i=0;i<actions.size();++i){
                need(prefixOpen && (!lastAttempt || lastAttempt->retry),"business: repeated or out-of-order recovery");
                lastAttempt=reduce(m,roots.at(t.root),row,state,i);
                need(Value(lastAttempt->action)==actions[i],"business: recorded handler result diverges");
            }
            need((phase=="published")==bool(lastAttempt && !lastAttempt->retry),"business: recovery frontier mismatch");
        }
        if(phase=="published"){
            need(prefixOpen,"service: out-of-order publication");
            auto made=business?std::move(*lastAttempt):reduce(m,roots.at(t.root),row,state);
            if(business)made.record["businessActions"]=Value(actions);
            need(p.at(pub_key(k,pos))==json(Value(made.record)),"service: publication mismatch");
            for(const auto& child:made.children)
                need(expected.emplace(str(child,"id"),child).second,"service: duplicate causal edge");
            resolution_published(p,m,resolutions,Value(row),Value(made.record));
            state=std::move(made.state);++pos;
        }else prefixOpen=false;
    }
    resolution_interleave(p,m,resolutions,pos,state);
    need(resolutions.cursor==resolutions.journal.size(),"resolution: unreachable journal entries");
    need(expected.size()==all.size() && collection_size(p,k+"pub/")==static_cast<std::size_t>(pos) &&
         pos==integer_at(p,k+"pubcount") && p.at(k+"state")==json(state),"service: checkpoint, task or publication mismatch");
    const auto c=counts(m,all);need(c.reserved<=static_cast<int>(m.service.pending) && c.roots<=static_cast<int>(m.service.maxEvents)
        && c.heldHistory<=history_limit,"service: queue budget mismatch");
    if(m.service.obligation)(void)obligation_audit(p,m);
    return "match app="+inst+" segment="+std::to_string(segment)+" published="+std::to_string(pos)+" state-sha256="+hash_text(json(state));
}

Text life_seal(const Project& p,const Text& inst){
    (void)life_replay(p,inst);
    const auto m=life_runtime(p,inst);
    need(!p.count(key(inst)+"receiptPending"),"service: recover the pending receipt read before archival");
    need(m.mode!="running" && counts(m,life_tasks(p,m)).pending==0,"service: archive requires idle paused or stopped application");
    const auto k=key(inst);
    Text chain=hash_list({Value("AURA23-SEGMENT"),Value(m.deployment),Value(inst),
                          Value(p.count("owner/identity")?p.at("owner/identity"):""),
                          Value(p.count("owner/modulus")?p.at("owner/modulus"):"")});
    for(auto it=p.lower_bound(k);it!=p.end() && it->first.compare(0,k.size(),k)==0;++it)
        chain=hash_list({Value(chain),Value(it->first.substr(k.size())),Value(hash_text(it->second))});
    return chain;
}
Text life_rotate(Project& p,const Text& inst,const Text& expectedSeal,const Text& nextRevision){
    writable(p);const auto seal=life_seal(p,inst);need(expectedSeal==seal,"service: archive no longer matches live segment");
    const auto k=key(inst);const auto oldRev=p.at(k+"rev");
    const auto newRev=nextRevision.empty()?oldRev:name(nextRevision);same_boundary(p,oldRev,newRev);
    const auto open=resolution_carry(p,life_runtime(p,inst));
    need(oldRev==newRev || open.empty(),"resolution: revision change requires closed obligations");
    const int segment=integer_at(p,k+"segment");need(segment<INT_MAX,"service segment limit");
    const int nextStop=integer_at(p,k+"stop");
    if(newRev!=oldRev){
        need(nextStop<INT_MAX,"service stop generation exhausted");
        p[k+"rev"]=newRev;p[k+"hash"]=hash_text(p.at("rev/"+newRev));p[k+"stop"]=std::to_string(nextStop+1);
    }
    for(const char* group:{"root/","dedup/","task/","pub/","late/"}){
        const Text start=k+group;auto it=p.lower_bound(start);
        while(it!=p.end() && it->first.compare(0,start.size(),start)==0)it=p.erase(it);
    }
    p[k+"baseCases"]=json(Value(open));p[k+"lateCount"]="0";
    p[k+"floor"]=p.at(k+"last");p[k+"baseWater"]=p.at(k+"water");p[k+"baseState"]=p.at(k+"state");
    p[k+"pubcount"]="0";p[k+"segment"]=std::to_string(segment+1);p[k+"parent"]=seal;
    const auto m=life_runtime(p,inst);
    const auto carry=parse_json(p.at(k+"state"));
    need(conforms(m.app,m.app.stateType,carry),"service: incompatible checkpoint state");
    check_service_state(m.service,carry);
    p[k+"baseProof"]=checkpoint_digest(p,m);
    return json(Value(Obj{{"segment",nval(segment+1)},{"revision",Value(newRev)},{"parentSeal",Value(seal)}}));
}
void life_chain_link(const Project& previous,const Project& next,const Text& inst){
    const auto k=key(inst);const auto seal=life_seal(previous,inst);
    (void)life_replay(next,inst);
    const int prevSeg=integer_at(previous,k+"segment");need(prevSeg<INT_MAX,"service: invalid archive segment");
    need(seal==next.at(k+"parent") && prevSeg+1==integer_at(next,k+"segment") &&
         previous.at("external/instance")==next.at("external/instance") &&
         previous.at(k+"water")==next.at(k+"baseWater") && previous.at(k+"state")==next.at(k+"baseState") &&
         previous.at(k+"last")==next.at(k+"floor"),"service: archive chain checkpoint mismatch");
    for(const char* field:{"owner/identity","owner/modulus"})
        need(previous.count(field)==next.count(field) && (!previous.count(field) || previous.at(field)==next.at(field)),
             "resolution: archive owner identity mismatch");
    need(json(Value(resolution_carry(previous,life_runtime(previous,inst))))==next.at(k+"baseCases"),
         "resolution: archive lost or replaced an open obligation");
    if(life_runtime(previous,inst).service.obligation)validate_resolution_carry_link(previous,next,inst);
    const auto& old=previous.at(k+"rev");
    need(old==next.at(k+"rev") || next.at(k+"baseCases")=="{}",
         "resolution: cannot transfer open obligations to a different revision");
    need(previous.at("rev/"+old)==next.at("rev/"+old),"service: original revision changed across segment boundary");
    same_boundary(next,old,next.at(k+"rev"));
}
void life_image_budget(const Project& p){
    auto instance=p.find("service/instance");if(instance==p.end())return;
    constexpr std::size_t MiB=1024u*1024u;
    const auto prefix=key(instance->second);
    const Text trace="service-trace/"+name(instance->second)+"/";
    const auto late=prefix+"late/";
    std::size_t live=0,other=32,business=0;
    for(const auto& [k,v]:p){
        const bool reserved=k.compare(0,prefix.size(),prefix)==0 || k.compare(0,trace.size(),trace)==0;
        const bool responsibility=k==prefix+"baseCases" || k.compare(0,late.size(),late)==0;
        auto& bytes=responsibility?business:(reserved?live:other);
        bytes+=8+k.size()+v.size();
    }
    need(live<=16*MiB && business<=8*MiB && other<=40*MiB,"service: project storage-limit");
}
} // namespace aura
