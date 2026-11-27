#include "resolution.hpp"
#include "development.hpp"
#include "resolution_validation.hpp"
#include "obligation_validation.hpp"
#include "owner.hpp"
#include "adapters.hpp"
#include "parallel_validation.hpp"
#include <algorithm>
#include <climits>
#include <deque>
#include <limits>

namespace aura {
namespace {
using Obj=Value::Object;
using List=Value::List;
using Int=std::int64_t;
constexpr int segment_events=256;
constexpr std::size_t query_budget=32;
constexpr std::size_t owner_notes=16;
constexpr std::size_t owner_retries=4;
const Obj& object(const Value& v){return std::get<Obj>(v.data);}
Obj& object(Value& v){return std::get<Obj>(v.data);}
const List& list(const Value& v){return std::get<List>(v.data);}
const Text& word(const Obj& row,const char* field){return std::get<Text>(row.at(field).data);}
Int num(const Obj& row,const char* field){return std::get<Int>(row.at(field).data);}
Text prefix(const LifeRuntime& m){return "live/"+m.instance+"/";}
int number(const Project& p,const Text& key){return integer(p.at(key),INT_MAX);}
Value read(const Project& p,const Text& k){return parse_json(p.at(k));}
Text digest(const Value& v){return hash_text(json(v));}
Text financial_fact(const Text& status){
    if(status=="cancelled" || status=="revoked")return "not-sent";
    need(status=="success" || status=="refused" || status=="unknown","resolution: invalid original financial outcome");
    return status;
}
Text original_phase(const Obj& task){
    const auto& actions=list(task.at("businessActions"));
    need(!actions.empty(),"resolution: missing original actions");
    if(word(object(actions.back()),"outcome")!="applied")return "owner-required";
    const auto& financial=word(object(task.at("outcome")),"status");
    return financial=="unknown"?"review":financial=="success"?"paid":"compensated";
}
void accept_record(Value& snapshot,const Value& entry) {
    auto& row=object(snapshot);const auto& e=object(entry);
    row.at("phase")=e.at("afterPhase");row.at("financial")=e.at("financial");
    std::get<List>(row.at("history").data).push_back(entry);
}
std::size_t occurrences(const Obj& c,const Text& mode){
    std::size_t count=0;
    for(const auto& rec:list(c.at("history"))){
        const auto& command=object(object(rec).at("command"));
        if(mode=="query")count+=word(command,"kind")=="query";
        else if(word(command,"kind")=="owner"){
            const auto& choice=word(command,"choice");
            count+=mode=="notes"?(choice=="decline" || choice=="evidence"):choice=="retry-compensation";
        }
    }
    return count;
}
int action_number(const Obj& c,const Text& handler) {
    int attempt=1;
    for(const auto& row:list(c.at("originActions")))
        if(word(object(row),"handler")==handler)++attempt;
    for(const auto& row:list(c.at("history")))
        if(word(object(row),"handler")==handler)++attempt;
    return attempt;
}
const Obj* prior_command(const Obj& c,const Text& id) {
    for(const auto& row:list(c.at("history"))){
        const auto& cmd=object(object(row).at("command"));
        if(word(cmd,"id")==id)return &cmd;
    }
    return nullptr;
}
void check_query(const Project& p,const LifeRuntime& m,const Obj& c,const Obj& header){
    need(header.size()==4 && word(header,"kind")=="query" && header.count("delegation"),"resolution: invalid query header");
    name(word(header,"id"));
    verify_query_actor(p,m.instance,word(c,"operation"),Value(header));
    if(header.at("delegation")!=Value(false))
        need(object(header.at("delegation")).at("revisionHash")==c.at("revisionHash"),
             "resolution: delegation revision differs from obligation");
}
void eligible(const Obj& c) {
    need(resolution_open(word(c,"phase")) && word(c,"financial")=="unknown","resolution: no unknown financial result to query");
    need(occurrences(c,"query")<query_budget,"resolution: query budget exhausted");
}
Obj& order_at(Value& state,const ServiceObligation& s,const Text& order){
    return object(object(object(state).at(s.orders)).at(order));
}
Value run_handlers(const LifeRuntime& m,const Obj& c,const Value& initial,const Text& handler,int attempt,
                   const Text& external,const Value& receipt){
    const auto& rule=*m.service.obligation;
    const auto& order=word(c,"order");
    auto held=initial;
    auto& entry=order_at(held,rule,order);
    const auto& oldStatus=std::get<Text>(entry.at(rule.status).data);
    need(oldStatus=="review" || oldStatus=="reserved","resolution: no held reservation");
    // The original approved recovery handlers accept a held reservation. The review mark
    // is a presentation of that same hold; normalization is private to the atomic step.
    entry.at(rule.status)=Value("reserved");
    const Value notice(Obj{{"operation",c.at("operation")},{"request",c.at("request")},
                           {"status",Value(external)},{"result",receipt}});
    auto step=execute(m.app,held,handler,Value(Obj{{"attempt",Value(static_cast<Int>(attempt))},{"notice",notice}}));
    need(step.intents.empty() && parallel_state_fits(step.state) && parallel_value_fits(step.output),"resolution: recovery exceeded limits or emitted external intent");
    validate_obligation_effect(rule,held,step.state,c.at("request"),external);
    check_service_state(m.service,step.state);
    auto children=service_children(m.app,m.service,rule.callRoute,step.output);
    std::deque<ServiceChild> queue(children.begin(),children.end());
    auto result=std::move(step.state);
    std::size_t executed=1;
    while(!queue.empty()){
        const auto child=std::move(queue.front());queue.pop_front();
        const auto& route=m.service.routes.at(child.route);
        need(++executed<=m.service.maxTasks && route.call.empty(),"resolution: disallowed recovery descendant");
        const auto compute=execute(m.app,m.app.initial,route.compute,child.input);
        need(compute.intents.empty() && compute.state==m.app.initial && parallel_value_fits(compute.output),"resolution: impure recovery descendant");
        auto publication=execute(m.app,result,route.publish,compute.output);
        need(publication.intents.empty() && parallel_state_fits(publication.state) && parallel_value_fits(publication.output),"resolution: notification limit");
        validate_obligation_passive(rule,result,publication.state,false);
        need(obligation_order_delta(rule,result,publication.state)==Value(false),"resolution: recovery descendant changed an order");
        check_service_state(m.service,publication.state);
        for(auto& next:service_children(m.app,m.service,child.route,publication.output))
            queue.push_back(std::move(next));
        result=std::move(publication.state);
    }
    return result;
}
} // namespace

bool resolution_open(const Text& phase){return phase=="review" || phase=="owner-required";}

Value resolution_origin(const Project& p,const LifeRuntime& m,const Value& payment,const Value& published){
    const auto& row=object(payment);const auto& pub=object(published);
    const auto& rule=*m.service.obligation;
    const auto& route=m.service.routes.at(rule.callRoute);
    const auto& cap=m.app.capabilities.at(route.call);
    const auto& id=word(row,"id");
    need(pub.at("task")==row.at("id") && word(row,"route")==rule.callRoute && word(row,"phase")=="published",
         "resolution: invalid original operation");
    const auto k=prefix(m);const auto root=read(p,k+"root/"+std::to_string(num(row,"root")));
    const auto parent=read(p,k+"task/"+word(row,"parent"));
    const auto& origRoot=object(root);const auto& origParent=object(parent);
    const auto& outcome=object(row.at("outcome"));
    const Text phase=original_phase(row);
    auto financial=financial_fact(word(outcome,"status"));
    if(financial=="success"){
        try{
            validate_obligation_receipt(rule,row.at("input"),outcome.at("value"));
        }catch(const std::runtime_error&){
            financial="unknown";
        }
    }
    Obj cause{{"rootEvent",origRoot.at("event")},{"source",origRoot.at("source")},{"sequence",origRoot.at("sequence")},
              {"rootInput",origRoot.at("input")},{"rootRoute",origRoot.at("route")},{"rootTask",origRoot.at("task")},
              {"reservationRoute",origParent.at("route")},{"reservationInput",origParent.at("input")},
              {"parentCause",origParent.at("cause")},{"path",row.at("path")},{"field",row.at("field")},
              {"route",row.at("route")},{"publicationEvent",pub.at("event")},{"resultDigest",Value(digest(published))}};
    if(origRoot.count("producer"))cause["producer"]=origRoot.at("producer");
    Obj c{{"operation",row.at("id")},{"compensation",Value(digest(Value(List{Value("AURA23-COMPENSATE"),Value(id)})))},
          {"order",object(row.at("input")).at(rule.key)},{"request",row.at("input")},{"terms",row.at("businessTerms")},
          {"authority",row.at("authority")},{"revision",Value(m.revision)},{"revisionHash",Value(m.revisionHash)},
          {"originSegment",Value(static_cast<Int>(number(p,k+"segment")))},{"parent",row.at("parent")},
          {"root",row.at("root")},{"event",row.at("event")},{"cause",Value(std::move(cause))},{"alias",Value(route.call)},
          {"adapter",Value(cap.adapter)},{"manifestHash",Value(cap.manifestHash)},
          {"originPhase",Value(phase)},{"originExternal",row.at("outcome")},{"originEvidence",row.at("evidence")},
          {"originActions",row.at("businessActions")},{"financial",Value(financial)},
          {"phase",Value(phase)},{"history",Value(List{})}};
    if(row.count("releaseEvent"))c["releaseEvent"]=row.at("releaseEvent");
    return Value(std::move(c));
}

ResolutionReplay resolution_begin(const Project& p,const LifeRuntime& m){
    const auto k=prefix(m);
    ResolutionReplay tape;
    tape.cases=object(read(p,k+"baseCases"));
    const int n=number(p,k+"lateCount");
    need(n<=segment_events,"resolution: segment event budget exceeded");
    std::size_t count=0;const auto group=k+"late/";
    for(auto it=p.lower_bound(group);it!=p.end() && it->first.compare(0,group.size(),group)==0;++it)++count;
    need(count==static_cast<std::size_t>(n),"resolution: unindexed journal entry");
    int prev=0;
    for(int i=0;i<n;++i){
        auto e=read(p,group+std::to_string(i));const auto& item=object(e);
        const auto anchor=num(item,"anchor");
        need(anchor>=prev && anchor<=number(p,k+"pubcount") && num(item,"seq")==i &&
             num(item,"segment")==number(p,k+"segment"),"resolution: invalid event sequence");
        prev=static_cast<int>(anchor);tape.journal.push_back(std::move(e));
    }
    return tape;
}
void resolution_published(const Project& p,const LifeRuntime& m,ResolutionReplay& tape,const Value& task,const Value& publication){
    if(!m.service.obligation || word(object(task),"route")!=m.service.obligation->callRoute)return;
    auto c=resolution_origin(p,m,task,publication);const auto id=word(object(c),"operation");
    need(tape.cases.emplace(id,std::move(c)).second,"resolution: operation identity reused");
}
Value::Object resolution_cases(const Project& p,const LifeRuntime& m){
    auto tape=resolution_begin(p,m);
    const auto k=prefix(m);
    const int count=number(p,k+"pubcount");
    for(int i=0;i<=count;++i){
        while(tape.cursor<tape.journal.size()){
            const auto& e=tape.journal[tape.cursor];const auto& event=object(e);
            if(num(event,"anchor")!=i)break;
            accept_record(tape.cases.at(word(event,"operation")),e);++tape.cursor;
        }
        if(i<count && m.service.obligation){
            auto pub=read(p,k+"pub/"+std::to_string(i));
            if(word(object(pub),"route")==m.service.obligation->callRoute)
                resolution_published(p,m,tape,read(p,k+"task/"+word(object(pub),"task")),pub);
        }
    }
    return tape.cases;
}
Value resolution_case(const Project& p,const LifeRuntime& m,const Text& operation){
    const auto cases=resolution_cases(p,m);
    auto found=cases.find(operation);need(found!=cases.end(),"resolution: unknown or archived operation");
    return found->second;
}
Value::Object resolution_carry(const Project& p,const LifeRuntime& m){
    auto all=resolution_cases(p,m);
    for(auto it=all.begin();it!=all.end();){
        if(resolution_open(word(object(it->second),"phase")))++it;
        else it=all.erase(it);
    }
    return all;
}

namespace {
struct Result {Value state,event;};
Result resolve(const Project& p,const LifeRuntime& m,const Value& old,const Value& state,const Value& command,
               int anchor,int seq,int segment){
    const auto& c=object(old);const auto& cmd=object(command);const auto& rule=*m.service.obligation;
    const auto& operation=word(c,"operation");const auto& id=word(cmd,"id");name(id);
    need(!prior_command(c,id) && resolution_open(word(c,"phase")),"resolution: completed or duplicate request");
    auto next=state;
    Text phase=word(c,"phase"),financial=word(c,"financial"),classification,effect="none",handler,error,external;
    Value result(false);
    int attempt=0;
    Int stockDelta=0;
    if(word(cmd,"kind")=="query"){
        auto header=cmd;need(header.erase("evidence")==1,"resolution: missing query evidence");
        check_query(p,m,c,header);eligible(c);
        classification=classify_late_receipt(m,old,id,cmd.at("evidence"));
        if(classification=="success" || classification=="refused"){
            financial=external=classification;
            const auto& envelope=object(object(cmd.at("evidence")).at("reply"));
            result=envelope.at("result");
            handler=financial=="success"?rule.repair:rule.release;
        }
    }else{
        need(word(cmd,"kind")=="owner","resolution: invalid command");
        verify_owner_decision(p,m.instance,command);
        need(word(cmd,"operation")==operation && word(cmd,"instance")==m.instance &&
             word(cmd,"deployment")==m.deployment && word(cmd,"revision")==word(c,"revision") &&
             word(cmd,"revisionHash")==word(c,"revisionHash") && num(cmd,"originSegment")==num(c,"originSegment") &&
             word(cmd,"basis")==digest(old),"resolution: decision does not bind current case");
        classification=word(cmd,"choice");
        if(classification=="evidence" || classification=="decline"){
            need(occurrences(c,"notes")<owner_notes,"resolution: evidence or refusal budget exhausted");
        }else if(classification=="writeoff"){
            need(financial=="unknown","resolution: internal loss is only permitted on unknown payment");
            auto& entry=order_at(next,rule,word(c,"order"));
            const auto& status=std::get<Text>(entry.at(rule.status).data);
            need(status=="reserved" || status=="review","resolution: inventory is not held");
            entry.at(rule.status)=Value("written-off");effect="write-off";phase="written-off";
        }else{
            need(classification=="retry-compensation" && phase=="owner-required" &&
                 (financial=="refused" || financial=="not-sent") &&
                 !list(cmd.at("materials")).empty() && occurrences(c,"retry")<owner_retries,
                 "resolution: local compensation not authorized");
            handler=rule.release;
            external=financial=="not-sent"?word(object(c.at("originExternal")),"status"):"refused";
            const auto& origin=object(c.at("originExternal"));
            if(word(origin,"status")==external && origin.count("value"))result=origin.at("value");
            else {
                for(const auto& record:list(c.at("history"))){
                    const auto& past=object(record);
                    if(word(past,"classification")=="refused" && word(object(past.at("command")),"kind")=="query")
                        result=object(object(object(past.at("command")).at("evidence")).at("reply")).at("result");
                }
            }
            if(result==Value(false))result=empty_adapter_result(m.app.capabilities.at(word(c,"alias")),external);
        }
    }
    if(!handler.empty()){
        attempt=action_number(c,handler);
        try{
            next=run_handlers(m,c,state,handler,attempt,external,result);
            if(handler==rule.release){
                effect="release";phase="compensated";stockDelta=num(object(c.at("terms")),"qty");
            }else{effect="pay";phase="paid";}
        }catch(const std::runtime_error& e){
            error=e.what();if(error.size()>256)error="resource-limit";
            next=state;phase="owner-required";
        }
    }
    check_service_state(m.service,next);
    need(parallel_state_fits(next),"resolution: application state limit");
    const auto& order=object(object(object(next).at(rule.orders)).at(word(c,"order")));
    Obj e{{"operation",c.at("operation")},{"anchor",Value(static_cast<Int>(anchor))},
          {"segment",Value(static_cast<Int>(segment))},{"seq",Value(static_cast<Int>(seq))},
          {"command",command},{"beforePhase",c.at("phase")},{"afterPhase",Value(phase)},{"financial",Value(financial)},
          {"classification",Value(classification)},{"effect",Value(effect)},{"orderStatus",order.at(rule.status)},
          {"stockDelta",Value(stockDelta)},{"handler",Value(handler)},{"attempt",Value(static_cast<Int>(attempt))},
          {"error",Value(error)},{"stateHash",Value(digest(next))}};
    return {std::move(next),Value(std::move(e))};
}
Value duplicate(const Text& operation,const Text& id) {
    return Value(Obj{{"status",Value("duplicate")},{"id",Value(id)},{"operation",Value(operation)}});
}
}
namespace {
constexpr std::size_t section_limit=4u*1024u*1024u;
constexpr std::size_t slot_bytes=96u*1024u;
constexpr std::size_t slot_nodes=5500;
std::size_t node_count(const Value& item){
    std::size_t n=1;
    if(const auto* entries=std::get_if<Obj>(&item.data))
        for(const auto& entry:*entries)n+=node_count(entry.second);
    if(const auto* values=std::get_if<List>(&item.data))
        for(const auto& v:*values)n+=node_count(v);
    return n;
}
std::size_t exposure(const ServiceModel& svc,const Text& route){
    if(route==svc.obligation->callRoute)return 1;
    std::size_t total=0;
    for(const auto& edge:svc.routes.at(route).emit)total+=exposure(svc,edge.second);
    return total;
}
// Reserve the maximum number of still possible payment origins across incomplete trees.
// Once a payment publishes, its actual open-case size replaces its reservation.
std::size_t outstanding(const LifeRuntime& m,const std::vector<LifeTask>& tasks){
    struct Tree {std::size_t maximum=0,settled=0;bool pending=false;};
    std::map<int,Tree> trees;
    for(const auto& t:tasks){
        auto& tree=trees[t.root];
        if(!t.depth)tree.maximum=exposure(m.service,t.route);
        if(t.phase!="published")tree.pending=true;
        else if(t.route==m.service.obligation->callRoute)++tree.settled;
    }
    std::size_t slots=0;
    for(const auto& [root,t]:trees){
        (void)root;need(t.settled<=t.maximum,"resolution: violated reservation bound");
        if(t.pending)slots+=t.maximum-t.settled;
    }
    return slots;
}
void require_resolution_frontier(const Project& p,const LifeRuntime& m,const std::vector<LifeTask>& tasks){
    // Failed ordinary attempts may have observed application state without publishing yet.
    // All retries for that publication must see the same pre-publication state during replay.
    for(const auto& t:tasks){
        if(t.phase=="observed" && t.route==m.service.obligation->callRoute){
            const auto row=read(p,prefix(m)+"task/"+t.id);
            need(!object(row).count("businessActions"),
                 "resolution: finish the outstanding local recovery attempt before changing a case");
        }
    }
}
bool fits(const Obj& cases,std::size_t slots){
    std::size_t bytes=256+slots*slot_bytes, nodes=1+slots*slot_nodes;
    for(const auto& [id,c]:cases){
        bytes+=json(c).size()+id.size()+8;nodes+=node_count(c);
    }
    return bytes<section_limit && nodes<max_value_nodes-4096;
}
std::size_t journal_size(const Project& p,const Text& group){
    std::size_t bytes=128;
    for(auto it=p.lower_bound(group);it!=p.end() && it->first.compare(0,group.size(),group)==0;++it)
        bytes+=it->first.size()+it->second.size()+8;
    return bytes;
}
}
bool resolution_admission(const Project& p,const LifeRuntime& m,const Text& route){
    if(!m.service.obligation)return true;
    const auto extra=exposure(m.service,route);
    if(!extra)return true;
    const auto pending=p.count(prefix(m)+"receiptPending");
    return fits(resolution_carry(p,m),outstanding(m,life_tasks(p,m))+extra+pending);
}
bool resolution_query_duplicate(const Project& p,const LifeRuntime& m,const Text& operation,const Value& header) {
    need(!p.count("offline"),"offline project is read-only");
    const auto c=resolution_case(p,m,operation);const auto& old=object(c);const auto& h=object(header);
    check_query(p,m,old,h);
    if(const auto* previous=prior_command(old,word(h,"id"))){
        auto prev=*previous;
        need(prev.erase("evidence")==1 && prev==h,"resolution: attempt ID already used for different command");
        return true;
    }
    eligible(old);
    const auto tasks=life_tasks(p,m);
    require_resolution_frontier(p,m,tasks);
    need(fits(resolution_carry(p,m),outstanding(m,tasks)+1),
         "resolution: insufficient open-case query reserve");
    need(journal_size(p,prefix(m)+"late/")+slot_bytes<section_limit,"resolution: rotate full resolution journal");
    need(number(p,prefix(m)+"lateCount")<segment_events,"resolution: rotate full resolution journal");
    return false;
}
Text resolution_apply(Project& p,const LifeRuntime& m,const Text& operation,const Value& command) {
    need(!p.count("offline"),"offline project is read-only");
    const auto k=prefix(m);const auto& cmd=object(command);const auto& id=word(cmd,"id");name(id);
    const auto c=resolution_case(p,m,operation);
    if(word(cmd,"kind")=="owner")verify_owner_decision(p,m.instance,command);
    if(const auto* previous=prior_command(object(c),id)){
        need(*previous==cmd,"resolution: conflicting duplicate command");
        return json(duplicate(operation,id));
    }
    const auto tasks=life_tasks(p,m);
    require_resolution_frontier(p,m,tasks);
    const int pos=number(p,k+"lateCount");need(pos<segment_events,"resolution: rotate full resolution journal");
    auto answer=resolve(p,m,c,read(p,k+"state"),command,number(p,k+"pubcount"),pos,number(p,k+"segment"));
    auto carry=resolution_carry(p,m);
    auto after=c;
    accept_record(after,answer.event);
    if(resolution_open(word(object(after),"phase")))carry[operation]=std::move(after);
    else carry.erase(operation);
    need(fits(carry,outstanding(m,tasks)),"resolution: open-case evidence budget exhausted");
    auto key=k+"late/"+std::to_string(pos);
    need(journal_size(p,k+"late/")+key.size()+json(answer.event).size()+8<section_limit,"resolution: rotate full resolution journal");
    need(!p.count(key),"resolution: journal identity collision");
    p[key]=json(answer.event);p[k+"lateCount"]=std::to_string(pos+1);p[k+"state"]=json(answer.state);
    const auto& e=object(answer.event);
    return json(Value(Obj{{"status",Value("recorded")},{"classification",e.at("classification")},{"phase",e.at("afterPhase")},
                          {"financial",e.at("financial")},{"effect",e.at("effect")},{"id",Value(id)},{"operation",Value(operation)}}));
}
void resolution_interleave(const Project& p,const LifeRuntime& m,ResolutionReplay& tape,int pub,Value& state) {
    while(tape.cursor<tape.journal.size()){
        const auto& event=tape.journal[tape.cursor];const auto& row=object(event);
        if(num(row,"anchor")!=pub)break;
        auto it=tape.cases.find(word(row,"operation"));need(it!=tape.cases.end(),"resolution: event precedes origin");
        auto generated=resolve(p,m,it->second,state,row.at("command"),pub,static_cast<int>(tape.cursor),
                               number(p,prefix(m)+"segment"));
        need(generated.event==event,"resolution: retained event differs from deterministic adjudication");
        accept_record(it->second,event);state=std::move(generated.state);++tape.cursor;
    }
}
} // namespace aura
