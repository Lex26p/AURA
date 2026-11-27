#include "obligation_validation.hpp"
#include "development.hpp"
#include "lifecycle.hpp"
#include "resolution.hpp"
#include "resolution_validation.hpp"
#include <algorithm>
#include <limits>
#include <set>

namespace aura {
namespace {
using Object=Value::Object;
using List=Value::List;
using Int=std::int64_t;

void check(bool ok,const Text& why) {
    if(!ok) throw std::runtime_error("obligation: "+why);
}
template<class T> const T& as(const Value& value) {
    auto view=std::get_if<T>(&value.data);
    check(view!=nullptr,"unexpected value type");
    return *view;
}
template<class Key> const Value& field(const Object& record,const Key& key) {
    auto it=record.find(key);
    if(it==record.end())throw std::runtime_error("obligation: missing field "+Text(key));
    return it->second;
}
const Object& table(const Value& state,const Text& key) {
    return as<Object>(field(as<Object>(state),key));
}
const std::map<Text,Text>& record_type(const App& app,const Text& id) {
    auto found=app.types.find(id);
    check(found!=app.types.end(),"missing record type "+id);
    return found->second;
}
void has_type(const std::map<Text,Text>& type,const Text& key,const Text& expected) {
    auto f=type.find(key);
    check(f!=type.end() && f->second==expected,"expected "+key+" of type "+expected);
}
bool terminal(const Text& status) {
    return status=="paid" || status=="declined" || status=="cancelled" || status=="sold-out" || status=="written-off";
}
Object projected(const ServiceObligation& s,const Value& entry) {
    const auto& o=as<Object>(entry);
    Object data{{"sku",field(o,s.sku)},{"qty",field(o,s.qty)},{"total",field(o,s.total)},{"status",field(o,s.status)}};
    check(!as<Text>(data.at("sku")).empty() && as<Int>(data.at("qty"))>0 && as<Int>(data.at("total"))>=0,
          "invalid resource terms");
    (void)as<Text>(data.at("status"));
    return data;
}
void identical_except(const Object& left,const Object& right,const Text& skip) {
    for(const auto& [key,value]:left) if(key!=skip)
        check(right.count(key) && right.at(key)==value,"unrelated value changed: "+key);
    for(const auto& item:right) if(item.first!=skip)
        check(left.count(item.first)!=0,"unrelated value added: "+item.first);
}
void stock_change(const ServiceObligation& s,const Value& before,const Value& after,const Object& entry,int sign) {
    const auto& left=table(before,s.stock);
    const auto& right=table(after,s.stock);
    const Text& sku=as<Text>(field(entry,"sku"));
    const Int from=as<Int>(field(left,sku)),to=as<Int>(field(right,sku)),units=as<Int>(field(entry,"qty"));
    check(from>=0 && to>=0 && units>0,"negative resource balance or nonpositive reservation");
    identical_except(left,right,sku);
    // Both balances are nonnegative, so their difference cannot overflow Int.
    check(to-from==(sign<0?-units:sign>0?units:Int{0}),"resource balance mismatch: "+sku);
}
void compare_request(const ServiceObligation& s,const Object& entry,const Value& request) {
    const auto& r=as<Object>(request);
    check(!as<Text>(field(r,s.key)).empty() && entry.at("total")==field(r,s.amount) &&
          as<Int>(entry.at("total"))>0,"order identity or payment amount mismatch");
}
Text next_status(const Text& outcome) {
    if(outcome=="success") return "paid";
    if(outcome=="unknown") return "review";
    if(outcome=="cancelled" || outcome=="revoked") return "cancelled";
    check(outcome=="refused","unsupported external disposition");
    return "declined";
}
} // namespace

ServiceObligation check_obligation_declaration(const App& app,const ServiceModel& service,const Value& declaration) {
    const auto& d=as<Object>(declaration);
    check(d.size()==13,"unexpected declaration fields");
    auto word=[&](const char* key){return name(as<Text>(field(d,key)));};
    ServiceObligation s;
    s.openRoute=word("openRoute"); s.callRoute=word("callRoute");
    s.release=word("release"); s.repair=word("repair");
    s.stock=word("stock"); s.orders=word("orders"); s.key=word("key"); s.sku=word("sku"); s.qty=word("qty");
    s.status=word("status"); s.amount=word("amount"); s.total=word("total");
    const Int n=as<Int>(field(d,"maxAttempts"));
    check(n>=1 && n<=4,"maxAttempts must be 1..4");
    s.maxAttempts=static_cast<std::size_t>(n);
    check(s.stock!=s.orders && s.key!=s.amount &&
          std::set<Text>{s.sku,s.qty,s.total,s.status}.size()==4,"projection fields must be distinct");
    const auto open=service.routes.find(s.openRoute), call=service.routes.find(s.callRoute);
    check(open!=service.routes.end() && call!=service.routes.end() && !open->second.compute.empty() &&
          !call->second.call.empty(),"expected a pure reservation and an external call route");
    check(!service.ingress.count(s.callRoute),"external call must originate in a reservation");
    const auto& cap=app.capabilities.at(call->second.call);
    check(cap.descriptor.access=="write" && cap.descriptor.query,"external write needs read-only reconciliation");
    int edges=0;
    check(s.release!=s.repair,"repair and release handlers must be distinct");
    for(const auto& [id,route]:service.routes) {
        check(route.compute!=s.release && route.compute!=s.repair && route.publish!=s.release && route.publish!=s.repair,
              "recovery handler is reachable as an ordinary service route");
        for(const auto& edge:route.emit) if(edge.second==s.callRoute) {
            check(id==s.openRoute,"unmanaged route emits external call");
            ++edges;
        }
        if(!route.call.empty() && id!=s.callRoute) {
            const auto& other=app.capabilities.at(route.call);
            check(other.adapter!=cap.adapter || other.operation!=cap.operation,"unmanaged route duplicates tracked external operation");
        }
    }
    check(edges==1,"expected exactly one reservation-to-call edge");
    for(const Text& id:{s.release,s.repair}) {
        auto handler=app.events.find(id);
        check(handler!=app.events.end(),"missing recovery handler "+id);
        const auto& e=handler->second;
        check(e.capability.empty() && e.choices.empty() && e.result==call->second.outputType,"invalid local recovery handler "+id);
        const auto& args=record_type(app,e.input);
        check(args.size()==2,"recovery input must be {attempt,notice}");
        has_type(args,"attempt","Int");
        has_type(args,"notice",app.events.at(cap.resultEvent).input);
    }
    const auto& state=record_type(app,app.stateType);
    has_type(state,s.stock,"Map:Int");
    const auto oi=state.find(s.orders);
    check(oi!=state.end() && oi->second.compare(0,4,"Map:")==0,"expected order map");
    const Text orderType=oi->second.substr(4);
    const auto& order=record_type(app,orderType);
    has_type(order,s.sku,"Text"); has_type(order,s.qty,"Int"); has_type(order,s.total,"Int"); has_type(order,s.status,"Text");
    for(const Text& type:{cap.request,cap.result}) {
        const auto& rec=record_type(app,type);
        has_type(rec,s.key,"Text"); has_type(rec,s.amount,"Int");
    }
    check(table(app.initial,s.orders).empty(),"genesis may not include unaccounted orders");
    for(const auto& kv:table(app.initial,s.stock))
        check(as<Int>(kv.second)>=0,"negative genesis stock");
    return s;
}

void validate_obligation_open(const ServiceObligation& s,const Value& before,const Value& after,const Value& request) {
    const auto& oldOrders=table(before,s.orders); const auto& newOrders=table(after,s.orders);
    const Text& key=as<Text>(field(as<Object>(request),s.key));
    check(!oldOrders.count(key),"reservation already exists");
    const auto entry=projected(s,field(newOrders,key));
    compare_request(s,entry,request);
    check(entry.at("status")==Value("reserved"),"new reservation has incorrect status");
    identical_except(oldOrders,newOrders,key);
    stock_change(s,before,after,entry,-1);
}
void validate_obligation_receipt(const ServiceObligation& s,const Value& request,const Value& result) {
    const auto& receipt=as<Object>(result); const auto& r=as<Object>(request);
    check(field(receipt,s.key)==field(r,s.key) && field(receipt,s.amount)==field(r,s.amount),"payment receipt identity or amount differs");
}
void validate_obligation_effect(const ServiceObligation& s,const Value& before,const Value& after,const Value& request,const Text& outcome) {
    const auto& previous=table(before,s.orders); const auto& next=table(after,s.orders);
    const Text& key=as<Text>(field(as<Object>(request),s.key));
    const auto& from=field(previous,key); const auto& to=field(next,key);
    const auto entry=projected(s,from);
    compare_request(s,entry,request);
    check(entry.at("status")==Value("reserved") && field(as<Object>(to),s.status)==Value(next_status(outcome)),
          "unpermitted order transition for "+key);
    identical_except(previous,next,key);
    identical_except(as<Object>(from),as<Object>(to),s.status);
    stock_change(s,before,after,entry,(outcome=="success" || outcome=="unknown")?0:1);
}
Value obligation_order_delta(const ServiceObligation& s,const Value& before,const Value& after) {
    const auto& a=table(before,s.orders); const auto& b=table(after,s.orders);
    Value delta(false);
    auto record=[&](const Text& key,Value entry){
        check(delta==Value(false),"multiple order transitions in one publication");
        delta=Value(Object{{"key",Value(key)},{"entry",std::move(entry)}});
    };
    for(const auto& [key,entry]:a) if(!b.count(key))record(key,Value(false));
    for(const auto& [key,entry]:b) {
        auto old=a.find(key);
        if(old==a.end() || old->second!=entry)record(key,Value(projected(s,entry)));
    }
    return delta;
}
void validate_obligation_passive(const ServiceObligation& s,const Value& before,const Value& after,bool openWithoutCharge) {
    check(table(before,s.stock)==table(after,s.stock),"stock changed without a reservation or release");
    const auto change=obligation_order_delta(s,before,after);
    if(change==Value(false))return;
    const auto& d=as<Object>(change); const auto& k=as<Text>(d.at("key"));
    const auto& previous=table(before,s.orders);
    if(d.at("entry")==Value(false)) {
        check(!openWithoutCharge && terminal(as<Text>(projected(s,field(previous,k)).at("status"))),"only a terminal order may be archived");
    } else {
        const auto& entry=as<Object>(d.at("entry"));
        check(openWithoutCharge && !previous.count(k) && entry.at("status")==Value("sold-out"),"unmanaged order transition");
    }
}
namespace {
template<class Key> const Text& word(const Object& o,const Key& key) { return as<Text>(field(o,key)); }
Int number(const Object& o,const Text& key) {return as<Int>(field(o,key));}
const List& list_or_empty(const Object& o,const char* key) {
    static const List empty;
    auto i=o.find(key);return i==o.end()?empty:as<List>(i->second);
}
bool release_outcome(const Text& v) {return v=="refused" || v=="cancelled" || v=="revoked";}

struct ActionSummary {
    bool applied=false;
    Text final;  // paid, compensated, review or ownerRequired; otherwise still pending
};

// Read only evidence already committed by EM. No reducer, scheduler or replay invocation.
ActionSummary inspect_actions(const ServiceObligation& rule,const ServiceRoute& call,const Object& op) {
    const Text& phase=word(op,"phase");
    const bool published=phase=="published",started=as<bool>(field(op,"started")),uncertain=as<bool>(field(op,"uncertain"));
    const auto& actions=list_or_empty(op,"businessActions");
    if(!op.count("outcome")){
        check((phase==(started?"started":"queued")) && actions.empty() && !op.count("evidence") && !op.count("releaseEvent") && (!uncertain || started),"attempt or phase without an observation");
        return {};
    }
    check(published || phase=="observed","observation has incorrect phase");
    const auto& external=as<Object>(field(op,"outcome"));
    const Text& outcome=word(external,"status");
    const Text& evidence=word(op,"evidence");
    const bool release=release_outcome(outcome);
    check(release || outcome=="success" || outcome=="unknown","invalid external outcome");
    check(release==bool(op.count("releaseEvent")),"compensation event missing or prematurely issued");
    if(release){
        const auto identity=hash_text(json(Value(List{Value("AURA23-COMPENSATE"),field(op,"id")})));
        const Object expected{{"id",Value(identity)},{"operation",field(op,"id")},{"reason",Value(outcome)}};
        check(field(op,"releaseEvent")==Value(expected),"compensation event linked to incorrect cause");
    }
    if(outcome=="cancelled" || outcome=="revoked"){
        check(!started && !uncertain && external.size()==1 && evidence==(outcome=="cancelled"?"owner":"authority"),
              "unconfirmed absence of external action");
    } else {
        check(started && external.size()==2 && external.count("value"),"outcome has no started operation or payload");
        check((!uncertain && evidence=="submit" && outcome!="unknown") ||
              (uncertain && (evidence=="query" || (outcome=="unknown" && (evidence=="query-absent" || evidence=="recovery")))),
              "uncertainty/evidence mismatch");
    }
    ActionSummary result;
    bool canAttempt=true;
    check(actions.size()<=rule.maxAttempts+1,"excess business attempts");
    for(std::size_t i=0;i<actions.size();++i){
        check(canAttempt,"attempt after final disposition");
        const auto& action=as<Object>(actions[i]);
        const Text kind=release?"release":i?"repair":"publish";
        const Text handler=release?rule.release:i?rule.repair:call.publish;
        const Int attempt=static_cast<Int>(release?i+1:i);
        const Value domain(release?"AURA23-COMPENSATE":i?"AURA23-REPAIR":"AURA23-DELIVER");
        const Text expected=hash_text(json(Value(List{domain,field(op,"id")})));
        check(word(action,"id")==expected && word(action,"kind")==kind && number(action,"attempt")==attempt &&
              word(action,"handler")==handler && attempt<=static_cast<Int>(rule.maxAttempts),"incorrect or duplicate attempt");
        const auto& status=word(action,"outcome");
        result.applied=status=="applied";
        if(result.applied){
            check(action.size()==5 && !action.count("error"),"invalid successful action");
            if(outcome=="success") validate_obligation_receipt(rule,field(op,"input"),field(external,"value"));
            result.final=release?"compensated":outcome=="success"?"paid":"review";
            canAttempt=false;
        }else{
            check(action.size()==6 && !word(action,"error").empty(),"failed action lacks cause");
            check(status=="error" || (status=="unknown" && release && word(action,"error")=="reject:compensation-unknown"),
                  "invalid business error or uncertainty");
            canAttempt=status=="error" && outcome!="unknown" && attempt<static_cast<Int>(rule.maxAttempts);
            if(!canAttempt)result.final="ownerRequired";
        }
    }
    check(published==!canAttempt,"incorrect terminal or pending journal frontier");
    return result;
}

Object projected_orders(const ServiceObligation& rule,const Value& state) {
    Object result;
    for(const auto& [id,v]:table(state,rule.orders))result.emplace(id,Value(projected(rule,v)));
    return result;
}

struct BalanceSheet {
    Object stock,orders;
    void move(const Object& entry,bool credit) {
        const auto& sku=word(entry,"sku");const Int units=number(entry,"qty");
        const Int old=as<Int>(field(stock,sku));
        check(units>0 && old>=0 && (credit?units<=std::numeric_limits<Int>::max()-old:units<=old),"balance outside resource supply");
        stock.at(sku)=Value(credit?old+units:old-units);
    }
};
} // namespace

static Text audit_segment(const Project& project,const LifeRuntime& live,Object* carried) {
    check(live.service.obligation.has_value(),"this service has no obligations policy");
    const auto& rule=*live.service.obligation;
    const Text prefix="live/"+live.instance+"/";
    const auto base=parse_json(project.at(prefix+"baseState"));
    const auto last=parse_json(project.at(prefix+"state"));
    const int segment=integer(project.at(prefix+"segment"),std::numeric_limits<int>::max());
    check(segment>=1 && (segment!=1 || base==live.app.initial),"invalid genesis checkpoint");
    BalanceSheet sheet{table(base,rule.stock),projected_orders(rule,base)};
    for(const auto& kv:sheet.stock)check(as<Int>(kv.second)>=0,"negative checkpoint balance");
    const auto baseCases=parse_json(project.at(prefix+"baseCases"));
    Object cases=as<Object>(baseCases);
    check(segment>1 || cases.empty(),"genesis contains imported obligations");
    std::set<Text> heldOrders;
    for(const auto& [operation,snapshot]:cases){
        audit_resolution_carry(project,live,operation,snapshot,sheet.orders,segment);
        const auto& c=as<Object>(snapshot);
        check(heldOrders.insert(word(c,"order")).second,"two imported obligations for one held order");
        const auto& original=as<Object>(field(c,"originExternal"));
        const auto& evidence=word(c,"originEvidence");
        const bool skipped=word(original,"status")=="cancelled" || word(original,"status")=="revoked";
        Object history{{"id",Value(operation)},{"phase",Value("published")},{"started",Value(!skipped)},
                       {"uncertain",Value(evidence=="query" || evidence=="query-absent" || evidence=="recovery")},
                       {"outcome",Value(original)},{"input",field(c,"request")},{"evidence",Value(evidence)},
                       {"businessActions",field(c,"originActions")}};
        if(c.count("releaseEvent"))history.emplace("releaseEvent",c.at("releaseEvent"));
        const auto disposition=inspect_actions(rule,live.service.routes.at(rule.callRoute),history);
        check(field(c,"originPhase")==Value(disposition.final=="ownerRequired"?"owner-required":disposition.final),
              "incorrect original disposition in carry");
    }
    for(const auto& [id,v]:sheet.orders)
        check(terminal(word(as<Object>(v),"status"))==!heldOrders.count(id),"missing or spurious carried reservation");

    std::map<Text,Object> tasks;
    std::map<Text,Text> children;
    std::map<Text,ActionSummary> summaries;
    Object counts;
    for(const char* k:{"paid","pending","compensated","review","ownerRequired"})counts[k]=Value(Int{0});
    Int unresolvedOrigin=0;
    auto increment=[&](const Text& group){counts.at(group)=Value(number(counts,group)+1);};
    const Text taskGroup=prefix+"task/";
    for(auto i=project.lower_bound(taskGroup);i!=project.end() && i->first.compare(0,taskGroup.size(),taskGroup)==0;++i){
        auto body=parse_json(i->second);const auto& t=as<Object>(body);
        const Text& id=word(t,"id");
        check(i->first==taskGroup+id && tasks.emplace(id,t).second,"task address mismatch");
        if(word(t,"route")!=rule.callRoute){
            check(!t.count("businessTerms") && !t.count("businessActions") && !t.count("releaseEvent"),"orphaned business evidence");
            continue;
        }
        check(children.emplace(word(t,"parent"),id).second,"reservation generated two payment operations");
        auto action=inspect_actions(rule,live.service.routes.at(rule.callRoute),t);
        if(action.final=="paid" || action.final=="compensated")increment(action.final);
        else if(action.final.empty())++unresolvedOrigin;
        summaries.emplace(id,std::move(action));
    }
    const int n=integer(project.at(prefix+"pubcount"),256);
    const Text pubGroup=prefix+"pub/";
    auto pubFirst=project.lower_bound(pubGroup),pubEnd=pubFirst;
    while(pubEnd!=project.end() && pubEnd->first.compare(0,pubGroup.size(),pubGroup)==0)++pubEnd;
    check(std::distance(pubFirst,pubEnd)==n,"publication count mismatch");
    const int lateCount=integer(project.at(prefix+"lateCount"),256);
    const Text lateGroup=prefix+"late/";
    auto lateBegin=project.lower_bound(lateGroup),lateEnd=lateBegin;
    while(lateEnd!=project.end() && lateEnd->first.compare(0,lateGroup.size(),lateGroup)==0)++lateEnd;
    check(std::distance(lateBegin,lateEnd)==lateCount,"resolution journal count mismatch");
    int nextLate=0;
    auto interleave=[&](int anchor){
        while(nextLate<lateCount){
            const auto entry=parse_json(project.at(lateGroup+std::to_string(nextLate)));
            const auto& item=as<Object>(entry);
            const Int atPublication=number(item,"anchor");
            check(atPublication>=anchor && atPublication<=n,"future or unordered resolution");
            if(atPublication>anchor)break;
            auto current=cases.find(word(item,"operation"));
            check(current!=cases.end(),"resolution precedes original publication or references a retired operation");
            audit_resolution_entry(project,live,current->second,entry,sheet.stock,sheet.orders,segment,nextLate,anchor);
            ++nextLate;
        }
    };
    std::set<Text> published,opened;
    for(int i=0;i<n;++i){
        interleave(i);
        const auto raw=parse_json(project.at(pubGroup+std::to_string(i)));
        const auto& p=as<Object>(raw);const auto& id=word(p,"task");
        check(tasks.count(id) && published.insert(id).second,"duplicate or orphaned publication");
        const auto& t=tasks.at(id);const auto& route=word(t,"route");
        const auto& delivery=as<Object>(field(p,"delivery"));
        check(word(t,"phase")=="published" && route==word(p,"route") && word(t,"parent")==word(p,"parent") &&
              field(t,"evidence")==field(p,"evidence") && field(as<Object>(field(t,"outcome")),"status")==field(p,"status") && field(t,"uncertain")==field(p,"uncertain"),
              "publication lacks matching task evidence");
        const auto& observed=as<Object>(field(t,"outcome"));
        check(bool(observed.count("value"))==bool(p.count("result")) &&
              (!observed.count("value") || observed.at("value")==p.at("result")),"published observation payload differs");
        if(route==rule.callRoute){
            const auto& cap=live.app.capabilities.at(live.service.routes.at(route).call);
            check(word(p,"origin")=="adapter:"+cap.adapter,"unrecognized payment origin");
        }
        const auto& d=field(p,"businessDelta");
        const bool changed=d!=Value(false);
        Text key;Value entry;
        if(changed){const auto& delta=as<Object>(d);check(delta.size()==2,"invalid order delta");
            key=word(delta,"key");entry=field(delta,"entry");
            if(entry!=Value(false)){
                const auto& o=as<Object>(entry);
                check(o.size()==4 && !word(o,"sku").empty() && number(o,"qty")>0 && number(o,"total")>=0,"invalid recorded order terms");
                (void)word(o,"status");
            }
        }
        auto child=children.find(id);
        if(child!=children.end()){
            const auto& payment=tasks.at(child->second);
            const auto& terms=as<Object>(field(payment,"businessTerms"));
            const auto& request=as<Object>(field(payment,"input"));
            const auto& emitted=as<List>(field(p,"children"));
            check(route==rule.openRoute && word(delivery,"status")=="ok" && changed && !sheet.orders.count(key) &&
                  key==word(request,rule.key) && std::count(emitted.begin(),emitted.end(),Value(child->second))==1 &&
                  opened.insert(child->second).second,"reservation and payment creation disagree");
            const auto& created=as<Object>(entry);
            check(terms.size()==2 && field(terms,"sku")==field(created,"sku") && field(terms,"qty")==field(created,"qty") &&
                  field(created,"total")==field(request,rule.amount) && number(request,rule.amount)>0 &&
                  word(created,"status")=="reserved","reservation and payment terms disagree");
            sheet.move(created,false);
        }else if(route==rule.callRoute){
            const auto& a=summaries.at(id);
            const auto& req=as<Object>(field(t,"input"));
            check(opened.count(id) && (a.applied==changed) && field(p,"businessActions")==field(t,"businessActions") &&
                  word(delivery,"status")==(a.applied?"ok":"error"),"published outcome disagrees with payment or local actions");
            if(a.final=="review" || a.final=="ownerRequired"){
                auto origin=resolution_origin(project,live,Value(t),raw);
                audit_resolution_origin(project,live,origin);
                const auto& c=as<Object>(origin);
                check(field(c,"originPhase")==Value(a.final=="review"?"review":"owner-required") &&
                      field(c,"phase")==field(c,"originPhase") && as<List>(field(c,"history")).empty() &&
                      field(c,"operation")==Value(id) && field(c,"order")==field(req,rule.key) &&
                      cases.emplace(id,std::move(origin)).second,"invalid initial case or reused payment id");
            }else check(!cases.count(id),"reused a carried operation");
            if(changed){
                const auto& o=as<Object>(field(sheet.orders,key));
                const auto& result=as<Object>(entry);
                check(key==word(req,rule.key) && word(o,"status")=="reserved" && word(result,"status")==next_status(word(p,"status")),
                      "payment and order transition disagree");
                identical_except(o,result,"status");
                if(a.final=="compensated")sheet.move(o,true);
            }
        }else if(changed){
            check(word(delivery,"status")=="ok","state changed after local failure");
            if(entry==Value(false)){
                check(route!=rule.openRoute && terminal(word(as<Object>(field(sheet.orders,key)),"status")),"unsettled order removed");
            }else{
                check(route==rule.openRoute && !sheet.orders.count(key) && word(as<Object>(entry),"status")=="sold-out",
                      "unmanaged order transition");
            }
        }
        if(changed){
            if(entry==Value(false))sheet.orders.erase(key);
            else sheet.orders[key]=std::move(entry);
        }
    }
    interleave(n);
    check(nextLate==lateCount,"orphaned resolution after end of history");
    audit_pending_resolution(project,live,cases,lateCount);
    counts.at("pending")=Value(unresolvedOrigin);
    Object stillOpen;
    for(const auto& [id,entry]:cases){
        const auto& c=as<Object>(entry);
        const auto& phase=word(c,"phase");
        if(phase=="paid" || phase=="compensated")increment(phase);
        else if(phase=="written-off"){
            if(!counts.count("writtenOff"))counts.emplace("writtenOff",Value(Int{0}));
            increment("writtenOff");
        }else{
            check(phase=="review" || phase=="owner-required","invalid case disposition");
            increment("pending");increment(phase=="review"?"review":"ownerRequired");
            stillOpen.emplace(id,entry);
        }
    }
    if(carried)*carried=std::move(stillOpen);
    for(const auto& [id,t]:tasks)
        check((word(t,"phase")=="published")==bool(published.count(id)),"unrecorded task publication");
    check(opened.size()==summaries.size() && sheet.stock==table(last,rule.stock) && sheet.orders==projected_orders(rule,last),
          "resource or order checkpoint disagrees with independent history");
    counts["status"]=Value("consistent");counts["operations"]=Value(static_cast<Int>(summaries.size()+as<Object>(baseCases).size()));
    counts["publications"]=Value(static_cast<Int>(n));counts["stock"]=Value(std::move(sheet.stock));
    return json(Value(std::move(counts)));
}
Text obligation_audit(const Project& p,const LifeRuntime& live) {return audit_segment(p,live,nullptr);}
void validate_resolution_carry_link(const Project& previous,const Project& next,const Text& instance) {
    const auto live=life_runtime(previous,instance);
    if(!live.service.obligation)return;
    Object expected;
    audit_segment(previous,live,&expected);
    const Text base="live/"+instance+"/";
    check(parse_json(next.at(base+"baseCases"))==Value(std::move(expected)),"carry omits or alters the unresolved operation set");
    const auto nextLive=life_runtime(next,instance);
    audit_segment(next,nextLive,nullptr);
}
} // namespace aura
