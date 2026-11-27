#include "resolution_validation.hpp"
#include "capability_catalog.hpp"
#include "development.hpp"
#include "effects.hpp"
#include "owner.hpp"
#include "resolution.hpp"
#include <algorithm>
#include <limits>
#include <set>

namespace aura {
namespace {
using O=Value::Object;
using L=Value::List;
using I=std::int64_t;

void check(bool ok,const Text& reason) {
    if(!ok)throw std::runtime_error("resolution audit: "+reason);
}
template<class T> const T& as(const Value& v) {
    const auto* p=std::get_if<T>(&v.data);
    if(!p)throw std::runtime_error("resolution audit: unexpected evidence type");
    return *p;
}
template<class K> const Value& at(const O& o,const K& k) {
    auto it=o.find(k);
    if(it==o.end())throw std::runtime_error("resolution audit: missing "+Text(k));
    return it->second;
}
template<class K> const Text& text(const O& o,const K& k){return as<Text>(at(o,k));}
template<class K> I number(const O& o,const K& k){return as<I>(at(o,k));}
bool fields(const O& o,std::initializer_list<const char*> names) {
    if(o.size()!=names.size())return false;
    for(const auto* key:names)if(!o.count(key))return false;
    return true;
}
bool digest(const Text& id) {
    return id.size()==64 && id.find_first_not_of("0123456789abcdef")==Text::npos;
}
bool open_phase(const Text& phase) { return phase=="review" || phase=="owner-required"; }
const Capability& capability(const LifeRuntime& live) {
    const auto& rule=live.service.obligation.value();
    return live.app.capabilities.at(live.service.routes.at(rule.callRoute).call);
}
}

// A correlated receipt is stronger than a generic operation error. In particular a lookup
// reporting e.g. storage-limit has not established a definitive refusal of the charge.
Text classify_late_receipt(const LifeRuntime& live,const Value& caseRecord,const Text& attempt,const Value& evidence) {
    const auto& e=as<O>(evidence);
    const auto& c=as<O>(caseRecord);
    const auto& cap=capability(live);
    const auto& rule=live.service.obligation.value();
    const auto& transport=text(e,"transport");
    check(number(e,"starts")>=1 && number(e,"starts")<=32,"invalid number of durable dispatch starts");
    if(transport=="no-grant" || transport=="unavailable" || transport=="interrupted"){
        check(fields(e,{"transport","reply","starts"}) && at(e,"reply")==Value(false),"invalid unsuccessful transport evidence");
        return transport;
    }
    check(transport=="reply" && fields(e,{"transport","reply","authority","manifestHash","starts"}),"invalid reply transport evidence");
    if(at(e,"manifestHash")!=Value(cap.manifestHash) || at(e,"authority")!=at(c,"authority") ||
       at(e,"authority")==Value(false))return "wrong-source";
    const auto& grant=as<O>(at(e,"authority"));
    if(at(grant,"adapter")!=Value(cap.adapter) || at(grant,"operation")!=Value(cap.operation) ||
       at(grant,"manifestHash")!=Value(cap.manifestHash) || at(grant,"revision")!=at(c,"revision") ||
       at(grant,"revisionHash")!=at(c,"revisionHash") ||
       at(grant,"capability")!=Value(live.service.routes.at(rule.callRoute).call))return "wrong-source";
    const auto* r=std::get_if<O>(&at(e,"reply").data);
    if(!r || !fields(*r,{"kind","id","attempt","adapter","operation","status","result"}) ||
       at(*r,"kind")!=Value("receipt"))return "invalid";
    if(at(*r,"adapter")!=Value(cap.adapter))return "wrong-source";
    if(at(*r,"id")!=at(c,"operation") || at(*r,"operation")!=Value(cap.operation))return "wrong-operation";
    if(at(*r,"attempt")!=Value(attempt))return "wrong-attempt";
    const auto* status=std::get_if<Text>(&at(*r,"status").data);
    const auto& result=at(*r,"result");
    if(!status || !conforms(live.app,cap.result,result))return "invalid";
    const I bytes=static_cast<I>(json(result).size());
    const I granted=number(as<O>(at(grant,"scope")),"maxBytes");
    if(bytes>std::min({granted,capability_limit(cap),cap.descriptor.maxResultBytes}))return "invalid";
    if(*status=="absent" || *status=="unknown"){
        return result==neutral_result(cap.descriptor,*status)?*status:"invalid";
    }
    if(*status!="success" && *status!="refused")return "invalid";
    const auto& outcome=as<O>(result);
    const auto& request=as<O>(at(c,"request"));
    if(at(outcome,rule.key)!=at(request,rule.key))return "wrong-order";
    if(at(outcome,rule.amount)!=at(request,rule.amount))return "wrong-amount";
    const auto& code=text(outcome,"code");
    if(*status=="success")return code=="ok"?"success":"invalid";
    if(code!="declined" || std::find(cap.descriptor.errors.begin(),cap.descriptor.errors.end(),code)==cap.descriptor.errors.end())
        return "invalid";
    return "refused";
}
namespace {
Text initial_financial(const ServiceObligation& rule,const O& c) {
    const auto& observed=as<O>(at(c,"originExternal"));
    const auto& result=text(observed,"status");
    if(result=="success"){
        const auto& receipt=as<O>(at(observed,"value"));
        const auto& request=as<O>(at(c,"request"));
        return at(receipt,rule.key)==at(request,rule.key) &&
               at(receipt,rule.amount)==at(request,rule.amount)?"success":"unknown";
    }
    if(result=="refused" || result=="unknown")return result;
    check(result=="revoked" || result=="cancelled","unrecognized original financial outcome");
    return "not-sent";
}

void verify_origin_grant(const Project& p,const LifeRuntime& live,const O& c) {
    const Text& revision=text(c,"revision");
    auto r=p.find("rev/"+revision);
    check(r!=p.end() && hash_text(r->second)==text(c,"revisionHash"),"original revision lost or substituted");
    const auto& cap=capability(live);
    const auto& authority=at(c,"authority");
    if(authority==Value(false)){
        check(text(as<O>(at(c,"originExternal")),"status")=="revoked" ||
              text(as<O>(at(c,"originExternal")),"status")=="cancelled","external observation without source authority");
        return;
    }
    const auto& g=as<O>(authority);
    const auto& alias=live.service.routes.at(live.service.obligation->callRoute).call;
    const I generation=number(g,"generation");
    check(generation>0 && at(g,"revision")==at(c,"revision") && at(g,"revisionHash")==at(c,"revisionHash") &&
          at(g,"adapter")==Value(cap.adapter) && at(g,"operation")==Value(cap.operation) &&
          at(g,"manifestHash")==Value(cap.manifestHash) && at(g,"capability")==Value(alias),
          "original grant does not identify the payment source");
    const auto issuance=p.find(authority_prefix(revision,alias)+"issued/"+std::to_string(generation));
    check(issuance!=p.end() && issuance->second==json(authority),"unrecognized original grant issuance");
}

void binding(const O& c,const O& order) {
    const auto& terms=as<O>(at(c,"terms"));
    check(at(terms,"sku")==at(order,"sku") && at(terms,"qty")==at(order,"qty") &&
          number(order,"qty")>0 && number(order,"total")>0,"original reservation terms differ");
}

void audit_query_actor(const Project& p,const LifeRuntime& live,const O& c,const O& header) {
    verify_query_actor(p,live.instance,text(c,"operation"),Value(header));
    if(text(header,"actor")!="owner-cli")
        check(at(as<O>(at(header,"delegation")),"revisionHash")==at(c,"revisionHash"),
              "query delegation applies to another revision");
}

I prior_attempts(const O& c,const Text& handler) {
    I count=0;
    for(const auto& a:as<L>(at(c,"originActions")))
        if(text(as<O>(a),"handler")==handler)++count;
    for(const auto& e:as<L>(at(c,"history")))
        if(text(as<O>(e),"handler")==handler)++count;
    return count;
}
}

void audit_resolution_origin(const Project& project,const LifeRuntime& live,const Value& currentCase) {
    const auto& c=as<O>(currentCase);
    verify_origin_grant(project,live,c);
    check(text(c,"financial")==initial_financial(*live.service.obligation,c),
          "initial financial classification disagrees with the original receipt");
}

void audit_resolution_entry(const Project& p,const LifeRuntime& live,Value& currentCase,const Value& entry,
                            O& stock,O& orders,int segment,int seq,int anchor) {
    const auto& rule=live.service.obligation.value();
    auto& c=std::get<O>(currentCase.data);
    const auto& e=as<O>(entry);
    check(fields(e,{"operation","anchor","segment","seq","command","beforePhase","afterPhase","financial",
                    "classification","effect","orderStatus","stockDelta","handler","attempt","error","stateHash"}),
          "unexpected resolution record fields");
    check(number(e,"segment")==segment && number(e,"seq")==seq && number(e,"anchor")==anchor &&
          at(e,"operation")==at(c,"operation") && at(e,"beforePhase")==at(c,"phase") &&
          digest(text(e,"stateHash")),"invalid resolution position or obligation identity");
    const auto& cv=at(e,"command");
    const auto& cmd=as<O>(cv);
    const Text& id=text(cmd,"id");
    check(!id.empty() && id.size()<=64 && name(id)==id,"invalid resolution id");
    const Text& kind=text(cmd,"kind");
    const Text& op=text(c,"operation");
    Text phase=text(c,"phase"), financial=text(c,"financial"), handler, classification;
    check(open_phase(phase),"attempt after final disposition");
    verify_origin_grant(p,live,c);
    const auto& request=as<O>(at(c,"request"));
    const Text& key=text(c,"order");
    check(at(request,rule.key)==Value(key),"order does not identify request");
    auto oi=orders.find(key);
    check(oi!=orders.end(),"held order is missing");
    auto& order=std::get<O>(oi->second.data);
    binding(c,order);
    check(at(request,rule.amount)==at(order,"total"),"amount differs from reservation");
    Text status=text(order,"status"), effect="none";
    check(status=="review" || status=="reserved","terminal order already disposed");
    int queries=0,retries=0,notes=0;
    for(const auto& previous:as<L>(at(c,"history"))){
        const auto& prior=as<O>(at(as<O>(previous),"command"));
        check(at(prior,"id")!=at(cmd,"id"),"duplicate applied resolution command");
        if(text(prior,"kind")=="query")++queries;
        else if(text(prior,"choice")=="retry-compensation")++retries;
        else if(text(prior,"choice")=="decline" || text(prior,"choice")=="evidence")++notes;
    }
    if(kind=="query"){
        check(financial=="unknown" && queries<32,"ineligible late lookup");
        check(fields(cmd,{"kind","id","actor","delegation","evidence"}),"unexpected query command fields");
        const auto& observation=as<O>(at(cmd,"evidence"));
        if(text(observation,"transport")=="reply"){
            check(at(observation,"authority")==at(c,"authority") && at(c,"authority")!=Value(false) &&
                  at(observation,"manifestHash")==Value(capability(live).manifestHash),
                  "receipt transport has no matching original authority and supplier");
        }
        auto header=cmd;header.erase("evidence");
        audit_query_actor(p,live,c,header);
        classification=classify_late_receipt(live,currentCase,id,at(cmd,"evidence"));
        if(classification=="success" || classification=="refused"){
            financial=classification;
            handler=classification=="success"?rule.repair:rule.release;
        }
    }else{
        check(kind=="owner","invalid resolution command type");
        verify_owner_decision(p,live.instance,cv);
        check(at(cmd,"operation")==Value(op) && text(cmd,"deployment")==live.deployment && text(cmd,"instance")==live.instance && at(cmd,"revision")==at(c,"revision") &&
              at(cmd,"revisionHash")==at(c,"revisionHash") && at(cmd,"originSegment")==at(c,"originSegment") &&
              text(cmd,"basis")==hash_text(json(currentCase)),"owner decision was made for a different case snapshot");
        classification=text(cmd,"choice");
        if(classification=="writeoff"){
            check(financial=="unknown","loss is possible only while payment is unknown");
            phase="written-off";status="written-off";effect="write-off";
        }else if(classification=="retry-compensation"){
            check(phase=="owner-required" && (financial=="refused" || financial=="not-sent") && retries<4 && !as<L>(at(cmd,"materials")).empty(),
                  "compensation not backed by a known nonpayment or retry authorization");
            handler=rule.release;
        }else check((classification=="decline" || classification=="evidence") && notes<16,"unsupported or exhausted decision");
    }
    I attempt=0,delta=0;
    const auto& error=text(e,"error");
    if(!handler.empty()){
        attempt=1+prior_attempts(c,handler);
        if(error.empty()){
            if(handler==rule.release){
                effect="release";phase="compensated";
                status=financial=="not-sent"?"cancelled":"declined";
                delta=number(order,"qty");
            }else{
                effect="pay";phase="paid";status="paid";
            }
        }else phase="owner-required";
    }else check(error.empty(),"no authorized handler for recorded error");
    check(at(e,"classification")==Value(classification) && at(e,"handler")==Value(handler) &&
          at(e,"attempt")==Value(attempt) && at(e,"financial")==Value(financial) &&
          at(e,"effect")==Value(effect) && at(e,"orderStatus")==Value(status) &&
          at(e,"afterPhase")==Value(phase) && number(e,"stockDelta")==delta,"receipt, owner decision and local accounting disagree");
    if(delta){
        auto& qty=stock.at(text(order,"sku"));
        const I n=as<I>(qty);
        check(n>=0 && delta<=std::numeric_limits<I>::max()-n,"resource overflow");
        qty=Value(n+delta);
    }
    order.at("status")=Value(status);
    c.at("phase")=Value(phase);
    c.at("financial")=Value(financial);
    std::get<L>(c.at("history").data).push_back(entry);
}
void audit_pending_resolution(const Project& p,const LifeRuntime& live,const O& cases,int committed) {
    const auto pending=p.find("live/"+live.instance+"/receiptPending");
    if(pending==p.end())return;
    const Value raw=parse_json(pending->second);
    const auto& row=as<O>(raw);
    check(fields(row,{"operation","header","starts"}) && number(row,"starts")>=1 && number(row,"starts")<=32 &&
          committed<256,"invalid pending receipt dispatch");
    const Text& operation=text(row,"operation");
    const auto& c=as<O>(at(cases,operation));
    check(text(c,"operation")==operation && text(c,"financial")=="unknown" &&
          open_phase(text(c,"phase")),"pending receipt for a resolved obligation");
    const auto& header=as<O>(at(row,"header"));
    check(fields(header,{"kind","id","actor","delegation"}) && text(header,"kind")=="query" &&
          name(text(header,"id"))==text(header,"id"),"invalid pending receipt command");
    audit_query_actor(p,live,c,header);
    int used=0;
    for(const auto& item:as<L>(at(c,"history"))){
        const auto& cmd=as<O>(at(as<O>(item),"command"));
        check(at(cmd,"id")!=at(header,"id"),"pending command was already applied");
        if(text(cmd,"kind")=="query")++used;
    }
    check(used<32,"pending receipt exceeds the case budget");
}

void audit_resolution_carry(const Project& project,const LifeRuntime& live,const Text& op,const Value& snapshot,
                           const O& checkpointOrders,int segment) {
    const auto& c=as<O>(snapshot);
    const auto& rule=live.service.obligation.value();
    check(text(c,"operation")==op && digest(op) && number(c,"originSegment")>=1 &&
          number(c,"originSegment")<segment && open_phase(text(c,"phase")) && open_phase(text(c,"originPhase")),
          "invalid carried obligation or retired origin");
    check(text(c,"revision")==live.revision && text(c,"revisionHash")==live.revisionHash,
          "revision changed with unresolved obligations");
    verify_origin_grant(project,live,c);
    const auto& cap=capability(live);
    check(at(c,"alias")==Value(live.service.routes.at(rule.callRoute).call) && at(c,"adapter")==Value(cap.adapter) &&
          at(c,"manifestHash")==Value(cap.manifestHash),"carried capability identity differs from original declaration");
    const auto& cause=as<O>(at(c,"cause"));
    L event{Value("AURA23-INPUT"),Value(live.deployment),Value(live.instance),at(c,"revision"),at(c,"revisionHash"),
            at(cause,"source"),at(cause,"sequence"),at(cause,"rootRoute"),at(cause,"rootInput")};
    const auto& source=text(cause,"source");
    check(number(c,"root")>0 && number(cause,"sequence")>0 && (source=="user" || source=="ai" || source=="component"),
          "incorrect ingress provenance");
    if(source=="ai")event.emplace_back(name(text(cause,"producer")));
    else check(!cause.count("producer"),"unexpected AI session");
    const auto rootID=hash_text(json(Value(std::move(event))));
    check(at(c,"event")==Value(rootID) && at(cause,"rootEvent")==Value(rootID),"carried event was relabeled");
    L rootTask{Value("AURA23-TASK"),Value(rootID),Value("r"),at(cause,"rootRoute"),Value(""),Value(""),at(cause,"rootInput")};
    check(at(cause,"rootTask")==Value(hash_text(json(Value(std::move(rootTask))))) &&
          at(cause,"reservationRoute")==Value(rule.openRoute) && at(cause,"route")==Value(rule.callRoute),
          "carried root task or route differs");
    L task{Value("AURA23-TASK"),Value(rootID),at(cause,"path"),at(cause,"route"),at(c,"parent"),at(cause,"field"),at(c,"request")};
    check(hash_text(json(Value(std::move(task))))==op && at(cause,"publicationEvent")==
          Value(hash_text(json(Value(L{Value("AURA23-RESULT"),Value(op)})))) && digest(text(cause,"resultDigest")) &&
          at(c,"compensation")==Value(hash_text(json(Value(L{Value("AURA23-COMPENSATE"),Value(op)})))),
          "invalid carried operation, result publication or compensation identity");
    const auto& orderId=text(c,"order");
    const auto& order=as<O>(at(checkpointOrders,orderId));
    binding(c,order);
    check(at(as<O>(at(c,"request")),rule.key)==Value(orderId) &&
          at(as<O>(at(c,"request")),rule.amount)==at(order,"total"),"checkpoint order substituted");

    auto initial=c;
    initial.at("phase")=at(c,"originPhase");
    initial.at("financial")=Value(initial_financial(rule,c));
    initial.at("history")=Value(L{});
    Value reconstructed(std::move(initial));
    auto held=order;held.at("status")=Value(text(c,"originPhase")=="review"?"review":"reserved");
    O orders{{orderId,Value(std::move(held))}}, stock{{text(order,"sku"),Value(I{0})}};
    int previousSegment=0,previousSeq=-1,previousAnchor=0;
    const auto& history=as<L>(at(c,"history"));
    check(history.size()<=53,"oversized carried resolution history");
    for(const auto& item:history){
        const auto& e=as<O>(item);
        const I s=number(e,"segment"),i=number(e,"seq"),a=number(e,"anchor");
        check(s>=number(c,"originSegment") && s<segment && s>=previousSegment && i>=0 && i<256 && a>=0 && a<=256 &&
              (s>previousSegment || (i>previousSeq && a>=previousAnchor)),"unordered carried history");
        previousSegment=static_cast<int>(s);previousSeq=static_cast<int>(i);previousAnchor=static_cast<int>(a);
        audit_resolution_entry(project,live,reconstructed,item,stock,orders,previousSegment,previousSeq,previousAnchor);
    }
    check(reconstructed==snapshot && orders.at(orderId)==Value(order) && number(stock,text(order,"sku"))==0,
          "carried financial or local disposition is inconsistent with history");
}

} // namespace aura
