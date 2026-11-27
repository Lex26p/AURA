#include "obligation_validation.hpp"
#include "lifecycle.hpp"
#include <iostream>
#include <stdexcept>

namespace {
using namespace aura;
using O=Value::Object;
using L=Value::List;
using Int=std::int64_t;

void verify(bool ok,const char* why){if(!ok)throw std::runtime_error(why);}
template<class F> void rejects(F run,const char* why){
    try {run();} catch(const std::runtime_error&){return;}
    throw std::runtime_error(why);
}
void run(){
    ServiceObligation rule{"order","charge","release","repair","stock","orders","order","sku","qty","status","amount","total",2};
    const Value empty=parse_json(R"({"orders":{},"stock":{"cup":2,"tea":1}})");
    const Value requested=parse_json(R"({"order":"A","amount":75})");
    const Value reserved=parse_json(R"({"orders":{"A":{"sku":"tea","qty":1,"status":"reserved","total":75}},"stock":{"cup":2,"tea":0}})");
    const Value paid=parse_json(R"({"orders":{"A":{"sku":"tea","qty":1,"status":"paid","total":75}},"stock":{"cup":2,"tea":0}})");
    const Value compensated=parse_json(R"({"orders":{"A":{"sku":"tea","qty":1,"status":"declined","total":75}},"stock":{"cup":2,"tea":1}})");
    validate_obligation_open(rule,empty,reserved,requested);
    validate_obligation_effect(rule,reserved,paid,requested,"success");
    validate_obligation_effect(rule,reserved,compensated,requested,"refused");
    rejects([&]{validate_obligation_open(rule,reserved,reserved,requested);},"double reservation");
    rejects([&]{validate_obligation_passive(rule,reserved,empty,false);},"archived unsettled order");
    rejects([&]{validate_obligation_effect(rule,reserved,compensated,requested,"success");},"released after successful payment");
    rejects([&]{validate_obligation_effect(rule,reserved,compensated,requested,"unknown");},"released on uncertain payment");
    auto wrong=compensated;auto& state=std::get<O>(wrong.data);std::get<O>(state.at("stock").data).at("cup")=Value(Int{3});
    rejects([&]{validate_obligation_effect(rule,reserved,wrong,requested,"refused");},"unrelated resource changed");
    rejects([&]{validate_obligation_effect(rule,compensated,compensated,requested,"refused");},"duplicate release");
    rejects([&]{validate_obligation_receipt(rule,requested,parse_json(R"({"order":"B","amount":75})"));},"receipt for another buyer");
    rejects([&]{validate_obligation_receipt(rule,requested,parse_json(R"({"order":"A","amount":1})"));},"receipt amount mismatch");
    for(const auto& [changed,value]:O{{"total",Value(Int{150})},{"sku",Value("cup")},{"qty",Value(Int{2})},{"memo",Value("altered")}}){
        auto collateral=paid;auto& orders=std::get<O>(std::get<O>(collateral.data).at("orders").data);
        std::get<O>(orders.at("A").data)[changed]=value;
        rejects([&]{validate_obligation_effect(rule,reserved,collateral,requested,"success");},"successful payment changed unrelated order terms");
    }
    auto stranger=paid;auto& orders=std::get<O>(std::get<O>(stranger.data).at("orders").data);
    orders.emplace("B",orders.at("A"));
    rejects([&]{validate_obligation_effect(rule,reserved,stranger,requested,"success");},"successful payment changed another order");
    std::cout<<"PASS confirmed payment preserves sku, quantity, amount, extra order fields and other orders\n";
    std::cout<<"PASS business guards reject duplicate releases, mismatched receipts, premature releases and unrelated stock changes\n";

    LifeRuntime m;m.instance="shop";m.app.initial=empty;m.service.obligation=rule;
    auto& route=m.service.routes["charge"];route.call="payment";route.publish="settle";m.app.capabilities["payment"].adapter="cash";
    const Text key="live/shop/"; const Value parent("reserve-id"),child("charge-id");
    const auto actionId=hash_text(json(Value(L{Value("AURA23-COMPENSATE"),child})));
    const Value terms=parse_json(R"({"qty":1,"sku":"tea"})");
    const Value success(O{{"status",Value("success")},{"value",Value("quote")}});
    const Value refused(O{{"status",Value("refused")},{"value",Value(O{{"code",Value("declined")}})}});
    const Value action(O{{"attempt",Value(Int{1})},{"id",Value(actionId)},{"handler",Value("release")},
                          {"kind",Value("release")},{"outcome",Value("applied")}});
    const O task1{{"id",parent},{"parent",Value("")},{"phase",Value("published")},{"route",Value("order")},
                  {"evidence",Value("compute")},{"outcome",success},{"uncertain",Value(false)}};
    const O task2{{"id",child},{"parent",parent},{"phase",Value("published")},{"route",Value("charge")},
                  {"evidence",Value("submit")},{"started",Value(true)},{"uncertain",Value(false)},{"outcome",refused},
                  {"input",requested},{"businessTerms",terms},{"businessActions",Value(L{action})},
                  {"releaseEvent",Value(O{{"id",Value(actionId)},{"operation",child},{"reason",Value("refused")}})}};
    const Value delivery(O{{"status",Value("ok")}});
    const O pub1{{"task",parent},{"route",Value("order")},{"parent",Value("")},{"status",Value("success")},{"evidence",Value("compute")},
                 {"uncertain",Value(false)},{"result",Value("quote")},{"delivery",delivery},{"children",Value(L{child})},
                 {"businessDelta",obligation_order_delta(rule,empty,reserved)}};
    const O pub2{{"task",child},{"route",Value("charge")},{"parent",parent},{"status",Value("refused")},{"evidence",Value("submit")},
                 {"origin",Value("adapter:cash")},{"result",std::get<O>(refused.data).at("value")},{"uncertain",Value(false)},
                 {"delivery",delivery},{"businessActions",Value(L{action})},{"businessDelta",obligation_order_delta(rule,reserved,compensated)}};
    Project p{{key+"baseCases","{}"},{key+"lateCount","0"},{key+"segment","1"},{key+"pubcount","2"},{key+"baseState",json(empty)},{key+"state",json(compensated)},
              {key+"task/reserve-id",json(Value(task1))},{key+"task/charge-id",json(Value(task2))},
              {key+"pub/0",json(Value(pub1))},{key+"pub/1",json(Value(pub2))}};
    const auto good=parse_json(obligation_audit(p,m));
    verify(std::get<O>(good.data).at("compensated")==Value(Int{1}),"independent history failed to balance");
    auto bad=p;
    bad[key+"state"]=json(wrong);
    rejects([&]{obligation_audit(bad,m);},"stock mismatch accepted by audit");
    bad=p;
    O repeated=task2;repeated.at("businessActions")=Value(L{action,action});bad[key+"task/charge-id"]=json(Value(repeated));
    rejects([&]{obligation_audit(bad,m);},"duplicate compensation was accepted by audit");
    bad=p;O eventless=task2;eventless.erase("releaseEvent");bad[key+"task/charge-id"]=json(Value(eventless));
    rejects([&]{obligation_audit(bad,m);},"release has no uniquely identified causal event");
    bad=p;O late=task2;late.at("started")=Value(false);bad[key+"task/charge-id"]=json(Value(late));
    rejects([&]{obligation_audit(bad,m);},"unstarted external payment");
    bad=p;O orphan=pub1;orphan.at("children")=Value(L{});bad[key+"pub/0"]=json(Value(orphan));
    rejects([&]{obligation_audit(bad,m);},"orphaned external payment");
    bad=p;O missing=pub2;missing.at("businessDelta")=Value(false);bad[key+"pub/1"]=json(Value(missing));
    rejects([&]{obligation_audit(bad,m);},"applied release has no resource transition");
    std::cout<<"PASS independent audit reconstructs stock and rejects an invalid balance, repeated action, invalid intent or missing causal records\n";
}
}
int main(){try{run();return 0;}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
