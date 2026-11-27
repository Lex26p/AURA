#include "inspection.hpp"
#include "development.hpp"
#include "run.hpp"
#include "validation-static.hpp"
#include <set>

namespace aura {
namespace {
using Object = Value::Object;
using List = Value::List;

struct Uses {
    std::map<Text, std::int64_t> operations;
    std::set<Text> calls;

    // The validator's descriptor marks expression operands. Literal data and binding
    // names are never mistaken for executable nodes. checked_model ran first.
    void visit(const Value& expression) {
        const auto& a = std::get<List>(expression.data);
        const auto& op = std::get<Text>(a.front().data);
        ++operations[op];
        if (op == "call") calls.insert(std::get<Text>(a.at(1).data));
        const auto& pattern = validation_detail::shapes().at(op);
        for (size_t i = 1; i < a.size(); ++i) {
            const char kind = i <= pattern.size() ? pattern[i-1] : '*';
            if (kind == 'e' || kind == '*') visit(a[i]);
            if (kind == 'r') {
                for (const auto& field : std::get<Object>(a[i].data)) visit(field.second);
            }
        }
    }
    Value summary() const {
        List targets;
        for (const auto& fn : calls) targets.emplace_back(fn);
        Object counts;
        for (const auto& item : operations) counts.emplace(item.first, Value(item.second));
        return Value(Object{{"calls", Value(std::move(targets))}, {"operators", Value(std::move(counts))}});
    }
};
}
void check_signature(const Value& sig, const Value& types) {
    const auto* object = std::get_if<Object>(&sig.data);
    need(object && object->size()==2 && object->count("params") && object->count("returns"),
         "DEFINE expects params and returns");
    const auto& records = std::get<Object>(types.data);
    auto known = [&](const Value& v) {
        const auto* type = std::get_if<Text>(&v.data);
        need(type && !type->empty(),"expected a type name");
        const auto base = validation_detail::leaf(*type);
        need(validation_detail::primitive(base) || records.count(base),"unknown type "+*type);
    };
    known(object->at("returns"));
    const auto* params = std::get_if<List>(&object->at("params").data);
    need(params,"params must be a list of [name,type] pairs");
    std::set<Text> names;
    for (const auto& p : *params) {
        const auto* pair = std::get_if<List>(&p.data);
        need(pair && pair->size()==2,"expected parameter [name,type]");
        const auto* key = std::get_if<Text>(&pair->front().data);
        need(key && !key->empty() && names.insert(*key).second,"empty or duplicate parameter name");
        known(pair->at(1));
    }
}

Text analyze(const App& app) {
    Object functions, events;
    for (const auto& [name, fn] : app.functions) {
        Uses uses;
        uses.visit(fn.body);
        functions.emplace(name, uses.summary());
    }
    for (const auto& [name, e] : app.events) {
        Uses next, out;
        next.visit(e.next);
        out.visit(e.out);
        Object summary{{"next",next.summary()},{"out",out.summary()}};
        if (!e.capability.empty()) {
            Uses intents;
            intents.visit(e.intents);
            summary.emplace("intents",intents.summary());
            summary.emplace("capability",Value(e.capability));
        }
        events.emplace(name,Value(std::move(summary)));
    }
    return json(Value(Object{{"events",Value(std::move(events))},{"functions",Value(std::move(functions))}}));
}

Text compare(const App& first,const App& second,const Value& trace) {
    const auto* steps = std::get_if<List>(&trace.data);
    need(steps && !steps->empty() && steps->size() <= 64, "comparison requires 1 to 64 events");
    auto left = first.initial, right = second.initial;
    // Both apps come from one session with the same boundary and initial data.
    for (size_t i=0; i<steps->size(); ++i) {
        const int position=static_cast<int>(i+1);
        const auto a=observe(first,left,steps->at(i),position);
        const auto b=observe(second,right,steps->at(i),position);
        if (a!=b || left!=right) {
            return "DIFFERENT step="+std::to_string(position)+" input="+json(steps->at(i))+
                   "\nleft="+a+"\nright="+b;
        }
    }
    return "MATCH finite-trace steps="+std::to_string(steps->size())+" state-sha256="+hash_text(json(left));
}

Text computation_guide() {
    return R"(AURA23. Expressions are JSON arrays, evaluation is ordered and deterministic.
DEFINE function {"params":[["paramName","Int"]],"returns":"Int"}. Parameter declarations are two-element arrays. DEFINE sets the signature and retains any existing body for renewed type checking. BODY function <expression> sets its implementation.
event variables: input, state (next, out and intents see the same old state). Records are nominal, maps use Text keys.
["var",name], ["lit",type,value], ["record",type,{field:expr}], ["get",record,field], ["with",record,field,newValue]
["list",itemType,...items], ["has",map,key], ["lookup",map,key], ["put",map,key,value], ["erase",map,key], ["values",map], ["size",collection]
["let",name,value,body], ["call",name,...args], ["if",cond,yes,no], ["and"|"or",a,b], ["not",a], ["require",cond,reason,value]
["add"|"sub"|"mul"|"quot"|"rem"|"lt"|"le"|"eq",a,b]. Int is checked signed 64-bit. Quot truncates toward zero.
["map"|"filter",items,item,body], ["fold",items,item,acc,initial,body]
["iterate",name,initial,limit,continue,body]: initial and limit are evaluated once. Bind name to current value. False returns it, true requires remaining iterations. Negative limit: invalid-limit. Exhaustion: iteration-limit.
["recover",expr,exactCode,fallback]: domain errors only (overflow, missing-key, divide-by-zero, invalid-limit, reject:<reason>). Resource errors escape. Fresh event budget shared by next, out and intents. Iteration state is local to the event.
CATALOG returns installed owner descriptors. LINK capability {"adapter":"id","operation":"op"} fills a blank owner slot in a new application under the owner's declared nominal schemas. Ambiguous writes may only be reconciled with a read-only status lookup. Read the owner's declarations in GET: local aliases bind adapter identity, operation, nominal request/result types, result event and limits. ACCESS describes runtime authority. A declaration or passing CHECK alone cannot authorize dispatch. USE event "alias" selects an operation from the owner's choices. INTENTS event <expression> returns List:<selected request type> (zero or one). An empty list skips external work. Model contracts specify via for nonempty intentions when an event has choices. After durable commit, Execution Management may dispatch. Its recorded callback envelope contains operation (ID), status (success/refused/unknown), request and typed result.
Every returned result must match the registered schema including code. Read-only lookup can reconcile ambiguous writes when query is declared.
ROUTES replaces only the dictionary service.routes. Keys are route names. A pure route is {compute:event,publish:event,emit:{outputField:childRoute}}. Its worker preserves state via ["var","state"] and runs against the immutable initial model state. Its typed output becomes input to publish on current live state. A call route is {call:capability,emit:{...}} and publishes via the existing resultEvent, whose input includes operation ID, status, request and typed result. Each reducer returns a nominal record. Every mapped emit field is a List of the child input type, containing zero or one payload. Child tasks are created only by durable publication. Empty emit={} is valid. The owner defines public ingress route names and input types. All routes must be reachable, acyclic, finitely expanding; private limits, authority, public boundary and contract cannot be edited via ROUTES.
In service.obligations the owner binds a reservation to its external call and to local release and repair events. Read the projection fields and maxAttempts in GET. The ordinary receipt handler applies a confirmed payment. Release consumes {attempt:Int,notice:<call result event input>} only on final refusal, revocation before dispatch or cancellation before dispatch. Repair consumes the same envelope if confirmed payment could not be published. Recovery actions preserve other orders and use the original request, receipt and task identity. Unknown payment holds the reservation for review. The independent validator checks the state changes using the owner's stock/order projection. Use NEXT and OUT to propose handler implementations. The owner controls the declaration, retry budget, and admission.
CASES instance lists obligations submitted by this AI session or specifically delegated for review. RECONCILE instance paymentID attemptID requests only the original adapter receipt and requires the owner's signed delegation. Use a fresh attemptID for new information and the same ID when retrying delivery. Accounting decisions and grant issuance are owner-only.
PLAN replaces only the ordered task array. Each task has id, after (earlier task IDs), input, and either compute plus publish (events) or call (capability alias). Pure compute must preserve state and emits no intents; it runs on the immutable initial state. Its output becomes the publish event input against the current shared state. The reducer must emit no intents. Calls publish their typed notices to the capability resultEvent. Only successful predecessors enable dependent work. Array order is publication order. The owner fixes adapterLimits, workers, pending, sharedReads and optional expected final state; read these in GET.
ANALYZE returns direct calls and operator counts. MARK retains a typed alternative in this session. COMPARE takes a JSON array of event/input envelopes and reports the first difference versus MARK (or the accepted base). It is not a verdict. CHECK applies the owner contract and returns independent evidence.)";
}
}
