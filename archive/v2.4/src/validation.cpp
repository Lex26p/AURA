#include "validation.hpp"
#include "parallel_validation.hpp"
#include "service_model.hpp"
#include "validation-static.hpp"
#include <sstream>

namespace aura {
namespace {
using namespace validation_detail;
using Object=Value::Object;
using List=Value::List;

const List& cases(const App& app) { return list(object(app.contract).at("cases")); }
const List& properties(const App& app) { return list(object(app.contract).at("properties")); }
const List& steps(const Value& test) { return list(object(test).at("steps")); }
const Event& eventFor(const App& app,const Object& o) {
    const auto& id=name(o.at("event"));
    auto p=app.events.find(id);
    if (p==app.events.end()) throw StructureError("contract references unknown event "+id);
    return p->second;
}
void contractStructure(const App& app) {
    fields(object(app.contract),{"cases","properties"});
    if (cases(app).empty()) throw StructureError("contract requires at least one scenario");
    std::set<Text> caseNames;
    size_t total=0;
    for (const auto& c:cases(app)) {
        const auto& test=object(c);
        fields(test,{"name","steps"});
        if (!caseNames.insert(name(test.at("name"))).second) throw StructureError("duplicate scenario name");
        if (steps(c).empty()) throw StructureError("empty scenario "+text(test.at("name")));
        total+=steps(c).size();
        if (total>4096) throw StructureError("contract exceeds 4096 steps");
        for (const auto& s:steps(c)) {
            const auto& step=object(s);
            if (step.count("error")) {
                fields(step,{"event","input","error"});
                const auto& code=diagnostic(step.at("error"));
                if (!resource_error(code) && !recoverable_error(code))
                    throw StructureError("invalid expected error " + code);
            } else {
                fields(step,{"event","input","expect"},{"state","intents","via"});
                const auto& handler = eventFor(app,step);
                if (!handler.capability.empty() && !step.count("intents"))
                    throw StructureError("contract requires expected intents for " + text(step.at("event")));
                const bool emits = step.count("intents") && !list(step.at("intents")).empty();
                if (!handler.choices.empty() && emits && !step.count("via"))
                    throw StructureError("contract must name the expected capability via");
                if (step.count("via")) {
                    const auto& via = name(step.at("via"));
                    if (!emits || !app.capabilities.count(via))
                        throw StructureError("via requires a nonempty intent and a declared capability");
                    const bool allowed = handler.choices.empty() ? via==handler.capability :
                        std::find(handler.choices.begin(),handler.choices.end(),via)!=handler.choices.end();
                    if (!allowed) throw StructureError("via is outside the event's allowed choices");
                }
                if (step.count("state")) for (const auto& check:list(step.at("state"))) {
                    const auto& assertion=object(check);
                    fields(assertion,{"path","equals"});
                    for (const auto& key:list(assertion.at("path"))) (void)text(key);
                }
            }
            (void)eventFor(app,step);
        }
    }
    for (const auto& prop:properties(app)) {
        const auto& p=object(prop);
        fields(p,{"kind","event","field"});
        if (text(p.at("kind"))!="preserves") throw StructureError("unknown property kind");
        (void)eventFor(app,p);
        (void)name(p.at("field"));
    }
}
void contractTypes(const App& app) {
    for (const auto& c:cases(app)) {
        const auto& scenarioName=text(object(c).at("name"));
        for (const auto& s:steps(c)) {
            const auto& step=object(s);
            const auto& e=eventFor(app,step);
            const Text where=scenarioName+" "+text(step.at("event"));
            typedValue(app,step.at("input"),e.input,where+" input");
            if (step.count("expect")) typedValue(app,step.at("expect"),e.result,where+" expected output");
            if (step.count("intents")) {
                const auto& expected=step.at("intents");
                if (e.capability.empty()) {
                    if (!list(expected).empty()) throw TypeError(where+" has no declared capability");
                } else {
                    const auto& cap=app.capabilities.at(step.count("via") ? text(step.at("via")) : e.capability);
                    typedValue(app,expected,"List:"+cap.request,where+" expected intents");
                    const Text violation=intent_violation(cap,list(expected));
                    if (!violation.empty()) throw TypeError(where+" expected intents: "+violation);
                }
            }
            if (step.count("state")) for (const auto& check:list(step.at("state"))) {
                const auto& assertion=object(check);
                Text t=app.stateType;
                for (const auto& key:list(assertion.at("path")))
                    t=starts(t,"Map:") ? t.substr(4) : fieldType(app,t,text(key));
                typedValue(app,assertion.at("equals"),t,where+" expected state");
            }
        }
    }
    for (const auto& property:properties(app)) {
        const auto& p=object(property);
        (void)fieldType(app,app.stateType,text(p.at("field")));
    }
}

// On successful evaluation, with(base,k,v) keeps every field apart from k.
// All event expressions are pure, so output and intentions cannot invalidate this argument.
bool preserves(const Value& next,const Text& field) {
    const Value* e=&next;
    for (;;) {
        const auto& a=list(*e);
        const Text& op=text(a[0]);
        if (op=="var") return text(a[1])=="state";
        if (op!="with" || text(a[2])==field) return false;
        e=&a[1];
    }
}
const Value* stateAt(const Value& state,const List& path) {
    const Value* current=&state;
    for (const auto& key:path) {
        const auto* o=std::get_if<Object>(&current->data);
        if (!o) return nullptr;
        auto found=o->find(text(key));
        if (found==o->end()) return nullptr;
        current=&found->second;
    }
    return current;
}
struct Observations {
    size_t steps=0;
    size_t errors=0;
    size_t limits=0;
    void report(std::ostream& out) const {
        out<<"OUTCOMES execution-errors="<<errors<<" resource-limits="<<limits<<"\n";
    }
};

Text divergence(const App& app,const Value& c, Observations& observed,std::ostream& report) {
    Value state=app.initial;
    const auto& test=object(c);
    size_t n=0;
    for (const auto& s:steps(c)) {
        ++n;
        ++observed.steps;
        const auto& step=object(s);
        const auto& event=text(step.at("event"));
        const auto& input=step.at("input");
        auto mismatch=[&](const Text& expected,const Text& actual) {
            return "case="+json(test.at("name"))+" step="+std::to_string(n)+" event="+json(step.at("event"))+
                   " input="+json(input)+" expected="+expected+" actual="+actual;
        };
        Result result;
        try {
            result=execute(app,state,event,input);
        } catch (const std::runtime_error& e) {
            const Text code=e.what();
            const bool resource=resource_error(code);
            if (!resource && !recoverable_error(code)) throw;
            const bool expected=step.count("error") && text(step.at("error"))==code;
            if (resource) ++observed.limits;
            else ++observed.errors;
            report<<(resource ? "RESOURCE_LIMIT" : "EXECUTION_ERROR")
                  <<" case="<<json(test.at("name"))<<" step="<<n
                  <<" event="<<json(step.at("event"))<<" code="<<json(Value(code))
                  <<" expected="<<(expected ? "yes" : "no")<<"\n";
            if (expected) continue; // The failed step leaves state unchanged.
            const Text wanted=step.count("error") ? "error "+json(step.at("error")) : json(step.at("expect"));
            return mismatch(wanted,"error "+json(Value(code)));
        }
        if (step.count("error"))
            return mismatch("error "+json(step.at("error")),json(result.output));
        if (step.count("via") && !result.intents.empty() && text(step.at("via"))!=app.events.at(event).capability)
            return mismatch(json(step.at("via")),json(Value(app.events.at(event).capability)))+" observation=via";
        if (step.count("intents") && result.intents!=list(step.at("intents")))
            return mismatch(json(step.at("intents")),json(Value(std::move(result.intents)))) + " observation=intents";
        if (result.output!=step.at("expect"))
            return mismatch(json(step.at("expect")),json(result.output));
        if (step.count("state")) {
            for (const auto& check:list(step.at("state"))) {
                const auto& assertion=object(check);
                const auto* actual=stateAt(result.state,list(assertion.at("path")));
                if (!actual || *actual!=assertion.at("equals"))
                    return mismatch(json(assertion.at("equals")),actual ? json(*actual) : "<absent>")+
                           " state_path="+json(assertion.at("path"));
            }
        }
        state=std::move(result.state);
    }
    return {};
}
App structured(const Value& manifest,const Value& catalog,size_t& iterationSites) {
    App app=decode(manifest,catalog);
    iterationSites=structure(app);
    contractStructure(app);
    validate_parallel_model(app,manifest);
    validate_service_model(app,manifest);
    return app;
}
void check_types(const App& app) {
    validateTypes(app);
    contractTypes(app);
}
} // namespace

App checked_model(const Value& manifest,const Value& catalog) {
    size_t iterationSites=0;
    App app=structured(manifest,catalog,iterationSites);
    check_types(app);
    return app;
}

Assessment assess(const Value& manifest,const Value& catalog) {
    App app;
    size_t iterationSites=0;
    try {
        app=structured(manifest,catalog,iterationSites);
    } catch (const std::exception& e) {
        return {false,"STRUCTURE=FAIL "+Text(e.what())+"\nTYPES=NOT-RUN\nSCENARIOS=NOT-RUN\n"};
    }
    try {
        check_types(app);
    } catch (const std::exception& e) {
        return {false,"STRUCTURE=PASS\nTYPES=FAIL "+Text(e.what())+"\nSCENARIOS=NOT-RUN\n"};
    }
    std::ostringstream report;
    report<<"STRUCTURE=PASS\nTYPES=PASS\n";
    if (object(manifest).count("service"))
        report<<"SERVICE=PASS typed routes, finite causal expansion, bounded queues and publication\n";
    if (object(manifest).count("service") && object(object(manifest).at("service")).count("obligations"))
        report<<"OBLIGATIONS=PASS exclusive reservation/call edge, typed local handlers, bounded retries\n"
              <<"GUARDED resource delta and order status on each publication; durable obligations require an independent history audit\n"
              <<"UNKNOWN external truth without a matching receipt, eventual recovery and general business correctness\n";
    if (object(manifest).count("parallel"))
        report<<"PARALLEL=PASS static dependencies, ownership, bounded admission and ordered publication\n";
    if (iterationSites) {
        report<<"PROVED iterate-bound sites="<<iterationSites
              <<" each activation with evaluated nonnegative limit L starts at most L bodies\n";
        report<<"UNKNOWN whether iteration limits and event budgets suffice for all inputs\n";
    }
    bool propertiesProved = true;
    for (const auto& property:properties(app)) {
        const auto& p=object(property);
        const Text& id=text(p.at("event"));
        const Text& field=text(p.at("field"));
        const bool proved = preserves(app.events.at(id).next,field);
        if (!proved) propertiesProved = false;
        report<<(proved ? "PROVED " : "UNKNOWN ")
              <<"preserves event="<<json(p.at("event"))<<" field="<<json(p.at("field"))<<"\n";
    }
    if (!app.capabilities.empty()) {
        report<<"CATALOG=PASS declared schemas, errors, access and retry policy matched owner descriptors\n";
        report<<"UNKNOWN external delivery and adapter implementation guarantees outside observations; ambiguous writes may only be queried\n";
    }
    report<<"UNKNOWN business correctness outside proven properties and supplied traces\n";
    Observations observed;
    try {
        for (const auto& c:cases(app)) {
            Text mismatch=divergence(app,c,observed,report);
            if (!mismatch.empty()) {
                observed.report(report);
                report<<"SCENARIOS=FAIL "<<mismatch<<"\n";
                return {false,report.str()};
            }
        }
    } catch (const std::exception& e) {
        observed.report(report);
        report<<"SCENARIOS=FAIL validation could not complete: "<<e.what()<<"\n";
        return {false,report.str()};
    }
    observed.report(report);
    report<<"SCENARIOS=PASS cases="<<cases(app).size()<<" steps="<<observed.steps<<"\n";
    if (!propertiesProved) report<<"ADMISSION=BLOCKED required property not proved\n";
    return {propertiesProved,report.str()};
}
} // namespace aura
