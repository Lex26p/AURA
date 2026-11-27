#include "validation.hpp"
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
                if (code!="missing-key" && code!="overflow" &&
                    !(starts(code,"reject:") && code.size()>7))
                    throw StructureError("invalid expected domain error " + code);
            } else {
                fields(step,{"event","input","expect"},{"state"});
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
// Both event expressions are pure, so out cannot invalidate this argument.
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
Text divergence(const App& app,const Value& c,size_t& executed) {
    Value state=app.initial;
    const auto& test=object(c);
    size_t n=0;
    for (const auto& s:steps(c)) {
        ++n;
        ++executed;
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
        } catch (const std::exception& e) {
            // execute takes const state and returns a replacement only on success.
            // A rejected step consumes the input without committing a new state.
            if (step.count("error") && text(step.at("error"))==e.what()) continue;
            const Text expected=step.count("error") ? "error "+json(step.at("error")) : json(step.at("expect"));
            return mismatch(expected,"error "+json(Value(e.what())));
        }
        if (step.count("error"))
            return mismatch("error "+json(step.at("error")),json(result.output));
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
} // namespace

Assessment assess(const Value& manifest) {
    App app;
    try {
        app=decode(manifest);
        structure(app);
        contractStructure(app);
    } catch (const std::exception& e) {
        return {false,"STRUCTURE=FAIL "+Text(e.what())+"\nTYPES=NOT-RUN\nSCENARIOS=NOT-RUN\n"};
    }
    try {
        validateTypes(app);
        contractTypes(app);
    } catch (const std::exception& e) {
        return {false,"STRUCTURE=PASS\nTYPES=FAIL "+Text(e.what())+"\nSCENARIOS=NOT-RUN\n"};
    }
    std::ostringstream report;
    report<<"STRUCTURE=PASS\nTYPES=PASS\n";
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
    report<<"UNKNOWN business correctness outside proven properties and supplied traces\n";
    size_t executed=0;
    try {
        for (const auto& c:cases(app)) {
            Text mismatch=divergence(app,c,executed);
            if (!mismatch.empty()) {
                report<<"SCENARIOS=FAIL "<<mismatch<<"\n";
                return {false,report.str()};
            }
        }
    } catch (const std::exception& e) {
        report<<"SCENARIOS=FAIL validation could not complete: "<<e.what()<<"\n";
        return {false,report.str()};
    }
    report<<"SCENARIOS=PASS cases="<<cases(app).size()<<" steps="<<executed<<"\n";
    if (!propertiesProved) report<<"ADMISSION=BLOCKED required property not proved\n";
    return {propertiesProved,report.str()};
}
} // namespace aura
