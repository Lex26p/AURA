#pragma once
#include "model.hpp"
#include "capability_catalog.hpp"
#include "semantics.hpp"
#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>

namespace aura::validation_detail {
struct StructureError : std::runtime_error { using std::runtime_error::runtime_error; };
struct TypeError : std::runtime_error { using std::runtime_error::runtime_error; };

inline const Text& text(const Value& v) {
    if (auto p = std::get_if<Text>(&v.data)) return *p;
    throw StructureError("expected text");
}
inline const Text& name(const Value& v) {
    const auto& s = text(v);
    if (s.empty()) throw StructureError("empty name");
    return s;
}
inline const Text& diagnostic(const Value& v) {
    const auto& s = name(v);
    for (unsigned char c : s)
        if (c < 32 || c == 127) throw StructureError("control character in diagnostic code");
    return s;
}
inline const Value::List& list(const Value& v) {
    if (auto p = std::get_if<Value::List>(&v.data)) return *p;
    throw StructureError("expected array");
}
inline const Value::Object& object(const Value& v) {
    if (auto p = std::get_if<Value::Object>(&v.data)) return *p;
    throw StructureError("expected object");
}
inline void fields(const Value::Object& o, std::initializer_list<Text> required,
                   std::initializer_list<Text> optional = {}) {
    for (const auto& k : required)
        if (!o.count(k)) throw StructureError("missing field " + k);
    for (const auto& [k, ignored] : o)
        if (std::find(required.begin(), required.end(), k) == required.end() &&
            std::find(optional.begin(), optional.end(), k) == optional.end())
            throw StructureError("unexpected field " + k);
}

// Each pattern describes operands after the opcode. e = expression, n = name,
// v = literal value, r = record field expressions, * = trailing expressions.
inline const std::map<Text, Text>& shapes() {
    static const std::map<Text,Text> table{
        {"var","n"}, {"lit","nv"}, {"record","nr"}, {"get","en"}, {"with","ene"},
        {"lookup","ee"}, {"erase","ee"}, {"has","ee"}, {"put","eee"}, {"values","e"}, {"list","n*"},
        {"map","ene"}, {"filter","ene"}, {"fold","ennee"}, {"if","eee"}, {"and","ee"},
        {"iterate","neeee"}, {"recover","ene"}, {"or","ee"}, {"quot","ee"}, {"rem","ee"},
        {"not","e"}, {"add","ee"}, {"sub","ee"}, {"mul","ee"}, {"lt","ee"},
        {"le","ee"}, {"eq","ee"}, {"call","n*"}, {"let","nee"}, {"require","ene"}, {"size","e"}
    };
    return table;
}
using Edges = std::map<Text,std::set<Text>>;
inline void scan(const App& app, const Value& expr, std::set<Text>& calls, size_t& iterationSites, size_t depth=0) {
    if (depth > 80) throw StructureError("expression nesting limit");
    const auto& a = list(expr);
    if (a.empty()) throw StructureError("empty expression");
    const auto& op = name(a[0]);
    auto it = shapes().find(op);
    if (it == shapes().end()) throw StructureError("unknown operation " + op);
    const Text& pattern = it->second;
    const bool variadic = pattern.back() == '*';
    const size_t fixed = pattern.size() - (variadic ? 1 : 0);
    if (a.size() < 1 + fixed || (!variadic && a.size() != 1 + fixed))
        throw StructureError("wrong operand count for " + op);
    for (size_t i=1; i<a.size(); ++i) {
        const char kind = i<=fixed ? pattern[i-1] : 'e';
        if (kind=='e') scan(app, a[i], calls, iterationSites, depth+1);
        if (kind=='n') (void)name(a[i]);
        if (kind=='r') for (const auto& field : object(a[i])) {
            if (field.first.empty()) throw StructureError("empty record field");
            scan(app, field.second, calls, iterationSites, depth+1);
        }
    }
    if (op == "require") (void)diagnostic(a[2]);
    if (op == "iterate") ++iterationSites;
    if (op == "recover" && !recoverable_error(diagnostic(a[2])))
        throw StructureError("invalid recovery target " + text(a[2]));
    if (op == "call") {
        const auto& f = name(a[1]);
        auto found = app.functions.find(f);
        if (found == app.functions.end()) throw StructureError("unknown function " + f);
        if (a.size()-2 != found->second.params.size()) throw StructureError("wrong arity for " + f);
        calls.insert(f);
    }
    if (op == "fold" && name(a[2]) == name(a[3]))
        throw StructureError("fold requires distinct names for item and accumulator");
}

// Bounded DFS with memoized longest paths. This examines unused definitions too.
inline void acyclic(const Edges& edges, const Text& what) {
    std::map<Text,size_t> complete;
    std::set<Text> active;
    constexpr size_t limit = 64;
    std::function<size_t(const Text&,size_t)> visit = [&](const Text& key,size_t depth) -> size_t {
        if (depth >= limit) throw StructureError(what + " nesting limit at " + key);
        auto known = complete.find(key);
        if (known != complete.end()) return known->second;
        if (!active.insert(key).second) throw StructureError(what + " cycle at " + key);
        size_t longest = 1;
        for (const auto& target : edges.at(key))
            longest = std::max(longest, 1 + visit(target, depth+1));
        active.erase(key);
        if (longest > limit) throw StructureError(what + " nesting limit at " + key);
        complete.emplace(key,longest);
        return longest;
    };
    for (const auto& node : edges) (void)visit(node.first,0);
}
inline bool starts(const Text& type, const Text& prefix) { return type.compare(0,prefix.size(),prefix)==0; }
inline bool primitive(const Text& t) { return t=="Int" || t=="Text" || t=="Bool"; }
inline Text leaf(const Text& t) {
    size_t pos=0, levels=0;
    while (t.compare(pos,5,"List:")==0 || t.compare(pos,4,"Map:")==0) {
        pos += t.compare(pos,5,"List:")==0 ? 5 : 4;
        if (++levels > 64) throw TypeError("container nesting limit");
    }
    return t.substr(pos);
}
inline size_t structure(const App& app) {
    size_t iterationSites=0;
    Edges records, functions;
    for (const auto& [type, record] : app.types) {
        if (type.empty() || primitive(type) || type.find(':')!=Text::npos)
            throw StructureError("invalid record name " + type);
        auto& refs = records[type];
        for (const auto& [field, fieldType] : record) {
            if (field.empty()) throw StructureError("empty field in " + type);
            const Text base = leaf(fieldType);
            if (app.types.count(base)) refs.insert(base);
        }
    }
    acyclic(records,"record schema");
    for (const auto& [key, fn] : app.functions) {
        if (key.empty()) throw StructureError("empty function name");
        for (const auto& param : fn.params)
            if (param.first.empty()) throw StructureError("empty parameter in " + key);
        scan(app,fn.body,functions[key],iterationSites);
    }
    acyclic(functions,"function");
    std::set<Text> resultEvents;
    for (const auto& [id, cap] : app.capabilities) {
        if (!resultEvents.insert(cap.resultEvent).second)
            throw StructureError("ambiguous external result event " + cap.resultEvent);
        const auto result = app.events.find(cap.resultEvent);
        if (result == app.events.end())
            throw StructureError(id + " references unknown result event " + cap.resultEvent);
        if (!result->second.capability.empty())
            throw StructureError("external result event cannot generate intents");
    }
    if (app.events.empty()) throw StructureError("no events");
    for (const auto& [key, event] : app.events) {
        if (key.empty()) throw StructureError("empty event name");
        std::set<Text> calls;
        scan(app,event.next,calls,iterationSites);
        scan(app,event.out,calls,iterationSites);
        if (!event.capability.empty()) scan(app,event.intents,calls,iterationSites);
    }
    return iterationSites;
}
inline void typeExists(const App& app, const Text& type) {
    auto base = leaf(type);
    if (!primitive(base) && !app.types.count(base)) throw TypeError("unknown type " + type);
}
inline void same(const Text& actual, const Text& expected, const Text& context) {
    if (actual!=expected) throw TypeError(context + " expected " + expected + ", got " + actual);
}
inline Text element(const Text& type, const Text& prefix, const Text& where) {
    if (!starts(type,prefix)) throw TypeError(where + " expected " + prefix + "T, got " + type);
    return type.substr(prefix.size());
}
inline const std::map<Text,Text>& recordFields(const App& app, const Text& type) {
    auto p = app.types.find(type);
    if (p==app.types.end()) throw TypeError("expected named record, got " + type);
    return p->second;
}
inline Text fieldType(const App& app,const Text& type,const Text& field) {
    const auto& record=recordFields(app,type);
    auto p=record.find(field);
    if (p==record.end()) throw TypeError(type+" lacks field "+field);
    return p->second;
}
inline void typedValue(const App& app,const Value& v,const Text& type,const Text& where) {
    typeExists(app,type);
    if (!conforms(app,type,v)) throw TypeError(where+" value does not conform to "+type);
}
using Bindings=std::map<Text,Text>;
inline Text infer(const App& app,const Value& expr,const Bindings& vars) {
    const auto& a=list(expr);
    const Text& op=text(a[0]);
    auto child=[&](size_t i){ return infer(app,a[i],vars); };
    auto check=[&](size_t i,const Text& type){ same(child(i),type,op); };
    if (op=="var") {
        const Text& k=text(a[1]);
        auto p=vars.find(k);
        if (p==vars.end()) throw TypeError("unbound variable "+k);
        return p->second;
    }
    if (op=="lit") {
        const Text& t=text(a[1]);
        typedValue(app,a[2],t,op);
        return t;
    }
    if (op=="record") {
        const Text& t=text(a[1]);
        const auto& schema=recordFields(app,t);
        const auto& values=object(a[2]);
        for (const auto& [k, field]:schema) {
            auto p=values.find(k);
            if (p==values.end()) throw TypeError("missing field "+t+"."+k);
            same(infer(app,p->second,vars),field,t+"."+k);
        }
        if (values.size()!=schema.size()) throw TypeError("extra field in "+t);
        return t;
    }
    if (op=="get" || op=="with") {
        const Text t=child(1);
        const Text field=fieldType(app,t,text(a[2]));
        if (op=="get") return field;
        check(3,field);
        return t;
    }
    if (op=="lookup" || op=="erase" || op=="put" || op=="has" || op=="values") {
        const Text t=child(1);
        const Text valueType=element(t,"Map:",op);
        if (op=="values") return "List:"+valueType;
        check(2,"Text");
        if (op=="lookup") return valueType;
        if (op=="erase") return t;
        if (op=="has") return "Bool";
        check(3,valueType);
        return t;
    }
    if (op=="list") {
        const auto& t=text(a[1]);
        typeExists(app,"List:"+t);
        for (size_t i=2;i<a.size();++i) check(i,t);
        return "List:"+t;
    }
    if (op=="size") {
        const Text t=child(1);
        if (!starts(t,"List:") && !starts(t,"Map:")) throw TypeError("size expects a collection");
        return "Int";
    }
    if (op=="map" || op=="filter" || op=="fold") {
        const Text collection=child(1);
        Bindings nested=vars;
        nested[text(a[2])]=element(collection,"List:",op);
        if (op=="fold") {
            const Text acc=child(4); // Initial accumulator is outside both binders.
            nested[text(a[3])]=acc;
            same(infer(app,a[5],nested),acc,"fold accumulator");
            return acc;
        }
        const Text body=infer(app,a[3],nested);
        if (op=="map") {
            typeExists(app,"List:"+body);
            return "List:"+body;
        }
        same(body,"Bool",op);
        return collection;
    }
    if (op=="iterate") {
        const Text accumulator=child(2);
        check(3,"Int");
        Bindings nested=vars;
        nested[text(a[1])]=accumulator;
        same(infer(app,a[4],nested),"Bool","iterate predicate");
        same(infer(app,a[5],nested),accumulator,"iterate accumulator");
        return accumulator;
    }
    if (op=="recover") {
        const Text expected=child(1);
        check(3,expected);
        return expected;
    }
    if (op=="let") {
        Bindings nested=vars;
        nested[text(a[1])]=child(2);
        return infer(app,a[3],nested);
    }
    if (op=="if") {
        check(1,"Bool");
        const Text t=child(2);
        check(3,t);
        return t;
    }
    if (op=="require") { check(1,"Bool"); return child(3); }
    if (op=="call") {
        const auto& fn=app.functions.at(text(a[1]));
        for (size_t i=0;i<fn.params.size();++i) check(i+2,fn.params[i].second);
        return fn.returns;
    }
    if (op=="and" || op=="or" || op=="not") {
        check(1,"Bool");
        if (op!="not") check(2,"Bool");
        return "Bool";
    }
    if (op=="eq") {
        const Text t=child(1);
        check(2,t);
        return "Bool";
    }
    if (op=="add" || op=="sub" || op=="mul" || op=="quot" || op=="rem" || op=="lt" || op=="le") {
        check(1,"Int"); check(2,"Int");
        return op=="lt" || op=="le" ? "Bool":"Int";
    }
    throw StructureError("missing static rule for "+op);
}
inline void validateTypes(const App& app) {
    typeExists(app,app.stateType);
    for (const auto& [type, fields] : app.types)
        for (const auto& field : fields) typeExists(app,field.second);
    for (const auto& [key,fn] : app.functions) {
        typeExists(app,fn.returns);
        for (const auto& param:fn.params) typeExists(app,param.second);
    }
    for (const auto& [id, cap] : app.capabilities) {
        const auto& d = cap.descriptor;
        const std::map<Text,Text> envelope{{"operation","Text"},{"status","Text"},{"request",cap.request},{"result",cap.result}};
        if (recordFields(app,cap.request) != d.requestFields)
            throw TypeError(id + " request schema mismatch");
        if (recordFields(app,cap.result) != d.resultFields)
            throw TypeError(id + " adapter result schema mismatch");
        if (recordFields(app,app.events.at(cap.resultEvent).input) != envelope)
            throw TypeError(id + " external result schema mismatch");
    }
    typedValue(app,app.initial,app.stateType,"initial");
    for (const auto& [key,fn] : app.functions) {
        const Bindings vars(fn.params.begin(),fn.params.end());
        same(infer(app,fn.body,vars),fn.returns,key+" return");
    }
    for (const auto& [key,event] : app.events) {
        typeExists(app,event.input);
        typeExists(app,event.result);
        const Bindings vars{{"state",app.stateType},{"input",event.input}};
        same(infer(app,event.next,vars),app.stateType,key+" next");
        same(infer(app,event.out,vars),event.result,key+" output");
        if (!event.capability.empty())
            same(infer(app,event.intents,vars),"List:"+app.capabilities.at(event.capability).request,key+" intents");
    }
}
} // namespace aura::validation_detail
