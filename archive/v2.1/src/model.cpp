#include "model.hpp"
#include "capability_catalog.hpp"
#include "store.hpp"
#include <set>
#include <stdexcept>
#include <string_view>

namespace aura {
namespace {
template <class T> const T &expect(const Value &v, std::string_view where) {
    const auto *item = std::get_if<T>(&v.data);
    if (!item)
        throw std::runtime_error("invalid " + Text(where));
    return *item;
}
using Object = Value::Object;
using List = Value::List;

void fields(const Object &object, std::initializer_list<const char *> required, const Text &where,
            std::initializer_list<const char *> optional = {}) {
    size_t permitted = required.size();
    for (const auto key : optional)
        permitted += object.count(key);
    if (object.size() != permitted)
        throw std::runtime_error("unexpected shape: " + where);
    for (const auto key : required) {
        if (!object.count(key))
            throw std::runtime_error(where + " missing " + key);
    }
}

bool matches(const App &app, const Text &type, const Value &value, unsigned depth) {
    if (depth > 96)
        return false;
    if (type == "Bool")
        return std::holds_alternative<bool>(value.data);
    if (type == "Int")
        return std::holds_alternative<std::int64_t>(value.data);
    if (type == "Text")
        return std::holds_alternative<Text>(value.data);
    if (type.compare(0, 5, "List:") == 0) {
        const auto *list = std::get_if<List>(&value.data);
        if (!list)
            return false;
        const auto itemType = type.substr(5);
        for (const auto &item : *list)
            if (!matches(app, itemType, item, depth + 1))
                return false;
        return true;
    }
    const auto *object = std::get_if<Object>(&value.data);
    if (!object)
        return false;
    if (type.compare(0, 4, "Map:") == 0) {
        const auto itemType = type.substr(4);
        for (const auto &entry : *object)
            if (!matches(app, itemType, entry.second, depth + 1))
                return false;
        return true;
    }
    const auto schema = app.types.find(type);
    if (schema == app.types.end() || schema->second.size() != object->size())
        return false;
    for (const auto &[field, fieldType] : schema->second) {
        const auto entry = object->find(field);
        if (entry == object->end() || !matches(app, fieldType, entry->second, depth + 1))
            return false;
    }
    return true;
}
} // namespace

App decode(const Value &manifest,const Value& catalog) {
    const auto &root = expect<Object>(manifest, "manifest");
    fields(root, {"format", "types", "stateType", "initial", "functions", "events", "contract"}, "manifest", {"capabilities", "parallel", "service"});
    if (expect<Text>(root.at("format"), "format") != "AURA21")
        throw std::runtime_error("unsupported model format");
    App app;
    for (const auto &[name, def] : expect<Object>(root.at("types"), "types")) {
        auto &record = app.types[name];
        for (const auto &[field, type] : expect<Object>(def, "record schema"))
            record.emplace(field, expect<Text>(type, "field type"));
    }
    if (root.count("capabilities")) {
        for (const auto &[id, declaration] : expect<Object>(root.at("capabilities"), "capabilities")) {
            if (id.empty() || id.size() > 64 || id == "-" ||
                id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != Text::npos)
                throw std::runtime_error("invalid capability name " + id);
            const auto &spec = expect<Object>(declaration,id);
            fields(spec, {"adapter","operation","request","result","resultEvent","limits"}, id);
            Capability cap{expect<Text>(spec.at("adapter"),"adapter"), expect<Text>(spec.at("operation"),"operation"),
                           expect<Text>(spec.at("request"),"request"), expect<Text>(spec.at("result"),"result"),
                           expect<Text>(spec.at("resultEvent"),"resultEvent"),expect<Object>(spec.at("limits"),"limits")};
            const auto &adapters=expect<Object>(catalog,"registered adapter catalog");
            auto found=adapters.find(cap.adapter);
            if(found==adapters.end()) throw std::runtime_error("unregistered adapter "+cap.adapter);
            const auto& descriptor=expect<Object>(found->second,"registered adapter manifest");
            if(expect<Text>(descriptor.at("adapter"),"adapter")!=cap.adapter ||
               expect<Text>(descriptor.at("protocol"),"adapter protocol")!="AURA-ADAPTER/1")
                throw std::runtime_error("registered descriptor identity mismatch");
            cap.descriptor=read_descriptor(found->second,cap.operation);
            cap.manifestHash=hash_text(json(found->second));
            if(cap.limits.size()!=1 || !cap.limits.count("maxBytes"))
                throw std::runtime_error(id+" requires maxBytes");
            validate_capability_limit(cap.descriptor,capability_limit(cap));
            app.capabilities.emplace(id, std::move(cap));
        }
    }
    app.stateType = expect<Text>(root.at("stateType"), "stateType");
    app.initial = root.at("initial");
    for (const auto &[name, def] : expect<Object>(root.at("functions"), "functions")) {
        const auto &fn = expect<Object>(def, "function");
        fields(fn, {"params", "returns", "body"}, name);
        Function result;
        std::set<Text> names;
        for (const auto &param : expect<List>(fn.at("params"), "params")) {
            const auto &pair = expect<List>(param, "parameter");
            if (pair.size() != 2)
                throw std::runtime_error("invalid parameter pair");
            const auto &paramName = expect<Text>(pair[0], "parameter name");
            if (!names.insert(paramName).second)
                throw std::runtime_error("duplicate parameter");
            result.params.emplace_back(paramName, expect<Text>(pair[1], "parameter type"));
        }
        result.returns = expect<Text>(fn.at("returns"), "returns");
        result.body = fn.at("body");
        app.functions.emplace(name, std::move(result));
    }
    for (const auto &[name, def] : expect<Object>(root.at("events"), "events")) {
        const auto &op = expect<Object>(def, "event");
        fields(op, {"input", "result", "next", "out"}, name, {"capability", "intents", "choices"});
        if (op.count("capability") != op.count("intents"))
            throw std::runtime_error(name + " requires both capability and intents");
        Event event{expect<Text>(op.at("input"), "input type"), expect<Text>(op.at("result"), "result type"),
                    op.at("next"), op.at("out"), {}, {}};
        if (op.count("capability")) {
            event.capability = expect<Text>(op.at("capability"), "event capability");
            if (!app.capabilities.count(event.capability))
                throw std::runtime_error(name + " references undeclared capability " + event.capability);
            event.intents = op.at("intents");
        }
        if (op.count("choices")) {
            std::set<Text> unique;
            for (const auto& option : expect<List>(op.at("choices"), "capability choices")) {
                const auto& id = expect<Text>(option,"capability choice");
                if (!app.capabilities.count(id) || !unique.insert(id).second)
                    throw std::runtime_error("undeclared or repeated capability choice " + id);
                event.choices.push_back(id);
            }
            if (event.choices.empty() || !unique.count(event.capability))
                throw std::runtime_error(name + " requires a selected capability from its choices");
        }
        app.events.emplace(name, std::move(event));
    }
    expect<Object>(root.at("contract"), "contract");
    app.contract = root.at("contract");
    return app;
}

bool conforms(const App &app, const Text &type, const Value &value) {
    return matches(app, type, value, 0);
}
} // namespace aura
