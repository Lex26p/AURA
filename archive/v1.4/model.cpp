#include "model.hpp"
#include <set>
#include <stdexcept>

namespace aura {
namespace {
template <class T> const T &expect(const Value &v, const Text &where) {
    const auto *item = std::get_if<T>(&v.data);
    if (!item)
        throw std::runtime_error("invalid " + where);
    return *item;
}
using Object = Value::Object;
using List = Value::List;

void fields(const Object &object, std::initializer_list<const char *> required, const Text &where) {
    if (object.size() != required.size())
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

App decode(const Value &manifest) {
    const auto &root = expect<Object>(manifest, "manifest");
    fields(root, {"format", "types", "stateType", "initial", "functions", "events", "contract"}, "manifest");
    if (expect<Text>(root.at("format"), "format") != "AURA14")
        throw std::runtime_error("unsupported model format");
    App app;
    for (const auto &[name, def] : expect<Object>(root.at("types"), "types")) {
        auto &record = app.types[name];
        for (const auto &[field, type] : expect<Object>(def, "record schema"))
            record.emplace(field, expect<Text>(type, "field type"));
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
        fields(op, {"input", "result", "next", "out"}, name);
        app.events.emplace(name,
                           Event{expect<Text>(op.at("input"), "input type"),
                                 expect<Text>(op.at("result"), "result type"), op.at("next"), op.at("out")});
    }
    expect<Object>(root.at("contract"), "contract");
    app.contract = root.at("contract");
    return app;
}

bool conforms(const App &app, const Text &type, const Value &value) {
    return matches(app, type, value, 0);
}
} // namespace aura
