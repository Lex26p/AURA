#include "effects.hpp"
#include "adapters.hpp"
#include "registry.hpp"
#include <climits>

namespace aura {
namespace {
using Object = Value::Object;
const Capability& declared(const App& app, const Text& key) {
    const auto it = app.capabilities.find(key);
    need(it != app.capabilities.end(), "undeclared capability: " + key);
    return it->second;
}
} // namespace

Text authority_prefix(const Text& revision, const Text& capability) {
    return "authority/" + name(revision) + "/" + hash_text(capability) + "/";
}

void deploy(Project& p, const Text& instance) {
    name(instance);
    const auto entry = p.find("external/instance");
    need(entry == p.end() || entry->second == instance, "deployment identity is immutable");
    p.emplace("external/instance", instance);
}

Value current_authority(const Project& p, const Text& revision, const Text& capability) {
    const auto key = authority_prefix(revision, capability);
    auto current = p.find(key + "active");
    need(current != p.end(), "permission denied: no active grant for " + revision + "/" + capability);
    return parse_json(p.at(key + "issued/" + current->second));
}

Value current_binding(const Project& p, const Text& revision, const Text& capability) {
    const auto key = authority_prefix(revision, capability);
    need(p.count(key + "active") > 0, "permission denied: no active grant");
    return parse_json(p.at(key + "binding"));
}

void grant(Project& p, const Text& revision, const Text& capability, const Value& config) {
    need(p.count("external/instance") > 0, "deploy before issuing a grant");
    const auto& wire = p.at("rev/" + name(revision));
    const auto app = decode(parse_json(wire),revision_catalog(p,revision));
    const auto& cap = declared(app, capability);
    const auto key = authority_prefix(revision, capability);
    need(!p.count(key + "active"), "capability already granted; revoke before replacement");
    const int old = p.count(key + "count") ? integer(p.at(key + "count"), INT_MAX) : 0;
    need(old < INT_MAX, "grant generation limit");
    const Text serial = std::to_string(old + 1);
    const auto physical = bind_adapter(cap, config);
    Object stamp{{"revision", Value(revision)}, {"revisionHash", Value(hash_text(wire))},
                 {"capability", Value(capability)}, {"adapter", Value(cap.adapter)},
                 {"operation", Value(cap.operation)}, {"manifestHash",Value(cap.manifestHash)}, {"generation", Value(static_cast<std::int64_t>(old + 1))},
                 {"retry", Value(retry_permitted(cap, physical))}, {"scope", public_scope(cap, physical)}};
    need(!p.count(key + "issued/" + serial), "grant generation already issued");
    p[key + "issued/" + serial] = json(Value(std::move(stamp)));
    p[key + "count"] = serial;
    p[key + "active"] = serial;
    p[key + "binding"] = json(physical);
}

void revoke(Project& p, const Text& revision, const Text& capability) {
    const auto key = authority_prefix(revision, capability);
    const Value active = current_authority(p, revision, capability);
    // The project writer lock covers grants and all adapter invocations. A sent
    // marker observed here belongs to an interrupted process, not a live sender.
    std::vector<std::pair<Text,Text>> interrupted;
    const Text start = "run/", suffix = "/inflight";
    for (auto it = p.lower_bound(start); it != p.end() && it->first.compare(0, start.size(), start) == 0; ++it) {
        const auto& k = it->first;
        if (k.size() <= start.size() + suffix.size() || k.compare(k.size()-suffix.size(), suffix.size(), suffix) != 0)
            continue;
        const auto run = k.substr(start.size(), k.size()-start.size()-suffix.size());
        if (p.at(run_prefix(run) + "revision") != revision) continue;
        RunLog log(p, run);
        if (log.operation(it->second).at("authority") == active)
            interrupted.emplace_back(run, it->second);
    }
    for (const auto& item : interrupted) {
        RunLog log(p, item.first);
        log.observed(item.second, "recovery", "unknown", empty_adapter_result(log.capability(capability), "unknown"));
    }
    p[key + "revoked/" + p.at(key + "active")] = "owner";
    p.erase(key + "binding");
    p.erase(key + "active");
}

Text grants(const Project& p, const Text& revision) {
    Value::List active;
    if (revision != "-") {
        const auto app = decode(parse_json(p.at("rev/" + name(revision))),revision_catalog(p,revision));
        for (const auto& item : app.capabilities) {
            if (p.count(authority_prefix(revision, item.first) + "active"))
                active.push_back(current_authority(p, revision, item.first));
        }
    }
    return json(Value(std::move(active)));
}

} // namespace aura
