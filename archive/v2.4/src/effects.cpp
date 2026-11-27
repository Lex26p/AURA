#include "effects.hpp"
#include "adapters.hpp"
#include "registry.hpp"
#include <cstdlib>
#include <string_view>

namespace aura {
namespace {
using Object = Value::Object;

void crash_at(std::string_view point, int code) {
#ifdef _MSC_VER
    char* selected = nullptr;
    size_t length = 0;
    if (_dupenv_s(&selected, &length, "AURA_EFFECT_CRASH") != 0) return;
    const bool enabled = selected && selected == point;
    std::free(selected);
#else
    const char* selected = std::getenv("AURA_EFFECT_CRASH");
    const bool enabled = selected && selected == point;
#endif
    if (enabled) std::_Exit(code);
}
const Text& field(const Object& op, const char* key) { return std::get<Text>(op.at(key).data); }
} // namespace

void effect_crash_point(const char* point,int code){crash_at(point,code);}

Text manage_external(Store& store, Project& p, const Text& run, const Text& id, bool reconcile,
                     const Value* expected) {
    RunLog log(p, run);
    auto op = log.operation(id);
    need(!expected || *expected == op.at("request"), "parameters differ for existing operation");
    const Text key = field(op, "capability");
    const auto& cap = log.capability(key);
    const auto active = current_authority(p, log.revision(), key);
    need(active == op.at("authority"), "permission denied: operation belongs to an earlier grant generation");
    auto physical = current_binding(p, log.revision(), key);
    const Text violation = authorize_request(cap, physical, op.at("request"));
    need(violation.empty(), "permission denied: " + violation);

    if (field(op, "status") == "sent") {
        log.observed(id, "recovery", "unknown", empty_adapter_result(cap, "unknown"));
        store.save(p);
        op = log.operation(id);
    }
    const Text previous = field(op, "status");
    if (previous == "success" || previous == "refused")
        return json(Value(op));
    if (reconcile) {
        log.require_idle();
        need(previous == "unknown", "prepared operation has not been dispatched");
        need(supports_query(cap), "adapter has no authoritative status lookup");
    } else {
        log.sent(id);
        store.save(p);
        crash_at("sent", 83);
    }

    const auto catalog=revision_catalog(p,log.revision());
    const auto& manifest=std::get<Object>(catalog.data).at(cap.adapter);
    const auto reply=invoke_adapter(cap,installed_adapter(p,cap.adapter),manifest,physical,id,op.at("request"),reconcile);
    crash_at("reply", 84);
    log.observed(id, reconcile ? "query" : "submit", reply.status, reply.result);
    store.save(p);
    return json(Value(log.operation(id)));
}
} // namespace aura
