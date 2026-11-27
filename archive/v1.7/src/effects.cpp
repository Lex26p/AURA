#include "effects.hpp"
#include "payment_adapter.hpp"
#include <cstdlib>
#include <string_view>

namespace aura {
namespace {
PaymentBinding binding(const Project& p) {
    need(p.count("external/instance") > 0, "external capability requires owner binding");
    return {p.at("external/service"), integer(p.at("external/port"), 65535), p.at("external/policy")};
}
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
Text status(const Value::Object& op) { return std::get<Text>(op.at("status").data); }
} // namespace

void bind_external(Project& p, const Text& instance, const Text& service, int port, const Text& policy) {
    name(instance);
    need(service.size() == 36 && service.compare(0, 4, "svc-") == 0 &&
         service.find_first_not_of("0123456789abcdef", 4) == Text::npos, "invalid service incarnation");
    need(port > 0 && port <= 65535, "port must be between 1 and 65535");
    need(policy == "idempotent" || policy == "manual", "invalid external retry policy");
    if (p.count("external/instance")) {
        const auto old = binding(p);
        need(p.at("external/instance") == instance && old.service == service &&
             old.port == port && old.policy == policy, "external binding is immutable");
        return;
    }
    p.emplace("external/instance", instance);
    p.emplace("external/service", service);
    p.emplace("external/port", std::to_string(port));
    p.emplace("external/policy", policy);
}

Text manage_external(Store& store, Project& p, const Text& run, const Text& id, bool reconcile,
                     const Value* expected) {
    auto pinned = binding(p);
    RunLog log(p, run);
    auto op = log.operation(id);
    need(!expected || *expected == op.at("request"), "parameters differ for existing operation");

    if (status(op) == "sent") {
        // A prior lock owner may have died after the provider committed. Even a
        // read-only status request must not erase that interval of uncertainty.
        log.observed(id, "recovery", "unknown", "");
        store.save(p);
        op = log.operation(id);
    }
    const Text previous = status(op);
    if (previous == "success" || previous == "refused")
        return json(Value(op));
    if (reconcile) {
        log.require_idle();
        need(previous == "unknown", "prepared operation has not been dispatched");
    } else {
        log.sent(id);
        // The process-wide project lock spans this bounded exchange. No second
        // dispatcher can interpret an in-flight call as an interrupted call.
        store.save(p);
        crash_at("sent", 83);
    }

    const auto reply = exchange_payment(pinned, id, op.at("request"), reconcile);
    crash_at("reply", 84);
    log.observed(id, reconcile ? "query" : "submit", reply.status, reply.receipt);
    store.save(p);
    return json(Value(log.operation(id)));
}
} // namespace aura
