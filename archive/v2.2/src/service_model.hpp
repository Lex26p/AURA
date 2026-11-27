#pragma once
#include "model.hpp"
#include <optional>
#include <set>
#include <vector>

namespace aura {
struct ServiceRoute {
    Text compute, publish, call, inputType, outputType;
    std::map<Text,Text> emit;
};

struct ServiceObligation {
    Text openRoute, callRoute, release, repair;
    Text stock, orders, key, sku, qty, status, amount, total;
    std::size_t maxAttempts=0;
};

struct ServiceModel {
    std::optional<ServiceObligation> obligation;
    std::size_t workers=0, pending=0, maxEvents=0, maxTasks=0;
    std::map<Text,std::size_t> adapterLimits;
    std::set<Text> sharedReads;
    std::set<Text> nonnegative;
    std::map<Text,Text> ingress;
    std::map<Text,ServiceRoute> routes;
    // Includes the root task. Independent branches that rejoin a route each consume a task.
    std::map<Text,std::size_t> worstCase;
};

struct ServiceChild {
    Text route, field;
    std::size_t index;
    Value input;
};

// Boundary declarations, event bodies and adapter notice types are also independently
// checked by the standard B/S/C validation entry point.
ServiceModel check_service_model(const App&, const Value& section);
void check_service_state(const ServiceModel&,const Value& state);
void validate_service_model(const App&, const Value& manifest);

// The caller commits state and children together only if this function returns.
// Each typed List field holds zero or one payload. Field order is canonical UTF-8 order.
std::vector<ServiceChild> service_children(const App&, const ServiceModel&,
                                           const Text& parentRoute, const Value& reducerOutput);
} // namespace aura
