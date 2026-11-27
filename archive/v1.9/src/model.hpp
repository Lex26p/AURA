#pragma once
#include "value.hpp"
#include <utility>

namespace aura {
struct Function {
    std::vector<std::pair<Text, Text>> params;
    Text returns;
    Value body;
};

struct OperationDescriptor {
    std::map<Text,Text> requestFields, resultFields;
    Text access, retry;
    bool query=false;
    std::vector<Text> errors;
    std::int64_t maxRequestBytes=0, maxResultBytes=0;
};

struct Capability {
    Text adapter, operation, request, result, resultEvent;
    Value::Object limits;
    OperationDescriptor descriptor{};
    Text manifestHash{};
};

struct Event {
    Text input;
    Text result;
    Value next;
    Value out;
    Text capability;
    Value intents;
    std::vector<Text> choices{};
};

struct App {
    std::map<Text, std::map<Text, Text>> types;
    Text stateType;
    Value initial;
    std::map<Text, Function> functions;
    std::map<Text, Event> events;
    std::map<Text, Capability> capabilities;
    Value contract;
};

App decode(const Value &manifest, const Value& catalog=Value(Value::Object{}));
bool conforms(const App &app, const Text &type, const Value &value);

// The caller supplies a value already checked against List:<capability.request>.
Text intent_violation(const Capability &capability, const Value::List &intents);

struct Result {
    Value state;
    Value output;
    Value::List intents;
};

// The caller commits the returned state, output and intentions only after an entire step succeeds.
Result execute(const App &app, const Value &state, const Text &event, const Value &input);
} // namespace aura
