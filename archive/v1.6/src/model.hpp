#pragma once
#include "value.hpp"
#include <utility>

namespace aura {
struct Function {
    std::vector<std::pair<Text, Text>> params;
    Text returns;
    Value body;
};

struct Event {
    Text input;
    Text result;
    Value next;
    Value out;
};

struct App {
    std::map<Text, std::map<Text, Text>> types;
    Text stateType;
    Value initial;
    std::map<Text, Function> functions;
    std::map<Text, Event> events;
    Value contract;
};

App decode(const Value &manifest);
bool conforms(const App &app, const Text &type, const Value &value);

struct Result {
    Value state;
    Value output;
};

// The caller commits the returned pair only after an entire step succeeds.
Result execute(const App &app, const Value &state, const Text &event, const Value &input);
} // namespace aura
