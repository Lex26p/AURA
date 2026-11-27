#pragma once
#include "development.hpp"

namespace aura {
struct App;
Text observe(const App&, Value& state, const Value& event, int position);
void start_run(Project&, const Text& run, const Text& rev);
Text run_events(Project&, const Text& run, int first, const Value::List& events);
Text replay(const Project&, const Text& run);
Text current_state(const Project&, const Text& run);

void deploy(Project&, const Text& instance);
void grant(Project&, const Text& revision, const Text& capability, const Value& config);
void revoke(Project&, const Text& revision, const Text& capability);
Text grants(const Project&, const Text& revision);
Text operations(const Project&, const Text& run);
Text external_journal(const Project&, const Text& run);
Text manage_external(Store&, Project&, const Text& run, const Text& id, bool reconcile,
                     const Value* expected = nullptr);
} // namespace aura
