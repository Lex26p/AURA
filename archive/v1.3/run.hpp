#pragma once
#include "model.hpp"
#include "store.hpp"

namespace aura {
Text run_trace(const App&,const Text& trace);
Text compare_trace(const App&,const App&,const Text& trace);
void start_run(Project&,const Text& run);
Text step_run(Project&,const Text& run,const Text& action);
Text replay_run(const Project&,const Text& run);
} // namespace aura
