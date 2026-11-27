#pragma once
#include "development.hpp"
namespace aura {
struct App;
Text observe(const App&,Value& state,const Value& event,int position);
void start_run(Project&,const Text& run,const Text& rev);
Text run_events(Project&,const Text& run,int first,const Value::List& events);
Text replay(const Project&,const Text& run);
Text current_state(const Project&,const Text& run);
}
