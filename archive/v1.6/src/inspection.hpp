#pragma once
#include "model.hpp"

namespace aura {
void check_signature(const Value& signature,const Value& types);
Text analyze(const App& app);
Text compare(const App& first, const App& second, const Value& trace);
const char* computation_guide();
}
