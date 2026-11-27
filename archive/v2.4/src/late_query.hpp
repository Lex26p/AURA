#pragma once
#include "lifecycle.hpp"

namespace aura {
// The caller holds the project's exclusive writer lock through authorization, read and commit.
Text finish_interrupted_query(Project&,const Text& instance);
Text run_late_query(Store&,Project&,const Text& instance,const Text& operation,const Text& attempt,
                    const Text& actor,const Value& delegation=Value(false));
Value late_query(const Project&,const LifeRuntime&,const Value& caseRecord,const Text& attempt);
} // namespace aura
