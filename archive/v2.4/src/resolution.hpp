#pragma once
#include "lifecycle.hpp"

namespace aura {
Value resolution_origin(const Project&,const LifeRuntime&,const Value& task,const Value& publication);
Value resolution_case(const Project&,const LifeRuntime&,const Text& operation);
Value::Object resolution_cases(const Project&,const LifeRuntime&);
Value::Object resolution_carry(const Project&,const LifeRuntime&);
bool resolution_admission(const Project&,const LifeRuntime&,const Text& route);
bool resolution_open(const Text& phase);
bool resolution_query_duplicate(const Project&,const LifeRuntime&,const Text& operation,const Value& header);
Text resolution_apply(Project&,const LifeRuntime&,const Text& operation,const Value& command);

// Rebuild resolutions between two ordinary publications without using external resources.
struct ResolutionReplay {
    Value::Object cases;
    Value::List journal;
    std::size_t cursor=0;
};
ResolutionReplay resolution_begin(const Project&,const LifeRuntime&);
void resolution_interleave(const Project&,const LifeRuntime&,ResolutionReplay&,int published,Value& state);
void resolution_published(const Project&,const LifeRuntime&,ResolutionReplay&,const Value& task,const Value& publication);
} // namespace aura
