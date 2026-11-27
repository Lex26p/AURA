#pragma once
#include "model.hpp"
#include <set>

namespace aura {

inline constexpr std::size_t parallel_model_bytes = 1024 * 1024;
inline constexpr std::size_t parallel_value_bytes = 8192;
inline constexpr std::size_t parallel_state_bytes = 32768;
inline constexpr std::size_t parallel_value_nodes = 256;
inline constexpr std::size_t parallel_state_nodes = 2048;
inline constexpr unsigned parallel_value_depth = 64;

// Bounds leave room for enclosing task, observation and publication records
// when returning all 128 rows through the normal bounded JSON codec.
bool parallel_value_fits(const Value& value);
bool parallel_state_fits(const Value& state);

// The task vector fixes publication order. Dependencies name earlier positions only.
struct ParallelTask {
    Text id, compute, publish, call;
    Value input;
    std::vector<std::size_t> after;
};

struct ParallelPlan {
    std::size_t workers = 0, pending = 0;
    std::set<Text> sharedReads;
    std::map<Text, std::size_t> adapterLimits;
    std::vector<ParallelTask> tasks;
    Value expected{Value::Object{}};
};

// The caller has performed B/S/C structural and type validation on app.
// No method in the verifier starts processes, changes grants or writes to the project.
ParallelPlan check_parallel_plan(const App& app, const Value& section);
void validate_parallel_model(const App& app, const Value& manifest);

// resources[i] identifies the underlying file for an external task and is empty for
// a computation. Different capabilities and different adapters may name the same file.
std::vector<std::vector<std::size_t>> parallel_dependencies(
    const ParallelPlan& plan, const std::vector<Text>& resources);

// The owner's optional scenario oracle is separate from the integrity of a replay.
void check_parallel_expectation(const ParallelPlan& plan, const Value& finalState);
} // namespace aura
