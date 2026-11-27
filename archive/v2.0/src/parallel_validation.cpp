#include "parallel_validation.hpp"
#include "development.hpp"
#include "capability_catalog.hpp"
#include <algorithm>
#include <stdexcept>
#include <string_view>

namespace aura {
namespace {
using Object = Value::Object;
using List = Value::List;

bool within_shape(const Value& v, std::size_t& remaining, unsigned depth) {
    if (remaining == 0 || depth > parallel_value_depth) return false;
    --remaining;
    if (const auto* list = std::get_if<List>(&v.data)) {
        for (const auto& item : *list)
            if (!within_shape(item, remaining, depth + 1)) return false;
    } else if (const auto* object = std::get_if<Object>(&v.data)) {
        for (const auto& item : *object)
            if (!within_shape(item.second, remaining, depth + 1)) return false;
    }
    return true;
}

bool within_bytes(const Value& v, std::size_t bytes) {
    try { return json(v).size() <= bytes; }
    catch (const std::runtime_error&) { return false; }
}

void require(bool condition, const Text& why) {
    if (!condition) throw std::runtime_error("parallel: " + why);
}

template<class T> const T& read(const Value& value, std::string_view label) {
    const auto* result = std::get_if<T>(&value.data);
    if (!result) throw std::runtime_error("parallel: invalid type for " + Text(label));
    return *result;
}

void shape(const Object& obj, std::initializer_list<const char*> keys, bool mayExpect = false) {
    const auto optional = mayExpect ? obj.count("expected") : 0;
    require(obj.size() == keys.size() + optional, "unexpected object fields");
    for (const auto key : keys) require(obj.count(key) != 0, Text("missing field ") + key);
}

std::size_t limit(const Value& value, std::size_t maximum, const Text& label) {
    const auto n = read<std::int64_t>(value, label);
    require(n >= 1 && n <= static_cast<std::int64_t>(maximum), label + " outside 1.." + std::to_string(maximum));
    return static_cast<std::size_t>(n);
}

Text identifier(const Value& value, const Text& label) {
    return name(read<Text>(value, label));
}

const Event& pure_event(const App& app, const Text& id, const std::set<Text>& resultEvents) {
    const auto it = app.events.find(id);
    require(it != app.events.end(), "unknown event " + id);
    require(it->second.capability.empty() && it->second.choices.empty(), "event may issue external intentions: " + id);
    require(!resultEvents.count(id), "adapter observations must come from a call: " + id);
    return it->second;
}

void check_compute(ParallelTask& task, const App& app, const Object& record, const std::set<Text>& resultEvents) {
    shape(record, {"id", "after", "compute", "input", "publish"});
    task.compute = identifier(record.at("compute"), "compute");
    task.publish = identifier(record.at("publish"), "publish");
    const auto& worker = pure_event(app, task.compute, resultEvents);
    const auto& reducer = pure_event(app, task.publish, resultEvents);
    const Value identity(List{Value("var"), Value("state")});
    require(worker.next == identity, "compute must preserve its immutable snapshot: " + task.compute);
    require(conforms(app, worker.input, task.input), "invalid compute input for " + task.id);
    require(reducer.input == worker.result, "compute output type differs from publication input for " + task.id);
}

void check_call(ParallelTask& task, const App& app, const ParallelPlan& plan, const Object& record) {
    shape(record, {"id", "after", "call", "input"});
    task.call = identifier(record.at("call"), "call");
    const auto it = app.capabilities.find(task.call);
    require(it != app.capabilities.end(), "undeclared call " + task.call);
    const auto& cap = it->second;
    require(capability_limit(cap) <= static_cast<std::int64_t>(parallel_value_bytes),
            "parallel capability byte limit exceeds 8192 for " + task.call);
    require(parallel_value_fits(neutral_result(cap.descriptor, "unknown")),
            "neutral adapter result exceeds parallel value limits for " + task.call);
    require(plan.adapterLimits.count(cap.adapter) != 0, "no owner process quota for " + cap.adapter);
    require(conforms(app, cap.request, task.input), "invalid adapter input for " + task.id);
    const auto violation = intent_violation(cap, {task.input});
    require(violation.empty(), task.id + ": " + violation);
    auto event = app.events.find(cap.resultEvent);
    require(event != app.events.end(), "call has no result handler: " + task.call);
    require(event->second.capability.empty() && event->second.choices.empty(), "result handler issues external intentions");
}

void read_profile(ParallelPlan& plan, const App& app, const Object& section) {
    plan.workers = limit(section.at("workers"), 8, "workers");
    plan.pending = limit(section.at("pending"), 128, "pending");
    std::set<Text> adapters;
    for (const auto& item : app.capabilities) adapters.insert(item.second.adapter);
    for (const auto& [id, count] : read<Object>(section.at("adapterLimits"), "adapterLimits")) {
        require(adapters.count(id) != 0, "quota for unknown adapter " + id);
        plan.adapterLimits.emplace(id, limit(count, plan.workers, "quota for " + id));
    }
    for (const auto& value : read<List>(section.at("sharedReads"), "sharedReads")) {
        auto id = identifier(value, "shared read capability");
        auto it = app.capabilities.find(id);
        require(it != app.capabilities.end() && it->second.descriptor.access == "read",
                "shared access requires a declared read capability: " + id);
        require(plan.sharedReads.insert(id).second, "duplicate shared read capability " + id);
    }
    if (section.count("expected")) {
        const auto& oracle = read<Object>(section.at("expected"), "expected");
        shape(oracle, {"state"});
        require(parallel_state_fits(oracle.at("state")), "expected state exceeds parallel state limits");
        require(conforms(app, app.stateType, oracle.at("state")), "expected state has the wrong type");
        plan.expected = section.at("expected");
    }
}

} // namespace

bool parallel_value_fits(const Value& value) {
    auto remaining = parallel_value_nodes;
    return within_shape(value, remaining, 0) && within_bytes(value, parallel_value_bytes);
}

bool parallel_state_fits(const Value& state) {
    auto remaining = parallel_state_nodes;
    return within_shape(state, remaining, 0) && within_bytes(state, parallel_state_bytes);
}

ParallelPlan check_parallel_plan(const App& app, const Value& section) {
    require(parallel_state_fits(app.initial), "initial state exceeds parallel state limits");
    const auto& obj = read<Object>(section, "parallel");
    shape(obj, {"workers", "pending", "adapterLimits", "sharedReads", "tasks"}, true);
    ParallelPlan plan;
    read_profile(plan, app, obj);
    const auto& tasks = read<List>(obj.at("tasks"), "tasks");
    require(!tasks.empty(), "empty task list");
    require(tasks.size() <= plan.pending, "pending-limit");
    std::map<Text, std::size_t> earlier;
    std::set<Text> resultEvents;
    for (const auto& item : app.capabilities) resultEvents.insert(item.second.resultEvent);
    for (const auto& value : tasks) {
        const auto& fields = read<Object>(value, "task");
        require(fields.count("id") && fields.count("after") && fields.count("input"), "incomplete task");
        ParallelTask task;
        task.id = identifier(fields.at("id"), "task id");
        require(parallel_value_fits(fields.at("input")), "task input exceeds parallel value limits: " + task.id);
        task.input = fields.at("input");
        require(!earlier.count(task.id), "duplicate task owner: " + task.id);
        if (fields.count("compute")) check_compute(task, app, fields, resultEvents);
        else check_call(task, app, plan, fields);
        const auto& dependencies = read<List>(fields.at("after"), "after");
        require(dependencies.size() <= earlier.size(), "too many/forward dependencies for " + task.id);
        std::set<std::size_t> deps;
        for (const auto& dep : dependencies) {
            const auto id = identifier(dep, "predecessor");
            const auto it = earlier.find(id);
            require(it != earlier.end(), "missing or forward predecessor " + id + " for " + task.id);
            require(deps.insert(it->second).second, "duplicate dependency " + id + " for " + task.id);
        }
        task.after.assign(deps.begin(), deps.end());
        earlier.emplace(task.id, plan.tasks.size());
        plan.tasks.push_back(std::move(task));
    }
    return plan;
}

void validate_parallel_model(const App& app, const Value& manifest) {
    const auto& root = read<Object>(manifest, "model");
    const auto it = root.find("parallel");
    if (it != root.end()) {
        require(within_bytes(manifest, parallel_model_bytes), "parallel model exceeds 1 MiB");
        (void)check_parallel_plan(app, it->second);
    }
}

std::vector<std::vector<std::size_t>> parallel_dependencies(const ParallelPlan& plan,
                                                            const std::vector<Text>& resources) {
    require(resources.size() == plan.tasks.size(), "resource table length differs from task count");
    std::vector<std::vector<std::size_t>> dependencies;
    for (std::size_t i = 0; i < plan.tasks.size(); ++i) {
        const auto& task = plan.tasks[i];
        require(task.call.empty() == resources[i].empty(), "missing or spurious resource identity for " + task.id);
        std::set<std::size_t> earlier(task.after.begin(), task.after.end());
        if (!task.call.empty()) {
            for (std::size_t j = 0; j < i; ++j) {
                if (resources[j] != resources[i]) continue;
                const bool bothShared = plan.sharedReads.count(task.call) && plan.sharedReads.count(plan.tasks[j].call);
                if (!bothShared) earlier.insert(j);
            }
        }
        dependencies.emplace_back(earlier.begin(), earlier.end());
    }
    return dependencies;
}

void check_parallel_expectation(const ParallelPlan& plan, const Value& finalState) {
    const auto& oracle = std::get<Object>(plan.expected.data);
    if (!oracle.empty()) require(finalState == oracle.at("state"), "scenario final state differs from owner expectation");
}
} // namespace aura
