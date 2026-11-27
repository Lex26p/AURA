#include "parallel_validation.hpp"
#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>

using namespace aura;

namespace {
using Object = Value::Object;
using List = Value::List;
using Positions = std::vector<std::size_t>;
int checks = 0;

void check(bool condition, const Text& why) {
    if (!condition) throw std::runtime_error(why);
    ++checks;
}

void reject(const std::function<void()>& action, const Text& reason) {
    try { action(); }
    catch (const std::exception& ex) {
        check(Text(ex.what()).find(reason) != Text::npos, "unexpected diagnostic: " + Text(ex.what()));
        return;
    }
    throw std::runtime_error("accepted invalid plan: " + reason);
}

Object& fields(Value& v) { return std::get<Object>(v.data); }
List& items(Value& v) { return std::get<List>(v.data); }
Value int_value(int n) { return Value(static_cast<std::int64_t>(n)); }
Value identity() { return parse_json(R"(["var","state"])"); }

Capability capability(const Text& adapter, const Text& access, const Text& notice) {
    Capability c;
    c.adapter = adapter;
    c.request = "Empty";
    c.resultEvent = notice;
    c.limits["maxBytes"] = int_value(100);
    c.descriptor.maxRequestBytes = 100;
    c.descriptor.resultFields["code"] = "Text";
    c.descriptor.access = access;
    return c;
}

App app() {
    App a;
    a.types["Empty"] = {};
    a.stateType = "Int";
    a.initial = int_value(0);
    a.events["value"] = {"Int", "Int", identity(), parse_json(R"(["var","input"])"), "", Value{}};
    a.events["publish"] = {"Int", "Int", parse_json(R"(["var","input"])"), identity(), "", Value{}};
    a.capabilities["read"] = capability("reader", "read", "readNotice");
    a.capabilities["readAlias"] = capability("other", "read", "otherNotice");
    a.capabilities["exclusive"] = capability("other", "read", "exclusiveNotice");
    a.capabilities["write"] = capability("other", "write", "writeNotice");
    for (const auto& [id, cap] : a.capabilities) a.events[cap.resultEvent] = a.events.at("publish");
    return a;
}

Value plan() {
    return parse_json(R"({
        "workers":4,"pending":10,"sharedReads":["read","readAlias"],
        "adapterLimits":{"reader":2,"other":3},"expected":{"state":3},
        "tasks":[{"id":"A","compute":"value","input":3,"publish":"publish","after":[]},
                 {"id":"B","call":"read","input":{},"after":[]},
                 {"id":"C","call":"readAlias","input":{},"after":["A"]},
                 {"id":"D","call":"write","input":{},"after":[]},
                 {"id":"E","call":"exclusive","input":{},"after":[]},
                 {"id":"F","call":"write","input":{},"after":[]}]
    })");
}

void change_plan(const Text& reason, const std::function<void(Object&, List&)>& edit) {
    auto p = plan();
    auto& root = fields(p);
    edit(root, items(root.at("tasks")));
    reject([&] { (void)check_parallel_plan(app(), p); }, reason);
}

// Enumerate physically possible completion orders in a finite two-file model.
// A write advances the resource version and returns it; a read observes that version.
// A scheduler that forgot even one required edge can change what a task observes.
void check_schedules() {
    const ParallelPlan prototype = check_parallel_plan(app(), plan());
    std::size_t examined = 0;
    for (int sample = 0; sample < 1296; ++sample) {
        ParallelPlan candidate = prototype;
        candidate.tasks.clear();
        std::vector<Text> resources;
        std::vector<std::size_t> fileIndices;
        int digits = sample;
        for (int i = 0; i < 4; ++i) {
            const int kind = digits % 6;
            digits /= 6;
            auto task = prototype.tasks[kind % 3 == 0 ? 1 : (kind % 3 == 1 ? 4 : 3)];
            task.id = std::to_string(i);
            task.after.clear();
            candidate.tasks.push_back(std::move(task));
            fileIndices.push_back(static_cast<std::size_t>(kind / 3));
            resources.push_back("file-" + std::to_string(kind / 3));
        }
        auto deps = parallel_dependencies(candidate, resources);
        for (std::size_t i = 0; i < 4; ++i) {
            for (std::size_t j = 0; j < i; ++j) {
                bool required = fileIndices[i] == fileIndices[j] &&
                                !(candidate.tasks[i].call == "read" && candidate.tasks[j].call == "read");
                bool edge = std::find(deps[i].begin(), deps[i].end(), j) != deps[i].end();
                if (edge != required) throw std::runtime_error("incorrect synchronization edge");
            }
        }
        Positions order{0, 1, 2, 3}, serial;
        do {
            Positions versions(2, 0), observations(4, 0);
            std::vector<bool> seen(4, false);
            bool legal = true;
            for (auto task : order) {
                for (auto predecessor : deps[task]) if (!seen[predecessor]) legal = false;
                if (!legal) break;
                seen[task] = true;
                auto& version = versions[fileIndices[task]];
                if (candidate.tasks[task].call == "write") ++version;
                observations[task] = version;
            }
            if (!legal) continue;
            if (serial.empty()) serial = observations; // First permutation is the logical order.
            if (observations != serial) throw std::runtime_error("dependent observation changed");
            ++examined;
        } while (std::next_permutation(order.begin(), order.end()));
    }
    check(examined > 1296, "finite model explored no alternative schedules");
    std::cout << "1296 two-resource plans, " << examined << " legal physical orders preserved observations\n";
}

void change_app(const Text& reason, const std::function<void(App&)>& edit) {
    auto model = app();
    edit(model);
    reject([&] { (void)check_parallel_plan(model, plan()); }, reason);
}
}

int main() {
    try {
        check_schedules();
        const auto model = app();
        auto p = check_parallel_plan(model, plan());
        const auto deps = parallel_dependencies(p, {"", "file-1", "file-1", "file-1", "file-1", "file-2"});
        check(deps == std::vector<Positions>{{}, {}, {0}, {1,2}, {1,2,3}, {}},
              "different adapters sharing one physical resource or declared dependencies lost");
        check(p.tasks[0].id == "A" && p.tasks[5].id == "F" && p.tasks.size() == 6, "publication order");
        check_parallel_expectation(p, int_value(3));
        reject([&] { check_parallel_expectation(p, int_value(2)); }, "final state");
        reject([&] { (void)parallel_dependencies(p, {}); }, "length");
        reject([&] { (void)parallel_dependencies(p, {"", "", "c", "d", "e", "f"}); }, "resource identity");
        reject([&] { (void)parallel_dependencies(p, {"file", "b", "c", "d", "e", "f"}); }, "resource identity");
        auto optional = plan();
        fields(optional).erase("expected");
        check_parallel_expectation(check_parallel_plan(model, optional), int_value(7));
        validate_parallel_model(model, Value(Object{}));
        validate_parallel_model(model, Value(Object{{"parallel", plan()}}));
        check(parallel_value_fits(Value(Text(parallel_value_bytes-2,'x'))), "exact byte ceiling rejected");
        check(!parallel_value_fits(Value(Text(parallel_value_bytes-1,'x'))), "oversized value accepted");
        check(!parallel_value_fits(Value(Text(parallel_value_bytes/6+1,'\n'))), "escaped JSON exceeded ceiling");
        check(parallel_value_fits(Value(List(parallel_value_nodes-1,Value(false)))), "exact node ceiling rejected");
        check(!parallel_value_fits(Value(List(parallel_value_nodes,Value(false)))), "oversized node count accepted");
        check(parallel_state_fits(Value(Text(parallel_state_bytes-2,'x'))), "exact state ceiling rejected");
        check(!parallel_state_fits(Value(Text(parallel_state_bytes-1,'x'))), "oversized state accepted");
        Value deep(false);
        for(unsigned i=0;i<parallel_value_depth;++i) deep=Value(List{std::move(deep)});
        check(parallel_value_fits(deep), "maximum depth rejected");
        check(!parallel_value_fits(Value(List{std::move(deep)})), "oversized depth accepted");
        const Value largeModel(Object{{"parallel",plan()},{"padding",Value(Text(parallel_model_bytes,'x'))}});
        reject([&]{validate_parallel_model(model,largeModel);},"parallel model exceeds");
        change_plan("input exceeds", [](auto&, auto& t){ fields(t[0])["input"]=Value(List(300,Value(false))); });
        change_plan("expected state exceeds", [](auto& root,auto&){ fields(root["expected"])["state"]=Value(Text(parallel_state_bytes,'x')); });
        change_app("initial state exceeds", [](auto& a){ a.initial=Value(Text(parallel_state_bytes,'x')); });
        change_app("byte limit exceeds", [](auto& a){ a.capabilities["read"].limits["maxBytes"]=int_value(9000); });
        change_app("neutral adapter result exceeds", [](auto& a){
            for(unsigned i=0;i<parallel_value_nodes;++i)
                a.capabilities["read"].descriptor.resultFields[std::to_string(i)]="Text";
        });
        change_plan("duplicate task owner", [](auto&, auto& t) { fields(t[4])["id"] = Value("B"); });
        change_plan("too many/forward", [](auto&, auto& t) { fields(t[0])["after"] = parse_json(R"(["C"])"); });
        change_plan("forward predecessor", [](auto&, auto& t) { fields(t[2])["after"] = parse_json(R"(["C"])"); });
        change_plan("forward predecessor", [](auto&, auto& t) { fields(t[2])["after"] = parse_json(R"(["missing"])"); });
        change_plan("duplicate dependency", [](auto&, auto& t) { fields(t[3])["after"] = parse_json(R"(["A","A"])"); });
        change_plan("unexpected object fields", [](auto&, auto& t) { fields(t[0])["call"] = Value("write"); });
        change_plan("pending-limit", [](auto& root, auto&) { root["pending"] = int_value(5); });
        change_plan("empty task list", [](auto&, auto& t) { t.clear(); });
        change_plan("workers outside", [](auto& root, auto&) { root["workers"] = int_value(9); });
        change_plan("pending outside", [](auto& root, auto&) { root["pending"] = int_value(129); });
        change_plan("quota for reader outside", [](auto& root, auto&) { fields(root["adapterLimits"])["reader"] = int_value(0); });
        change_plan("quota for reader outside", [](auto& root, auto&) { fields(root["adapterLimits"])["reader"] = int_value(5); });
        change_plan("quota for unknown adapter", [](auto& root, auto&) { fields(root["adapterLimits"])["bad"] = int_value(1); });
        change_plan("no owner process quota", [](auto& root, auto&) { fields(root["adapterLimits"]).erase("reader"); });
        change_plan("declared read capability", [](auto& root, auto&) { root["sharedReads"] = parse_json(R"(["write"])"); });
        change_plan("duplicate shared read", [](auto& root, auto&) { root["sharedReads"] = parse_json(R"(["read","read"])"); });
        change_plan("undeclared call", [](auto&, auto& t) { fields(t[1])["call"] = Value("bad"); });
        change_plan("invalid adapter input", [](auto&, auto& t) { fields(t[1])["input"] = Value(false); });
        change_plan("invalid compute input", [](auto&, auto& t) { fields(t[0])["input"] = Value(false); });
        change_plan("observations must come from a call", [](auto&, auto& t) { fields(t[0])["publish"] = Value("readNotice"); });
        change_plan("expected state", [](auto& root, auto&) { fields(root["expected"])["state"] = Value(false); });
        change_app("immutable snapshot", [](auto& a) { a.events.at("value").next = parse_json(R"(["var","input"])"); });
        change_app("type differs", [](auto& a) { a.events.at("publish").input = "Bool"; });
        change_app("external intentions", [](auto& a) { a.events.at("publish").capability = "write"; });
        change_app("external intentions", [](auto& a) { a.events.at("value").capability = "write"; });
        change_app("result handler issues", [](auto& a) { a.events.at("readNotice").capability = "write"; });
        change_app("intent-size", [](auto& a) { a.capabilities.at("read").descriptor.maxRequestBytes = 1; });
        std::cout << checks << " parallel plan validation checks passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << "\n";
        return 1;
    }
}
