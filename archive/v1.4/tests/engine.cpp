#include "../model.hpp"
#include <iostream>
#include <limits>
#include <stdexcept>

namespace {
using namespace aura;
using Int = std::int64_t;
constexpr Int high = (std::numeric_limits<Int>::max)();
constexpr Int low = (std::numeric_limits<Int>::min)();
size_t checks = 0;

void check(bool condition, const Text &name) {
    if (!condition)
        throw std::logic_error("failed: " + name);
    ++checks;
}
template <class F> void rejects(F run, const Text &message) {
    try {
        run();
    } catch (const std::runtime_error &error) {
        check(message.empty() || error.what() == message, "unexpected error: " + Text(error.what()));
        return;
    }
    throw std::logic_error("missing rejection: " + message);
}

App scalar() {
    return decode(parse_json(R"({"format":"AURA14","types":{},"stateType":"Int","initial":0,
        "functions":{},"events":{"apply":{"input":"Int","result":"Int","next":["var","state"],
        "out":["var","input"]}},"contract":{}})"));
}

void codec() {
    const auto raw = parse_json(R"({"я":"😀","a":[true,false,"a\nb\u0000"]})");
    const auto escaped = parse_json(R"( {"a":[ true,false,"a\u000ab\u0000"],"\u044f":"\uD83D\uDE00"})");
    check(raw == escaped, "Unicode scalar identity");
    check(json(raw) == R"({"a":[true,false,"a\u000ab\u0000"],"я":"😀"})", "canonical key and escape order");
    check(raw == parse_json(json(escaped)), "external event round-trip");
    for (Text bad : {"null", "1.0", "+1", "01", "9223372036854775808", "-9223372036854775809", "[1,]",
                     "true false", R"("\uDC00")", R"("\uD800a")", R"({"a":1,"\u0061":2})"})
        rejects([&] { (void)parse_json(bad); }, "");
    rejects([] { (void)parse_json(Text("\"\xc0\xaf\"")); }, "");
    rejects([] { (void)parse_json(Text("\"\xed\xa0\x80\"")); }, "");
    rejects([] { (void)parse_json(Text(97, '[') + "0" + Text(97, ']')); }, "");
    for (auto n : {low, high})
        check(parse_json(std::to_string(n)) == Value(n), "both Int boundaries parse");
}

void arithmetic() {
    auto app = scalar();
    const auto test = [&](const Text &op, Int a, Int b, bool overflow, Int expected = 0) {
        app.events.at("apply").out =
            Value(Value::List{Value(op), parse_json(R"(["var","state"])"), parse_json(R"(["var","input"])")});
        auto calc = [&] { return execute(app, Value(a), "apply", Value(b)).output; };
        if (overflow)
            rejects(calc, "overflow");
        else
            check(calc() == Value(expected), op);
    };
    test("add", high, 1, true);
    test("add", low, -1, true);
    test("add", high, -1, false, high - 1);
    test("sub", low, 1, true);
    test("sub", high, -1, true);
    test("sub", -1, low, false, high);
    test("mul", low, -1, true);
    test("mul", -1, low, true);
    test("mul", high, 2, true);
    test("mul", low, 2, true);
    test("mul", 2, low, true);
    test("mul", low, 1, false, low);
    test("mul", 0, low, false, 0);
    test("mul", low / 2, 2, false, low);
    test("mul", -7, -3, false, 21);
}

void atomicAndRecorded() {
    auto app = scalar();
    auto &event = app.events.at("apply");
    event.next = parse_json(R"(["add",["var","state"],["var","input"]])");
    event.out = parse_json(R"(["var","state"])");
    const Value old(Int{42});
    auto step = execute(app, old, "apply", Value(Int{7}));
    check(step.state == Value(Int{49}) && step.output == old, "old-state observation");
    const auto replay = execute(app, parse_json(json(old)), "apply", parse_json("7"));
    check(replay.state == step.state && replay.output == step.output, "recorded replay");
    event.out = parse_json(R"(["add",["require",["lit","Bool",false],"first",["lit","Int",0]],
                              ["require",["lit","Bool",false],"second",["lit","Int",0]]])");
    rejects([&] { (void)execute(app, old, "apply", Value(Int{7})); }, "reject:first");
    check(old == Value(Int{42}), "out rejection leaves old state intact");
    rejects([&] { (void)execute(app, old, "apply", Value(true)); }, "input-type");
    rejects([&] { (void)execute(app, old, "absent", Value(Int{7})); }, "unknown-event");
    event.out = parse_json(R"(["if",["lit","Bool",true],["var","input"],
                              ["require",["lit","Bool",false],"dead",["lit","Int",0]]])");
    check(execute(app, old, "apply", Value(Int{9})).output == Value(Int{9}), "lazy branch");
}

void collections() {
    auto app = scalar();
    auto &event = app.events.at("apply");
    event.input = "Map:Int";
    event.out = parse_json(R"(["fold",["filter",["values",["var","input"]],"x",
        ["lt",["lit","Int",0],["var","x"]]],"x","sum",["lit","Int",0],
        ["add",["mul",["var","sum"],["lit","Int",10]],
        ["let","x",["add",["var","x"],["lit","Int",1]],["var","x"]]]])");
    const auto input = parse_json(R"({"z":4,"a":2,"m":-1})");
    check(execute(app, app.initial, "apply", input).output == Value(Int{35}),
          "key order, shadowing and fold");
    event.out = parse_json(R"(["lookup",["var","input"],["lit","Text","missing"]])");
    rejects([&] { (void)execute(app, app.initial, "apply", input); }, "missing-key");
    app.functions.emplace("first", Function{{{"items", "Map:Int"}},
                                            "Int",
                                            parse_json(R"(["lookup",["var","items"],["lit","Text","a"]])")});
    event.out = parse_json(R"(["call","first",["put",["var","input"],["lit","Text","a"],["lit","Int",67]]])");
    check(execute(app, app.initial, "apply", input).output == Value(Int{67}),
          "projection of owned temporary");
    check(input == parse_json(R"({"a":2,"m":-1,"z":4})"), "source map remains immutable");
}

void boundedIntermediates() {
    auto app = scalar();
    auto &event = app.events.at("apply");
    event.input = "List:Int";
    // Only 500 external integers. The intermediate matrix would contain 250,000.
    event.out = parse_json(R"(["size",["map",["var","input"],"x",["var","input"]]])");
    Value batch(Value::List(500, Value(Int{1})));
    rejects([&] { (void)execute(app, app.initial, "apply", batch); }, "resource-limit");
    event.input = "List:Text";
    // 3 MiB fits on input. Projection and repetition would require 9 MiB.
    const Value wide(Value::List(3, Value(Text(1024 * 1024, 'a'))));
    rejects([&] { (void)execute(app, app.initial, "apply", wide); }, "resource-limit");
    event.input = "Bool";
    event.result = "Bool";
    event.out = parse_json(R"(["var","input"])");
    for (unsigned i = 0; i < 140; ++i)
        event.out = Value(Value::List{Value("not"), std::move(event.out)});
    rejects([&] { (void)execute(app, app.initial, "apply", Value(true)); }, "resource-limit");
}
} // namespace

int main() {
    try {
        codec();
        arithmetic();
        atomicAndRecorded();
        collections();
        boundedIntermediates();
        std::cout << checks << " low-level checks passed\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
