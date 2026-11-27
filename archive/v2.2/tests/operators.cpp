#include "model.hpp"
#include "semantics.hpp"
#include <iostream>
#include <limits>
#include <stdexcept>

namespace {
using namespace aura;
using Int = std::int64_t;
constexpr Int min_int = std::numeric_limits<Int>::min();
constexpr Int max_int = std::numeric_limits<Int>::max();
unsigned checks = 0;

Value node(std::initializer_list<Value> args) {
    return Value(Value::List(args));
}
Value literal(Int v) {
    return node({Value("lit"), Value("Int"), Value(v)});
}
Value boolean(bool v) {
    return node({Value("lit"), Value("Bool"), Value(v)});
}
Value var(const char *name) {
    return node({Value("var"), Value(name)});
}
Value binary(const char *op, Value left, Value right) {
    return node({Value(op), std::move(left), std::move(right)});
}
Value iteration(Value seed, Value limit, Value condition, Value update) {
    return node({Value("iterate"), Value("k"), std::move(seed), std::move(limit),
                 std::move(condition), std::move(update)});
}
Value count_to(Int target) {
    return iteration(literal(0), literal(target), binary("lt", var("k"), literal(target)),
                     binary("add", var("k"), literal(1)));
}
Value rejection(const char *reason, Value expr) {
    return node({Value("require"), boolean(false), Value(reason), std::move(expr)});
}
Value recover(Value expr, const char *code, Value fallback) {
    return node({Value("recover"), std::move(expr), Value(code), std::move(fallback)});
}

App shell(Value output, Text result = "Int", Text input = "Int") {
    App app;
    app.stateType = "Int";
    app.initial = Value(Int{0});
    app.events.emplace("run", Event{std::move(input), std::move(result), var("state"), std::move(output), {}, {}});
    return app;
}
Value evaluate(Value expression, Text result = "Int") {
    const App app = shell(std::move(expression), std::move(result));
    return execute(app, app.initial, "run", Value(Int{0})).output;
}
void check(bool ok, const Text &name) {
    if (!ok)
        throw std::logic_error("failed: " + name);
    ++checks;
}
void expect_value(Value expr, Int wanted, const char *name) {
    check(evaluate(std::move(expr)) == Value(wanted), name);
}
void expect_error(Value expr, const char *code) {
    try {
        (void)evaluate(std::move(expr));
    } catch (const std::runtime_error &error) {
        check(Text(error.what()) == code, Text("expected ") + code + ", got " + error.what());
        return;
    }
    throw std::logic_error(Text("expected failure: ") + code);
}

void division() {
    for (const auto &entry : {std::pair<Int, Int>{7, 3}, {7, -3}, {-7, 3}, {-7, -3}, {min_int, 1}, {max_int, 1}}) {
        const auto [a, b] = entry;
        expect_value(binary("quot", literal(a), literal(b)), a / b, "quot sign or boundary");
        expect_value(binary("rem", literal(a), literal(b)), a % b, "rem sign or boundary");
    }
    expect_error(binary("quot", literal(min_int), literal(-1)), "overflow");
    expect_value(binary("rem", literal(min_int), literal(-1)), 0, "minimum remainder minus one");
    expect_error(binary("quot", literal(0), literal(0)), "divide-by-zero");
    expect_error(binary("rem", literal(0), literal(0)), "divide-by-zero");
    expect_error(binary("quot", rejection("first", literal(4)), rejection("second", literal(0))), "reject:first");
}

void control() {
    check(evaluate(binary("or", boolean(true), rejection("unreachable", boolean(false))), "Bool") == Value(true),
          "or short-circuits");
    check(evaluate(binary("or", boolean(false), boolean(false)), "Bool") == Value(false), "or false");
    const auto bad_right = binary("or", boolean(false), rejection("right", boolean(false)));
    expect_error(node({Value("if"), bad_right, literal(1), literal(0)}), "reject:right");

    expect_value(iteration(literal(18), literal(0), boolean(false), rejection("unreachable", literal(1))),
                 18, "zero updates with false guard");
    expect_value(count_to(3), 3, "exactly the requested number of updates");
    expect_error(iteration(literal(4), literal(0), boolean(true), rejection("unreachable", literal(0))),
                 "iteration-limit");
    expect_error(iteration(literal(0), literal(3), boolean(true), var("k")), "iteration-limit");
    expect_error(iteration(literal(0), literal(-1), rejection("unreachable", boolean(false)), literal(1)),
                 "invalid-limit");
    expect_error(iteration(rejection("initial", literal(0)), rejection("limit", literal(0)), boolean(false), literal(0)),
                 "reject:initial");
    const auto nested = iteration(literal(0), var("k"), binary("lt", var("k"), literal(2)),
                                  binary("add", var("k"), literal(1)));
    expect_value(node({Value("let"), Value("k"), literal(2), binary("add", nested, var("k"))}), 4,
                 "bound reads outer k; guard and update read local k; outer k survives");
    // The predicate runs after each update, even at the exact limit.
    const auto last_guard = node({Value("if"), binary("eq", var("k"), literal(0)), boolean(true),
                                  rejection("final-guard", boolean(false))});
    expect_error(iteration(literal(0), literal(1), last_guard, literal(1)), "reject:final-guard");
}

void recovery_and_budgets() {
    expect_value(recover(binary("rem", literal(3), literal(0)), "divide-by-zero", literal(27)), 27, "typed fallback");
    expect_value(recover(literal(12), "overflow", rejection("unused", literal(0))), 12, "lazy recovery");
    expect_error(recover(rejection("abc", literal(0)), "reject:a", literal(1)), "reject:abc");
    expect_error(recover(rejection("abc", literal(0)), "overflow", literal(1)), "reject:abc");
    expect_value(recover(recover(rejection("bad", literal(0)), "reject:bad", rejection("again", literal(0))),
                         "reject:again", literal(3)), 3, "outer recovery observes fallback failure");
    expect_value(recover(iteration(literal(1), literal(-1), boolean(false), literal(0)), "invalid-limit", literal(9)),
                 9, "negative bound is a domain error");
    expect_error(recover(iteration(literal(0), literal(0), boolean(true), literal(0)), "overflow", literal(1)),
                 "iteration-limit");
    expect_error(recover(literal(0), "iteration-limit", literal(1)), "invalid-recovery-code");
    expect_error(recover(literal(0), "resource-limit", literal(1)), "invalid-recovery-code");
    check(!recoverable_error("reject:") && !recoverable_error("reject:bad\nline") &&
          !recoverable_error("input-type") && resource_error("iteration-limit"),
          "domain and resource taxonomy");
    // Each million-update iteration fits. Executing two in one step spends
    // more than twelve million expression visits. Catching a domain error
    // after the first traversal must not reset the event budget.
    const auto million = count_to(1000000);
    expect_value(million, 1000000, "explicit bounded traversal fits the profile");
    const auto first = node({Value("let"), Value("done"), million, rejection("retry", literal(0))});
    expect_error(recover(first, "reject:retry", million), "resource-limit");
    expect_error(iteration(literal(0), literal(max_int), boolean(true), var("k")), "resource-limit");

    const Text reason(70000, 'x');
    const auto retry = recover(rejection(reason.c_str(), literal(0)), ("reject:" + reason).c_str(),
                               binary("add", var("k"), literal(1)));
    expect_error(iteration(literal(0), literal(500), binary("lt", var("k"), literal(500)), retry),
                 "resource-limit");

    auto app = shell(rejection("output", literal(0)));
    app.events.at("run").next = count_to(500);
    const Value original(Int{4});
    try {
        (void)execute(app, original, "run", Value(Int{0}));
        throw std::logic_error("expected output rejection");
    } catch (const std::runtime_error &error) {
        check(Text(error.what()) == "reject:output" && original == Value(Int{4}), "output failure discards next");
    }
}
void bulk() {
    Value::List input(100000, Value(Int{3}));
    auto fold = parse_json(R"(["fold",["var","input"],"v","total",["lit","Int",0],
                                ["add",["var","total"],["var","v"]]])");
    const auto app = shell(fold, "Int", "List:Int");
    check(execute(app, app.initial, "run", Value(std::move(input))).output == Value(Int{300000}),
          "100000 input values");
}
} // namespace

int main() {
    try {
        division();
        control();
        recovery_and_budgets();
        bulk();
        std::cout << checks << " V2.2 operator checks passed\n";
        return 0;
    } catch (const std::exception &exception) {
        std::cerr << exception.what() << '\n';
        return 1;
    }
}
