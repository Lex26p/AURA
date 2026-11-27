#include "model.hpp"
#include "capability_catalog.hpp"
#include "semantics.hpp"
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace aura {
namespace {
using Integer = std::int64_t;
using List = Value::List;
using Object = Value::Object;
// Aliasing pointers allow lookup, projections and bindings to share immutable values.
using Ref = std::shared_ptr<const Value>;
using Scope = std::map<std::string_view, Ref>;

// Only declared model errors can transfer control to a recovery expression.
struct DomainError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] void stop(const Text &code) {
    if (recoverable_error(code))
        throw DomainError(code);
    throw std::runtime_error(code);
}
template <class T> const T &as(const Value &v) {
    if (const auto *p = std::get_if<T>(&v.data))
        return *p;
    stop("invalid-expression");
}
Ref borrow(const Value &value) {
    return Ref(Ref{}, &value);
}
template <class T> Ref make(T value) {
    return std::make_shared<Value>(std::move(value));
}
void arity(const List &expr, size_t length) {
    if (expr.size() != length)
        stop("invalid-arity");
}
Integer arithmetic(const Text &op, Integer a, Integer b) {
    constexpr auto hi = (std::numeric_limits<Integer>::max)();
    constexpr auto lo = (std::numeric_limits<Integer>::min)();
    if (op == "quot" || op == "rem") {
        if (b == 0)
            stop("divide-by-zero");
        // C++ division and remainder both require a representable quotient.
        if (a == lo && b == -1) {
            if (op == "rem")
                return 0;
            stop("overflow");
        }
        return op == "quot" ? a / b : a % b;
    }
    if (op == "add") {
        if ((b > 0 && a > hi - b) || (b < 0 && a < lo - b))
            stop("overflow");
        return a + b;
    }
    if (op == "sub") {
        if ((b > 0 && a < lo + b) || (b < 0 && a > hi + b))
            stop("overflow");
        return a - b;
    }
    if ((a > 0 && b > 0 && a > hi / b) || (a > 0 && b < 0 && b < lo / a) || (a < 0 && b > 0 && a < lo / b) ||
        (a < 0 && b < 0 && a < hi / b))
        stop("overflow");
    return a * b;
}

class Step {
    const App &app;
    size_t evaluations = 0;
    size_t copiedNodes = 0;
    size_t copiedBytes = 0;
    void textWork(size_t count) {
        constexpr size_t limit = 32 * 1024 * 1024;
        if (count > limit - copiedBytes)
            stop("resource-limit");
        copiedBytes += count;
    }
    // Count a new aggregate before each insertion, including nested children and keys.
    struct Size {
        size_t nodes = 1;
        size_t textBytes = 0;
        void text(size_t n) {
            if (n > max_json_bytes - textBytes)
                stop("resource-limit");
            textBytes += n;
        }
    };
    void copyWork(const Value &v, unsigned depth = 0, Size *destination = nullptr) {
        if (depth > 96 || ++copiedNodes > traversal_limit)
            stop("resource-limit");
        if (destination && ++destination->nodes > max_value_nodes)
            stop("resource-limit");
        if (const auto *s = std::get_if<Text>(&v.data)) {
            textWork(s->size());
            if (destination)
                destination->text(s->size());
        } else if (const auto *a = std::get_if<List>(&v.data)) {
            for (const auto &child : *a)
                copyWork(child, depth + 1, destination);
        } else if (const auto *o = std::get_if<Object>(&v.data)) {
            for (const auto &[key, child] : *o) {
                textWork(key.size());
                if (destination)
                    destination->text(key.size());
                copyWork(child, depth + 1, destination);
            }
        }
    }
    Value copy(const Value &v) {
        copyWork(v);
        return v;
    }
    void append(List &list, Size &size, const Value &child) {
        copyWork(child, 1, &size);
        list.push_back(child);
    }
    void insert(Object &object, Size &size, const Text &key, const Value &child) {
        textWork(key.size());
        size.text(key.size());
        copyWork(child, 1, &size);
        object.emplace(key, child);
    }
    Ref eval(const Value &expr, const Scope &env, unsigned depth) {
        if (depth > 128 || ++evaluations > evaluation_limit)
            stop("resource-limit");
        const auto &node = as<List>(expr);
        if (node.empty())
            stop("invalid-expression");
        const auto &op = as<Text>(node.front());
        auto arg = [&](size_t i) { return eval(node.at(i), env, depth + 1); };
        if (op == "var") {
            arity(node, 2);
            const auto v = env.find(as<Text>(node[1]));
            if (v == env.end())
                stop("unbound-variable");
            return v->second;
        }
        if (op == "lit") {
            arity(node, 3);
            return borrow(node[2]);
        }
        if (op == "if") {
            arity(node, 4);
            return arg(as<bool>(*arg(1)) ? 2 : 3);
        }
        if (op == "and" || op == "or") {
            arity(node, 3);
            const auto left = arg(1);
            if (as<bool>(*left) == (op == "or"))
                return left;
            return arg(2);
        }
        if (op == "not") {
            arity(node, 2);
            return make(!as<bool>(*arg(1)));
        }
        if (op == "recover") {
            arity(node, 4);
            const auto &code = as<Text>(node[2]);
            textWork(code.size());
            if (!recoverable_error(code))
                stop("invalid-recovery-code");
            try {
                return arg(1);
            } catch (const DomainError &error) {
                if (code != error.what())
                    throw;
            }
            return arg(3);
        }
        if (op == "require") {
            arity(node, 4);
            if (!as<bool>(*arg(1))) {
                const auto &reason = as<Text>(node[2]);
                textWork(reason.size());
                stop("reject:" + reason);
            }
            return arg(3);
        }
        if (op == "let") {
            arity(node, 4);
            Scope local = env;
            local[as<Text>(node[1])] = arg(2);
            return eval(node[3], local, depth + 1);
        }
        if (op == "call") {
            if (node.size() < 2)
                stop("invalid-arity");
            const auto target = app.functions.find(as<Text>(node[1]));
            if (target == app.functions.end())
                stop("unknown-function");
            const auto &fn = target->second;
            arity(node, 2 + fn.params.size());
            Scope local;
            for (size_t i = 0; i < fn.params.size(); ++i)
                local.emplace(fn.params[i].first, arg(i + 2));
            return eval(fn.body, local, depth + 1);
        }
        if (op == "add" || op == "sub" || op == "mul" || op == "quot" || op == "rem" ||
            op == "lt" || op == "le" || op == "eq") {
            arity(node, 3);
            const auto left = arg(1);
            const auto right = arg(2);
            if (op == "eq") {
                // Comparing structured operands also consumes deterministic work.
                copyWork(*left);
                copyWork(*right);
                return make(*left == *right);
            }
            const auto a = as<Integer>(*left);
            const auto b = as<Integer>(*right);
            if (op == "lt")
                return make(a < b);
            if (op == "le")
                return make(a <= b);
            return make(arithmetic(op, a, b));
        }
        if (op == "record") {
            arity(node, 3);
            Object output;
            Size size;
            for (const auto &[key, child] : as<Object>(node[2])) {
                insert(output, size, key, *eval(child, env, depth + 1));
            }
            return make(std::move(output));
        }
        if (op == "get" || op == "with" || op == "lookup" || op == "has" || op == "erase" || op == "put") {
            const bool update = op == "put" || op == "with";
            arity(node, update ? 4 : 3);
            const auto owner = arg(1);
            const auto &object = as<Object>(*owner);
            const auto keyOwner = (op == "get" || op == "with") ? borrow(node[2]) : arg(2);
            const auto &key = as<Text>(*keyOwner);
            const auto entry = object.find(key);
            if (op == "has")
                return make(entry != object.end());
            if (op == "erase") {
                Object changed;
                Size size;
                for (const auto &[oldKey,value] : object)
                    if (oldKey != key) insert(changed,size,oldKey,value);
                return make(std::move(changed));
            }
            if (op != "put" && entry == object.end())
                stop("missing-key");
            if (!update)
                return Ref(owner, &entry->second);
            const auto child = arg(3);
            Object changed;
            Size size;
            for (const auto &[oldKey, value] : object)
                if (oldKey != key)
                    insert(changed, size, oldKey, value);
            insert(changed, size, key, *child);
            return make(std::move(changed));
        }
        if (op == "list") {
            if (node.size() < 2)
                stop("invalid-arity");
            List output;
            Size size;
            for (size_t i = 2; i < node.size(); ++i)
                append(output, size, *arg(i));
            return make(std::move(output));
        }
        if (op == "values") {
            arity(node, 2);
            const auto owner = arg(1);
            List output;
            Size size;
            for (const auto &entry : as<Object>(*owner))
                append(output, size, entry.second);
            return make(std::move(output));
        }
        if (op == "size") {
            arity(node, 2);
            const auto owner = arg(1);
            size_t count;
            if (const auto *list = std::get_if<List>(&owner->data))
                count = list->size();
            else
                count = as<Object>(*owner).size();
            return make(static_cast<Integer>(count));
        }
        if (op == "iterate") {
            arity(node, 6);
            Scope local = env;
            auto &current = local[as<Text>(node[1])];
            current = arg(2);
            const Integer limit = as<Integer>(*arg(3));
            if (limit < 0)
                stop("invalid-limit");
            for (Integer updates = 0; as<bool>(*eval(node[4], local, depth + 1)); ++updates) {
                if (updates == limit)
                    stop("iteration-limit");
                current = eval(node[5], local, depth + 1);
            }
            return current;
        }
        if (op == "fold" || op == "map" || op == "filter") {
            const bool fold = op == "fold";
            arity(node, fold ? 6 : 4);
            const auto owner = arg(1);
            const auto &items = as<List>(*owner);
            const auto &itemName = as<Text>(node[2]);
            Scope local = env;
            Ref accumulator;
            if (fold)
                accumulator = arg(4);
            List output;
            Size size;
            for (const auto &item : items) {
                local[itemName] = Ref(owner, &item);
                if (fold)
                    local[as<Text>(node[3])] = accumulator;
                auto value = eval(node[fold ? 5 : 3], local, depth + 1);
                if (fold)
                    accumulator = std::move(value);
                else if (op == "map")
                    append(output, size, *value);
                else if (as<bool>(*value))
                    append(output, size, item);
            }
            return fold ? accumulator : make(std::move(output));
        }
        stop("unknown-expression");
    }

  public:
    explicit Step(const App &model) : app(model) {}
    Result run(const Text &id, const Event &handler, const Value &state, const Value &input) {
        if (!conforms(app, app.stateType, state))
            stop("state-type");
        if (!conforms(app, handler.input, input))
            stop("input-type");
        for (const auto &item : app.capabilities) {
            if (item.second.resultEvent == id) {
                const auto &envelope = as<Object>(input);
                const auto &status = as<Text>(envelope.at("status"));
                if (as<Text>(envelope.at("operation")).empty()) stop("reject:operation-id");
                const auto violation = outcome_violation(item.second,status,envelope.at("result"));
                if (!violation.empty()) stop(violation);
            }
        }
        const Scope env{{"state", borrow(state)}, {"input", borrow(input)}};
        const auto next = eval(handler.next, env, 0);
        const auto out = eval(handler.out, env, 0);
        if (!conforms(app, app.stateType, *next))
            stop("state-type");
        if (!conforms(app, handler.result, *out))
            stop("result-type");
        Ref intents;
        if (!handler.capability.empty()) {
            const auto &cap = app.capabilities.at(handler.capability);
            intents = eval(handler.intents, env, 0);
            if (!conforms(app, "List:" + cap.request, *intents))
                stop("intent-type");
            const Text error = intent_violation(cap, as<List>(*intents));
            if (!error.empty())
                stop(error);
        }
        try {
            if (intents)
                (void)json(*intents);
            (void)json(*next);
            (void)json(*out);
        } catch (const std::runtime_error &) {
            stop("resource-limit");
        }
        Result result{copy(*next), copy(*out), {}};
        if (intents)
            result.intents = std::get<List>(copy(*intents).data);
        return result;
    }
};
} // namespace

Result execute(const App &app, const Value &state, const Text &event, const Value &input) {
    const auto found = app.events.find(event);
    if (found == app.events.end())
        stop("unknown-event");
    return Step(app).run(event, found->second, state, input);
}
} // namespace aura
