#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace aura {
using Text = std::string;
struct Value {
    using List = std::vector<Value>;
    using Object = std::map<Text, Value>;
    using Data = std::variant<bool, std::int64_t, Text, List, Object>;
    Data data = false;
    Value() = default;
    explicit Value(bool v) : data(v) {}
    explicit Value(std::int64_t v) : data(v) {}
    explicit Value(Text v) : data(std::move(v)) {}
    explicit Value(const char *v) : data(Text(v)) {}
    explicit Value(List v) : data(std::move(v)) {}
    explicit Value(Object v) : data(std::move(v)) {}
    bool operator==(const Value &other) const {
        return data == other.data;
    }
    bool operator!=(const Value &other) const {
        return !(*this == other);
    }
};

constexpr std::size_t max_json_bytes = 8 * 1024 * 1024;
constexpr std::size_t max_value_nodes = 200000;
Value parse_json(const Text &);
Text json(const Value &);
void require_utf8(const Text &);
} // namespace aura
