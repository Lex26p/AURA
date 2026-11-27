#pragma once
#include "value.hpp"
#include <optional>
#include <set>

namespace aura::adf {
using Row = Value::Object;
using Tables = std::map<Text,std::map<Text,Row>>;
using IdSet = std::set<Text>;
using Buckets = std::map<Text,IdSet>;
using Indexes = std::map<Text,std::map<Text,Buckets>>;

struct Field {
    Text type, target, onDelete;
    bool required = true, indexed = false, unique = false;
    std::optional<Value> defaultValue;
    Value::List allowed;
};
struct Entity {
    std::map<Text,Field> fields;
    std::vector<std::vector<Text>> unique;
};
struct Database {
    Value schema;
    std::int64_t sequence = 0;
    std::map<Text,Entity> entities;
    Tables rows;
    Indexes indexes;
};
Database make_database(const Value& schema);
Value apply_transaction(Database&, const Value& actions);
Value migrate_database(Database&, const Value& targetSchema, const Value& transforms);
void validate_database(const Database&);
const IdSet& index_lookup(const Database&, const Text& entity, const Text& field, const Value& value);
}
