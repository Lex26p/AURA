#pragma once
#include "data_model.hpp"
#include <set>

namespace aura::adf {
// Fully validate the query and discover every entity a projected, sorted, filtered or grouped path may read.
std::set<Text> query_entities(const Database&, const Value& plan);
Value query(const Database&, const Value& plan);
} // namespace aura::adf
