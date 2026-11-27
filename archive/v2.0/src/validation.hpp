#pragma once
#include "model.hpp"

namespace aura {
struct Assessment {
    bool admissible;
    Text report;
};

// Runs shape and type checks on B, S and C. It does not decide admission.
App checked_model(const Value& manifest, const Value& catalog=Value(Value::Object{}));
Assessment assess(const Value& manifest, const Value& catalog=Value(Value::Object{}));
}
