#pragma once
#include "lifecycle.hpp"

namespace aura {
// Classify an observation recorded by the trusted local query host. No I/O or mutation.
Text classify_late_receipt(const LifeRuntime&,const Value& caseRecord,const Text& attempt,const Value& evidence);
void audit_resolution_origin(const Project&,const LifeRuntime&,const Value& currentCase);
// Independent fold of typed facts, signed decisions and accounting effects.
void audit_resolution_entry(const Project&,const LifeRuntime&,Value& currentCase,const Value& entry,
                            Value::Object& stock,Value::Object& projectedOrders,int segment,int seq,int anchor);
void audit_pending_resolution(const Project&,const LifeRuntime&,const Value::Object& cases,int committed);
void audit_resolution_carry(const Project&,const LifeRuntime&,const Text& operation,const Value& currentCase,
                           const Value::Object& checkpointOrders,int segment);
void validate_resolution_carry_link(const Project&,const Project&,const Text& instance);
}
