#pragma once
#include "service_model.hpp"
#include "store.hpp"

namespace aura {
struct LifeRuntime;
ServiceObligation check_obligation_declaration(const App&,const ServiceModel&,const Value&);
void validate_obligation_open(const ServiceObligation&,const Value& before,const Value& after,const Value& request);
Value obligation_order_delta(const ServiceObligation&,const Value& before,const Value& after);
void validate_obligation_receipt(const ServiceObligation&,const Value& request,const Value& result);
void validate_obligation_effect(const ServiceObligation&,const Value& before,const Value& after,const Value& request,const Text& outcome);
void validate_obligation_passive(const ServiceObligation&,const Value& before,const Value& after,bool openWithoutCharge);
// Read-only inspection. Errors reject the history, open obligations are reported as such.
Text obligation_audit(const Project&,const LifeRuntime&);
}
