#pragma once
#include "data_model.hpp"
namespace aura::adf {
void validate_data_contract(const Database&,const Value&);
Value data_impact(const Database& before,const Database& after);
}
