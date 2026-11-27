#pragma once
#include "store.hpp"
#include "value.hpp"
namespace aura::adf {
Value data_cli(Store&,Project&,const Text& operation,const std::vector<Text>& args);
Text data_development(Store&,Project&,const Text& session,const Text& request);
}
