#pragma once
#include "store.hpp"
#include "value.hpp"
namespace aura {
Value registered_catalog(const Project&);
Value revision_catalog(const Project&,const Text& revision);
Value installed_adapter(const Project&,const Text& id);
void register_adapter(Project&,const Value& manifest,const Value& installation);
}
