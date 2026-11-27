#pragma once
#include "store.hpp"
#include "value.hpp"
namespace aura {
void need(bool condition,const Text& why);
Text name(const Text&);
int integer(const Text&,int maximum);
void new_session(Project&,const Text& sid,const Text& provider,const Text& goal,const Value* owner_contract);
Text development_history(const Project&,const Text& sid);
Text development_request(Store&,Project&,const Text& sid,const Text& request);
Text accept(Project&,const Text& sid,const Text& hash,const Text& rev);
}
