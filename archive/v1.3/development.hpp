#pragma once
#include "store.hpp"
#include "model.hpp"
#include "validation.hpp"
namespace aura {
void need(bool,const Text&);
Text name(const Text&);
int integer(const Text&,int maximum);
App snapshot(const Project&,const Text&);
Text manifest(const App&);
void new_session(Project&,const Text&,const Text&,const Text&);
Text development_request(Project&,const Text&,const Text&);
Text development_history(const Project&,const Text&);
Text accept(Project&,const Text&,const Text&,const Text&);
}
