#pragma once
#include "service_model.hpp"
#include "store.hpp"

namespace aura {
// Mutating methods operate inside the caller's exclusive short Store transaction.
struct LifeRuntime {
    Text instance, revision, revisionHash, deployment, mode;
    int stopGeneration=0;
    App app;
    Value catalog;
    ServiceModel service;
};
struct LifeTask {
    Text id, route, phase, path, parent;
    int root=0, depth=0;
    Value input, authority;
    bool uncertain=false;
};
LifeRuntime life_runtime(const Project&,const Text& instance);
std::vector<LifeTask> life_tasks(const Project&,const LifeRuntime&); // Includes completed; ordered by root then BFS
void life_started(Project&,const LifeRuntime&,const Text& task);
void life_reset_compute(Project&,const LifeRuntime&,const Text& task);
void life_uncertain(Project&,const LifeRuntime&,const Text& task);
// outcome: {status:"success"|"refused"|"unknown",value:...}, {status:"error",error:...}, or {status:"revoked"}
void life_observe(Project&,const LifeRuntime&,const Text& task,const Value& outcome,const Text& evidence);
std::size_t life_publish(Project&,const LifeRuntime&);
Value life_compute(const LifeRuntime&,const ServiceRoute&,const Value& input);
Text life_start(Project&,const Text& instance,const Text& revision);
Text life_submit(Project&,const Text& instance,const Text& source,int serial,const Text& entry,const Value& input);
Text life_control(Project&,const Text& instance,bool pause);
Text life_stop(Project&,const Text& instance);
Text life_cancel(Project&,const Text& instance,const Text& task);
Text life_status(const Project&,const Text& instance);
Text life_obligations(const Project&,const Text& instance);
Text life_redeliver(Project&,const Text& instance,const Text& id,bool compensation);
Text life_results(const Project&,const Text& instance,int from=0,int count=32);
Text life_inspect(const Project&,const Text& instance,int from=0,int count=32);
Text life_replay(const Project&,const Text& instance);
Text life_seal(const Project&,const Text& instance);
Text life_rotate(Project&,const Text& instance,const Text& expectedSeal,const Text& nextRevision={});
void life_chain_link(const Project& previous,const Project& next,const Text& instance);
void life_image_budget(const Project&);
}
