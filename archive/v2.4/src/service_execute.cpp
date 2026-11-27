#include "service_execute.hpp"
#include "adapters.hpp"
#include "effects.hpp"
#include "lifecycle.hpp"
#include "parallel_validation.hpp"
#include "registry.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <limits>
#include <optional>
#include <thread>

namespace aura {
namespace {
using Clock = std::chrono::steady_clock;
using Int = std::int64_t;
using Object = Value::Object;
using List = Value::List;
using Path = std::filesystem::path;

const Object& object(const Value& v) { return std::get<Object>(v.data); }
Int counter(const Project& project, const Text& key) {
    auto found=project.find(key);
    if(found==project.end()) return 0;
    const auto value=std::get<Int>(parse_json(found->second).data);
    need(value>=0 && value<std::numeric_limits<Int>::max(),"invalid physical trace counter");
    return value;
}
Text trace_key(const Text& application) { return "service-trace/"+name(application)+"/"; }
constexpr Int trace_limit=128;
Int nanos(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-start).count();
}
Value status_value(const Text& status, const Value& value) {
    return Value(Object{{"status",Value(status)},{"value",value}});
}

struct Assignment {
    LifeTask task;
    bool query=false;
    Value manifest,installation,binding;
};

// No worker can observe outside the application until all threads exist and
// their durable started markers are committed. A failed save only opens the abort gate.
class StartGate {
    std::mutex mutex_;
    std::condition_variable cv_;
    std::size_t waiting_=0;
    bool open_=false,aborted_=false;
public:
    bool enter() {
        std::unique_lock<std::mutex> hold(mutex_);
        ++waiting_;
        cv_.notify_all();
        cv_.wait(hold,[&]{return open_;});
        return !aborted_;
    }
    void release(std::size_t count) {
        std::unique_lock<std::mutex> hold(mutex_);
        cv_.wait(hold,[&]{return waiting_==count;});
        open_=true;
        cv_.notify_all();
    }
    void abort() {
        std::lock_guard<std::mutex> hold(mutex_);
        aborted_=true;open_=true;
        cv_.notify_all();
    }
};

struct Completion {
    Value outcome;
    Text evidence;
    Int begin=0,end=0;
};
Completion work(const LifeRuntime& runtime,const Assignment& assigned,StartGate& gate,Clock::time_point origin) {
    if(!gate.enter()) return {};
    const auto& task=assigned.task;
    const auto& route=runtime.service.routes.at(task.route);
    Completion done;
    done.begin=nanos(origin);
    if(route.call.empty()) {
        done.evidence="compute";
        done.outcome=life_compute(runtime,route,task.input);
    } else {
        const auto& cap=runtime.app.capabilities.at(route.call);
        done.evidence=assigned.query?"query":"submit";
        auto reply=invoke_adapter(cap,assigned.installation,assigned.manifest,assigned.binding,
                                  task.id,task.input,assigned.query);
        if(!parallel_value_fits(reply.result))reply={"unknown",empty_adapter_result(cap,"unknown")};
        if(reply.status=="absent") {reply.status="unknown";done.evidence="query-absent";}
        done.outcome=status_value(reply.status,reply.result);
    }
    done.end=nanos(origin);
    return done;
}

bool has_grant(const Project& p,const LifeRuntime& m,const LifeTask& task,const Text& alias) {
    return p.count(authority_prefix(m.revision,alias)+"active") && current_authority(p,m.revision,alias)==task.authority;
}

void recover_work(Project& p,const LifeRuntime& m,bool& dirty) {
    for(const auto& task:life_tasks(p,m)) {
        if(task.phase!="started" || task.uncertain)continue;
        if(m.service.routes.at(task.route).call.empty())life_reset_compute(p,m,task.id);
        else life_uncertain(p,m,task.id);
        dirty=true;
    }
}

// Effects may start only in the oldest unfinished root's oldest unfinished
// level. An unpublished reducer can still generate another effect before work
// from a younger root. Only pure immutable work may speculate past that frontier.
std::vector<Assignment> select(Project& p,const LifeRuntime& m,bool& dirty) {
    std::vector<Assignment> result;
    const auto tasks=life_tasks(p,m);
    const auto first=std::find_if(tasks.begin(),tasks.end(),[](const auto& t){return t.phase!="published";});
    if(first==tasks.end())return result;
    std::map<Text,std::size_t> usage;
    std::map<Text,bool> precedingReads;
    for(const auto& task:tasks) {
        if(result.size()==m.service.workers)break;
        const bool query=task.phase=="started" && task.uncertain;
        if(task.phase!="queued" && !query)continue;
        const auto& route=m.service.routes.at(task.route);
        Assignment assigned{task,query,{},{},{}};
        if(!route.call.empty()) {
            if(task.root!=first->root || task.depth!=first->depth)continue;
            const auto& cap=m.app.capabilities.at(route.call);
            if(!has_grant(p,m,task,route.call) || (query && !supports_query(cap))) {
                const Value outcome=query?status_value("unknown",empty_adapter_result(cap,"unknown")):
                    Value(Object{{"status",Value("revoked")}});
                life_observe(p,m,task.id,outcome,query?"recovery":"authority");
                dirty=true;
                continue;
            }
            assigned.binding=current_binding(p,m.revision,route.call);
            const Text& pin=std::get<Text>(object(assigned.binding).at("pin").data);
            const bool shared=m.service.sharedReads.count(route.call)!=0;
            const auto earlier=precedingReads.find(pin);
            const bool conflicts=earlier!=precedingReads.end() && (!earlier->second || !shared);
            if(earlier==precedingReads.end())precedingReads.emplace(pin,shared);
            else earlier->second=earlier->second && shared;
            if(conflicts)continue;
            assigned.installation=installed_adapter(p,cap.adapter);
            const auto& installation=object(assigned.installation);
            const auto ceiling=installation.count("maxProcesses")?
                std::get<Int>(installation.at("maxProcesses").data):Int{8};
            const auto allowed=std::min(m.service.adapterLimits.at(cap.adapter),static_cast<std::size_t>(ceiling));
            if(usage[cap.adapter]>=allowed)continue;
            ++usage[cap.adapter];
            assigned.manifest=object(m.catalog).at(cap.adapter);
            const Text refusal=authorize_request(cap,assigned.binding,task.input);
            if(!refusal.empty()) {
                // Authorization includes request byte limits for the specific grant.
                life_observe(p,m,task.id,Value(Object{{"status",Value("revoked")}}),"authority");
                dirty=true;
                continue;
            }
        }
        if(!query){life_started(p,m,task.id);dirty=true;}
        result.push_back(std::move(assigned));
    }
    return result;
}

void record_timing(Project& p,const LifeRuntime& runtime,const Assignment& assigned,
                   const Completion& done,Int epoch) {
    const Text key=trace_key(runtime.instance);
    const Int slot=counter(p,key+"next")%trace_limit;
    const auto& route=runtime.service.routes.at(assigned.task.route);
    const char* kind=assigned.query?"query":route.call.empty()?"compute":"call";
    Object row{{"task",Value(assigned.task.id)},{"route",Value(assigned.task.route)},
               {"root",Value(static_cast<Int>(assigned.task.root))},{"kind",Value(kind)},{"epoch",Value(epoch)},
               {"beginNs",Value(done.begin)},{"endNs",Value(done.end)}};
    p[key+"slot/"+std::to_string(slot)]=json(Value(std::move(row)));
    p[key+"next"]=std::to_string((slot+1)%trace_limit);
}

using Futures=std::vector<std::future<Completion>>;
void collect(const Path& path,const LifeRuntime& runtime,const std::vector<Assignment>& wave,Futures& futures,Int epoch,bool singleWave) {
    std::size_t remaining=wave.size();
    while(remaining) {
        std::vector<std::size_t> ready;
        for(std::size_t j=0;j<futures.size();++j)
            if(futures[j].valid() && futures[j].wait_for(std::chrono::milliseconds(0))==std::future_status::ready)
                ready.push_back(j);
        if(ready.empty()) {std::this_thread::sleep_for(std::chrono::milliseconds(2));continue;}
        Store store(path);
        auto p=store.load();
        for(const auto j:ready) {
            const auto& assignment=wave[j];
            const auto done=futures[j].get();
            const auto status=std::get<Text>(object(done.outcome).at("status").data);
            if(done.evidence=="submit" && status=="unknown") {
                // This durable marker precedes any attempt to query the receipt.
                life_uncertain(p,runtime,assignment.task.id);
            } else life_observe(p,runtime,assignment.task.id,done.outcome,done.evidence);
            record_timing(p,runtime,assignment,done,epoch);
            --remaining;
        }
        // Make the real observation durable before invoking any application reducer.
        // Recovery can consume this receipt even if the host exits during publication.
        store.save(p);
        if((!singleWave || remaining==0) && life_publish(p,runtime)!=0)store.save(p);
    }
}
} // namespace

static Text coordinate(const Path& path,const Text& application,bool drain,bool singleWave) {
    Store coordinator(path/"parallel-coordinator",false);
    const auto key=trace_key(application);
    const auto origin=Clock::now();
    Int epoch=0;
    int generation=0;
    {
        Store store(path);
        auto project=store.load();
        need(!project.count("offline"),"offline project is read-only");
        (void)life_replay(project,application);
        const auto runtime=life_runtime(project,application);
        generation=runtime.stopGeneration;
        bool dirty=false;
        recover_work(project,runtime,dirty);
        const bool published=runtime.mode=="running" && life_publish(project,runtime)!=0;
        dirty=published || dirty;
        epoch=counter(project,key+"epoch")+1;
        if(dirty){project[key+"epoch"]=std::to_string(epoch);store.save(project);}
        if(singleWave && published)return life_status(project,application);
    }
    unsigned idleMs=5;
    for(;;) {
        StartGate gate;
        Futures futures;
        std::vector<Assignment> wave;
        std::optional<LifeRuntime> current;
        {
            Store store(path);
            auto project=store.load();
            current=life_runtime(project,application);
            auto& runtime=*current;
            if(runtime.stopGeneration!=generation || runtime.mode=="stopped" || (drain && runtime.mode=="paused"))
                return life_status(project,application);
            if(runtime.mode=="running") {
                bool dirty=false;
                if(life_publish(project,runtime)!=0){
                    store.save(project);
                    if(singleWave)return life_status(project,application);
                    continue;
                }
                wave=select(project,runtime,dirty);
                if(wave.empty()) {
                    if(dirty){
                        life_publish(project,runtime);
                        store.save(project);
                        if(singleWave)return life_status(project,application);
                        continue;
                    }
                    if(drain)return life_status(project,application);
                } else {
                    project[key+"epoch"]=std::to_string(epoch);
                    futures.reserve(wave.size());
                    try {
                        for(const auto& assignment:wave)
                            futures.push_back(std::async(std::launch::async,[&runtime,&gate,assignment,origin]{
                                return work(runtime,assignment,gate,origin);
                            }));
                        store.save(project);
                        gate.release(wave.size());
                    } catch(...) {
                        gate.abort();
                        // Join before references in this scope are destroyed.
                        for(auto& future:futures)if(future.valid())future.wait();
                        throw;
                    }
                }
            }
        }
        if(!wave.empty()){
            try {collect(path,*current,wave,futures,epoch,singleWave);}
            catch(...) {for(auto& future:futures)if(future.valid())future.wait();throw;}
            if(singleWave){Store store(path);return life_status(store.load(),application);}
            idleMs=5;
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(idleMs));
            idleMs=std::min(125u,idleMs*2);
        }
    }
}

Text service_execute(const Path& path,const Text& application,bool drain){
    return coordinate(path,application,drain,false);
}
Text service_pump(const Path& path,const Text& application){
    return coordinate(path,application,true,true);
}

Text service_trace(const Project& project,const Text& application) {
    const auto owner=project.find("service/instance");
    need(owner!=project.end() && owner->second==application,"unknown service instance");
    const auto key=trace_key(application);
    const auto begin=key+"slot/";
    List rows;
    std::map<Int,std::vector<std::pair<Int,int>>> changes;
    for(auto it=project.lower_bound(begin);it!=project.end() && it->first.compare(0,begin.size(),begin)==0;++it) {
        auto row=parse_json(it->second);
        const auto& o=object(row);
        const Int epoch=std::get<Int>(o.at("epoch").data);
        const Int lo=std::get<Int>(o.at("beginNs").data),hi=std::get<Int>(o.at("endNs").data);
        if(hi>lo){changes[epoch].emplace_back(lo,1);changes[epoch].emplace_back(hi,-1);}
        rows.push_back(std::move(row));
    }
    auto start=[](const Value& v){
        const auto& row=object(v);
        return std::make_pair(std::get<Int>(row.at("epoch").data),std::get<Int>(row.at("beginNs").data));
    };
    std::sort(rows.begin(),rows.end(),[&](const Value& l,const Value& r){return start(l)<start(r);});
    Int peak=0;
    for(auto& kv:changes){
        int active=0;
        std::sort(kv.second.begin(),kv.second.end());
        for(auto& endpoint:kv.second){active+=endpoint.second;peak=std::max(peak,static_cast<Int>(active));}
    }
    return json(Value(Object{{"peak",Value(peak)},{"retained",Value(static_cast<Int>(rows.size()))},{"runs",Value(std::move(rows))}}));
}
} // namespace aura
