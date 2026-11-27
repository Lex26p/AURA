#include "parallel.hpp"
#include "parallel_validation.hpp"
#include "adapters.hpp"
#include "effects.hpp"
#include "registry.hpp"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <future>
#include <limits>
#include <mutex>
#include <thread>

namespace aura {
namespace {
using Obj = Value::Object;
using List = Value::List;
using Int = std::int64_t;
using Clock = std::chrono::steady_clock;
const Obj& fields(const Value& v) { return std::get<Obj>(v.data); }
const Text& str(const Obj& o, const char* key) { return std::get<Text>(o.at(key).data); }
Value number(std::size_t n) { return Value(static_cast<Int>(n)); }
Text prefix(const Text& run) { return "parallel/" + name(run) + "/"; }
Text slot(const Text& key, std::size_t i) { return key + "task/" + std::to_string(i); }
Text entry(const Text& key, std::size_t i) { return key + "pub/" + std::to_string(i); }
Obj record(const Project& p, const Text& key) { return std::get<Obj>(parse_json(p.at(key)).data); }
void put(Project& p, const Text& key, const Obj& o) { p[key] = json(Value(o)); }
bool flag(const Obj& o, const char* key) { return std::get<bool>(o.at(key).data); }

Value reservation(const Obj& row) {
    Obj item{{"id",row.at("id")},{"resourceClass",row.at("resourceClass")}};
    if(row.count("authority"))item.emplace("authority",row.at("authority"));
    return Value(std::move(item));
}
Text reservation_hash(const List& snapshot,const Obj& quotas) {
    return hash_text(json(Value(Obj{{"tasks",Value(snapshot)},{"limits",Value(quotas)}})));
}

struct Model {
    Text rev, hash;
    Value catalog, manifest;
    App app;
    ParallelPlan plan;
    Model(const Project& p, const Text& revision)
        :rev(name(revision)), hash(hash_text(p.at("rev/"+rev))), catalog(revision_catalog(p,rev)),
         manifest(parse_json(p.at("rev/"+rev))), app(decode(manifest,catalog)),
         plan(check_parallel_plan(app,fields(manifest).at("parallel"))) {}
};

Text identity(const Text& run,const Text& instance,const Model& m,std::size_t i) {
    return hash_text(json(Value(List{Value("AURA21-SCHEDULE"),Value(instance),Value(run),
        Value(m.rev),Value(m.hash),number(i),Value(m.plan.tasks.at(i).id)})));
}
Obj status(const Text& value) { return {{"status", Value(value)}}; }
Value error_value(const std::runtime_error& e) {
    Value message{Text(e.what())};
    return parallel_value_fits(message) ? std::move(message) : Value("resource-limit");
}
Obj pure_result(const Model& m,std::size_t i) {
    const auto& t=m.plan.tasks.at(i);
    try {
        auto step=execute(m.app,m.app.initial,t.compute,t.input);
        need(step.intents.empty() && step.state==m.app.initial,"pure task changed its snapshot");
        need(parallel_value_fits(step.output),"resource-limit");
        return {{"status",Value("success")},{"value",std::move(step.output)}};
    } catch(const std::runtime_error& e) {
        return {{"status",Value("error")},{"error",error_value(e)}};
    }
}
Value expectation(const Model& m,const Value& state,bool completed) {
    if(!completed) return Value(status("pending"));
    if(!fields(m.manifest).count("parallel") || !fields(fields(m.manifest).at("parallel")).count("expected"))
        return Value(status("unspecified"));
    try {
        check_parallel_expectation(m.plan,state);
        return Value(status("pass"));
    } catch(const std::exception& e) {
        return Value(Obj{{"status",Value("mismatch")},{"error",Value(e.what())}});
    }
}

// The publication lane is the only writer of logical application state.
Obj publish_one(const Model& m,std::size_t i,const Obj& row,Value& state) {
    const auto& task=m.plan.tasks[i];
    Obj out=fields(row.at("outcome"));
    const Text resultStatus=str(out,"status");
    out["id"]=row.at("id");
    out["task"]=Value(task.id);
    Obj delivered=status("skipped");
    Text event;
    Value argument;
    if(task.call.empty() && resultStatus=="success") {
        event=task.publish;
        argument=out.at("value");
    } else if(!task.call.empty() && (resultStatus=="success" || resultStatus=="refused" || resultStatus=="unknown")) {
        event=m.app.capabilities.at(task.call).resultEvent;
        argument=Value(Obj{{"operation",row.at("id")},{"status",Value(resultStatus)},
                           {"request",task.input},{"result",out.at("value")}});
    }
    if(!event.empty()) {
        try {
            auto step=execute(m.app,state,event,argument);
            need(step.intents.empty(),"publication produced an unreserved effect");
            need(parallel_value_fits(step.output) && parallel_state_fits(step.state),"resource-limit");
            delivered={{"status",Value("ok")},{"output",std::move(step.output)}};
            state=std::move(step.state);
        } catch(const std::runtime_error& e) {
            delivered={{"status",Value("error")},{"error",error_value(e)}};
        }
    }
    out.emplace("delivery",Value(std::move(delivered)));
    out.emplace("stateHash",Value(hash_text(json(state))));
    return out;
}

struct Book {
    Text key;
    std::vector<Obj> rows;
    std::size_t cursor;
    Value state;
    Book(const Project& p,const Text& run,const Model& m)
        :key(prefix(run)),cursor(static_cast<std::size_t>(integer(p.at(key+"cursor"),static_cast<int>(m.plan.tasks.size())))),
         state(parse_json(p.at(key+"state"))) {
        need(p.at(key+"hash")==m.hash,"schedule revision changed");
        for(std::size_t i=0;i<m.plan.tasks.size();++i) rows.push_back(record(p,slot(key,i)));
    }
    void save(Project& p,std::size_t i) const { put(p,slot(key,i),rows.at(i)); }
    void observe(Project& p,std::size_t i,Obj result) {
        auto& r=rows.at(i);
        r["outcome"]=Value(std::move(result));
        r["phase"]=Value("observed");
        save(p,i);
    }
    void publish(Project& p,const Model& m) {
        while(cursor<rows.size() && str(rows[cursor],"phase")=="observed") {
            const Text at=entry(key,cursor);
            need(!p.count(at),"double publication");
            put(p,at,publish_one(m,cursor,rows[cursor],state));
            rows[cursor]["phase"]=Value("published");
            save(p,cursor++);
        }
        p.at(key+"state")=json(state);
        p.at(key+"cursor")=std::to_string(cursor);
        const auto pending= p.find("scheduler/pending");
        if(cursor==rows.size() && pending!=p.end() && prefix(pending->second)==key)p.erase(pending);
    }
};

bool failed(const Project& p,const Book& b,std::size_t i) {
    const auto pub=record(p,entry(b.key,i));
    return str(pub,"status")!="success" || str(fields(pub.at("delivery")),"status")=="error";
}
std::vector<std::vector<std::size_t>> dependencies(const ParallelPlan& plan,const std::vector<Obj>& rows) {
    std::vector<Text> classes;
    for(const auto& row:rows) classes.push_back(str(row,"resourceClass"));
    return parallel_dependencies(plan,classes);
}
bool active(const Project& p,const Model& m,const ParallelTask& task,const Obj& row) {
    const Text key=authority_prefix(m.rev,task.call);
    return p.count(key+"active") && current_authority(p,m.rev,task.call)==row.at("authority");
}

struct Assignment {
    std::size_t i;
    Text operation;
    Value manifest, installation, binding;
};
using Wave=std::vector<Assignment>;
Wave select_wave(Project& p,const Model& m,Book& b) {
    Wave wave;
    const int waveNumber=integer(p.at(b.key+"wave"),std::numeric_limits<int>::max()-1)+1;
    std::map<Text,std::size_t> perAdapter;
    const auto limits=record(p,b.key+"limits");
    const auto edges=dependencies(m.plan,b.rows);
    for(std::size_t i=b.cursor;i<b.rows.size();++i) {
        auto& row=b.rows[i];
        if(str(row,"phase")!="prepared")continue;
        const auto& t=m.plan.tasks[i];
        bool ready=true, blocked=false;
        for(const auto parent:t.after) {
            if(str(b.rows[parent],"phase")!="published") ready=false;
            else if(failed(p,b,parent)) blocked=true;
        }
        if(!ready)continue;
        if(blocked){b.observe(p,i,status("blocked"));continue;}
        for(const auto parent:edges[i]) {
            const auto phase=str(b.rows[parent],"phase");
            if(phase!="published" && phase!="observed")ready=false;
        }
        if(!ready || wave.size()>=m.plan.workers) continue;
        Assignment a{i,str(row,"id"),{},{},{}};
        if(!t.call.empty()) {
            const auto& cap=m.app.capabilities.at(t.call);
            if(!active(p,m,t,row)){b.observe(p,i,status("revoked"));continue;}
            if(perAdapter[cap.adapter]>=static_cast<std::size_t>(std::get<Int>(limits.at(cap.adapter).data)))continue;
            a.binding=current_binding(p,m.rev,t.call);
            need(authorize_request(cap,a.binding,t.input).empty(),"permission denied: request outside grant");
            a.installation=installed_adapter(p,cap.adapter);
            a.manifest=fields(m.catalog).at(cap.adapter);
            ++perAdapter[cap.adapter];
        }
        row["phase"]=Value("started");
        row["started"]=Value(true);
        row["wave"]=number(waveNumber);
        b.save(p,i);
        wave.push_back(std::move(a));
    }
    if(!wave.empty())p.at(b.key+"wave")=std::to_string(waveNumber);
    return wave;
}

struct Gate {
    std::mutex mutex;
    std::condition_variable cv;
    std::size_t ready=0;
    bool open=false, abort=false;
    bool wait() {
        std::unique_lock<std::mutex> lock(mutex);
        ++ready; cv.notify_all();
        cv.wait(lock,[&]{return open;});
        return !abort;
    }
    void release(std::size_t workers) {
        std::unique_lock<std::mutex> lock(mutex);
        cv.wait(lock,[&]{return ready==workers;});
        open=true; cv.notify_all();
    }
    void cancel() {
        std::lock_guard<std::mutex> lock(mutex);
        abort=open=true;
        cv.notify_all();
    }
};
struct Completed {
    Obj outcome;
    Int begin=0,end=0;
};
Int tick(Clock::time_point origin) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-origin).count();
}
Completed work(const Model& m,const Assignment& a,Gate& gate,Clock::time_point origin) {
    if(!gate.wait())return {};
    Completed done;
    done.begin=tick(origin);
    const auto& task=m.plan.tasks[a.i];
    if(task.call.empty()) done.outcome=pure_result(m,a.i);
    else {
        const auto& cap=m.app.capabilities.at(task.call);
        auto reply=invoke_adapter(cap,a.installation,a.manifest,a.binding,a.operation,task.input,false);
        if(!parallel_value_fits(reply.result))reply={"unknown",empty_adapter_result(cap,"unknown")};
        done.outcome={{"status",Value(reply.status)},{"value",std::move(reply.result)}};
    }
    done.end=tick(origin);
    return done;
}
using Futures=std::vector<std::future<Completed>>;
void collect(const std::filesystem::path& path,const Text& run,const Model& m,const Wave& wave,
             Futures& futures,int epoch) {
    std::size_t remaining=wave.size();
    while(remaining) {
        std::vector<std::size_t> finished;
        for(std::size_t j=0;j<futures.size();++j)
            if(futures[j].valid() && futures[j].wait_for(std::chrono::milliseconds(0))==std::future_status::ready)
                finished.push_back(j);
        if(finished.empty()){std::this_thread::sleep_for(std::chrono::milliseconds(1));continue;}
        Store store(path);
        auto project=store.load();
        Book book(project,run,m);
        for(auto j:finished) {
            const auto i=wave[j].i;
            auto completed=futures[j].get();
            need(str(book.rows[i],"phase")=="started","unexpected completion");
            book.observe(project,i,std::move(completed.outcome));
            put(project,book.key+"trace/"+std::to_string(epoch)+"/"+std::to_string(i),
                {{"epoch",number(epoch)},{"task",Value(m.plan.tasks[i].id)},{"beginNs",Value(completed.begin)},
                 {"endNs",Value(completed.end)},{"kind",Value(m.plan.tasks[i].call.empty()?"compute":"call")}});
            --remaining;
        }
        book.publish(project,m);
        store.save(project);
    }
}
void recover(Project& project,Book& b,const Model& m) {
    for(std::size_t i=0;i<b.rows.size();++i) {
        auto& row=b.rows[i];
        if(str(row,"phase")!="started")continue;
        if(m.plan.tasks[i].call.empty()) {
            // Re-evaluate the same immutable snapshot; the discarded computation could have no effect.
            row["phase"]=Value("prepared");row["started"]=Value(false);row.erase("wave");b.save(project,i);
        } else {
            const auto& cap=m.app.capabilities.at(m.plan.tasks[i].call);
            b.observe(project,i,{{"status",Value("unknown")},{"value",empty_adapter_result(cap,"unknown")}});
        }
    }
    b.publish(project,m);
}

} // namespace

void parallel_image_budget(const Project& p) {
    auto pending=p.find("scheduler/pending");
    if(pending==p.end())return;
    // The image frame and outer map use 20 bytes. Leave another 12 bytes spare.
    // All writers share this reservation, including owner commands and AI sessions.
    constexpr std::size_t imageBytes=64u*1024u*1024u, runBytes=8u*1024u*1024u;
    std::size_t outside=32,inside=0;
    const auto k=prefix(pending->second);
    for(const auto& item:p) {
        const bool runKey=item.first.compare(0,k.size(),k)==0;
        auto& consumed=runKey?inside:outside;
        const auto maximum=runKey?runBytes:imageBytes-runBytes;
        const std::size_t charge=8+item.first.size()+item.second.size();
        need(charge<=maximum-consumed,"parallel: project storage-limit");
        consumed+=charge;
    }
}

Text parallel_prepare(Project& p,const Text& run,const Text& revision) {
    need(!p.count("offline"),"offline project is read-only");
    const auto k=prefix(run);
    need(!p.count(k+"revision"),"schedule already exists");
    need(!p.count("scheduler/pending"),"parallel: project already has a pending schedule");
    Model m(p,revision);
    need(m.plan.tasks.size()<=m.plan.pending,"parallel: pending-limit");
    const auto instance=p.count("external/instance")?p.at("external/instance"):Text();
    std::map<Text,Text> classes;
    Obj quotas;
    List rows;
    for(std::size_t i=0;i<m.plan.tasks.size();++i) {
        const auto& t=m.plan.tasks[i];
        Obj row{{"task",Value(t.id)},{"id",Value(identity(run,instance,m,i))},{"resourceClass",Value("")},
                {"phase",Value("prepared")},{"started",Value(false)},{"cancelled",Value(false)}};
        if(!t.call.empty()) {
            need(!instance.empty(),"deploy before preparing external tasks");
            const auto proof=current_authority(p,m.rev,t.call);
            const auto binding=current_binding(p,m.rev,t.call);
            const auto& cap=m.app.capabilities.at(t.call);
            if(!quotas.count(cap.adapter)) {
                const auto installed=fields(installed_adapter(p,cap.adapter));
                const Int owner=installed.count("maxProcesses")?std::get<Int>(installed.at("maxProcesses").data):8;
                need(owner>=1 && owner<=8,"invalid installed process quota");
                quotas[cap.adapter]=Value(std::min(static_cast<Int>(m.plan.adapterLimits.at(cap.adapter)),owner));
            }
            const auto violation=authorize_request(cap,binding,t.input);
            need(violation.empty(),"permission denied: "+violation);
            const auto& pin=str(fields(binding),"pin");
            auto found=classes.find(pin);
            if(found==classes.end())found=classes.emplace(pin,"R"+std::to_string(classes.size()+1)).first;
            row["authority"]=proof;
            row["resourceClass"]=Value(found->second);
        }
        rows.emplace_back(std::move(row));
    }
    List admission;
    for(const auto& row:rows)admission.push_back(reservation(fields(row)));
    p[k+"admission"]=reservation_hash(admission,quotas);
    put(p,k+"limits",quotas);
    p["scheduler/pending"]=run;
    p[k+"revision"]=m.rev;p[k+"hash"]=m.hash;p[k+"instance"]=instance;
    p[k+"state"]=json(m.app.initial);p[k+"cursor"]="0";p[k+"epoch"]="0";p[k+"wave"]="0";
    for(std::size_t i=0;i<rows.size();++i)p[slot(k,i)]=json(rows[i]);
    parallel_image_budget(p);
    return json(Value(Obj{{"prepared",number(rows.size())},{"revision",Value(m.rev)},{"run",Value(run)}}));
}

Text parallel_execute(const std::filesystem::path& path,const Text& run) {
    Store lease(path/"parallel-coordinator",false);
    const auto k=prefix(run);
    const auto origin=Clock::now();
    int epoch=0;
    Model m=[&]{
        Store store(path);
        auto p=store.load();
        need(!p.count("offline"),"offline project is read-only");
        // Verify the durable prefix and public reservation before admitting any new I/O.
        (void)parallel_replay(p,run);
        Model entering(p,p.at(k+"revision"));
        Book b(p,run,entering);
        recover(p,b,entering);
        epoch=integer(p.at(k+"epoch"),std::numeric_limits<int>::max()-1)+1;
        p[k+"epoch"]=std::to_string(epoch);
        store.save(p);
        return entering;
    }();
    for(;;) {
        // The phase transition, generation recheck and opening of the start gate
        // are serialized with revocation. No project lock is held during physical I/O.
        Wave wave;
        Gate gate;
        Futures futures;
        {
            Store store(path);
            auto p=store.load();
            Book b(p,run,m);
            if(b.cursor==b.rows.size())return parallel_show(p,run);
            const auto before=b.cursor;
            wave=select_wave(p,m,b);
            b.publish(p,m);
            need(!wave.empty() || b.cursor>before,"parallel scheduler made no progress");
            if(wave.empty()){store.save(p);continue;}
            futures.reserve(wave.size());
            try {
                for(const auto& a:wave)
                    futures.push_back(std::async(std::launch::async,[&gate,&m,origin,a]{return work(m,a,gate,origin);}));
                // A failed save leaves every physical worker behind the closed gate.
                store.save(p);
                gate.release(wave.size());
            } catch(...) {
                gate.cancel();
                throw;
            }
        }
        collect(path,run,m,wave,futures,epoch);
    }
}

Text parallel_cancel(Project& p,const Text& run,const Text& task) {
    need(!p.count("offline"),"offline project is read-only");
    const auto k=prefix(run);
    const Model m(p,p.at(k+"revision"));
    Book b(p,run,m);
    for(std::size_t i=0;i<m.plan.tasks.size();++i)if(m.plan.tasks[i].id==task) {
        auto& row=b.rows[i];
        if(flag(row,"cancelled"))return json(Value(status("cancelled")));
        need(str(row,"phase")=="prepared","parallel: too late to cancel");
        row["cancelled"]=Value(true);
        b.observe(p,i,status("cancelled"));
        b.publish(p,m);
        return json(Value(status("cancelled")));
    }
    throw std::runtime_error("parallel: unknown task");
}

Text parallel_show(const Project& p,const Text& run) {
    const auto k=prefix(run);
    const Model m(p,p.at(k+"revision"));
    const Book book(p,run,m);
    List tasks,published;
    for(std::size_t i=0;i<book.rows.size();++i) {
        tasks.emplace_back(book.rows[i]);
        if(i<book.cursor) published.push_back(parse_json(p.at(entry(k,i))));
    }
    return json(Value(Obj{{"run",Value(run)},{"revision",Value(m.rev)},{"state",book.state},
        {"adapterLimits",parse_json(p.at(k+"limits"))},{"tasks",Value(std::move(tasks))},{"published",Value(std::move(published))},
        {"complete",Value(book.cursor==book.rows.size())},{"oracle",expectation(m,book.state,book.cursor==book.rows.size())}}));
}

Text parallel_trace(const Project& p,const Text& run) {
    const Text k=prefix(run);
    need(p.count(k+"revision")!=0,"unknown schedule");
    const auto start=k+"trace/";
    List list;
    std::map<Int,std::vector<std::pair<Int,int>>> points;
    for(auto it=p.lower_bound(start);it!=p.end() && it->first.compare(0,start.size(),start)==0;++it) {
        auto row=parse_json(it->second);
        const auto& o=fields(row);
        const auto epoch=std::get<Int>(o.at("epoch").data);
        const auto begin=std::get<Int>(o.at("beginNs").data),end=std::get<Int>(o.at("endNs").data);
        need(begin>=0 && begin<=end,"invalid physical interval");
        if(begin<end) {
            points[epoch].push_back({begin,1});
            points[epoch].push_back({end,-1});
        }
        list.push_back(std::move(row));
    }
    auto coordinate=[](const Value& v) {
        const auto& o=fields(v);
        return std::pair<Int,Int>(std::get<Int>(o.at("epoch").data),std::get<Int>(o.at("beginNs").data));
    };
    std::sort(list.begin(),list.end(),[&](const Value& a,const Value& b){return coordinate(a)<coordinate(b);});
    int peak=0;
    for(auto& byEpoch:points) {
        auto& events=byEpoch.second;
        std::sort(events.begin(),events.end());
        int live=0;
        for(const auto& event:events){live+=event.second;peak=std::max(peak,live);}
    }
    return json(Value(Obj{{"peak",number(peak)},{"runs",Value(std::move(list))}}));
}

Text parallel_replay(const Project& p,const Text& run) {
    const auto k=prefix(run);
    const Model m(p,p.at(k+"revision"));
    const Book b(p,run,m);
    const auto& instance=p.at(k+"instance");
    Value state=m.app.initial;
    std::map<Text,Text> aliases;
    std::set<Text> classes;
    const auto quotas=record(p,k+"limits");
    List admission;
    for(const auto& row:b.rows)admission.push_back(reservation(row));
    need(reservation_hash(admission,quotas)==p.at(k+"admission"),"parallel reservation snapshot mismatch");
    std::set<Text> involved;
    for(const auto& task:m.plan.tasks)if(!task.call.empty())involved.insert(m.app.capabilities.at(task.call).adapter);
    need(quotas.size()==involved.size(),"process quota table mismatch");
    for(const auto& adapter:involved) {
        const auto quota=std::get<Int>(quotas.at(adapter).data);
        need(quota>0 && quota<=static_cast<Int>(m.plan.adapterLimits.at(adapter)),"invalid historical process quota");
    }
    std::map<Int,std::size_t> waves;
    std::map<std::pair<Int,Text>,std::size_t> processes;
    const auto edges=dependencies(m.plan,b.rows);
    for(std::size_t i=0;i<b.rows.size();++i) {
        const auto& row=b.rows[i];
        const auto& t=m.plan.tasks[i];
        const auto phase=str(row,"phase"),rc=str(row,"resourceClass");
        need(str(row,"task")==t.id && str(row,"id")==identity(run,instance,m,i),"task identity mismatch");
        need(phase=="prepared" || phase=="started" || phase=="observed" || phase=="published","invalid task phase");
        need((i<b.cursor)==(phase=="published"),"publication prefix mismatch");
        need(bool(row.count("outcome"))==(phase=="published" || phase=="observed"),"missing or unexpected observation");
        const bool launched=flag(row,"started"),cancelled=flag(row,"cancelled");
        need(phase!="started" || launched,"inconsistent task admission");
        need(!launched || !cancelled,"cancelled task was dispatched");
        need(phase!="prepared" || (!launched && !cancelled),"prepared status mismatch");
        if(!t.call.empty()) {
            const auto& cap=m.app.capabilities.at(t.call);
            const auto& grant=row.at("authority");
            const auto& g=fields(grant);
            const auto generation=std::get<Int>(g.at("generation").data);
            const auto auth=authority_prefix(m.rev,t.call);
            need(p.at("external/instance")==instance && generation>0 &&
                 p.at(auth+"issued/"+std::to_string(generation))==json(grant) &&
                 str(g,"revisionHash")==m.hash && str(g,"revision")==m.rev && str(g,"capability")==t.call &&
                 str(g,"adapter")==cap.adapter && str(g,"operation")==cap.operation &&
                 str(g,"manifestHash")==cap.manifestHash && authorize_request(cap,g.at("scope"),t.input).empty(),
                 "recorded issuance mismatch");
            if(classes.insert(rc).second)need(rc=="R"+std::to_string(classes.size()),"noncanonical resource class");
            auto prior=aliases.emplace(t.call,rc);
            need(prior.first->second==rc,"resource class changed under one grant");
        } else need(!row.count("authority") && rc.empty(),"computation with physical authority");
        if(launched) {
            const auto wave=std::get<Int>(row.at("wave").data);
            need(wave>0 && wave<=integer(p.at(k+"wave"),std::numeric_limits<int>::max()),"invalid admission wave");
            need(++waves[wave]<=m.plan.workers,"invalid concurrent task count");
            if(!t.call.empty()) {
                const Text adapter=m.app.capabilities.at(t.call).adapter;
                need(++processes[{wave,adapter}]<=static_cast<std::size_t>(std::get<Int>(quotas.at(adapter).data)),"adapter quota mismatch");
            }
            for(auto j:edges[i]) {
                const auto& parent=b.rows[j];
                if(flag(parent,"started"))need(std::get<Int>(parent.at("wave").data)<wave,"conflicting concurrent tasks");
                else need(parent.count("outcome")!=0,"predecessor never resolved");
            }
            for(auto j:t.after)need(j<b.cursor && !failed(p,b,j),"dispatch after failed dependency");
        } else need(!row.count("wave"),"spurious admission wave");
        if(!row.count("outcome"))continue;
        const auto& outcome=fields(row.at("outcome"));
        const auto what=str(outcome,"status");
        if(!launched) {
            need(outcome.size()==1,"unsent task has a worker result");
            if(what=="blocked") {
                bool found=false;
                for(auto j:t.after)if(j<b.cursor && failed(p,b,j))found=true;
                need(found && !cancelled,"missing failed predecessor");
            } else if(what=="revoked") {
                need(!t.call.empty() && !cancelled,"invalid revoked task");
                const auto g=std::get<Int>(fields(row.at("authority")).at("generation").data);
                need(p.count(authority_prefix(m.rev,t.call)+"revoked/"+std::to_string(g)),"missing revocation");
            } else need(what=="cancelled" && cancelled,"invalid undelivered outcome");
        } else if(t.call.empty()) {
            need(outcome==pure_result(m,i),"pure computation replay mismatch");
        } else {
            need(outcome.size()==2 && (what=="success" || what=="refused" || what=="unknown"),"invalid adapter outcome");
            const auto& cap=m.app.capabilities.at(t.call);
            AdapterReply recorded{what,outcome.at("value")};
            need(parallel_value_fits(recorded.result),"adapter observation exceeds parallel value budget");
            const auto checked=validate_reply(cap,fields(row.at("authority")).at("scope"),false,recorded);
            need(what==checked.status && checked.result==recorded.result,"adapter observation does not conform");
        }
        if(i<b.cursor) {
            const Obj pub=publish_one(m,i,row,state);
            need(p.at(entry(k,i))==json(Value(pub)),"publication replay mismatch for "+t.id);
        }
    }
    std::size_t published=0,taskCount=0;
    for(auto it=p.lower_bound(k);it!=p.end() && it->first.compare(0,k.size(),k)==0;++it) {
        if(it->first.compare(k.size(),4,"pub/")==0)++published;
        if(it->first.compare(k.size(),5,"task/")==0)++taskCount;
    }
    need(published==b.cursor && taskCount==b.rows.size() && state==b.state,"parallel checkpoint mismatch");
    auto oracle=expectation(m,state,b.cursor==b.rows.size());
    return "match run="+run+" revision="+m.rev+" published="+std::to_string(b.cursor)+
        " state-sha256="+hash_text(json(state))+" oracle="+str(fields(oracle),"status");
}
} // namespace aura
