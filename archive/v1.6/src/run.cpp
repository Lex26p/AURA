#include "run.hpp"
#include "model.hpp"
#include <climits>
namespace aura {
namespace {
Text prefix(const Text& run){return "run/"+name(run)+"/";}
const Value::Object& envelope(const Value& event) {
    const auto* o=std::get_if<Value::Object>(&event.data);
    need(o && o->size()==2 && o->count("event") && o->count("input") && std::holds_alternative<Text>(o->at("event").data),"expected event and input");
    return *o;
}
Text transition(const App& app,Value& state,const Value::Object& event,int pos) {
    const auto label="position="+std::to_string(pos);
    Result step;
    try {
        step=execute(app,state,std::get<Text>(event.at("event").data),event.at("input"));
    } catch(const std::runtime_error& e) {
        return label+" status=error error="+e.what()+" state-sha256="+hash_text(json(state));
    }
    const auto output=json(step.output);
    const auto digest=hash_text(json(step.state));
    state=std::move(step.state);
    return label+" status=ok output="+output+" state-sha256="+digest;
}
}
Text observe(const App& app,Value& state,const Value& event,int position) {
    return transition(app,state,envelope(event),position);
}
void start_run(Project& p,const Text& run,const Text& revision) {
    const auto k=prefix(run);const auto rev=name(revision);
    need(!p.count(k+"revision"),"run already exists");
    const auto model=decode(parse_json(p.at("rev/"+rev)));
    p[k+"revision"]=rev;p[k+"count"]="0";p[k+"state"]=json(model.initial);
}
Text current_state(const Project& p,const Text& run){return p.at(prefix(run)+"state");}
Text run_events(Project& p,const Text& run,int first,const Value::List& events) {
    const auto k=prefix(run);const auto app=decode(parse_json(p.at("rev/"+p.at(k+"revision"))));
    auto state=parse_json(p.at(k+"state"));
    int count=integer(p.at(k+"count"),INT_MAX);
    const auto start=first==0?static_cast<long long>(count)+1:first;
    need(start>=1 && start<=static_cast<long long>(count)+1,"position gap");
    need(!events.empty() && start+static_cast<long long>(events.size())-1<=INT_MAX,"empty batch or journal limit");
    Text last;
    for(size_t i=0;i<events.size();++i) {
        const int pos=static_cast<int>(start+i);
        const auto& e=envelope(events[i]);const auto wire=json(events[i]);
        const auto key=k+std::to_string(pos)+"/";
        if(pos<=count){
            need(p.at(key+"input")==wire,"position already used by different input");
            last=p.at(key+"result");
        }else{
            last=transition(app,state,e,pos);
            p[key+"input"]=wire;p[key+"result"]=last;count=pos;
        }
    }
    p.at(k+"count")=std::to_string(count);p.at(k+"state")=json(state);
    return last;
}
Text replay(const Project& p,const Text& run) {
    const auto k=prefix(run);const auto rev=p.at(k+"revision");
    const auto app=decode(parse_json(p.at("rev/"+rev)));
    auto state=app.initial;const auto count=integer(p.at(k+"count"),INT_MAX);
    for(long long i=1;i<=count;++i){
        const auto key=k+std::to_string(i)+"/";
        const auto e=parse_json(p.at(key+"input"));
        const auto result=transition(app,state,envelope(e),static_cast<int>(i));
        need(result==p.at(key+"result"),"replay mismatch at "+std::to_string(i));
    }
    need(json(state)==p.at(k+"state"),"final checkpoint mismatch");
    return "match run="+run+" revision="+rev+" steps="+std::to_string(count)+" state-sha256="+hash_text(json(state));
}
}
