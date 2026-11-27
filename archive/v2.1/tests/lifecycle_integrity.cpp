#include "lifecycle.hpp"
#include "development.hpp"
#include "validation.hpp"
#include <iostream>
#include <stdexcept>

namespace {
using namespace aura;
const Value::Object& fields(const Value& value){return std::get<Value::Object>(value.data);}
Value::Object response(const Text& wire){return fields(parse_json(wire));}
void check(bool ok,const char* name){if(!ok)throw std::runtime_error(name);}
template<class F>void rejected(F action,const char* name){
    try{action();}catch(const std::exception&){return;}throw std::runtime_error(name);
}
void invariant_test(){
    auto model=parse_json(R"({"format":"AURA21","types":{"State":{"stock":"Map:Int","count":"Int","label":"Text"},"Empty":{},"Emit":{"audit":"List:Int"}},
      "initial":{"stock":{"sku":1},"count":1,"label":"inventory"},"stateType":"State","functions":{},
      "events":{"work":{"input":"Int","result":"Int","next":["var","state"],"out":["var","input"]},
      "write":{"input":"Int","result":"Emit",
      "next":["with",["var","state"],"stock",["put",["get",["var","state"],"stock"],["lit","Text","sku"],["var","input"]]],
      "out":["record","Emit",{"audit":["list","Int",["var","input"]]}]},
      "finish":{"input":"Int","result":"Empty","next":["var","state"],"out":["lit","Empty",{}]}},
      "service":{"workers":2,"maxEvents":2,"maxTasks":2,"pending":4,"adapterLimits":{},"sharedReads":[],
          "nonnegative":["stock","count"],"ingress":{"adjust":"Int"},
          "routes":{"adjust":{"compute":"work","publish":"write","emit":{"audit":"record"}},
          "record":{"compute":"work","publish":"finish","emit":{}}}},
      "contract":{"properties":[],"cases":[{"name":"positive","steps":[{"event":"write","input":2,"expect":{"audit":[2]}}]}]}})");
    check(assess(model).admissible,"wrong-body-on-unseen-input must pass supplied positive example");
    for(auto invalid:{"[\"missing\"]","[\"label\"]","[\"stock\",\"stock\"]"}){
        auto altered=model;
        auto& policy=std::get<Value::Object>(std::get<Value::Object>(altered.data).at("service").data);
        policy["nonnegative"]=parse_json(invalid);
        check(!assess(altered).admissible,"invalid invariant accepted");
    }
    auto initialBad=model;
    std::get<Value::Object>(std::get<Value::Object>(initialBad.data).at("initial").data)["count"]=parse_json("-1");
    check(!assess(initialBad).admissible,"negative initial counter accepted");
    Project p{{"external/instance","invariants"},{"rev/R1",json(model)},{"revcatalog/R1","{}"}};
    const Text inst="shop";
    life_start(p,inst,"R1");auto m=life_runtime(p,inst);
    const auto input=parse_json("-1");
    const auto accepted=response(life_submit(p,inst,"user",1,"adjust",input));
    const auto id=std::get<Text>(accepted.at("task").data);
    life_started(p,m,id);life_observe(p,m,id,life_compute(m,m.service.routes.at("adjust"),input),"compute");
    check(life_publish(p,m)==1 && life_tasks(p,m).size()==1,"failed transaction emitted a child");
    auto results=parse_json(life_results(p,inst));const auto& pub=fields(std::get<Value::List>(results.data).front());
    check(fields(pub.at("delivery")).at("error")==Value("service: nonnegative invariant: stock"),"invariant not reported");
    check(response(life_status(p,inst)).at("state")==m.app.initial,"violating reducer changed shared state");
    check(life_replay(p,inst).find("published=1")!=Text::npos,"failed invariant does not replay");
    std::cout<<"PASS optional nonnegative invariants: referenced fields, types, uniqueness and initial values validated; "
               "an unseen negative stock rolls back state and emit together and replays exactly\n";
}

void test(){
    const auto model=parse_json(R"({"format":"AURA21","types":{"Empty":{}},"initial":0,"stateType":"Int","functions":{},
      "events":{"work":{"input":"Int","result":"Int","next":["var","state"],"out":["var","input"]},
      "add":{"input":"Int","result":"Empty","next":["add",["var","state"],["var","input"]],"out":["record","Empty",{}]}},
      "service":{"workers":2,"maxEvents":2,"maxTasks":1,"pending":2,"adapterLimits":{},"sharedReads":[],
      "ingress":{"credit":"Int"},"routes":{"credit":{"compute":"work","publish":"add","emit":{}}}},
      "contract":{"properties":[],"cases":[{"name":"sum","steps":[{"event":"add","input":1,"expect":{}}]}]}})");
    need(assess(model).admissible,"service test model rejected");
    Project p{{"external/instance","ledger-test"},{"rev/R1",json(model)},{"revcatalog/R1","{}"}};
    const Text inst="ledger";
    life_start(p,inst,"R1");
    const auto bits=parse_json("1");
    const auto m=life_runtime(p,inst);
    {
        Project signal=p;
        signal["session/first/actor"]="model-one";
        signal["session/second/actor"]="model-two";
        Value::Object grant{{"instance",Value(inst)},{"revision",Value("R1")},{"entry",Value("credit")},{"session",Value("first")}};
        signal["service/aiProducer"]=json(Value(grant));
        const auto accepted=response(life_submit(signal,inst,"ai",1,"credit",bits));
        check(accepted.at("status")==Value("accepted") && life_replay(signal,inst).find("published=0")!=Text::npos,
              "AI producer receipt cannot replay");
        check(response(life_submit(signal,inst,"ai",1,"credit",bits)).at("event")==accepted.at("event"),
              "same producer lost original receipt");
        grant.at("session")=Value("second");
        signal["service/aiProducer"]=json(Value(grant));
        rejected([&]{life_submit(signal,inst,"ai",1,"credit",bits);},"different session claimed original receipt");
        const Text key="live/ledger/root/1";
        auto root=response(signal.at(key));root.at("producer")=Value("second");signal[key]=json(Value(root));
        rejected([&]{life_replay(signal,inst);},"changed AI producer survived replay");
        std::cout<<"PASS AI event identity binds the producing session and rejects substitution by an existing session\n";
    }
    const auto run=[&](int seq) {
        const auto accepted=response(life_submit(p,inst,"user",seq,"credit",bits));
        check(accepted.at("status")==Value("accepted"),"failed to admit root");
        const auto id=std::get<Text>(accepted.at("task").data);
        life_started(p,m,id);
        life_observe(p,m,id,life_compute(m,m.service.routes.at("credit"),bits),"compute");
        check(life_publish(p,m)==1,"cannot publish root");
    };
    for(int i=1;i<=256;++i)run(i);
    check(response(life_status(p,inst)).at("state")==parse_json("256"),"lost update");
    check(response(life_submit(p,inst,"user",257,"credit",bits)).at("status")==Value("history-full"),"history limit not enforced");
    check(response(life_submit(p,inst,"user",256,"credit",bits)).at("status")==Value("duplicate"),"last receipt lost");
    rejected([&]{life_submit(p,inst,"user",256,"credit",parse_json("2"));},"payload collision accepted");
    life_control(p,inst,true);
    const Project archive=p;
    const auto seal=life_seal(archive,inst);
    life_rotate(p,inst,seal);life_chain_link(archive,p,inst);
    check(response(life_status(p,inst)).at("state")==parse_json("256"),"checkpoint state lost");
    check(response(life_submit(p,inst,"user",256,"credit",bits)).at("status")==Value("stale"),"old sequence resubmitted");
    life_control(p,inst,false);run(257);
    check(response(life_status(p,inst)).at("state")==parse_json("257"),"rejected input consumed sequence");
    check(life_replay(p,inst).find("published=1")!=Text::npos,"suffix cannot replay");
    life_chain_link(archive,p,inst);
    auto bad=p;
    auto altered=response(bad.at("live/ledger/pub/0"));altered["status"]=Value("cancelled");
    bad["live/ledger/pub/0"]=json(Value(altered));
    rejected([&]{life_replay(bad,inst);},"altered publication survived");
    bad=p;bad.at("live/ledger/baseState")="0";
    rejected([&]{life_chain_link(archive,bad,inst);},"altered checkpoint survived");
    bad=p;bad.at("live/ledger/parent")=Text(64,'a');
    rejected([&]{life_chain_link(archive,bad,inst);},"wrong archive chain survived");
    std::cout<<"PASS 256 publications, bounded history, duplicate and conflict semantics, stable sequence after rotation, 257th update\n"
               "PASS offline chain verifies checkpoint and rejects changed state, parent seal and publication\n";
}
}
int main(){try{test();invariant_test();return 0;}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
