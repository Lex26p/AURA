#include "service_model.hpp"
#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>

namespace {
using namespace aura;
using Obj = Value::Object;
using List = Value::List;
int checks=0;
Value num(std::size_t n) { return Value(static_cast<std::int64_t>(n)); }
Obj& obj(Value& v) { return std::get<Obj>(v.data); }

void check(bool good, const Text& reason) {
    if (!good) throw std::runtime_error(reason);
    ++checks;
}
void reject(const std::function<void()>& f, const Text& match) {
    try { f(); }
    catch(const std::exception& e) {
        check(Text(e.what()).find(match)!=Text::npos,"unexpected diagnostic: "+Text(e.what()));
        return;
    }
    throw std::runtime_error("invalid model accepted: "+match);
}

App app() {
    App a;
    a.stateType="Int";
    a.initial=num(0);
    a.types["Bundle"]={{"pay","List:Item"},{"info","List:Int"},{"notify","List:Int"},{"message","Text"}};
    a.types["Item"]={{"n","Int"}};
    a.types["Receipt"]={{"code","Text"}};
    a.types["Envelope"]={{"operation","Text"},{"status","Text"},{"request","Item"},{"result","Receipt"}};
    auto identity=parse_json(R"(["var","state"])");
    Event work;
    work.input="Int"; work.result="Int"; work.next=identity; work.out=parse_json(R"(["var","input"])");
    a.events["quote"]=work;
    Event pub=work;
    pub.result="Bundle";
    pub.out=parse_json(R"(["lit","Bundle",{"pay":[],"info":[],"notify":[],"message":"accepted"}])");
    a.events["commit"]=pub;
    pub.input="Envelope";
    a.events["onPayment"]=pub;
    Capability cap;
    cap.adapter="payments"; cap.operation="add"; cap.request="Item"; cap.result="Receipt"; cap.resultEvent="onPayment";
    cap.limits["maxBytes"]=num(100);
    cap.descriptor.requestFields={{"n","Int"}}; cap.descriptor.resultFields={{"code","Text"}};
    cap.descriptor.maxRequestBytes=100; cap.descriptor.maxResultBytes=100;
    cap.descriptor.access="write";
    a.capabilities["payment"]=cap;
    return a;
}
Value config() {
    return parse_json(R"({
        "workers":2,"pending":16,"maxEvents":6,"maxTasks":10,
        "adapterLimits":{"payments":1},"sharedReads":[],"ingress":{"order":"Int"},
        "routes":{"order":{"compute":"quote","publish":"commit","emit":{"pay":"charge","info":"notify"}},
                  "charge":{"call":"payment","emit":{"notify":"notify"}},
                  "notify":{"compute":"quote","publish":"commit","emit":{}}}})");
}
void bad(const Text& reason, const std::function<void(Obj&,Obj&)>& mutation) {
    auto v=config();
    auto& root=obj(v);
    mutation(root,obj(root.at("routes")));
    reject([&]{(void)check_service_model(app(),v);},reason);
}

// For every labelled acyclic graph with four topologically ordered routes,
// enumerate all independent choices of empty versus singleton output per edge.
// A convergent graph may reach the same route via different task instances.
void reservations() {
    const auto sample=app();
    const char* names[]={"a","b","c","d"};
    std::size_t assignments=0;
    for (unsigned mask=0;mask<64;++mask) {
        auto a=sample;
        a.types["Bundle"]={{"b","List:Int"},{"c","List:Int"},{"d","List:Int"}};
        auto cfg=config();
        auto& root=obj(cfg);
        Obj routes, ingress;
        std::vector<std::vector<unsigned>> children(4);
        unsigned bit=0;
        for (unsigned from=0;from<4;++from) {
            Obj emit;
            for (unsigned to=from+1;to<4;++to,++bit) if (mask & (1u<<bit)) {
                emit[names[to]]=Value(names[to]);
                children[from].push_back(to);
            }
            ingress[names[from]]=Value("Int");
            routes[names[from]]=Value(Obj{{"compute",Value("quote")},{"publish",Value("commit")},{"emit",Value(std::move(emit))}});
        }
        root["routes"]=Value(std::move(routes)); root["ingress"]=Value(std::move(ingress));
        const auto s=check_service_model(a,cfg);
        std::function<void(std::vector<unsigned>,std::size_t,std::size_t&)> walk;
        walk=[&](std::vector<unsigned> queue,std::size_t done,std::size_t& maximum) {
            if(queue.empty()){ ++assignments; maximum=std::max(done,maximum); return; }
            const auto current=queue.back(); queue.pop_back();
            const auto& edges=children[current];
            for(unsigned take=0;take<(1u<<edges.size());++take){
                Obj payload{{"b",Value(List{})},{"c",Value(List{})},{"d",Value(List{})}};
                for (std::size_t j=0;j<edges.size();++j)
                    if(take & (1u<<j)) payload.at(names[edges[j]])=Value(List{num(2)});
                auto next=queue;
                for(const auto& child:service_children(a,s,names[current],Value(std::move(payload)))) {
                    next.push_back(static_cast<unsigned>(child.route.at(0)-'a'));
                }
                walk(std::move(next),done+1,maximum);
            }
        };
        for(unsigned i=0;i<4;++i){
            std::size_t maximum=0;
            walk({i},0,maximum);
            check(maximum==s.worstCase.at(names[i]),"computed reservation differs from enumerated outcome");
        }
    }
    std::cout<<"64 route DAGs, "<<assignments<<" conditional task trees fit their exact upper bound\n";
}
} // namespace

int main() {
    try {
        const auto model=app();
        auto cfg=config();
        const auto service=check_service_model(model,cfg);
        check(service.worstCase.at("order")==4 && service.worstCase.at("notify")==1,"incorrect reservation");
        check(service.routes.at("charge").publish=="onPayment","missing typed adapter callback");
        const auto payload=parse_json(R"({"pay":[{"n":42}],"info":[5],"notify":[],"message":"ok"})");
        auto kids=service_children(model,service,"order",payload);
        check(kids.size()==2 && kids[0].route=="notify" && kids[0].field=="info" && kids[0].index==0 &&
              kids[1].route=="charge" && kids[1].input==parse_json(R"({"n":42})"),"child order or lineage index");
        auto changed=payload;
        obj(changed)["pay"]=Value(List{});
        check(service_children(model,service,"order",changed).size()==1,"empty emission produced a task");
        obj(changed)["pay"]=parse_json(R"([{"n":1},{"n":2}])");
        reject([&]{(void)service_children(model,service,"order",changed);},"fanout-limit");
        obj(changed)["pay"]=parse_json(R"([{"n":"42"}])");
        reject([&]{(void)service_children(model,service,"order",changed);},"type");
        bad("cycle",[](auto&,auto& rs){obj(obj(rs["notify"])["emit"])["info"]=Value("order");});
        bad("unreachable",[](auto&,auto& rs){rs["idle"]=rs["notify"];});
        bad("unknown child",[](auto&,auto& rs){obj(obj(rs["order"])["emit"])["pay"]=Value("missing");});
        bad("must be List",[](auto&,auto& rs){obj(obj(rs["order"])["emit"])["message"]=Value("notify");});
        bad("must be List",[](auto&,auto& rs){obj(obj(rs["order"])["emit"])["info"]=Value("charge");});
        bad("owner input",[](auto& r,auto&){obj(r["ingress"])["order"]=Value("Text");});
        bad("shared read",[](auto& r,auto&){r["sharedReads"]=parse_json(R"(["payment"])");});
        bad("quota",[](auto& r,auto&){r["adapterLimits"]=Value(Obj{});});
        bad("per-root",[](auto& r,auto&){r["maxTasks"]=num(3);});
        bad("pending limit",[](auto& r,auto&){r["pending"]=num(3);});
        bad("workers outside",[](auto& r,auto&){r["workers"]=num(9);});
        bad("maxEvents outside",[](auto& r,auto&){r["maxEvents"]=num(0);});
        bad("undeclared capability",[](auto&,auto& rs){obj(rs["charge"])["call"]=Value("owner");});
        bad("adapter observation",[](auto&,auto& rs){obj(rs["notify"])["publish"]=Value("onPayment");});
        bad("field publish",[](auto&,auto& rs){obj(rs["charge"])["compute"]=Value("quote");});
        auto unsafe=model;
        unsafe.events.at("quote").next=parse_json(R"(["var","input"])");
        reject([&]{(void)check_service_model(unsafe,cfg);},"immutable");
        unsafe=model; unsafe.events.at("commit").capability="payment";
        reject([&]{(void)check_service_model(unsafe,cfg);},"untracked intentions");
        unsafe=model; unsafe.events.at("commit").result="Int";
        reject([&]{(void)check_service_model(unsafe,cfg);},"declared record");
        validate_service_model(model,Value(Obj{}));
        reject([&]{validate_service_model(model,Value(Obj{{"service",cfg},{"parallel",cfg}}));},"one execution policy");
        reservations();
        std::cout<<checks<<" service model checks passed\n";
        return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
