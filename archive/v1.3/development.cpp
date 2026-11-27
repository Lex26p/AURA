#include "development.hpp"
#include <sstream>
#include <stdexcept>

namespace aura {
namespace {
using Words=std::vector<Text>;
Text path(const Text& sid){return "session/"+name(sid)+"/";}
Words split(const Text& line){
    std::istringstream in(line); Words w;
    for(Text v;in>>v;) w.push_back(v);
    need(!w.empty(),"empty command"); return w;
}
void arity(const Words& w,size_t n){need(w.size()==n,"wrong field count for "+w.front());}
void record(Project& p,const Text& s,const Text& actor,const Text& input,const Text& output){
    auto& counter=p.at(s+"count");
    const auto n=integer(counter,1000000)+1;
    counter=std::to_string(n);
    const Text key=s+"event/"+counter+"/";
    p.emplace(key+"actor",actor); p.emplace(key+"input",input); p.emplace(key+"output",output);
}
Text description(const Component& c){auto v=c;v.strategy.clear();return component_text(v);}
Finding candidate_check(const App& a,const App& catalogue){
    for(const auto& [id,c]:a.components){
        const auto it=catalogue.components.find(id);
        if(it!=catalogue.components.end() && description(c)!=description(it->second))
            return {"VIOLATION","contract=owner.component component="+id+" chain=owner->"+id+
                " witness=manifest expected=approved-B/C actual=changed-definition"};
    }
    return validate(a);
}
Text candidate_key(const Text& base,const Text& baseHash,const Text& policy,const Text& encoded){
    return hash_text("AURA13\n"+base+"\n"+baseHash+"\n"+policy+"\n"+encoded);
}
Component& existing(App& a,const Text& id){
    auto it=a.components.find(name(id));need(it!=a.components.end(),"unknown component: "+id);return it->second;
}
Text route(Project& p,const Text& s,const Text& request){
    const auto w=split(request);const auto& op=w[0];
    auto a=decode(p.at(s+"draft"));
    const auto base=p.at(s+"base");
    const auto catalogue=decode(p.at(s+"catalog"));
    const auto previous=decode(p.at(s+"original"));
    if(op=="GET"){
        arity(w,1);std::ostringstream out;
        out<<"goal="<<p.at(s+"goal")<<" provider="<<p.at(s+"provider")<<" base="<<base<<"\n"
           <<(a.root=="warehouse-orders-1" ? "root warehouse-orders-1: supply adds one or two up to capacity; a first request must issue exactly one if stock is positive, else deny. An order waits for the corresponding Warehouse receipt; duplicates preserve stock and order state. Keys 0 and 1 are distinct orders.\n" : "Root policy: the declared finite observation relation defines permitted initial views and the required successor views for every enabled event.\n")
           <<"catalogue:";
        for(const auto& [id,c]:catalogue.components) out<<" "<<id;
        out<<"\nGET | TEMPLATE id | COMPONENT id | DEPS | IMPACT | NEW id template | ADD id template | DERIVE id | RULE component input oldState amount nextState newAmount output | WIRE source output target input | UNWIRE source output | CHECK | STATUS | MERGE candidate component\n"
           <<"DEFINE id initial resource | STATE id state | INPUT/OUTPUT id port type | ALLOW component input oldState amount nextState newAmount output (new definitions only)\n"
           <<"draft:\n"<<encode(a);return out.str();
    }
    if(op=="STATUS"){arity(w,1);return "base="+base+" accepted="+p.at("head")+" active="+p.at("active")+" draft="+hash_text(encode(a));}
    if(op=="TEMPLATE"){arity(w,2);auto i=catalogue.components.find(w[1]);need(i!=catalogue.components.end(),"unknown template");return description(i->second);}
    if(op=="COMPONENT"){arity(w,2);return component_text(existing(a,w[1]));}
    if(op=="DEPS"){arity(w,1);return dependencies(a);}
    if(op=="IMPACT"){arity(w,1);return impact(previous,a);}
    need(p.at("head")==base,"stale base: open a new session on the accepted revision");
    if(op=="CHECK"){
        arity(w,1);const Text wire=encode(a);
        auto result=candidate_check(a,catalogue);
        auto key=candidate_key(base,p.at(s+"base-hash"),hash_text(p.at(s+"catalog")),wire);
        p.emplace("candidate/"+key,wire);p.emplace("candidate-base/"+key,p.at(s+"base-hash"));
        const Text verdict=result.status+" "+result.text;
        p[s+"checked/"+key]=verdict;
        return "candidate="+key+"\n"+verdict;
    }
    if(op=="NEW"||op=="ADD"){
        arity(w,3);auto it=catalogue.components.find(w[2]);need(it!=catalogue.components.end(),"unknown template");
        auto c=it->second;c.id=name(w[1]);if(op=="NEW") c.strategy.clear();
        need(a.components.emplace(c.id,c).second,"component exists");
    } else if(op=="DEFINE"){
        arity(w,4);Component c;c.id=name(w[1]);c.initial=name(w[2]);c.resource=w[3]=="-"?"-":name(w[3]);
        need(!catalogue.components.count(c.id),"use NEW for an owner-approved component");
        need(a.components.emplace(c.id,c).second,"component exists");
    } else if(op=="DERIVE"){
        arity(w,2);auto& c=existing(a,w[1]);
        for(const auto& [k,allowed]:c.contract) if(allowed.size()==1) c.strategy.emplace(k,*allowed.begin());
    } else if(op=="RULE"||op=="ALLOW"){
        arity(w,8);auto& c=existing(a,w[1]);
        Key k{name(w[2]),name(w[3]),integer(w[4],32)};
        Effect e{name(w[5]),integer(w[6],32),w[7]=="-"?"-":name(w[7])};
        if(op=="ALLOW"){
            need(!catalogue.components.count(c.id) && !previous.components.count(c.id),"approved component contract is immutable");
            c.contract[k].insert(e);
        } else c.strategy[k]=e;
    } else if(op=="STATE"||op=="INPUT"||op=="OUTPUT"){
        arity(w,op=="STATE"?3:4);auto& c=existing(a,w[1]);
        need(!catalogue.components.count(c.id) && !previous.components.count(c.id),"approved boundary is immutable");
        if(op=="STATE") c.states.insert(name(w[2]));
        else (op=="INPUT"?c.inputs:c.outputs)[name(w[2])]=name(w[3]);
    } else if(op=="WIRE"){
        arity(w,5);a.wires[Port{name(w[1]),name(w[2])}]=Port{name(w[3]),name(w[4])};
    } else if(op=="UNWIRE"){
        arity(w,3);need(a.wires.erase(Port{name(w[1]),name(w[2])})==1,"wire missing");
    } else if(op=="MERGE"){
        arity(w,3);const auto key=name(w[1]),id=name(w[2]);
        need(p.count("candidate/"+key) && p.at("candidate-base/"+key)==p.at(s+"base-hash"),"unrelated candidate base");
        const auto other=decode(p.at("candidate/"+key));auto found=other.components.find(id);
        need(found!=other.components.end(),"incoming component absent");
        auto part=[&](const App& v){auto it=v.components.find(id);return it==v.components.end()?Text():component_text(it->second);};
        auto original=part(previous),mine=part(a),incoming=part(other);
        need(mine==original || mine==incoming || incoming==original,"component merge conflict");
        if(incoming!=original) a.components[id]=found->second;
    } else throw std::runtime_error("unsupported development request");
    const Text next=encode(a);(void)decode(next);p.at(s+"draft")=next;
    return "draft="+hash_text(next)+" operation="+op;
}
} // namespace

void new_session(Project& p,const Text& sid,const Text& provider,const Text& goal){
    const auto s=path(sid);
    need(!p.count(s+"base"),"session name already used");
    need(!goal.empty() && goal.size()<=1024 && goal.find_first_of("\r\n") == Text::npos,"invalid goal");
    const auto base=p.at("head"), original=encode(snapshot(p,base));
    p[s+"base"]=base;p[s+"original"]=original;p[s+"draft"]=original;p[s+"count"]="0";
    p[s+"base-hash"]=hash_text(base+"\n"+original);
    p[s+"goal"]=goal;p[s+"provider"]=name(provider);p[s+"catalog"]=p.at("catalog");
    record(p,s,"owner","SESSION "+sid+" "+provider+" "+goal,"base="+base+" model="+hash_text(original));
}
Text development_request(Project& p,const Text& sid,const Text& request){
    auto s=path(sid);need(p.count(s+"base")!=0,"unknown session");
    Text reply;
    try{reply=route(p,s,request);}catch(const std::exception& e){reply="ERROR "+Text(e.what());}
    record(p,s,"provider",request,reply);return reply;
}
Text development_history(const Project& p,const Text& sid){
    auto s=path(sid);need(p.count(s+"base")!=0,"unknown session");
    std::ostringstream out;
    const int n=integer(p.at(s+"count"),1000001);
    out<<"session="<<sid<<" provider="<<p.at(s+"provider")<<" events="<<n<<"\n";
    for(int i=1;i<=n;++i){auto k=s+"event/"+std::to_string(i)+"/";
        out<<"event="<<i<<" actor="<<p.at(k+"actor")<<"\n> "<<p.at(k+"input")<<"\n"<<p.at(k+"output")<<"\n";}
    return out.str();
}
Text accept(Project& p,const Text& sid,const Text& key,const Text& rev){
    auto s=path(sid);const auto target=name(rev);
    const auto base=p.at(s+"base");need(base==p.at("head"),"stale base");
    need(!p.count("rev/"+target),"immutable revision name already used");
    need(p.count(s+"checked/"+name(key))!=0 && p.count("candidate/"+key)!=0,"no checked candidate for this session");
    const auto& wire=p.at("candidate/"+key);
    const auto baseHash=hash_text(base+"\n"+encode(snapshot(p,base)));
    need(candidate_key(base,baseHash,hash_text(p.at(s+"catalog")),wire)==key,"candidate identity mismatch");
    const auto result=candidate_check(decode(wire),decode(p.at(s+"catalog")));
    need(result.status=="PROVED" && result.status+" "+result.text==p.at(s+"checked/"+key),"candidate not proved for this composition");
    p["rev/"+target]=wire;p["parent/"+target]=base;p["proof/"+target]=p.at(s+"checked/"+key);
    p["origin/"+target]="session="+sid+" provider="+p.at(s+"provider")+" candidate="+key;p.at("head")=target;
    const auto response="accepted="+target+" active="+p.at("active")+" parent="+base;
    record(p,s,"owner","ADMIT "+key+" "+target,response);return response;
}
} // namespace aura
