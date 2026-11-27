#include "channel.hpp"
#include "data_api.hpp"
#include "data_store.hpp"
#include "development.hpp"
#include "model.hpp"
#include "run.hpp"
#include "registry.hpp"
#include "parallel.hpp"
#include "lifecycle.hpp"
#include "service_execute.hpp"
#include "obligation_validation.hpp"
#include "owner.hpp"
#include "resolution.hpp"
#include "late_query.hpp"
#include <memory>
#include "validation.hpp"
#include <climits>
#include <fstream>
#include <iostream>
#include <optional>
namespace aura {
namespace {
Value read_json(const Text& file) {
    std::ifstream in(std::filesystem::u8path(file),std::ios::binary|std::ios::ate);
    need(bool(in),"cannot open JSON file: "+file);
    const auto end=in.tellg();
    need(end>=0 && end<=static_cast<std::streamoff>(max_json_bytes),"JSON file exceeds limit");
    Text data(static_cast<size_t>(end),'\0');in.seekg(0);
    need(bool(in.read(data.data(),static_cast<std::streamsize>(data.size()))),"cannot read JSON file");
    return parse_json(data);
}
Project offline_image(Project p) {
    for(auto it=p.begin();it!=p.end();) {
        const auto& key=it->first;
        const bool installation=key.compare(0,22,"registry/installation/")==0;
        const bool authority=key.compare(0,10,"authority/")==0 &&
            ((key.size()>=8 && key.compare(key.size()-8,8,"/binding")==0) ||
             (key.size()>=7 && key.compare(key.size()-7,7,"/active")==0));
        if(key.compare(0,11,"data-grant/")==0 || key.compare(0,11,"data-draft/")==0 || installation || authority || (key=="service/aiProducer" || key=="owner/query-active")) it=p.erase(it);
        else ++it;
    }
    p["offline"]="true";return p;
}
const char* usage=R"(AURA V2.4
aura PROJECT d-init SCHEMA_FILE | d-info | d-tx FILE | d-query FILE | d-migrate FILE | d-contract FILE | d-preview FILE
aura PROJECT d-call REV EVENT INPUT_FILE query|tx | d-audit | d-replay
aura PROJECT d-grant SESSION inspect|propose|query [ENTITY] | d-revoke SESSION | d-accept SESSION DIGEST
aura --owner-key NEW_PRIVATE_FILE NEW_PUBLIC_FILE | --owner-public PRIVATE_FILE
aura PROJECT owner-bind ID PUBLIC_FILE
aura PROJECT b-case APP OPERATION | b-pending APP | b-query APP OPERATION ATTEMPT
aura PROJECT b-sign APP OPERATION DRAFT_FILE PRIVATE_FILE | b-apply APP SIGNED_FILE
aura PROJECT b-enable-ai APP SESSION OPERATION PRIVATE_FILE | b-disable-ai APP
aura PROJECT new | register MANIFEST INSTALL_CONFIG | catalog | export-offline EMPTY_DIRECTORY
aura PROJECT verify MODEL | init MODEL | init-empty TEMPLATE | inspect REV | head
aura PROJECT start RUN REV | state RUN | step RUN POSITION EVENT INPUTFILE
aura PROJECT batch RUN EVENTSFILE [FIRST_POSITION] | replay RUN
aura PROJECT deploy INSTANCE | grant REV CAP CONFIG_FILE | revoke REV CAP | grants REV
aura PROJECT s-start APP REV | s-submit APP user|component SERIAL ENTRY INPUT_FILE
aura PROJECT s-serve APP | s-drain APP | s-pause APP | s-resume APP | s-stop APP
aura PROJECT s-status APP | s-tasks APP [FROM COUNT] | s-results APP [FROM COUNT] | s-trace APP
aura PROJECT s-pump APP | s-obligations APP | b-audit APP
aura PROJECT s-redeliver APP PAYMENT_TASK_ID | s-redeliver-comp APP COMPENSATION_ID
aura PROJECT s-cancel APP TASK_ID | s-replay APP | s-chain APP [PRIOR_ARCHIVE ...]
aura PROJECT s-rotate APP ARCHIVE_DIR | s-upgrade APP REV ARCHIVE_DIR
aura PROJECT s-enable-ai APP SESSION INGRESS | s-disable-ai APP
aura PROJECT p-prepare RUN REV | p-execute RUN | p-results RUN | p-show RUN | p-replay RUN | p-trace RUN | p-cancel RUN TASK
aura PROJECT ops RUN | journal RUN | dispatch RUN ID [EXPECTED_REQUEST_FILE] | reconcile RUN ID
aura PROJECT session SID PROVIDER GOAL [OWNER_CONTRACT_FILE] | ai-serve SID
aura --ai ENDPOINT REQUEST | --ai-batch ENDPOINT REQUEST ...
aura PROJECT history SID | admit SID CANDIDATE_HASH NEW_REV
)";
int dispatch(const std::filesystem::path& path,const Text& op,const std::vector<Text>& words) {
    const auto count=[&](size_t n){need(words.size()==n,"incorrect arguments for "+op);};
    if(op=="ai-serve"){
        count(1);{ Store check(path);need(!check.load().count("offline"),"offline project is read-only"); }
        return serve_development(path,words[0]);
    }
    if(op=="s-pump"){count(1);std::cout<<service_pump(path,words[0])<<"\n";return 0;}
    if(op=="s-serve" || op=="s-drain"){
        count(1);std::cout<<service_execute(path,words[0],op=="s-drain")<<"\n";return 0;
    }
    if(op=="p-execute"){
        count(1); std::cout<<parallel_execute(path,words[0])<<"\n"; return 0;
    }
    // Physical dispatch on either execution path holds the same exclusive coordinator lease.
    std::unique_ptr<Store> physical;
    if(op=="dispatch" || op=="reconcile" || op=="register")
        physical=std::make_unique<Store>(path/"parallel-coordinator",false);
    Store store(path);
    if(op=="verify"){
        count(1);
        const auto available=store.exists()?registered_catalog(store.load()):Value(Value::Object{});
        const auto check=assess(read_json(words[0]),available);
        std::cout<<check.report<<"\n";return check.admissible?0:2;
    }
    if(op=="new"){
        count(0);need(!store.exists(),"project already exists");
        store.save(Project{{"head","-"},{"active","-"},{"catalog",""}});
        std::cout<<"created\n";return 0;
    }
    if(op=="init" || op=="init-empty"){
        count(1);auto p=store.exists()?store.load():Project{{"head","-"},{"active","-"}};
        need(!p.count("offline") && (!p.count("catalog") || p.at("catalog").empty()) && p.at("head")=="-","application already initialized or offline");
        const auto model=read_json(words[0]);
        auto wire=json(model);
        p["catalog"]=wire;
        if(op=="init"){
            const auto available=registered_catalog(p);
            auto check=assess(model,available);if(!check.admissible){std::cout<<check.report<<"\n";return 2;}
            p["revcatalog/R1"]=json(available);p["rev/R1"]=wire;p["assessment/R1"]=check.report;p["parent/R1"]="-";
            p["origin/R1"]="owner";p.at("head")=p.at("active")="R1";
        }else{
            const auto& root=std::get<Value::Object>(model.data);
            need(root.at("format")==Value("AURA23") && root.count("functions") && root.count("types") &&
                 root.count("stateType") && root.count("events") && root.count("initial") && root.count("contract"),"expected owner template B/S/C");
        }
        store.save(p);std::cout<<"accepted="<<p.at("head")<<"\n";return 0;
    }
    auto p=store.load();
    if(op.compare(0,2,"d-")==0){
        std::cout<<json(adf::data_cli(store,p,op,words))<<"\n";return 0;
    }
    if(p.count("offline"))need(op=="export-offline" || op=="inspect" || op=="catalog" || op=="head" || op=="grants" || op=="history" || op=="state" || op=="replay" || op=="ops" || op=="journal" || op=="p-results" || op=="p-show" || op=="p-trace" || op=="p-replay" || op=="s-status" || op=="s-tasks" || op=="s-results" || op=="s-replay" || op=="s-chain" || op=="s-trace" || op=="s-obligations" || op=="b-audit" || op=="b-case" || op=="b-pending","offline project is read-only");
    if(op=="register"){
        count(2);register_adapter(p,read_json(words[0]),read_json(words[1]));
        store.save(p);std::cout<<"registered\n";return 0;
    }
    if(op=="catalog"){count(0);std::cout<<json(registered_catalog(p))<<"\n";return 0;}
    if(op=="export-offline"){
        count(1);const auto dest=std::filesystem::u8path(words[0]);
        need(!std::filesystem::exists(dest) || !std::filesystem::equivalent(path,dest),
             "output must be a different directory");
        Store output(dest);need(!output.exists(),"output project already exists");
        adf::export_data(store,p,output);p=offline_image(std::move(p));output.save(p);std::cout<<"offline snapshot exported\n";return 0;
    }
    if(op=="s-chain") {
        need(!words.empty(),"expected APP and ordered archive directories");
        const Text app=name(words[0]);
        std::optional<Project> previous;
        auto verify=[&](const Project& segment) {
            life_replay(segment,app);
            if(previous) life_chain_link(*previous,segment,app);
            else {
                const auto info=parse_json(life_status(segment,app));
                need(std::get<std::int64_t>(std::get<Value::Object>(info.data).at("segment").data)==1,
                     "missing beginning of service history");
            }
        };
        for(size_t i=1;i<words.size();++i) {
            auto dir=std::filesystem::u8path(words[i]);
            need(std::filesystem::is_directory(dir) && !std::filesystem::equivalent(path,dir),"invalid prior archive");
            Store archive(dir);
            auto segment=archive.load();
            need(segment.count("offline")!=0,"expected a sealed offline archive");
            verify(segment);previous=std::move(segment);
        }
        verify(p);std::cout<<"match segments="<<words.size()<<" "<<life_replay(p,app)<<"\n";return 0;
    }
    if(op=="s-rotate" || op=="s-upgrade"){
        const bool upgrade=op=="s-upgrade";
        count(upgrade?3:2);
        const auto dest=std::filesystem::u8path(words.back());
        need(!std::filesystem::exists(dest) || !std::filesystem::equivalent(path,dest),"expected separate archive directory");
        finish_interrupted_query(p,words[0]);
        const auto seal=life_seal(p,words[0]);
        auto next=p;
        const auto reply=life_rotate(next,words[0],seal,upgrade?words[1]:Text{});
        if(upgrade)next.erase("service/aiProducer");
        Store archive(dest);
        if(archive.exists()){
            const auto prior=archive.load();
            need(prior.count("offline") && life_seal(prior,words[0])==seal,"archive is occupied by another segment");
            need(!p.count("data/head") || (prior.count("data/head") && p.at("data/head")==prior.at("data/head")),"archive data revision differs");
        } else {
            adf::export_data(store,p,archive);archive.save(offline_image(p));
        }
        store.save(next);std::cout<<reply<<"\n";return 0;
    }
    if(op=="b-pending"){
        count(1);
        const auto model=life_runtime(p,words[0]);
        const auto pending=p.find("live/"+model.instance+"/receiptPending");
        std::cout<<(pending==p.end()?"null":pending->second)<<"\n";
        return 0;
    }
    if(op=="b-case" || op=="b-sign"){
        count(op=="b-case"?2:4);auto model=life_runtime(p,words[0]);
        const bool pending=op=="b-sign" && !finish_interrupted_query(p,words[0]).empty();
        const auto reply=op=="b-case"?resolution_case(p,model,words[1]):
                         sign_owner_decision(p,model,words[1],read_json(words[2]),read_json(words[3]));
        if(pending)store.save(p);
        std::cout<<json(reply)<<"\n";return 0;
    }
    if(op=="s-obligations" || op=="b-audit"){
        count(1);
        if(op=="b-audit")std::cout<<obligation_audit(p,life_runtime(p,words[0]))<<"\n";
        else std::cout<<life_obligations(p,words[0])<<"\n";
        return 0;
    }
    if(op=="s-status" || op=="s-replay" || op=="s-trace"){
        count(1); std::cout<<(op=="s-status"?life_status(p,words[0]):op=="s-trace"?service_trace(p,words[0]):life_replay(p,words[0]))<<"\n";return 0;
    }
    if(op=="s-tasks" || op=="s-results"){
        need(words.size()==1 || words.size()==3,"expected APP [FROM COUNT]");
        const int from=words.size()==3?integer(words[1],INT_MAX):0;
        const int n=words.size()==3?integer(words[2],32):32;
        std::cout<<(op=="s-tasks"?life_inspect(p,words[0],from,n):life_results(p,words[0],from,n))<<"\n";return 0;
    }
    if(op=="p-results"){
        count(1);
        const auto snapshot=parse_json(parallel_show(p,words[0]));
        const auto& full=std::get<Value::Object>(snapshot.data);
        Value::Object view;
        for(const char* key:{"run","revision","state","published","complete","oracle"})
            view.emplace(key,full.at(key));
        std::cout<<json(Value(std::move(view)))<<"\n";return 0;
    }
    if(op=="p-show" || op=="p-trace" || op=="p-replay"){
        count(1);std::cout<<(op=="p-show"?parallel_show(p,words[0]):
                          op=="p-trace"?parallel_trace(p,words[0]):parallel_replay(p,words[0]))<<"\n";return 0;
    }
    if(op=="inspect"){count(1);std::cout<<p.at("rev/"+name(words[0]))<<"\n";return 0;}
    if(op=="head"){count(0);std::cout<<p.at("head")<<"\n";return 0;}
    if(op=="grants"){count(1);std::cout<<grants(p,words[0])<<"\n";return 0;}
    if(op=="history"){count(1);std::cout<<development_history(p,words[0]);return 0;}
    if(op=="state"){count(1);std::cout<<current_state(p,words[0])<<"\n";return 0;}
    if(op=="replay"){count(1);std::cout<<replay(p,words[0])<<"\n";return 0;}
    if(op=="ops" || op=="journal"){
        count(1);
        std::cout<<(op=="ops"?operations(p,words[0]):external_journal(p,words[0]))<<"\n";
        return 0;
    }
    if(op=="dispatch" || op=="reconcile"){
        need(words.size()==2 || (op=="dispatch" && words.size()==3),"expected RUN ID [EXPECTED_REQUEST_FILE]");
        std::optional<Value> expected;
        if(words.size()==3)expected=read_json(words[2]);
        std::cout<<manage_external(store,p,words[0],words[1],op=="reconcile",expected?&*expected:nullptr)<<"\n";
        return 0;
    }
    if((op=="revoke" || op=="grant" || op=="b-disable-ai" || op=="b-enable-ai" || op=="b-apply") && p.count("service/instance"))
        finish_interrupted_query(p,p.at("service/instance"));
    Text reply;
    if(op=="owner-bind"){
        count(2);owner_bind(p,words[0],read_json(words[1]));reply="enrolled="+words[0];
    } else if(op=="b-query"){
        count(3);reply=run_late_query(store,p,words[0],words[1],words[2],"owner-cli");
    } else if(op=="b-apply"){
        count(2);const auto signedAct=read_json(words[1]);
        verify_owner_decision(p,words[0],signedAct);
        const auto& body=std::get<Value::Object>(signedAct.data);
        reply=resolution_apply(p,life_runtime(p,words[0]),std::get<Text>(body.at("operation").data),signedAct);
    } else if(op=="b-enable-ai"){
        count(4);reply=json(enable_query_actor(p,life_runtime(p,words[0]),words[1],words[2],read_json(words[3])));
    } else if(op=="b-disable-ai"){
        count(1);(void)life_runtime(p,words[0]);p.erase("owner/query-active");reply="revoked";
    } else if(op=="s-start"){
        count(2);need(!p.count("scheduler/pending"),"finite schedule is pending");
        reply=life_start(p,words[0],words[1]);
    } else if(op=="s-submit"){
        count(5);need(words[1]=="user" || words[1]=="component","reserved ingress source");
        reply=life_submit(p,words[0],words[1],integer(words[2],INT_MAX),words[3],read_json(words[4]));
    } else if(op=="s-pause" || op=="s-resume"){count(1);reply=life_control(p,words[0],op=="s-pause");}
    else if(op=="s-stop"){count(1);reply=life_stop(p,words[0]);}
    else if(op=="s-cancel"){count(2);reply=life_cancel(p,words[0],words[1]);}
    else if(op=="s-redeliver" || op=="s-redeliver-comp"){
        count(2);reply=life_redeliver(p,words[0],words[1],op=="s-redeliver-comp");
    }
    else if(op=="s-enable-ai"){
        count(3);
        auto live=life_runtime(p,words[0]);const auto sid=name(words[1]);
        need(p.count("session/"+sid+"/actor") && live.service.ingress.count(words[2]),"unknown session or public ingress");
        p["service/aiProducer"]=json(Value(Value::Object{{"instance",Value(live.instance)},{"revision",Value(live.revision)},
                                      {"session",Value(sid)},{"entry",Value(words[2])}}));
        reply="enabled="+sid;
    } else if(op=="s-disable-ai"){count(1);(void)life_runtime(p,words[0]);p.erase("service/aiProducer");reply="disabled";}
    else if(op=="p-prepare"){need(!p.count("service/instance"),"service instance occupies this project");count(2);reply=parallel_prepare(p,words[0],words[1]);}
    else if(op=="p-cancel"){count(2);reply=parallel_cancel(p,words[0],words[1]);}
    else if(op=="start"){count(2);start_run(p,words[0],words[1]);reply="started="+words[0]+" revision="+words[1];}
    else if(op=="deploy"){count(1);deploy(p,words[0]);reply="deployment="+words[0];}
    else if(op=="grant"){
        count(3);grant(p,words[0],words[1],read_json(words[2]));reply="granted="+words[1]+" revision="+words[0];
    }
    else if(op=="revoke"){count(2);revoke(p,words[0],words[1]);reply="revoked="+words[1]+" revision="+words[0];}
    else if(op=="step"){
        count(4);const int pos=integer(words[1],INT_MAX);need(pos>0,"positions start at 1");
        Value::Object e{{"event",Value(words[2])},{"input",read_json(words[3])}};
        reply=run_events(p,words[0],pos,{Value(std::move(e))});
    }else if(op=="batch"){
        need(words.size()==2 || words.size()==3,"expected RUN FILE [FIRST_POSITION]");
        const int first=words.size()==3?integer(words[2],INT_MAX):0;
        need(words.size()==2 || first>0,"positions start at 1");
        const auto events=read_json(words[1]);
        reply=run_events(p,words[0],first,std::get<Value::List>(events.data));
    }else if(op=="session"){
        need(words.size()==3 || words.size()==4,"expected SID PROVIDER GOAL [OWNER_CONTRACT_FILE]");
        std::optional<Value> contract;
        if(words.size()==4)contract=read_json(words[3]);
        new_session(p,words[0],words[1],words[2],contract?&*contract:nullptr);
        reply="session="+words[0]+" base="+p.at("head");
    }else if(op=="admit"){count(3);reply=accept(p,words[0],words[1],words[2]);}
    else throw std::runtime_error("unknown command: "+op);
    store.save(p);std::cout<<reply<<"\n";return 0;
}
}
}
#ifdef _WIN32
using NativeChar = wchar_t;
#define AURA_ENTRY wmain
#else
using NativeChar = char;
#define AURA_ENTRY main
#endif
int AURA_ENTRY(int argc,NativeChar** argv){
    try{
        if(argc<3){std::cout<<aura::usage;return argc==2 && std::filesystem::path(argv[1]).u8string()=="--help"?0:1;}
        auto u=[&](int i){return std::filesystem::path(argv[i]).u8string();};
        if(u(1)=="--owner-key" || u(1)=="--owner-public"){
            const bool generate=u(1)=="--owner-key";
            aura::need(argc==(generate?4:3),"expected private key path and, for generation, a new public key path");
            const auto key=generate?aura::owner_generate():aura::read_json(u(2));
            const auto pub=aura::json(aura::Value(aura::Value::Object{{"n",std::get<aura::Value::Object>(key.data).at("n")}}))+"\n";
            if(generate){
                aura::owner_write_new(std::filesystem::u8path(u(2)),aura::json(key)+"\n");
                aura::owner_write_new(std::filesystem::u8path(u(3)),pub);
                std::cout<<"owner key created\n";
            } else std::cout<<pub;
            return 0;
        }
        if(u(1)=="--ai" || u(1)=="--ai-batch") {
            aura::need(argc>=4,"expected endpoint and request");
            if(u(1)=="--ai-batch"){
                for(int i=3;i<argc;++i)aura::call_development(u(2),u(i));
                return 0;
            }
            std::string req=u(3);
            for(int i=4;i<argc;++i)req+=" "+u(i);
            return aura::call_development(u(2),req);
        }
        std::vector<std::string> words;
        for(int i=3;i<argc;++i)words.push_back(u(i));
        return aura::dispatch(argv[1],u(2),words);
    }catch(const std::exception& e){std::cerr<<"ERROR "<<e.what()<<"\n";return 1;}
}
