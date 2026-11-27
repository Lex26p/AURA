#include "channel.hpp"
#include "development.hpp"
#include "model.hpp"
#include "run.hpp"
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
const char* usage=R"(AURA V1.8
aura PROJECT verify MODEL | init MODEL | init-empty TEMPLATE | inspect REV | head
aura PROJECT start RUN REV | state RUN | step RUN POSITION EVENT INPUTFILE
aura PROJECT batch RUN EVENTSFILE [FIRST_POSITION] | replay RUN
aura PROJECT deploy INSTANCE | grant REV CAP CONFIG_FILE | revoke REV CAP | grants REV
aura PROJECT ops RUN | journal RUN | dispatch RUN ID [EXPECTED_REQUEST_FILE] | reconcile RUN ID
aura PROJECT session SID PROVIDER GOAL [OWNER_CONTRACT_FILE] | ai-serve SID
aura --ai ENDPOINT REQUEST | --ai-batch ENDPOINT REQUEST ...
aura PROJECT history SID | admit SID CANDIDATE_HASH NEW_REV
)";
int dispatch(const std::filesystem::path& path,const Text& op,const std::vector<Text>& words) {
    const auto count=[&](size_t n){need(words.size()==n,"incorrect arguments for "+op);};
    if(op=="verify") {
        count(1);auto check=assess(read_json(words[0]));std::cout<<check.report<<"\n";return check.admissible?0:2;
    }
    if(op=="ai-serve"){count(1);return serve_development(path,words[0]);}
    Store store(path);
    if(op=="init" || op=="init-empty"){
        count(1);need(!store.exists(),"project already exists");
        const auto model=read_json(words[0]);
        auto wire=json(model);
        Project p{{"catalog",wire},{"head","-"},{"active","-"}};
        if(op=="init"){
            auto check=assess(model);if(!check.admissible){std::cout<<check.report<<"\n";return 2;}
            p["rev/R1"]=wire;p["assessment/R1"]=check.report;p["parent/R1"]="-";
            p["origin/R1"]="owner";p.at("head")=p.at("active")="R1";
        }else{
            const auto& root=std::get<Value::Object>(model.data);
            need(root.at("format")==Value("AURA18") && root.count("functions") && root.count("types") &&
                 root.count("stateType") && root.count("events") && root.count("initial") && root.count("contract"),"expected owner template B/S/C");
        }
        store.save(p);std::cout<<"accepted="<<p.at("head")<<"\n";return 0;
    }
    auto p=store.load();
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
    Text reply;
    if(op=="start"){count(2);start_run(p,words[0],words[1]);reply="started="+words[0]+" revision="+words[1];}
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
