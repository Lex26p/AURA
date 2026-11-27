#include "development.hpp"
#include "run.hpp"
#include "channel.hpp"
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fstream>
#include <iostream>
#include <sstream>

namespace {
using namespace aura;
const char usage[] =
 "AURA V1.3 | aura.exe PROJECT COMMAND args\n"
 " init|init-empty CATALOG; inspect REV; heads; local REV COMPONENT; validate REV [budget]; deps REV; impact LEFT RIGHT\n"
 " verify-file MODEL [budget]; local-file MODEL COMPONENT; deps-file MODEL; impact-file LEFT_MODEL RIGHT_MODEL\n"
 " run REV TRACE; run-file MODEL TRACE; compare LEFT RIGHT TRACE; start RUN; step RUN \"ACTION\"; replay RUN\n"
 " session SID PROVIDER GOAL; ai-serve SID; history SID; admit SID CHECKED_HASH NEWREV; activate REV\n"
 " owner-review BASE NEWREV FILE; owner-admit BASE NEWREV FILE APPROVAL\n"
 " provider: aura.exe --ai ENDPOINT REQUEST ... | aura.exe --ai-batch ENDPOINT \"REQUEST\" ...\n";
Text read_file(const Text& fn){
    std::ifstream f(std::filesystem::u8path(fn),std::ios::binary|std::ios::ate);
    need(bool(f),"cannot open file: "+fn);const auto n=f.tellg();
    need(n>=0 && n<=8*1024*1024,"file exceeds 8 MiB");Text bytes(static_cast<size_t>(n),'\0');
    f.seekg(0);if(!bytes.empty())need(bool(f.read(bytes.data(),n)),"short file read");return bytes;
}
int result(const Finding& r){
    std::cout<<r.status<<" "<<r.text<<'\n';
    if(r.status=="PROVED")return 0;
    return r.status=="INCONCLUSIVE"?3:2;
}
int dispatch(const std::filesystem::path& dir,const Text& op,const std::vector<Text>& w){
    auto count=[&](size_t n){need(w.size()==n,"wrong number of arguments: "+op);};
    if(op=="verify-file"||op=="local-file"||op=="deps-file"||op=="impact-file"||op=="run-file"){
        need(!w.empty(),"expected model file");auto a=decode(read_file(w[0]));
        if(op=="verify-file"){need(w.size()<=2,"expected MODEL [budget]");return result(validate(a,w.size()==2?integer(w[1],100000):100000));}
        if(op=="deps-file"){count(1);std::cout<<dependencies(a)<<'\n';return 0;}
        count(2);
        if(op=="local-file")return result(local(a,w[1]));
        if(op=="impact-file")std::cout<<impact(a,decode(read_file(w[1])))<<'\n';
        else std::cout<<run_trace(a,read_file(w[1]))<<'\n';
        return 0;
    }
    if(op=="ai-serve"){count(1);return serve_development(dir,name(w[0]));}
    Store store(dir);
    if(op=="init"||op=="init-empty"){
        count(1);need(!store.exists(),"project exists");
        auto a=decode(read_file(w[0]));
        Project p; p["catalog"]=encode(a);p["head"]=p["active"]="-";
        if(op=="init"){
            auto proof=validate(a);
            if(proof.status!="PROVED")return result(proof);
            p["head"]=p["active"]="R1";p["rev/R1"]=p["catalog"];p["parent/R1"]="-";
            p["origin/R1"]="owner initialization";p["proof/R1"]=proof.status+" "+proof.text;
        }
        store.save(p);std::cout<<"accepted="<<p.at("head")<<" active="<<p.at("active")<<'\n';return 0;
    }
    auto p=store.load();
    if(op=="heads"){count(0);std::cout<<"accepted="<<p.at("head")<<" active="<<p.at("active")<<'\n';return 0;}
    if(op=="history"){count(1);std::cout<<development_history(p,w[0]);return 0;}
    if(op=="session"){count(3);new_session(p,w[0],w[1],w[2]);store.save(p);std::cout<<"session="<<w[0]<<" base="<<p.at("head")<<'\n';return 0;}
    if(op=="admit"){count(3);auto msg=accept(p,w[0],w[1],w[2]);store.save(p);std::cout<<msg<<'\n';return 0;}
    if(op=="activate"){
        count(1);need(w[0]!="-" && w[0]==p.at("head") && p.count("proof/"+w[0]),"expected current accepted revision");
        p.at("active")=w[0];store.save(p);std::cout<<"active="<<w[0]<<'\n';return 0;
    }
    if(op=="owner-review"||op=="owner-admit"){
        const bool publish=op=="owner-admit";count(publish?4:3);const auto& base=w[0];Text next=name(w[1]);
        need(p.at("head")==base,"stale base");need(!p.count("rev/"+next),"immutable revision exists");
        const auto old=snapshot(p,base),candidate=decode(read_file(w[2]));const auto wire=encode(candidate);
        const Text token=hash_text("owner\n"+base+"\n"+hash_text(encode(old))+"\n"+next+"\n"+wire);
        if(publish)need(w[3]==token,"approval mismatch");
        auto proof=validate(candidate);if(proof.status!="PROVED")return result(proof);
        if(publish){
            p["rev/"+next]=wire;p["parent/"+next]=base;p["origin/"+next]="owner approval="+token;
            p["proof/"+next]=proof.status+" "+proof.text;p.at("head")=next;p.at("catalog")=wire;store.save(p);
            std::cout<<"accepted="<<next<<" active="<<p.at("active")<<'\n';
        } else std::cout<<impact(old,candidate)<<"\n"<<manifest(candidate)<<proof.status<<' '<<proof.text<<"\napproval="<<token<<'\n';
        return 0;
    }
    if(op=="start"){count(1);start_run(p,w[0]);store.save(p);std::cout<<"started="<<w[0]<<" revision="<<p.at("active")<<'\n';return 0;}
    if(op=="step"){count(2);auto msg=step_run(p,w[0],w[1]);store.save(p);std::cout<<msg<<'\n';return 0;}
    if(op=="replay"){count(1);std::cout<<replay_run(p,w[0])<<'\n';return 0;}
    need(!w.empty(),"expected revision");const auto a=snapshot(p,w[0]);
    if(op=="inspect"){count(1);std::cout<<"revision="<<w[0]<<" parent="<<p.at("parent/"+w[0])<<"\n"<<manifest(a)<<encode(a)
            <<"proof="<<p.at("proof/"+w[0])<<"\norigin="<<p.at("origin/"+w[0])<<'\n';}
    else if(op=="local"){count(2);return result(local(a,w[1]));}
    else if(op=="validate"){need(w.size()<=2,"expected REV [budget]");return result(validate(a,w.size()==2?integer(w[1],100000):100000));}
    else if(op=="deps"){count(1);std::cout<<dependencies(a)<<'\n';}
    else if(op=="impact"){count(2);std::cout<<impact(a,snapshot(p,w[1]))<<'\n';}
    else if(op=="compare"){count(3);auto b=snapshot(p,w[1]);std::cout<<impact(a,b)<<"\nleft-proof="<<p.at("proof/"+w[0])
        <<"\nright-proof="<<p.at("proof/"+w[1])<<"\n"<<compare_trace(a,b,read_file(w[2]))<<'\n';}
    else if(op=="run"){count(2);std::cout<<run_trace(a,read_file(w[1]))<<'\n';}
    else throw std::runtime_error("unknown command: "+op);
    return 0;
}
}
int wmain(int argc,wchar_t** argv){
    try{
        if(argc<3){std::cout<<usage;return argc==2&&std::wstring(argv[1])==L"--help"?0:1;}
        auto u=[&](int i){return std::filesystem::path(argv[i]).u8string();};
        if(u(1)=="--ai-batch"||u(1)=="--ai"){
            aura::need(argc>=4,"expected endpoint and request");
            if(u(1)=="--ai-batch"){for(int i=3;i<argc;++i)aura::call_development(u(2),u(i));return 0;}
            std::string req;for(int i=3;i<argc;++i){if(i>3)req+=" ";req+=u(i);}
            return aura::call_development(u(2),req);
        }
        std::vector<std::string> words;for(int i=3;i<argc;++i)words.push_back(u(i));
        return dispatch(argv[1],u(2),words);
    }catch(const std::exception& e){std::cerr<<"ERROR "<<e.what()<<'\n';return 1;}
}
