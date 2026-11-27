#include "development.hpp"
#include "process_adapter.hpp"
#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <vector>

namespace {
using namespace aura;
using namespace process_detail;
using Object=Value::Object;
using Path=std::filesystem::path;

struct LocalFile {
    Path directory,path;
    LocalFile() {
        std::random_device random;
        for(int attempt=0;attempt<8;++attempt) {
            auto base=std::filesystem::temp_directory_path() /
                ("aura20-physical-"+std::to_string(random())+"-"+std::to_string(random()));
            if(std::filesystem::create_directory(base)) {directory=std::move(base);break;}
        }
        need(!directory.empty(),"could not create test directory");
        path=directory/"resource";
        std::ofstream out(path,std::ios::binary);
        need(bool(out),"could not create disposable resource");
    }
    ~LocalFile() {
        std::error_code error;
        std::filesystem::remove(path,error);
        std::filesystem::remove(directory,error);
    }
};
Spec worker_spec(const Path& path) {
    std::ifstream in(path,std::ios::binary);
    need(bool(in),"image missing");
    Bytes data{std::istreambuf_iterator<char>(in),std::istreambuf_iterator<char>()};
    return {path.u8string(),digest(data),10000};
}
void send(Child& worker,const Object& message) {
    const auto wire=json(Value(message));
    const auto n=wire.size();
    const std::array<unsigned char,4> head{static_cast<unsigned char>(n>>24),static_cast<unsigned char>(n>>16),
                                          static_cast<unsigned char>(n>>8),static_cast<unsigned char>(n)};
    worker.write_exact(head.data(),head.size());
    worker.write_exact(wire.data(),wire.size());
}
Object receive(Child& worker) {
    std::array<unsigned char,4> head{};
    worker.read_exact(head.data(),head.size());
    size_t size=0;
    for(auto b:head)size=256*size+b;
    need(size>0 && size<=1024*1024,"incorrect frame length");
    Text reply(size,'\0');
    worker.read_exact(reply.data(),reply.size());
    return std::get<Object>(parse_json(reply).data);
}
void expect_hello(Child& worker,const Text& id) {
    send(worker,{{"kind",Value("hello")},{"protocol",Value("AURA-ADAPTER/1")}});
    const auto answer=receive(worker);
    need(answer.at("kind")==Value("manifest") &&
         std::get<Object>(answer.at("descriptor").data).at("adapter")==Value(id),"wrong worker");
}
void send_call(Child& worker,const char* op,const Text& id) {
    send(worker,{{"kind",Value("call")},{"id",Value(id)},{"operation",Value(op)},
                 {"request",Value(Object{})},{"scope",Value(Object{{"maxBytes",Value(std::int64_t(1024))}})}});
}
Object result(Child& worker,const Text& id) {
    const auto answer=receive(worker);
    need(answer.at("kind")==Value("result") && answer.at("id")==Value(id) &&
         answer.at("status")==Value("success"),"unsuccessful or misrouted worker result: "+json(Value(answer)));
    return std::get<Object>(answer.at("result").data);
}
void stop(Child& worker) {
    send(worker,{{"kind",Value("stop")}});
    need(receive(worker)==Object{{"kind",Value("bye")}},"incorrect termination");
    worker.finish();
}
void physical_readers(const Path& file,const Path& db,const Object& resource) {
    const auto fileSpec=worker_spec(file);
    const auto dbSpec=worker_spec(db);
    auto first=launch(fileSpec,&resource,false);
    expect_hello(*first,"file-v1");
    auto second=launch(dbSpec,&resource,false);
    expect_hello(*second,"record-db-v1");
    // Both processes answered hello and are blocked awaiting their own call on
    // different private channels, while holding read access to the very same file.
    bool grantBlocked=false;
    try {resource_identity(std::get<Text>(resource.at("resource").data),true);}
    catch(const std::exception&){grantBlocked=true;}
    need(grantBlocked,"conflicting owner grant could pin a busy resource");
    bool rejected=false;
    try {auto blocked=launch(dbSpec,&resource,true);}
    catch(const std::exception&){rejected=true;}
    need(rejected,"conflicting writer acquired resource");
    const Text firstID(64,'a'),secondID(64,'b');
    send_call(*first,"read",firstID);
    send_call(*second,"count",secondID);
    need(result(*second,secondID).at("count")==Value(std::int64_t(0)),"wrong initial count");
    need(result(*first,firstID).at("content")==Value(""),"wrong original content");
    stop(*first);
    stop(*second);
    first.reset();
    second.reset();
    auto writer=launch(dbSpec,&resource,true);
    expect_hello(*writer,"record-db-v1");
    const Text writingID(64,'c');
    send(*writer,{{"kind",Value("call")},{"id",Value(writingID)},{"operation",Value("add")},
                  {"request",Value(Object{{"key",Value("one")},{"value",Value("value")}})},
                  {"scope",Value(Object{{"maxBytes",Value(std::int64_t(1024))}})}});
    need(result(*writer,writingID).at("key")==Value("one"),"writer did not acquire released resource");
    stop(*writer);
    std::cout<<"PASS simultaneous live workers, shared file reads, exclusive writer and released locks\n";
}
void budgets(const Path& meter,const Object& resource) {
    const auto spec=worker_spec(meter);
    Object installation{{"executable",Value(spec.executable)},{"sha256",Value(spec.sha256)},
                        {"timeoutMs",Value(std::int64_t(4000))},{"memoryMiB",Value(std::int64_t(48))},
                        {"cpuSeconds",Value(std::int64_t(2))},{"maxProcesses",Value(std::int64_t(2))}};
    const Value config(installation);
    const auto manifest=probe_process(config);
    const auto result=call_process(config,manifest,"inspect",Text(64,'c'),Value(Object{}),false,Value(resource));
    const Object observed{{"code",Value("ok")},{"cpuSeconds",Value(std::int64_t(2))},
                          {"memoryMiB",Value(std::int64_t(48))}};
    need(result.status=="success" && result.result==Value(observed),"child did not observe installed CPU/memory limits: "+json(result.result));
    for(const auto& field:{"memoryMiB","cpuSeconds","maxProcesses"}) {
        auto invalid=installation;
        invalid.at(field)=Value(std::int64_t(0));
        bool rejected=false;
        try {probe_process(Value(invalid));}catch(const std::exception&){rejected=true;}
        need(rejected,"invalid budget accepted");
    }
    std::cout<<"PASS actual child OS limits: 48 MiB and 2 CPU seconds; invalid profiles rejected\n";
}
}
#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
#else
int main(int argc,char** argv) {
#endif
    try{
        need(argc==4,"expected file, db, and profile diagnostics executables");
        LocalFile shared;
        const auto path=shared.path.u8string();
        Object binding{{"resource",Value(path)},{"pin",Value(resource_identity(path,false))},
                       {"allowWrite",Value(false)},{"maxBytes",Value(std::int64_t(1024))}};
        physical_readers(argv[1],argv[2],binding);
        budgets(argv[3],binding);
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
