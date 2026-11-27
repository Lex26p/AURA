#include "worker.hpp"
#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <limits>
#include <stdexcept>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <cerrno>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace worker {
void require(bool condition,const char* error) {
    if(!condition) throw std::runtime_error(error);
}
const Text& text(const Object& object,const char* name) {
    return std::get<Text>(object.at(name).data);
}
#ifdef _WIN32
namespace {
HANDLE handle(std::uintptr_t raw) { return reinterpret_cast<HANDLE>(raw); }
void seek(std::uintptr_t raw,std::uint64_t offset) {
    LARGE_INTEGER position{};
    position.QuadPart=static_cast<LONGLONG>(offset);
    require(SetFilePointerEx(handle(raw),position,nullptr,FILE_BEGIN)!=0,"seek failed");
}
}
#endif
std::uint64_t Resource::size() const {
#ifdef _WIN32
    LARGE_INTEGER size{};
    require(GetFileSizeEx(handle(raw_),&size) && size.QuadPart>=0,"file size failed");
    return static_cast<std::uint64_t>(size.QuadPart);
#else
    struct stat st{};
    require(syscall(SYS_fstat,static_cast<int>(raw_),&st)==0 && st.st_size>=0,"file size failed");
    return static_cast<std::uint64_t>(st.st_size);
#endif
}
Text Resource::read(std::uint64_t offset,std::size_t bytes) const {
    Text buffer(bytes,'\0');
    std::size_t n=0;
#ifdef _WIN32
    seek(raw_,offset);
#endif
    while(n<bytes) {
#ifdef _WIN32
        DWORD got=0;
        require(ReadFile(handle(raw_),buffer.data()+n,static_cast<DWORD>(bytes-n),&got,nullptr)!=0,"read failed");
#else
        auto got=pread(static_cast<int>(raw_),buffer.data()+n,bytes-n,static_cast<off_t>(offset+n));
        if(got<0 && errno==EINTR) continue;
        require(got>=0,"read failed");
#endif
        if(got==0) break;
        n+=static_cast<std::size_t>(got);
    }
    buffer.resize(n);
    return buffer;
}
void Resource::write(std::uint64_t offset,const Text& buffer) const {
    std::size_t n=0;
#ifdef _WIN32
    seek(raw_,offset);
#endif
    while(n<buffer.size()) {
#ifdef _WIN32
        DWORD done=0;
        require(WriteFile(handle(raw_),buffer.data()+n,static_cast<DWORD>(buffer.size()-n),&done,nullptr)!=0,"write failed");
#else
        auto done=pwrite(static_cast<int>(raw_),buffer.data()+n,buffer.size()-n,static_cast<off_t>(offset+n));
        if(done<0 && errno==EINTR) continue;
#endif
        require(done>0,"short write");
        n+=static_cast<std::size_t>(done);
    }
}
void Resource::truncate(std::uint64_t offset) const {
#ifdef _WIN32
    seek(raw_,offset);
    require(SetEndOfFile(handle(raw_))!=0,"truncate failed");
#else
    require(ftruncate(static_cast<int>(raw_),static_cast<off_t>(offset))==0,"truncate failed");
#endif
}
void Resource::flush() const {
#ifdef _WIN32
    require(FlushFileBuffers(handle(raw_))!=0,"flush failed");
#else
    int rc;
    do {rc=fsync(static_cast<int>(raw_));} while(rc<0 && errno==EINTR);
    require(rc==0,"flush failed");
#endif
}

namespace {
constexpr std::size_t maxFrame=1024*1024;
void transfer(char* buffer,std::size_t bytes,bool writing) {
    while(bytes) {
#ifdef _WIN32
        DWORD n=0;
        auto channel=GetStdHandle(writing?STD_OUTPUT_HANDLE:STD_INPUT_HANDLE);
        const BOOL ok=writing?WriteFile(channel,buffer,static_cast<DWORD>(bytes),&n,nullptr):
                              ReadFile(channel,buffer,static_cast<DWORD>(bytes),&n,nullptr);
        require(ok!=0,"broken pipe");
#else
        auto n=writing ? write(1,buffer,bytes) : read(0,buffer,bytes);
        if(n<0 && errno==EINTR) continue;
#endif
        require(n>0,"closed pipe");
        bytes-=static_cast<std::size_t>(n);
        buffer+=n;
    }
}
Object receive() {
    unsigned char header[4];
    transfer(reinterpret_cast<char*>(header),4,false);
    std::uint32_t length=0;
    for(auto byte:header) length=length*256+byte;
    require(length && length<=maxFrame,"invalid frame length");
    Text data(length,'\0');
    transfer(data.data(),length,false);
    return std::get<Object>(aura::parse_json(data).data);
}
void send(Object object) {
    auto data=aura::json(Value(std::move(object)));
    require(data.size()<=maxFrame,"oversized frame");
    char header[4];
    auto size=data.size();
    for(int i=3;i>=0;--i) {header[i]=static_cast<char>(size&255);size>>=8;}
    transfer(header,4,true);
    transfer(data.data(),data.size(),true);
}
bool exact(const Object& obj,std::initializer_list<const char*> keys) {
    if(obj.size()!=keys.size()) return false;
    return std::all_of(keys.begin(),keys.end(),[&](const char* key){return obj.count(key)>0;});
}
bool valid_id(const Text& id) {
    return id.size()==64 && id.find_first_not_of("0123456789abcdef")==Text::npos;
}
bool conforms(const Object& fields,const Object& value) {
    if(fields.size()!=value.size()) return false;
    for(const auto& [key,type]:fields) {
        auto it=value.find(key);
        if(it==value.end()) return false;
        const auto& t=std::get<Text>(type.data);
        const auto& data=it->second.data;
        if(t=="Text" && std::holds_alternative<Text>(data)) continue;
        if(t=="Int" && std::holds_alternative<Int>(data)) continue;
        if(t=="Bool" && std::holds_alternative<bool>(data)) continue;
        if(t=="List:Text" && std::holds_alternative<List>(data)) {
            const auto& list=std::get<List>(data);
            if(std::all_of(list.begin(),list.end(),[](const auto& v){return std::holds_alternative<Text>(v.data);})) continue;
        }
        return false;
    }
    return true;
}
}

int serve(int argc,char** argv,const char* declaration,Handler handler,ReceiptHandler receipt) {
    try {
        const bool probe=argc==2 && Text(argv[1])=="--probe";
        std::uintptr_t raw=0;
        if(!probe) {
            require(argc==3 && Text(argv[1])=="--resource","bad startup");
            const Text handleValue(argv[2]);
            auto parsed=std::from_chars(handleValue.data(),handleValue.data()+handleValue.size(),raw);
            require(parsed.ec==std::errc{} && parsed.ptr==handleValue.data()+handleValue.size(),"bad handle");
        }
        auto manifest=aura::parse_json(declaration);
        const auto& spec=std::get<Object>(manifest.data);
        const auto& operations=std::get<Object>(spec.at("operations").data);
        auto hello=receive();
        require(exact(hello,{"kind","protocol"}) && text(hello,"kind")=="hello" &&
                hello.at("protocol")==spec.at("protocol"),"unsupported greeting");
        send({{"kind",Value("manifest")},{"protocol",spec.at("protocol")},{"descriptor",manifest}});
        auto request=receive();
        if(!probe) {
            const auto& kind=text(request,"kind");
            const bool late=kind=="receipt-query";
            require(late ? receipt && exact(request,{"kind","id","attempt","operation","request","scope"})
                         : (kind=="call" || kind=="query") && exact(request,{"kind","id","operation","request","scope"}),
                    "unsupported request");
            Call call{text(request,"id"),text(request,"operation"),late || kind=="query",
                      std::get<Object>(request.at("request").data),0};
            const auto& desc=std::get<Object>(operations.at(call.operation).data);
            call.maxBytes=std::get<Int>(std::get<Object>(request.at("scope").data).at("maxBytes").data);
            require(call.maxBytes>0 && valid_id(call.id) &&
                    (!call.query || std::get<bool>(desc.at("query").data)),"bad operation");
            require(conforms(std::get<Object>(desc.at("requestFields").data),call.request),"bad request types");
            const auto logicalSize=static_cast<Int>(aura::json(Value(call.request)).size());
            require(logicalSize<=std::get<Int>(desc.at("maxRequestBytes").data) && logicalSize<=call.maxBytes,
                    "request too large");
            if(late) {
                const auto& attempt=text(request,"attempt");
                require(!attempt.empty() && attempt.size()<=64,"invalid receipt attempt");
                send(receipt(Resource(raw),call,attempt,text(spec,"adapter")));
            } else {
                auto reply=handler(Resource(raw),call);
                require(conforms(std::get<Object>(desc.at("resultFields").data),reply.result),"bad result types");
                const auto resultSize=static_cast<Int>(aura::json(Value(reply.result)).size());
                require(resultSize<=std::get<Int>(desc.at("maxResultBytes").data) && resultSize<=call.maxBytes,
                        "result too large");
                send({{"kind",Value("result")},{"id",Value(call.id)},{"status",Value(reply.status)},
                      {"result",Value(std::move(reply.result))}});
            }
            request=receive();
        }
        require(exact(request,{"kind"}) && text(request,"kind")=="stop","shutdown expected");
        send({{"kind",Value("bye")}});
        return 0;
    } catch(const std::exception&) {return 2;}
}
} // namespace worker
