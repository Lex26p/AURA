#include "worker.hpp"
#include "file_manifest.hpp"
#include <algorithm>
#include <stdexcept>
#ifdef AURA_DELAY_READER
#include <chrono>
#include <thread>
#endif

namespace {
using namespace worker;
Reply result(const char* code,Int bytes=0,Text content={}) {
    return {Text(code)=="ok"?"success":"refused",
            {{"code",Value(code)},{"content",Value(std::move(content))},{"size",Value(bytes)}}};
}
Reply file(const Resource& resource,const Call& call) {
    try {
#ifdef AURA_DELAY_READER
        if(call.operation=="read") std::this_thread::sleep_for(std::chrono::milliseconds(1200));
#endif
        const auto size=resource.size();
        const auto limit=static_cast<std::uint64_t>(std::min<Int>(65536,call.maxBytes));
        if(size>limit) return result("too-large");
        if(call.operation=="stat") return result("ok",static_cast<Int>(size));
        require(call.operation=="read","unsupported operation");
        auto data=resource.read(0,static_cast<std::size_t>(size+1));
        if(resource.size()!=size || data.size()!=size) return result("changed");
        try {aura::require_utf8(data);} catch(const std::runtime_error&) {return result("invalid-utf8");}
        auto reply=result("ok",static_cast<Int>(size),std::move(data));
        if(aura::json(Value(reply.result)).size()>limit) return result("too-large");
        return reply;
    } catch(const std::runtime_error&) {return result("io-error");}
}
}
int main(int argc,char** argv) {return worker::serve(argc,argv,file_manifest,file);}
