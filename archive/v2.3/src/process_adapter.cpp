#include "process_adapter.hpp"
#include "development.hpp"
#include <array>
#include <cstdint>
#include <filesystem>

namespace aura {
namespace {
using Object=Value::Object;
using Child=process_detail::Child;
constexpr const char* protocol="AURA-ADAPTER/1";
constexpr size_t maxFrame=1024*1024;
const Text& field(const Object& o,const char* k){return std::get<Text>(o.at(k).data);}
process_detail::Spec specification(const Value& v) {
    const auto& o=std::get<Object>(v.data);
    need(o.count("executable") && o.count("sha256") && o.count("timeoutMs") &&
         o.size()==3+o.count("memoryMiB")+o.count("cpuSeconds")+o.count("maxProcesses"),"invalid adapter installation fields");
    const auto& image=field(o,"executable");
    const auto& pin=field(o,"sha256");
    const auto timeout=std::get<std::int64_t>(o.at("timeoutMs").data);
    need(image.find('\0')==Text::npos && std::filesystem::u8path(image).is_absolute(),"expected absolute installed image path");
    need(pin.size()==64 && pin.find_first_not_of("0123456789abcdef")==Text::npos,"invalid installed image digest");
    need(timeout>=100 && timeout<=10000,"protocol deadline outside 100..10000 ms");
    const auto memory=o.count("memoryMiB")?std::get<std::int64_t>(o.at("memoryMiB").data):128;
    const auto cpu=o.count("cpuSeconds")?std::get<std::int64_t>(o.at("cpuSeconds").data):12;
    const auto processes=o.count("maxProcesses")?std::get<std::int64_t>(o.at("maxProcesses").data):8;
    need(processes>=1 && processes<=8,"adapter process count outside 1..8");
    need(memory>=16 && memory<=128,"adapter memory outside 16..128 MiB");
    need(cpu>=1 && cpu<=12,"adapter CPU outside 1..12 seconds");
    return {image,pin,static_cast<int>(timeout),static_cast<int>(memory),static_cast<int>(cpu)};
}
Value exchange(Child& child,Object request) {
    const auto body=json(Value(std::move(request)));
    need(!body.empty() && body.size()<=maxFrame,"request exceeds adapter frame limit");
    const auto n=body.size();
    std::array<unsigned char,4> header{static_cast<unsigned char>(n>>24),static_cast<unsigned char>(n>>16),
                                      static_cast<unsigned char>(n>>8),static_cast<unsigned char>(n)};
    child.write_exact(header.data(),header.size());
    child.write_exact(body.data(),body.size());
    child.read_exact(header.data(),header.size());
    size_t size=0;
    for (auto b:header) size=size*256+b;
    need(size>0 && size<=maxFrame,"invalid adapter response length");
    Text reply(size,'\0');
    child.read_exact(reply.data(),reply.size());
    return parse_json(reply);
}
Value hello(Child& child) {
    auto answer=exchange(child,{{"kind",Value("hello")},{"protocol",Value(protocol)}});
    auto& o=std::get<Object>(answer.data);
    need(o.size()==3 && field(o,"kind")=="manifest" && field(o,"protocol")==protocol,
         "incompatible adapter handshake");
    return std::move(o.at("descriptor"));
}
void stop(Child& child) {
    need(exchange(child,{{"kind",Value("stop")}})==Value(Object{{"kind",Value("bye")}}),"invalid adapter shutdown");
    child.finish();
}
}
Value probe_process(const Value& installation) {
    auto child=process_detail::launch(specification(installation),nullptr,false);
    auto manifest=hello(*child);
    stop(*child);
    return manifest;
}
Value pin_resource(const Value& config,bool writable) {
    auto o=std::get<Object>(config.data);
    const auto& path=field(o,"resource");
    need(path.find('\0')==Text::npos && std::filesystem::u8path(path).is_absolute(),"expected absolute resource file");
    o["pin"]=Value(process_detail::resource_identity(path,writable));
    return Value(std::move(o));
}
Value query_process_receipt(const Value& installation,const Value& manifest,const Text& operation,
                            const Text& payment,const Text& attempt,const Value& request,const Value& binding) {
    const auto& bound=std::get<Object>(binding.data);
    // A receipt lookup has no writable descriptor, even when the original grant allowed a charge.
    auto child=process_detail::launch(specification(installation),&bound,false);
    need(hello(*child)==manifest,"receipt adapter declaration mismatch");
    Object scope{{"maxBytes",bound.at("maxBytes")}};
    auto reply=exchange(*child,{{"kind",Value("receipt-query")},{"id",Value(payment)},{"attempt",Value(attempt)},
        {"operation",Value(operation)},{"request",request},{"scope",Value(std::move(scope))}});
    const auto size=json(reply).size();
    const auto payloadLimit=std::get<std::int64_t>(bound.at("maxBytes").data);
    need(size<=8192 && size<=static_cast<std::size_t>(payloadLimit)+512,"receipt evidence exceeds budget");
    stop(*child);
    return reply;
}
AdapterReply call_process(const Value& installation,const Value& manifest,const Text& operation,
                          const Text& id,const Value& request,bool query,const Value& binding) {
    const auto& b=std::get<Object>(binding.data);
    const bool writable=!query && std::get<bool>(b.at("allowWrite").data);
    auto child=process_detail::launch(specification(installation),&b,writable);
    need(hello(*child)==manifest,"running adapter disagrees with installed declaration");
    Object scope{{"maxBytes",b.at("maxBytes")}};
    auto answer=exchange(*child,{{"kind",Value(query?"query":"call")},{"id",Value(id)},
        {"operation",Value(operation)},{"request",request},{"scope",Value(std::move(scope))}});
    auto& o=std::get<Object>(answer.data);
    need(o.size()==4 && field(o,"kind")=="result" && field(o,"id")==id,"uncorrelated adapter response");
    const Text status=field(o,"status");
    need(status=="success" || status=="refused" || status=="unknown" || (query && status=="absent"),
         "invalid adapter operation status");
    stop(*child);
    return {status,std::move(o.at("result"))};
}
}
