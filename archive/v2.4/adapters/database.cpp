#include "worker.hpp"
#include <algorithm>
#include <cstdlib>
#include <map>
#include <stdexcept>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace worker {
namespace {
// Every completed add (including duplicate-key refusal) has an immutable receipt.
constexpr std::size_t capacity=4*1024*1024;
constexpr std::size_t maxPayload=16384;
constexpr std::size_t maxReceipts=8192;
const Text magic="ARD1";
const Text commit="CMT1";
class Corrupt : public std::runtime_error {
public: Corrupt() : std::runtime_error("invalid record database") {}
};
struct Full {};
void invariant(bool ok) { if(!ok) throw Corrupt(); }

std::uint32_t checksum(const Text& data) {
    std::uint32_t crc=0xffffffffu;
    for(unsigned char c:data) {
        crc^=c;
        for(unsigned i=0;i<8;++i) crc=(crc>>1)^(0xedb88320u & (0u-(crc&1u)));
    }
    return ~crc;
}
Text encode32(std::uint32_t value) {
    Text data(4,'\0');
    for(int i=3;i>=0;--i){data[i]=static_cast<char>(value&255);value>>=8;}
    return data;
}
std::uint32_t decode32(const Text& data,std::size_t offset) {
    std::uint32_t n=0;
    for(std::size_t i=offset;i<offset+4;++i) n=n*256+static_cast<unsigned char>(data[i]);
    return n;
}
using Receipt=RecordReceipt;
struct Snapshot {
    std::map<Text,Text> rows;
    std::map<Text,Receipt> receipts;
    std::size_t committed=0;
    std::size_t physical=0;
};
bool validKey(const Text& key) { return !key.empty() && key.size()<=128; }
void index_record(Snapshot& snap,const Text& payload) {
    try {
        auto fields=std::get<Object>(aura::parse_json(payload).data);
        invariant(fields.size()==4);
        const Text& id=text(fields,"id");
        const Text& key=text(fields,"key");
        const Text& value=text(fields,"value");
        const Text& code=text(fields,"code");
        invariant(id.size()==64 && id.find_first_not_of("0123456789abcdef")==Text::npos && validKey(key)
                  && value.size()<=4096 && snap.receipts.size()<maxReceipts);
        bool exists=snap.rows.count(key)!=0;
        invariant(code==(exists?"duplicate":"ok"));
        invariant(snap.receipts.emplace(id,Receipt{key,value,code}).second);
        if(!exists) snap.rows.emplace(key,value);
    } catch(const std::exception&) { throw Corrupt(); }
}
Snapshot scan(const Resource& file) {
    const auto n=file.size();
    if(n>capacity) throw Corrupt();
    const Text image=file.read(0,static_cast<std::size_t>(n));
    require(image.size()==n,"resource changed");
    Snapshot snap;
    snap.physical=image.size();
    while(snap.committed<image.size()) {
        const auto pos=snap.committed, left=image.size()-pos;
        invariant(image.compare(pos,std::min(left,magic.size()),magic,0,std::min(left,magic.size()))==0);
        if(left<12) break;
        const auto len=decode32(image,pos+4);
        invariant(len && len<=maxPayload && decode32(image,pos+8)==~len);
        const std::size_t prefix=12+len+4;
        if(left<prefix) break;
        auto payload=image.substr(pos+12,len);
        invariant(checksum(payload)==decode32(image,pos+12+len));
        const auto markerBytes=std::min(left-prefix,commit.size());
        invariant(image.compare(pos+prefix,markerBytes,commit,0,markerBytes)==0);
        if(markerBytes<commit.size()) break;
        index_record(snap,payload);
        snap.committed+=prefix+commit.size();
    }
    return snap;
}
void append(const Resource& file,const Snapshot& snap,const Call& call,const Text& key,const Text& value,const Text& code) {
    auto payload=aura::json(Value(Object{{"id",Value(call.id)},{"key",Value(key)},
                                       {"value",Value(value)},{"code",Value(code)}}));
    if(payload.size()>maxPayload || snap.committed+20+payload.size()>capacity ||
       snap.receipts.size()>=maxReceipts) throw Full{};
    const auto len=static_cast<std::uint32_t>(payload.size());
    const Text prefix=magic+encode32(len)+encode32(~len)+payload+encode32(checksum(payload));
    if(snap.physical!=snap.committed) file.truncate(snap.committed);
    file.write(snap.committed,prefix);
    file.flush();
    file.write(snap.committed+prefix.size(),commit);
    file.flush();
}
Reply outcome(const Text& op,const Text& code,const Text& status="refused") {
    Object result{{"code",Value(code)}};
    if(op=="count") result.emplace("count",Value(Int{0}));
    else if(op=="list") {
        result.emplace("keys",Value(List{}));
        result.emplace("values",Value(List{}));
    } else {
        result.emplace("key",Value(""));
        if(op=="get") result.emplace("value",Value(""));
    }
    return {status,std::move(result)};
}
Reply saved(const Call& call,const Receipt& r) {
    if(text(call.request,"key")!=r.key || text(call.request,"value")!=r.value)
        return outcome(call.operation,"conflict");
    if(r.code!="ok") return outcome(call.operation,r.code);
    auto reply=outcome(call.operation,"ok","success");
    reply.result.at("key")=Value(r.key);
    return reply;
}

void interrupt(Fault mode, bool committed) {
    const auto crash=committed?Fault::crashAfter:Fault::crashBefore;
    const auto hang=committed?Fault::hangAfter:Fault::hangBefore;
    if(mode==crash) std::_Exit(86);
    if(mode==hang) {
        // The test fixture waits for a new control frame while the host awaits the result.
        char c;
#ifdef _WIN32
        DWORD got;
        (void)ReadFile(GetStdHandle(STD_INPUT_HANDLE),&c,1,&got,nullptr);
#else
        if(::read(0,&c,1)<0) std::_Exit(87);
#endif
        std::_Exit(87);
    }
}
}

std::optional<RecordReceipt> read_receipt(const Resource& file,const Text& id) {
    const auto snapshot=scan(file);
    const auto found=snapshot.receipts.find(id);
    if(found==snapshot.receipts.end())return std::nullopt;
    return found->second;
}

Text fixture_receipt_visibility(const Resource& file,const Text& id) {
    const auto snapshot=scan(file);
    Text mode="hidden";
    for(int n=1;n<=32;++n) {
        const auto found=snapshot.rows.find("AURA23/visibility/"+id+"/"+std::to_string(n));
        if(found==snapshot.rows.end())break;
        mode=found->second;
    }
    return mode;
}
Reply database(const Resource& file,const Call& call,Fault fault) {
    const auto& op=call.operation;
    try {
        auto snap=scan(file);
        if(op=="count") {
            auto r=outcome(op,"ok","success");
            r.result.at("count")=Value(static_cast<Int>(snap.rows.size()));
            return r;
        }
        if(op=="list") {
            List keys,values;
            // JSON arrays grow monotonically. Stop before materializing an oversized list.
            std::size_t bytes=std::string("{\"code\":\"ok\",\"keys\":[],\"values\":[]}").size();
            for(const auto& [key,value]:snap.rows) {
                Value k(key),v(value);
                bytes+=aura::json(k).size()+aura::json(v).size()+(keys.empty()?0:2);
                if(bytes>static_cast<std::uint64_t>(std::min<Int>(65536,call.maxBytes)))
                    return outcome(op,"too-large");
                keys.push_back(std::move(k));values.push_back(std::move(v));
            }
            return {"success",{{"code",Value("ok")},{"keys",Value(std::move(keys))},{"values",Value(std::move(values))}}};
        }
        const Text& key=text(call.request,"key");
        if(!validKey(key)) return outcome(op,"invalid-key");
        if(op=="get") {
            auto row=snap.rows.find(key);
            if(row==snap.rows.end()) return outcome(op,"not-found");
            Reply r{"success",{{"code",Value("ok")},{"key",Value(key)},{"value",Value(row->second)}}};
            if(static_cast<Int>(aura::json(Value(r.result)).size())>call.maxBytes) return outcome(op,"too-large");
            return r;
        }
        require(op=="add","unsupported operation");
        const auto& value=text(call.request,"value");
        if(value.size()>4096) return outcome(op,"invalid-value");
        auto receipt=snap.receipts.find(call.id);
        if(receipt!=snap.receipts.end()) return saved(call,receipt->second);
        if(call.query) return outcome(op,"absent","absent");
        Receipt decision{key,value,snap.rows.count(key)?"duplicate":"ok"};
        auto reply=saved(call,decision);
        if(static_cast<Int>(aura::json(Value(reply.result)).size())>call.maxBytes) return outcome(op,"too-large");
        interrupt(fault,false);
        append(file,snap,call,key,value,decision.code);
        interrupt(fault,true);
        return reply;
    } catch(const Full&) {
        return outcome(op,"storage-limit");
    } catch(const Corrupt&) {
        return op=="add" ? outcome(op,"unknown","unknown") : outcome(op,"corrupt");
    } catch(const std::runtime_error&) {
        return op=="add" ? outcome(op,"unknown","unknown") : outcome(op,"io-error");
    }
}
} // namespace worker
