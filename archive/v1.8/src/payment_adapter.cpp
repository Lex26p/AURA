#include "payment_adapter.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <bcrypt.h>
#else
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <arpa/inet.h>
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace aura {
namespace {
using Clock = std::chrono::steady_clock;
constexpr size_t max_request = 1024 * 1024;
constexpr size_t max_reply = 2 * 1024 * 1024;
constexpr auto protocol = "AURA-pay/2";
[[noreturn]] void failed() { throw std::runtime_error("payment exchange incomplete"); }

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket invalid_socket = INVALID_SOCKET;
struct Network {
    Network() { WSADATA data{}; if (WSAStartup(MAKEWORD(2,2), &data)) failed(); }
    ~Network() { WSACleanup(); }
};
bool pending(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEINTR; }
#else
using Socket = int;
constexpr Socket invalid_socket = -1;
bool pending(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS || e == EINTR; }
#endif


Text hex_bytes(const unsigned char* bytes,size_t n) {
    static constexpr char digits[]="0123456789abcdef";
    Text out;out.reserve(n*2);
    for(size_t i=0;i<n;i++) {out+=digits[bytes[i]>>4];out+=digits[bytes[i]&15];}
    return out;
}
Text nonce() {
    std::array<unsigned char,32> bytes{};
#ifdef _WIN32
    if(BCryptGenRandom(nullptr,bytes.data(),static_cast<ULONG>(bytes.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0) failed();
#else
    if(RAND_bytes(bytes.data(),static_cast<int>(bytes.size()))!=1) failed();
#endif
    return hex_bytes(bytes.data(),bytes.size());
}
bool hex64(const Text& v) {return v.size()==64 && v.find_first_not_of("0123456789abcdef")==Text::npos;}
Text mac(const Text& key,std::initializer_list<Text> fields) {
    // Each UTF-8 field has a decimal byte count and separator; arbitrary order IDs are unambiguous.
    Text msg;
    for(const auto& field:fields) {msg+=std::to_string(field.size());msg+=':';msg+=field;}
    // The 64 ASCII digits are the HMAC key material used by both implementations.
    std::array<unsigned char,32> result{};
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm{};
    if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,BCRYPT_ALG_HANDLE_HMAC_FLAG)<0) failed();
    const auto rc=BCryptHash(algorithm,reinterpret_cast<PUCHAR>(const_cast<char*>(key.data())),
                             static_cast<ULONG>(key.size()),reinterpret_cast<PUCHAR>(msg.data()),
                             static_cast<ULONG>(msg.size()),result.data(),static_cast<ULONG>(result.size()));
    BCryptCloseAlgorithmProvider(algorithm,0);
    if(rc<0) failed();
#else
    unsigned n=0;
    if(!HMAC(EVP_sha256(),key.data(),static_cast<int>(key.size()),
             reinterpret_cast<const unsigned char*>(msg.data()),msg.size(),result.data(),&n) || n!=result.size()) failed();
#endif
    return hex_bytes(result.data(),result.size());
}
bool same_mac(const Text& a,const Text& b) {
    if(a.size()!=b.size()) return false;
    unsigned diff=0;
    for(size_t i=0;i<a.size();++i) diff|=static_cast<unsigned char>(a[i]^b[i]);
    return diff==0;
}

class Connection {
#ifdef _WIN32
    Network network_;
#endif
    Socket fd_ = invalid_socket;
    Clock::time_point deadline_ = Clock::now() + std::chrono::seconds(12);
    void wait(bool writing) {
        for (;;) {
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline_ - Clock::now()).count();
            if (left <= 0) failed();
#ifdef _WIN32
            WSAPOLLFD item{fd_, static_cast<short>(writing ? POLLWRNORM : POLLRDNORM), 0};
            const int rc = WSAPoll(&item, 1, static_cast<int>(left));
            if (rc < 0 && WSAGetLastError() == WSAEINTR) continue;
#else
            pollfd item{fd_, static_cast<short>(writing ? POLLOUT : POLLIN), 0};
            const int rc = poll(&item, 1, static_cast<int>(left));
            if (rc < 0 && errno == EINTR) continue;
#endif
            if (rc <= 0) failed();
            return;
        }
    }
    void transfer(char* dst, const char* src, size_t count) {
        const bool writing = src != nullptr;
        size_t pos = 0;
        while (pos < count) {
            wait(writing);
            const auto n = static_cast<int>(count - pos);
#ifdef _WIN32
            const int k = writing ? send(fd_,src+pos,n,0) : recv(fd_,dst+pos,n,0);
            if (k < 0 && pending(WSAGetLastError())) continue;
#else
            const auto k = writing ? send(fd_,src+pos,n,MSG_NOSIGNAL) : recv(fd_,dst+pos,n,0);
            if (k < 0 && pending(errno)) continue;
#endif
            if (k <= 0) failed();
            pos += static_cast<size_t>(k);
        }
    }
public:
    Connection() {
#ifdef _WIN32
        fd_ = WSASocketW(AF_INET,SOCK_STREAM,IPPROTO_TCP,nullptr,0,WSA_FLAG_NO_HANDLE_INHERIT);
#else
        fd_ = socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
#endif
        if (fd_ == invalid_socket) failed();
    }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection() {
#ifdef _WIN32
        closesocket(fd_);
#else
        close(fd_);
#endif
    }
    void connect_local(int port) {
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_port = htons(static_cast<unsigned short>(port));
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef _WIN32
        u_long nonblocking = 1;
        if (ioctlsocket(fd_,FIONBIO,&nonblocking) != 0) failed();
#endif
        if (::connect(fd_,reinterpret_cast<const sockaddr*>(&local),sizeof(local)) == 0) return;
#ifdef _WIN32
        if (!pending(WSAGetLastError())) failed();
        int size = sizeof(int);
#else
        if (!pending(errno)) failed();
        socklen_t size = sizeof(int);
#endif
        wait(true);
        int error = 0;
        if (getsockopt(fd_,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&size) != 0 || error != 0) failed();
    }
    Value transact(const Value::Object& request) {
        const Text payload = json(Value(request));
        if (payload.size() > max_request) failed();
        std::uint32_t size = htonl(static_cast<std::uint32_t>(payload.size()));
        transfer(nullptr,reinterpret_cast<const char*>(&size),sizeof(size));
        transfer(nullptr,payload.data(),payload.size());
        transfer(reinterpret_cast<char*>(&size),nullptr,sizeof(size));
        const auto reply_size = ntohl(size);
        if (!reply_size || reply_size > max_reply) failed();
        Text reply(reply_size, '\0');
        transfer(reply.data(),nullptr,reply.size());
        return parse_json(reply);
    }
};

PaymentReply exchange(const PaymentBinding& binding,const Text& operation,const Value& charge,bool query) {
    if (binding.port < 1 || binding.port > 65535 ||
        (binding.policy != "idempotent" && binding.policy != "manual") ||
        operation.size() != 64 || operation.find_first_not_of("0123456789abcdef") != Text::npos) failed();
    const auto& values = std::get<Value::Object>(charge.data);
    if (values.size()!=2 || std::get<Text>(values.at("order").data).empty() ||
        std::get<std::int64_t>(values.at("amount").data)<=0) failed();
    const Text client=nonce();
    Value::Object request{{"protocol",Value(protocol)},{"service",Value(binding.service)},
                          {"policy",Value(binding.policy)},{"verb",Value("hello")},{"nonce",Value(client)}};
    Connection socket;
    socket.connect_local(binding.port);
    const auto hello=socket.transact(request);
    const auto& ready=std::get<Value::Object>(hello.data);
    request.at("verb")=Value("ready");
    if(ready.size()!=request.size()+2) failed();
    for(const auto& pair:request) if(ready.at(pair.first)!=pair.second) failed();
    const auto server=std::get<Text>(ready.at("challenge").data);
    const auto signature=std::get<Text>(ready.at("mac").data);
    if(!hex64(server) || !same_mac(signature,mac(binding.key,{"ready",protocol,binding.service,binding.policy,client,server})))
        failed();
    const Text verb=query?"query":"charge";
    const auto& order=std::get<Text>(values.at("order").data);
    const Text amount=std::to_string(std::get<std::int64_t>(values.at("amount").data));
    request.at("verb")=Value(verb);
    request.emplace("challenge",Value(server));
    request.emplace("operation",Value(operation));
    request.emplace("charge",charge);
    request.emplace("mac",Value(mac(binding.key,{"request", protocol,binding.service,binding.policy,
                                                 client,server,verb,operation,order,amount})));
    const auto answer=socket.transact(request);
    const auto& fields=std::get<Value::Object>(answer.data);
    if(fields.size()!=request.size()+3) failed();
    for(const auto& [key,value]:request) if(fields.at(key)!=value) failed();
    const auto& status=std::get<Text>(fields.at("status").data);
    const auto& receipt=std::get<Text>(fields.at("receipt").data);
    if(!same_mac(std::get<Text>(fields.at("proof").data),mac(binding.key,{"reply",protocol,binding.service,binding.policy,
                  client,server,verb,operation,order,amount,status,receipt}))) failed();
    if ((status=="success" || status=="refused") && !receipt.empty() && receipt.size()<=256)
        return {status,receipt};
    if (query && status=="absent" && receipt.empty()) return {status,{}};
    return {"unknown",{}};
}
} // namespace

PaymentReply exchange_payment(const PaymentBinding& binding,const Text& operation,const Value& charge,bool query) {
    try {
        return exchange(binding,operation,charge,query);
    } catch (const std::exception&) {
        // Even a valid earlier request whose reply was lost might already have committed.
        return {"unknown",{}};
    }
}
} // namespace aura
