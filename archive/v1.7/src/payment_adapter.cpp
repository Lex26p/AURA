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
#else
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
constexpr auto protocol = "AURA-pay/1";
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
    Value::Object request{{"protocol",Value(protocol)},{"service",Value(binding.service)},
                          {"policy",Value(binding.policy)},{"verb",Value("hello")}};
    Connection socket;
    socket.connect_local(binding.port);
    const Value hello = socket.transact(request);
    request.at("verb") = Value("ready");
    if (hello != Value(request)) failed();

    request.at("verb") = Value(query ? "query" : "charge");
    request.emplace("operation",Value(operation));
    request.emplace("charge",charge);
    const Value answer = socket.transact(request);
    const auto& fields = std::get<Value::Object>(answer.data);
    if (fields.size()!=request.size()+2) failed();
    for (const auto& [key, value] : request)
        if (fields.at(key) != value) failed();
    const auto& status = std::get<Text>(fields.at("status").data);
    const auto& receipt = std::get<Text>(fields.at("receipt").data);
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
