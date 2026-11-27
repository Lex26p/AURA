#include "channel.hpp"
#include "development.hpp"
#include "store.hpp"

#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace aura {
namespace {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
using namespace std::chrono_literals;
constexpr auto io_timeout = 15s;
constexpr std::uint32_t max_request = 64u * 1024u;
constexpr std::uint32_t max_reply = 4u * 1024u * 1024u;
constexpr unsigned max_connections = 256;
constexpr size_t key_size = 64;
constexpr char prefix[] = "ad23-";
constexpr size_t prefix_size = sizeof(prefix) - 1;

[[noreturn]] void sys_error(const char* operation) {
    throw std::system_error(errno, std::generic_category(), operation);
}

class Socket {
    int fd_;
public:
    explicit Socket(int fd): fd_(fd) {
        if (fd < 0) sys_error("open local AI socket");
    }
    ~Socket() { if (fd_ >= 0) ::close(fd_); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept: fd_(std::exchange(other.fd_, -1)) {}
    int get() const { return fd_; }
};

std::string make_endpoint() {
    std::array<unsigned char, 32> random{};
    size_t offset = 0;
    while (offset < random.size()) {
        const auto n = ::getrandom(random.data() + offset, random.size() - offset, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            sys_error("read development capability entropy");
        }
        if (!n) throw std::runtime_error("empty development capability entropy");
        offset += static_cast<size_t>(n);
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string result(prefix);
    for (auto byte : random) {
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    return result;
}

struct Address {
    sockaddr_un native{};
    socklen_t size;

    explicit Address(const std::string& endpoint) {
        if (endpoint.size() != prefix_size + key_size || endpoint.compare(0, prefix_size, prefix) ||
            endpoint.find_first_not_of("0123456789abcdef", prefix_size) != std::string::npos)
            throw std::runtime_error("invalid development endpoint");

        // The enumerable name identifies the socket. Only the client carries the secret.
        const std::string id = "aura17." + std::to_string(::geteuid()) + "." + hash_text(endpoint);
        if (id.size() + 1 > sizeof(native.sun_path)) throw std::runtime_error("local socket name too long");
        native.sun_family = AF_UNIX;
        std::copy(id.begin(), id.end(), native.sun_path + 1);
        size = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + id.size());
    }

    const sockaddr* data() const { return reinterpret_cast<const sockaddr*>(&native); }
};

void check_peer(int fd) {
    ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) < 0) sys_error("read AI peer identity");
    if (size != sizeof(peer) || peer.uid != ::geteuid())
        throw std::runtime_error("development endpoint belongs to another user");
}

// Every wait consumes the same absolute budget, including interrupted system calls.
bool ready(int fd, short events, Deadline deadline) {
    pollfd item{fd, events, 0};
    for (;;) {
        const auto left = deadline - Clock::now();
        if (left <= Clock::duration::zero()) return false;
        const auto ms = std::chrono::ceil<std::chrono::milliseconds>(left).count();
        const int result = ::poll(&item, 1, static_cast<int>(ms));
        if (result > 0) return true;
        if (result < 0 && errno != EINTR) sys_error("poll AI socket");
    }
}

template<class Operation>
void transfer(int fd, size_t length, short events, Deadline deadline, Operation part) {
    size_t done = 0;
    while (done < length) {
        if (Clock::now() >= deadline) throw std::runtime_error("AI frame deadline elapsed");
        const auto amount = part(done, length - done);
        if (amount > 0) {
            done += static_cast<size_t>(amount);
        } else if (!amount) {
            throw std::runtime_error("incomplete AI frame");
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!ready(fd, events, deadline)) throw std::runtime_error("AI transport timed out");
        } else if (errno != EINTR) {
            sys_error("transfer AI frame");
        }
    }
}

void read_exact(int fd, void* dest, size_t n, Deadline deadline) {
    transfer(fd, n, POLLIN, deadline, [&](size_t pos, size_t count) {
        return ::recv(fd, static_cast<char*>(dest) + pos, count, 0);
    });
}

void write_exact(int fd, const void* src, size_t n, Deadline deadline) {
    transfer(fd, n, POLLOUT, deadline, [&](size_t pos, size_t count) {
        return ::send(fd, static_cast<const char*>(src) + pos, count, MSG_NOSIGNAL);
    });
}

std::string receive_frame(int fd, std::uint32_t limit, Deadline deadline) {
    unsigned char bytes[4];
    read_exact(fd, bytes, sizeof(bytes), deadline);
    const auto n = (std::uint32_t(bytes[0]) << 24) | (std::uint32_t(bytes[1]) << 16) |
                   (std::uint32_t(bytes[2]) << 8) | bytes[3];
    if (n > limit) throw std::runtime_error("AI frame exceeds limit");
    std::string result(n, '\0');
    read_exact(fd, result.data(), result.size(), deadline);
    return result;
}

void send_frame(int fd, const std::string& text, std::uint32_t limit, Deadline deadline) {
    if (text.size() > limit) throw std::runtime_error("AI frame exceeds limit");
    const auto n = static_cast<std::uint32_t>(text.size());
    const unsigned char bytes[] = {static_cast<unsigned char>(n >> 24), static_cast<unsigned char>(n >> 16),
                                   static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)};
    write_exact(fd, bytes, sizeof(bytes), deadline);
    write_exact(fd, text.data(), text.size(), deadline);
}

Socket connect_local(const Address& address) {
    const auto deadline = Clock::now() + 5s;
    while (Clock::now() < deadline) {
        Socket client(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (::connect(client.get(), address.data(), address.size) == 0) return client;
        if (errno == EINTR) continue;
        if (errno == EINPROGRESS) {
            if (!ready(client.get(), POLLOUT, deadline)) break;
            int error = 0;
            socklen_t size = sizeof(error);
            if (::getsockopt(client.get(), SOL_SOCKET, SO_ERROR, &error, &size) < 0) sys_error("finish AI connect");
            if (!error) return client;
            errno = error;
        }
        if (errno != EAGAIN) sys_error("connect local AI endpoint");
        // Linux AF_UNIX reports EAGAIN when the accept queue is full.
        if (::poll(nullptr, 0, 10) < 0 && errno != EINTR) sys_error("wait for AI endpoint");
    }
    throw std::runtime_error("development endpoint busy");
}

std::string process(const std::filesystem::path& project, const std::string& session,
                    const std::string& request) {
    Store store(project);
    auto image = store.load();
    auto reply = development_request(store, image, session, request);
    if (reply.size() > max_reply) throw std::runtime_error("development reply exceeds frame limit");
    store.save(image);
    return reply;
}

void exchange(int fd, const std::filesystem::path& project, const std::string& session,
              const std::string& endpoint, unsigned& count) {
    check_peer(fd);
    const auto input_deadline = Clock::now() + io_timeout;
    std::array<unsigned char, key_size> supplied{};
    read_exact(fd, supplied.data(), supplied.size(), input_deadline);
    unsigned diff = 0;
    for (size_t i = 0; i < supplied.size(); ++i)
        diff |= supplied[i] ^ static_cast<unsigned char>(endpoint[prefix_size + i]);
    if (diff) return;

    ++count;
    auto request = receive_frame(fd, max_request, input_deadline);
    std::string reply;
    if (std::any_of(request.begin(), request.end(), [](unsigned char c) { return c < 32 || c > 126; })) {
        reply = "TRANSPORT invalid request encoding";
    } else if (request.find(endpoint.substr(prefix_size)) != std::string::npos) {
        reply = "TRANSPORT capability may not be placed in an application message";
    } else {
        try { reply = process(project, session, request); }
        catch (const std::exception& e) { reply = std::string("TRANSPORT ") + e.what(); }
    }

    const auto output_deadline = Clock::now() + io_timeout;
    send_frame(fd, reply, max_reply, output_deadline);
    unsigned char ack = 0;
    read_exact(fd, &ack, 1, output_deadline);
    if (ack != 6) throw std::runtime_error("invalid AI reply acknowledgement");
}
} // namespace

int serve_development(const std::filesystem::path& project, const std::string& session) {
    {
        Store store(project);
        (void)development_history(store.load(), session);
    }
    const auto endpoint = make_endpoint();
    const Address address(endpoint);
    Socket server(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (::bind(server.get(), address.data(), address.size) < 0) sys_error("bind local AI endpoint");
    if (::listen(server.get(), 1) < 0) sys_error("listen on local AI endpoint");
    std::cout << "endpoint=" << endpoint << std::endl;
    const auto expiry = Clock::now() + 30min;
    unsigned count = 0;
    while (count < max_connections && ready(server.get(), POLLIN, expiry)) {
        const int fd = ::accept4(server.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED) continue;
            sys_error("accept local AI client");
        }
        Socket client(fd);
        try { exchange(client.get(), project, session, endpoint, count); }
        catch (const std::exception&) {
            // An interrupted client affects only this connection. A committed response may be retried.
        }
    }
    return 0;
}

int call_development(const std::string& endpoint, const std::string& request) {
    if (request.size() > max_request) throw std::runtime_error("AI request exceeds limit");
    const auto client = connect_local(Address(endpoint));
    check_peer(client.get()); // Authenticate the local broker before sending it the bearer secret.
    const auto deadline = Clock::now() + io_timeout;
    write_exact(client.get(), endpoint.data() + prefix_size, key_size, deadline);
    send_frame(client.get(), request, max_request, deadline);
    const auto reply = receive_frame(client.get(), max_reply, Clock::now() + 2 * io_timeout);
    const unsigned char ack = 6;
    write_exact(client.get(), &ack, 1, Clock::now() + io_timeout);
    if (reply.rfind("TRANSPORT ", 0) == 0) throw std::runtime_error(reply);
    std::cout << reply;
    if (reply.empty() || reply.back() != '\n') std::cout << '\n';
    return 0;
}
} // namespace aura
