#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#pragma comment(lib, "advapi32.lib")

#include "channel.hpp"
#include "development.hpp"
#include "store.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace aura {
namespace {
using Deadline = ULONGLONG;
constexpr DWORD io_ms = 15000;
constexpr unsigned max_connections = 256;
constexpr std::uint32_t max_request = 64 * 1024;
constexpr std::uint32_t max_reply = 4u * 1024u * 1024u;
constexpr auto prefix = "ad23-";
constexpr unsigned prefix_size = 5;
constexpr unsigned key_size = 64;

[[noreturn]] void win_error(const char* action, DWORD code = GetLastError()) {
    throw std::runtime_error(std::string(action) + " (Win32 " + std::to_string(code) + ")");
}

class Handle {
    HANDLE h_;
public:
    explicit Handle(HANDLE h) : h_(h) {
        if (!h || h == INVALID_HANDLE_VALUE) win_error("open transport handle");
    }
    ~Handle() { CloseHandle(h_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const { return h_; }
};

class PipeAcl {
    SECURITY_DESCRIPTOR descriptor_{};
    PACL acl_ = nullptr;
public:
    PipeAcl() {
        if (!InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION))
            win_error("initialize pipe descriptor");
        HANDLE raw;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) win_error("open broker identity");
        Handle token(raw);
        DWORD size = 0;
        GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
        if (!size || GetLastError() != ERROR_INSUFFICIENT_BUFFER) win_error("size broker identity");
        std::vector<unsigned char> info(size);
        if (!GetTokenInformation(token.get(), TokenUser, info.data(), size, &size)) win_error("read broker identity");
        EXPLICIT_ACCESSW entry{};
        entry.grfAccessPermissions = GENERIC_ALL;
        entry.grfAccessMode = SET_ACCESS;
        entry.grfInheritance = NO_INHERITANCE;
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
        entry.Trustee.ptstrName = reinterpret_cast<LPWSTR>(reinterpret_cast<TOKEN_USER*>(info.data())->User.Sid);
        DWORD error = SetEntriesInAclW(1, &entry, nullptr, &acl_);
        if (error != ERROR_SUCCESS) win_error("create pipe ACL", error);
        if (!SetSecurityDescriptorDacl(&descriptor_, TRUE, acl_, FALSE)) {
            error = GetLastError();
            LocalFree(acl_);
            win_error("set pipe ACL", error);
        }
    }
    ~PipeAcl() { LocalFree(acl_); }
    PipeAcl(const PipeAcl&) = delete;
    PipeAcl& operator=(const PipeAcl&) = delete;
    SECURITY_ATTRIBUTES attributes() {
        return SECURITY_ATTRIBUTES{sizeof(SECURITY_ATTRIBUTES), &descriptor_, FALSE};
    }
};

std::string make_endpoint() {
    std::array<UCHAR,32> random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        throw std::runtime_error("cannot create development capability");
    constexpr char hex[] = "0123456789abcdef";
    std::string result(prefix);
    for (UCHAR b : random) { result += hex[b >> 4]; result += hex[b & 15]; }
    return result;
}

std::wstring pipe_name(const std::string& endpoint) {
    if (endpoint.size() != prefix_size + key_size || endpoint.compare(0, prefix_size, prefix) != 0 ||
        endpoint.find_first_not_of("0123456789abcdef", prefix_size) != std::string::npos)
        throw std::runtime_error("invalid development endpoint");
    // An enumerable pipe name is not the bearer credential.
    auto id = digest(Bytes(endpoint.begin(), endpoint.end()));
    return L"\\\\.\\pipe\\AURA-V17-" + std::wstring(id.begin(), id.end());
}

DWORD remaining(Deadline deadline) {
    const auto now = GetTickCount64();
    return now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
}

class Pending {
    Handle event_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
public:
    OVERLAPPED op{};
    Pending() { op.hEvent = event_.get(); }

    // Cancel and observe completion before releasing either OVERLAPPED or its buffer.
    bool wait(HANDLE pipe, Deadline deadline, DWORD& amount) {
        DWORD status = WaitForSingleObject(event_.get(), remaining(deadline));
        if (status != WAIT_OBJECT_0) {
            const auto error = GetLastError();
            CancelIoEx(pipe, &op);
            GetOverlappedResult(pipe, &op, &amount, TRUE);
            if (status == WAIT_TIMEOUT) return false;
            win_error("wait for pipe I/O", error);
        }
        if (!GetOverlappedResult(pipe, &op, &amount, FALSE)) win_error("finish pipe I/O");
        return true;
    }
};

bool accept_connection(HANDLE pipe, Deadline deadline) {
    Pending pending;
    if (ConnectNamedPipe(pipe, &pending.op)) return true;
    DWORD error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) return true;
    if (error != ERROR_IO_PENDING) win_error("accept AI connection", error);
    DWORD unused = 0;
    return pending.wait(pipe, deadline, unused);
}

void transfer(HANDLE pipe, void* buffer, DWORD length, bool writing, Deadline deadline) {
    auto* data = static_cast<unsigned char*>(buffer);
    while (length) {
        if (!remaining(deadline)) throw std::runtime_error("AI frame deadline elapsed");
        Pending pending;
        DWORD n = 0;
        BOOL done = writing ? WriteFile(pipe, data, length, &n, &pending.op)
                            : ReadFile(pipe, data, length, &n, &pending.op);
        if (!done) {
            if (GetLastError() != ERROR_IO_PENDING) win_error("transfer AI frame");
            if (!pending.wait(pipe, deadline, n)) throw std::runtime_error("AI transport timed out");
        }
        if (!n || n > length) throw std::runtime_error("incomplete AI frame");
        data += n;
        length -= n;
    }
}

std::string receive(HANDLE pipe, std::uint32_t limit, Deadline deadline) {
    unsigned char bytes[4];
    transfer(pipe, bytes, 4, false, deadline);
    const auto length = (std::uint32_t(bytes[0]) << 24) | (std::uint32_t(bytes[1]) << 16) |
                        (std::uint32_t(bytes[2]) << 8) | bytes[3];
    if (length > limit) throw std::runtime_error("AI frame exceeds limit");
    std::string text(length, '\0');
    transfer(pipe, text.data(), length, false, deadline);
    return text;
}

void send(HANDLE pipe, const std::string& text, std::uint32_t limit, Deadline deadline) {
    if (text.size() > limit) throw std::runtime_error("AI frame exceeds limit");
    const auto n = static_cast<std::uint32_t>(text.size());
    unsigned char bytes[4] = {static_cast<unsigned char>(n >> 24), static_cast<unsigned char>(n >> 16),
                              static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)};
    transfer(pipe, bytes, 4, true, deadline);
    transfer(pipe, const_cast<char*>(text.data()), n, true, deadline);
}

bool authenticated(HANDLE pipe, const std::string& endpoint, Deadline deadline) {
    std::array<unsigned char, key_size> supplied{};
    transfer(pipe, supplied.data(), key_size, false, deadline);
    unsigned diff = 0;
    for (unsigned i = 0; i < key_size; i++)
        diff |= supplied[i] ^ static_cast<unsigned char>(endpoint[prefix_size+i]);
    return diff == 0;
}

std::string process(const std::filesystem::path& project, const std::string& session,
                    const std::string& request) {
    // This is the complete authority carried by the capability. No owner CLI dispatch.
    Store store(project);
    auto p = store.load();
    auto reply = development_request(store, p, session, request);
    if (reply.size() > max_reply) throw std::runtime_error("development reply exceeds frame limit");
    store.save(p);
    return reply;
}

void exchange(HANDLE pipe, const std::filesystem::path& project, const std::string& session,
              const std::string& endpoint, unsigned& count) {
    const Deadline input_deadline = GetTickCount64() + io_ms;
    if (!authenticated(pipe, endpoint, input_deadline)) return;
    ++count;
    const std::string request = receive(pipe, max_request, input_deadline);
    std::string reply;
    if (std::any_of(request.begin(), request.end(), [](unsigned char c){ return c < 32 || c > 126; }))
        reply = "TRANSPORT invalid request encoding";
    else if (request.find(endpoint.substr(prefix_size)) != std::string::npos)
        reply = "TRANSPORT capability may not be placed in an application message";
    else {
        try { reply = process(project, session, request); }
        catch (const std::exception& e) { reply = std::string("TRANSPORT ") + e.what(); }
    }
    const auto output_deadline = GetTickCount64() + io_ms;
    send(pipe, reply, max_reply, output_deadline);
    // DisconnectNamedPipe can discard unread bytes. The client acknowledges the whole reply.
    unsigned char ack{};
    transfer(pipe, &ack, 1, false, output_deadline);
    if (ack != 6) throw std::runtime_error("invalid AI reply acknowledgement");
}

HANDLE open_client(const std::wstring& name) {
    const Deadline deadline = GetTickCount64() + 5000;
    for (;;) {
        const HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD error = GetLastError();
        if (error != ERROR_PIPE_BUSY) win_error("open development endpoint", error);
        const auto ms = remaining(deadline);
        if (!ms || !WaitNamedPipeW(name.c_str(), ms)) throw std::runtime_error("development endpoint busy");
    }
}
} // namespace

int serve_development(const std::filesystem::path& project, const std::string& session) {
    {
        Store store(project);
        (void)development_history(store.load(), session);
    }
    const std::string endpoint = make_endpoint();
    const auto name = pipe_name(endpoint);
    PipeAcl acl;
    auto attributes = acl.attributes();
    Handle pipe(CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 65536, 4096, 5000, &attributes));
    std::cout << "endpoint=" << endpoint << std::endl;
    unsigned count = 0;
    const Deadline expiry = GetTickCount64() + 30ull * 60 * 1000;
    while (remaining(expiry) && count < max_connections && accept_connection(pipe.get(), expiry)) {
        try { exchange(pipe.get(), project, session, endpoint, count); }
        catch (const std::exception&) {
            // A lost connection can leave a committed request without a reply.
            // A retry uses an idempotent replacement of the specified expression.
        }
        DisconnectNamedPipe(pipe.get());
    }
    return 0;
}

int call_development(const std::string& endpoint, const std::string& request) {
    if (request.size() > max_request) throw std::runtime_error("AI request exceeds limit");
    const auto name = pipe_name(endpoint);
    Handle pipe(open_client(name));
    std::string key = endpoint.substr(prefix_size);
    const Deadline input_deadline = GetTickCount64() + io_ms;
    transfer(pipe.get(), key.data(), static_cast<DWORD>(key.size()), true, input_deadline);
    send(pipe.get(), request, max_request, input_deadline);
    const auto result = receive(pipe.get(), max_reply, GetTickCount64() + 2 * io_ms);
    unsigned char ack = 6;
    transfer(pipe.get(), &ack, 1, true, GetTickCount64() + io_ms);
    if (result.rfind("TRANSPORT ", 0) == 0) throw std::runtime_error(result);
    std::cout << result;
    if (result.empty() || result.back() != '\n') std::cout << '\n';
    return 0;
}
} // namespace aura