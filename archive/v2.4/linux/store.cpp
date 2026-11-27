#include "store.hpp"
#include "parallel.hpp"
#include "lifecycle.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <thread>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace aura {
namespace {

using Path = std::filesystem::path;
constexpr size_t max_image = 64u * 1024u * 1024u;
constexpr unsigned char magic[] = {'A', 'U', 'R', 'A', 'I', 'M', 'G'};
constexpr size_t frame_size = sizeof(magic) + 1 + 8;

[[noreturn]] void fail(const std::string& message) {
    throw std::runtime_error(message);
}
[[noreturn]] void os_error(const char* operation) {
    throw std::system_error(errno, std::generic_category(), operation);
}

class File {
public:
    explicit File(int descriptor, const char* operation) : fd_(descriptor) {
        if (fd_ < 0) os_error(operation);
    }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { if (fd_ >= 0) ::close(fd_); }
    int get() const { return fd_; }
    void close_checked() {
        // Linux releases the descriptor even when close reports a late error.
        if (::close(std::exchange(fd_, -1)) < 0) os_error("close project file");
    }
private:
    int fd_;
};

void flush(int fd, const char* operation) {
    int result;
    do { result = ::fsync(fd); } while (result < 0 && errno == EINTR);
    if (result < 0) os_error(operation);
}

struct Guard {
    File directory;
    File lock;

    Guard(const Path& path, bool wait_for_writer)
        : directory(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC), "open project directory"),
          lock(::openat(directory.get(), "writer.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600), "open project guard") {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        for (;;) {
            if (::flock(lock.get(), LOCK_EX | LOCK_NB) == 0) break;
            if (errno == EINTR) continue;
            if (errno != EWOULDBLOCK || !wait_for_writer || std::chrono::steady_clock::now() >= until)
                os_error("acquire exclusive project guard");
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
};

class Writer {
public:
    Bytes data;

    void raw(const unsigned char* bytes, size_t size) {
        if (size > max_image - data.size()) fail("project image exceeds 64 MiB");
        if (size) data.insert(data.end(), bytes, bytes + size);
    }
    void u8(int value) {
        if (value < 0 || value > 255) fail("invalid byte in project image");
        const auto byte = static_cast<unsigned char>(value);
        raw(&byte, 1);
    }
    void u32(size_t value) {
        if (value > UINT32_MAX) fail("field too large for project image");
        const unsigned char bytes[] = {static_cast<unsigned char>(value >> 24),
            static_cast<unsigned char>(value >> 16), static_cast<unsigned char>(value >> 8),
            static_cast<unsigned char>(value)};
        raw(bytes, sizeof(bytes));
    }
    void blob(const Bytes& value) { u32(value.size()); raw(value.data(), value.size()); }
    void str(const std::string& value) {
        u32(value.size());
        raw(reinterpret_cast<const unsigned char*>(value.data()), value.size());
    }
    template<class Map, class Write>
    void dictionary(const Map& values, Write write) {
        u32(values.size());
        for (const auto& entry : values) {
            str(entry.first);
            write(entry.second);
        }
    }
};

class Reader {
public:
    Reader(const unsigned char* start, size_t size) : next_(start), left_(size) {}
    const unsigned char* take(size_t size) {
        if (size > left_) fail("truncated project image");
        const auto* start = next_;
        next_ += size;
        left_ -= size;
        return start;
    }
    int u8() { return *take(1); }
    uint32_t u32() {
        const auto* b = take(4);
        return (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) |
               (uint32_t(b[2]) << 8) | uint32_t(b[3]);
    }
    Bytes blob() {
        const size_t size = u32();
        const auto* p = take(size);
        return Bytes(p, p + size);
    }
    std::string str() {
        const size_t size = u32();
        return std::string(reinterpret_cast<const char*>(take(size)), size);
    }
    size_t count(size_t min_bytes_per_element) {
        const size_t n = u32();
        if (n > left_ / min_bytes_per_element) fail("invalid count in project image");
        return n;
    }
    size_t remaining() const { return left_; }

    template<class Map, class Read>
    void dictionary(Map& values, Read read) {
        const size_t n = count(4);
        for (size_t i = 0; i < n; ++i) {
            std::string key = str();
            if (key.empty() || (!values.empty() && key <= values.rbegin()->first))
                fail("invalid or duplicate project identifier");
            auto value = read();
            values.emplace_hint(values.end(), std::move(key), std::move(value));
        }
    }
private:
    const unsigned char* next_;
    size_t left_;
};

// Detect accidental damage. The trusted local storage boundary excludes hostile writers.
uint32_t crc32(const unsigned char* data, size_t size) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
    }
    return ~crc;
}

Bytes encode_image(const Project& p) {
    Writer body;
    body.dictionary(p,[&](const std::string& value){ body.str(value); });
    Writer frame;
    frame.raw(magic,sizeof(magic));
    frame.u8(23);
    frame.u32(body.data.size());
    frame.u32(crc32(body.data.data(),body.data.size()));
    frame.raw(body.data.data(),body.data.size());
    return std::move(frame.data);
}

Project decode_image(const Bytes& bytes) {
    if (bytes.size() < frame_size) fail("truncated application image");
    Reader frame(bytes.data(),bytes.size());
    if (!std::equal(std::begin(magic),std::end(magic),frame.take(sizeof(magic))) || frame.u8()!=23)
        fail("expected AURA V2.3 image");
    const auto n=frame.u32(), crc=frame.u32();
    if (frame.remaining()!=n) fail("incorrect application image length");
    const auto* payload=frame.take(n);
    if (crc32(payload,n)!=crc) fail("application image checksum mismatch");
    Reader reader(payload,n);
    Project p;
    reader.dictionary(p,[&]{return reader.str();});
    if (reader.remaining() || !p.count("catalog") || !p.count("head") || !p.count("active"))
        fail("incomplete application image");
    return p;
}


void interrupt_at(const char* point, int code) {
    const char* selected = std::getenv("AURA_CRASH");
    if (selected && std::string_view(selected) == point) ::_exit(code);
}
} // namespace

Store::Store(const Path& directory, bool wait_for_writer) : directory_(directory), lock_(nullptr) {
    std::filesystem::create_directories(directory_);
    lock_ = new Guard(directory_, wait_for_writer);
}
Store::~Store() { delete static_cast<Guard*>(lock_); }

bool Store::exists() const {
    const int dir = static_cast<Guard*>(lock_)->directory.get();
    struct stat info {};
    if (::fstatat(dir, "project.aura", &info, 0) == 0) {
        if (!S_ISREG(info.st_mode)) fail("project image is not a regular file");
        return true;
    }
    if (errno == ENOENT) return false;
    os_error("inspect project image");
}

Project Store::load() const { return decode_image(read_file("project.aura")); }

Bytes Store::read_file(const Path& leaf) const {
    const int dir = static_cast<Guard*>(lock_)->directory.get();
    File file(::openat(dir, leaf.c_str(), O_RDONLY | O_CLOEXEC), "open project image");
    struct stat info {};
    if (::fstat(file.get(), &info) < 0) os_error("get project image length");
    if (!S_ISREG(info.st_mode)) fail("project image is not a regular file");
    if (info.st_size < 0 || static_cast<uintmax_t>(info.st_size) > max_image)
        fail("project image exceeds 64 MiB");
    Bytes bytes(static_cast<size_t>(info.st_size));
    size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::read(file.get(), bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) os_error("read project image");
        if (count == 0) fail("truncated project image");
        offset += static_cast<size_t>(count);
    }
    return bytes;
}

void Store::save(const Project& project) const {
    parallel_image_budget(project);
    life_image_budget(project);
    publish_file("project.aura","project.pending",encode_image(project),true);
}

void Store::publish_file(const Path& target,const Path& pending,const Bytes& image,bool project_commit) const {
    const int dir=static_cast<Guard*>(lock_)->directory.get();
    // The lock owner may reuse a pending file left by a terminated process.
    File file(::openat(dir, pending.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600),
              "open pending image");
    size_t offset = 0;
    while (offset < image.size()) {
        const auto count = ::write(file.get(), image.data() + offset, image.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) os_error("write pending image");
        if (count == 0) fail("short write to pending image");
        offset += static_cast<size_t>(count);
    }
    flush(file.get(), "flush pending image");
    file.close_checked();
    if(project_commit)interrupt_at("before", 81);
    if (::renameat(dir, pending.c_str(), dir, target.c_str()) < 0) os_error("publish project image");
    flush(dir, "flush published project directory");
    if(project_commit)interrupt_at("after", 82);
}
} // namespace aura

