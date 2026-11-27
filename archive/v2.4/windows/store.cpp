#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "store.hpp"
#include "parallel.hpp"
#include "lifecycle.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace aura {
namespace {

using Path = std::filesystem::path;
constexpr size_t max_image = 64u * 1024u * 1024u;
constexpr unsigned char magic[] = {'A', 'U', 'R', 'A', 'I', 'M', 'G'};
constexpr unsigned profile = 1;
constexpr size_t frame_size = sizeof(magic) + 1 + 8; // signature, payload length, CRC-32

void fail(const std::string& message) {
    throw std::runtime_error(message);
}

void os_error(const char* operation) {
    const DWORD error = GetLastError();
    throw std::system_error(static_cast<int>(error), std::system_category(), operation);
}

class File {
public:
    explicit File(HANDLE handle) : handle_(handle) {
        if (handle_ == INVALID_HANDLE_VALUE) os_error("open project file");
    }
    ~File() { if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    HANDLE get() const { return handle_; }
    void close() {
        const HANDLE handle = handle_;
        handle_ = INVALID_HANDLE_VALUE;
        if (!CloseHandle(handle)) os_error("close project file");
    }
private:
    HANDLE handle_;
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

bool crash_selected(const wchar_t* point) {
    wchar_t value[16]{};
    const DWORD size = GetEnvironmentVariableW(L"AURA_CRASH", value, 16);
    return size && size < 16 && std::wstring(value, size) == point;
}

void interrupt_at(const wchar_t* point, unsigned code) {
    if (crash_selected(point)) {
        // No stack unwinding, acknowledgement or orderly closing of the project.
        if (!TerminateProcess(GetCurrentProcess(), code)) os_error("inject process crash");
        Sleep(INFINITE);
    }
}

} // namespace

Store::Store(const Path& directory, bool wait_for_writer) : directory_(directory), lock_(INVALID_HANDLE_VALUE) {
    std::filesystem::create_directories(directory_);
    const auto until = GetTickCount64() + 5000;
    for (;;) {
        lock_ = CreateFileW((directory_ / "writer.lock").c_str(), GENERIC_READ | GENERIC_WRITE,
                            0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (lock_ != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_SHARING_VIOLATION || !wait_for_writer || GetTickCount64() >= until)
            os_error("acquire exclusive project guard");
        Sleep(5);
    }
}

Store::~Store() { CloseHandle(lock_); }

bool Store::exists() const {
    const DWORD attributes = GetFileAttributesW((directory_ / "project.aura").c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if (attributes & FILE_ATTRIBUTE_DIRECTORY) fail("project image is a directory");
        return true;
    }
    if (GetLastError() == ERROR_FILE_NOT_FOUND) return false;
    os_error("inspect project image");
    return false;
}

Project Store::load() const { return decode_image(read_file("project.aura")); }

Bytes Store::read_file(const Path& leaf) const {
    File file(CreateFileW((directory_ / leaf).c_str(), GENERIC_READ, FILE_SHARE_READ,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) os_error("get project image length");
    if (size.QuadPart < 0 || size.QuadPart > static_cast<LONGLONG>(max_image))
        fail("project image exceeds 64 MiB");
    Bytes bytes(static_cast<size_t>(size.QuadPart));
    size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD done = 0;
        if (!ReadFile(file.get(), bytes.data() + offset, static_cast<DWORD>(bytes.size() - offset),
                      &done, nullptr)) os_error("read project image");
        if (!done) fail("truncated project image");
        offset += done;
    }
    return bytes;
}

void Store::save(const Project& project) const {
    parallel_image_budget(project);
    life_image_budget(project);
    publish_file("project.aura","project.pending",encode_image(project),true);
}

void Store::publish_file(const Path& target,const Path& pending,const Bytes& image,bool project_commit) const {
    const Path stage = directory_ / pending;
    const Path current = directory_ / target;
    // This reserved staging name belongs exclusively to the guard holder.
    // A killed writer may leave it behind. Recovery only considers project.aura.
    File file(CreateFileW(stage.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                          FILE_ATTRIBUTE_NORMAL, nullptr));
    size_t offset = 0;
    while (offset < image.size()) {
        DWORD written = 0;
        if (!WriteFile(file.get(), image.data() + offset, static_cast<DWORD>(image.size() - offset),
                       &written, nullptr)) os_error("write pending image");
        if (!written) fail("short write to pending image");
        offset += written;
    }
    if (!FlushFileBuffers(file.get())) os_error("flush pending image");
    file.close();
    if(project_commit)interrupt_at(L"before", 81);
    if (!MoveFileExW(stage.c_str(), current.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        os_error("publish project image");
    if(project_commit)interrupt_at(L"after", 82);
}

} // namespace aura