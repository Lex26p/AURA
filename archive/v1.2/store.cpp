#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "store.hpp"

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

int image_version(const Project& p) {
    int version = 1;
    if (!p.revisions.count(p.head)) fail("active revision missing from image");
    for (const auto& entry : p.revisions) {
        version = (std::max)(version, decode_model(entry.second.model).format);
        const auto& parent = entry.second.parent;
        if (!parent.empty() && !p.revisions.count(parent)) fail("revision parent missing");
    }
    for (const auto& entry : p.tasks)
        if (!p.revisions.count(entry.second.base)) fail("task base revision missing");
    for (const auto& entry : p.candidates) {
        auto task = p.tasks.find(entry.second.task);
        if (task == p.tasks.end()) fail("candidate task missing");
        const auto base = decode_model(p.revisions.at(task->second.base).model);
        if (boundary_identity(base) != boundary_identity(decode_model(entry.second.model)))
            fail("candidate boundary differs from approved task base");
    }
    for (const auto& entry : p.runs) {
        const auto& run = entry.second;
        const auto revision = p.revisions.find(run.revision);
        if (revision == p.revisions.end()) fail("run revision missing");
        const auto model = decode_model(revision->second.model);
        if (run.initial != model.initial) fail("run initial state differs from revision");
        for (const auto& record : run.records) {
            const auto contains = [](const auto& domain, int id) {
                return std::find(domain.begin(), domain.end(), id) != domain.end();
            };
            if (!contains(model.E, record.e) || !contains(model.O, record.o) ||
                !contains(model.Q, record.next)) fail("run record outside revision boundary");
        }
    }
    // Older kernels must not mutate a project whose development journal they cannot interpret.
    const auto first = p.reports.lower_bound("dev/");
    if (first != p.reports.end() && first->first.compare(0, 4, "dev/") == 0) return 3;
    return version;
}

Bytes encode_image(const Project& p) {
    const int version = image_version(p);
    Writer w;
    w.str(p.head);
    w.dictionary(p.revisions, [&](const Revision& v) {
        w.str(v.parent); w.blob(v.model); w.blob(v.contract);
    });
    w.dictionary(p.tasks, [&](const Task& t) {
        w.str(t.base); w.blob(t.contract); w.u8(t.q); w.u8(t.e);
    });
    w.dictionary(p.candidates, [&](const Candidate& c) { w.str(c.task); w.blob(c.model); });
    w.dictionary(p.runs, [&](const Run& r) {
        w.str(r.revision); w.u32(profile); w.u8(r.initial); w.u32(r.records.size());
        for (size_t i = 0; i < r.records.size(); ++i) {
            const Record& item = r.records[i];
            w.u32(i + 1); w.u8(item.e); w.u8(item.o); w.u8(item.next);
        }
    });
    w.dictionary(p.reports, [&](const std::string& report) { w.str(report); });
    Writer frame;
    frame.raw(magic, sizeof(magic));
    frame.u8('0' + version);
    frame.u32(w.data.size());
    frame.u32(crc32(w.data.data(), w.data.size()));
    frame.raw(w.data.data(), w.data.size());
    return std::move(frame.data);
}

Project decode_image(const Bytes& bytes) {
    if (bytes.size() < frame_size) fail("truncated project image header");
    Reader frame(bytes.data(), bytes.size());
    if (!std::equal(std::begin(magic), std::end(magic), frame.take(sizeof(magic))))
        fail("unknown project image format");
    const int version = frame.u8() - '0';
    if (version < 1 || version > 3) fail("unknown project image version");
    const size_t length = frame.u32();
    const uint32_t checksum = frame.u32();
    if (length != frame.remaining()) fail("project image length mismatch");
    const auto* payload = frame.take(length);
    if (crc32(payload, length) != checksum) fail("project image checksum mismatch");
    Reader r(payload, length);
    Project p;
    p.head = r.str();
    r.dictionary(p.revisions, [&] { return Revision{r.str(), r.blob(), r.blob()}; });
    r.dictionary(p.tasks, [&] { return Task{r.str(), r.blob(), r.u8(), r.u8()}; });
    r.dictionary(p.candidates, [&] { return Candidate{r.str(), r.blob()}; });
    r.dictionary(p.runs, [&] {
        Run run;
        run.revision = r.str();
        if (r.u32() != profile) fail("unsupported run profile");
        run.initial = r.u8();
        const size_t count = r.count(7);
        run.records.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            if (r.u32() != i + 1) fail("non-contiguous run positions");
            run.records.push_back({r.u8(), r.u8(), r.u8()});
        }
        return run;
    });
    r.dictionary(p.reports, [&] { return r.str(); });
    if (r.remaining()) fail("extra data after project image");
    if (image_version(p) != version) fail("project image version does not match revision formats");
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

Store::Store(const Path& directory) : directory_(directory), lock_(INVALID_HANDLE_VALUE) {
    std::filesystem::create_directories(directory_);
    lock_ = CreateFileW((directory_ / "writer.lock").c_str(), GENERIC_READ | GENERIC_WRITE,
                        0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock_ == INVALID_HANDLE_VALUE) os_error("acquire exclusive project guard");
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

Project Store::load() const {
    File file(CreateFileW((directory_ / "project.aura").c_str(), GENERIC_READ, FILE_SHARE_READ,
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
    return decode_image(bytes);
}

void Store::save(const Project& project) const {
    const Bytes image = encode_image(project);
    const Path stage = directory_ / "project.pending";
    const Path current = directory_ / "project.aura";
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
    interrupt_at(L"before", 81);
    if (!MoveFileExW(stage.c_str(), current.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        os_error("publish project image");
    interrupt_at(L"after", 82);
}

Record advance(Run& run, const std::string& expected_revision, const Model& model,
               unsigned position, int event) {
    if (run.revision != expected_revision) fail("run revision mismatch");
    if (run.initial != model.initial) fail("run initial state mismatch");
    if (position == 0 || (size_t(position) - 1) > run.records.size())
        fail("invalid or skipped position " + std::to_string(position));
    if (position <= run.records.size()) {
        const Record& record = run.records[position - 1];
        if (record.e != event) fail("different input at committed position " + std::to_string(position));
        return record;
    }
    const int q = run.records.empty() ? run.initial : run.records.back().next;
    const Row transition = step(model, q, event);
    run.records.push_back({event, transition.o, transition.next});
    return run.records.back();
}

void replay(const Run& run, const Model& model, const std::vector<Record>& expected) {
    if (run.initial != model.initial) fail("run initial state mismatch");
    int q = run.initial;
    const size_t overlap = (std::min)(run.records.size(), expected.size());
    for (size_t i = 0; i < overlap; ++i) {
        const int e = run.records[i].e;
        const Row actual = step(model, q, e);
        const Record& want = expected[i];
        if (e != want.e || actual.o != want.o || actual.next != want.next)
            fail("replay mismatch at position " + std::to_string(i + 1) + " expected(e,o,q)=" +
                 std::to_string(want.e) + "," + std::to_string(want.o) + "," + std::to_string(want.next) +
                 " actual(e,o,q)=" + std::to_string(e) + "," + std::to_string(actual.o) + "," +
                 std::to_string(actual.next));
        q = actual.next;
    }
    if (run.records.size() != expected.size())
        fail("replay length mismatch at position " + std::to_string(overlap + 1));
}

} // namespace aura
