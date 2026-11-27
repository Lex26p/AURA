#pragma once
#include "adapters.hpp"
#include <memory>

namespace aura {
Value probe_process(const Value& installation);
AdapterReply call_process(const Value& installation, const Value& manifest,
                          const Text& operation, const Text& id, const Value& request,
                          bool query, const Value& binding);
Value query_process_receipt(const Value& installation,const Value& manifest,const Text& operation,
                            const Text& payment,const Text& attempt,const Value& request,const Value& binding);
Value pin_resource(const Value& config, bool writable);

namespace process_detail {
struct Spec {
    Text executable, sha256;
    int timeoutMs;
    int memoryMiB=128;
    int cpuSeconds=12;
};
class Child {
public:
    virtual ~Child() = default;
    virtual void read_exact(void*, size_t) = 0;
    virtual void write_exact(const void*, size_t) = 0;
    virtual void finish() = 0;
};
std::unique_ptr<Child> launch(const Spec&, const Value::Object* binding, bool writable);
Text resource_identity(const Text& path, bool writable);
}
}
