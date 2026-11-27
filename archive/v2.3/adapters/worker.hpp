#pragma once
#include "value.hpp"
#include <cstdint>
#include <optional>

namespace worker {
using aura::Text;
using aura::Value;
using Object = Value::Object;
using List = Value::List;
using Int = std::int64_t;
struct Reply { Text status; Object result; };
struct Call {
    Text id, operation;
    bool query;
    Object request;
    Int maxBytes;
};
class Resource {
    std::uintptr_t raw_;
public:
    explicit Resource(std::uintptr_t raw) : raw_(raw) {}
    std::uint64_t size() const;
    Text read(std::uint64_t offset, std::size_t bytes) const;
    void write(std::uint64_t offset, const Text& data) const;
    void truncate(std::uint64_t offset) const;
    void flush() const;
};
using Handler = Reply (*)(const Resource&,const Call&);
using ReceiptHandler = Object (*)(const Resource&,const Call&,const Text& attempt,const Text& adapter);
int serve(int argc,char** argv,const char* declaration,Handler handle,ReceiptHandler receipt=nullptr);
void require(bool condition,const char* error);
const Text& text(const Object& object,const char* name);
enum class Fault { none, crashBefore, hangBefore, crashAfter, hangAfter };
Reply database(const Resource&,const Call&,Fault);
struct RecordReceipt { Text key,value,code; };
std::optional<RecordReceipt> read_receipt(const Resource&,const Text& id);
Text fixture_receipt_visibility(const Resource&,const Text& id);
} // namespace worker
