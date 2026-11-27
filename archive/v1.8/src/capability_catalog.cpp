#include "capability_catalog.hpp"
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace aura {
namespace {
using Object = Value::Object;
using Int = std::int64_t;

const Text& string_field(const Object& fields, const char* name) {
    return std::get<Text>(fields.at(name).data);
}
Int number_field(const Object& fields, const char* name) {
    return std::get<Int>(fields.at(name).data);
}
Text payment_request(const Capability& cap, const Object& request) {
    if (string_field(request,"order").empty()) return "reject:intent-order";
    const auto amount = number_field(request,"amount");
    if (amount < 1 || amount > number_field(cap.limits,"maxAmount")) return "reject:intent-amount";
    return {};
}
Text payment_result(const Capability&, const Text& status, const Object& result) {
    const auto& code = string_field(result,"code");
    const auto& receipt = string_field(result,"receipt");
    if (status == "unknown")
        return (code == "unknown" || code == "absent") && receipt.empty() ? "" : "reject:result-payment";
    if (receipt.empty() || receipt.size() > 256) return "reject:result-payment";
    return code == (status == "success" ? "ok" : "declined") ? "" : "reject:result-payment";
}
Text file_request(const Capability&, const Object& request) {
    return portable_file_name(string_field(request,"path")) ? "" : "reject:intent-path";
}
const std::vector<Text> file_errors{"not-found","denied","too-large","invalid-utf8","io-error","changed"};
Text file_result(const Capability& cap, const Text& status, const Object& result) {
    const auto& code = string_field(result,"code");
    const auto& content = string_field(result,"content");
    const auto size = number_field(result,"size");
    if (status != "success") {
        const bool recognized = status == "unknown" ? code == "unknown" :
            std::find(file_errors.begin(),file_errors.end(),code) != file_errors.end();
        return recognized && content.empty() && size == 0 ? "" : "reject:result-file";
    }
    if (code != "ok" || size < 0 || size > number_field(cap.limits,"maxBytes"))
        return "reject:result-file";
    if (cap.operation == "read")
        return content.size() == static_cast<std::size_t>(size) ? "" : "reject:result-file";
    return content.empty() ? "" : "reject:result-file";
}
const std::vector<CapabilityDescriptor>& installed() {
    static const auto descriptors = [] {
        const std::map<Text,Text> fileInput{{"path","Text"}};
        const std::map<Text,Text> fileOutput{{"code","Text"},{"content","Text"},{"size","Int"}};
        const Text readRule = "Read-only. A new attempt may observe another version of the file.";
        const Text fileGuarantee = "Returns a bounded observation from a regular file in the owner-selected directory.";
        return std::vector<CapabilityDescriptor>{
            {"payment-v1","charge",{{"order","Text"},{"amount","Int"}},{{"receipt","Text"},{"code","Text"}},
             "maxAmount",(std::numeric_limits<Int>::max)(),
             "Retry an unknown charge only with the same key and a pinned idempotent provider; otherwise query.",
             "Deduplication requires continuity of the authoritative provider ledger.",{"declined","unknown","absent"},payment_request,payment_result},
            {"file-v1","read",fileInput,fileOutput,"maxBytes",65536,readRule,fileGuarantee,
             file_errors,file_request,file_result},
            {"file-v1","stat",fileInput,fileOutput,"maxBytes",65536,readRule,fileGuarantee,
             file_errors,file_request,file_result}};
    }();
    return descriptors;
}
Value schema(const std::map<Text,Text>& fields) {
    Object result;
    for (const auto& [field,type] : fields) result.emplace(field,Value(type));
    return Value(std::move(result));
}
} // namespace

bool portable_file_name(const Text& path) {
    if (path.empty() || path.size() > 120 || path.front() == '.' || path.back() == '.') return false;
    if (path.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != Text::npos)
        return false;
    auto stem = path.substr(0,path.find('.'));
    for (char& c : stem) if (c >= 'a' && c <= 'z') c = char(c - 'a' + 'A');
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") return false;
    return !(stem.size()==4 && (stem.compare(0,3,"COM")==0 || stem.compare(0,3,"LPT")==0) &&
             stem[3] >= '0' && stem[3] <= '9');
}
const CapabilityDescriptor& capability_descriptor(const Text& adapter, const Text& operation) {
    for (const auto& d : installed())
        if (d.adapter == adapter && d.operation == operation) return d;
    throw std::runtime_error("unregistered adapter operation "+adapter+"/"+operation);
}
Value describe_capability_catalog() {
    Value::List list;
    for (const auto& d : installed()) {
        Value::List errors;
        for (const auto& e : d.errorCodes) errors.emplace_back(e);
        list.emplace_back(Object{{"adapter",Value(d.adapter)},{"operation",Value(d.operation)},
            {"requestFields",schema(d.requestFields)},{"resultFields",schema(d.resultFields)},
            {"limit",Value(d.limitName)},{"maxLimit",Value(d.maxLimit)},{"retry",Value(d.retry)},
            {"guarantee",Value(d.guarantee)},{"errors",Value(std::move(errors))}});
    }
    return Value(std::move(list));
}
Text intent_violation(const Capability& cap, const Value::List& intents) {
    if (intents.size() > 1) return "reject:intent-count";
    if (intents.empty()) return {};
    return capability_descriptor(cap.adapter,cap.operation).checkRequest(cap,std::get<Object>(intents.front().data));
}
Text outcome_violation(const Capability& cap, const Text& status, const Value& result) {
    if (status != "success" && status != "refused" && status != "unknown") return "reject:result-status";
    return capability_descriptor(cap.adapter,cap.operation).checkResult(cap,status,std::get<Object>(result.data));
}
} // namespace aura
