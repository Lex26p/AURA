#include "worker.hpp"
#include "pay_manifest.hpp"

namespace {
using namespace worker;

// A deterministic local payment fixture. The record store atomically commits an
// order-keyed decision and the operation receipt used by a later read-only query.
Reply charge(const Resource& ledger, const Call& call) {
    const auto& order = text(call.request, "order");
    const auto amount = std::get<Int>(call.request.at("amount").data);
    const bool approved = amount > 0 && amount <= 1000;
    Call request{call.id, "add", call.query, {{"key",Value(order)},{"value",Value(std::to_string(amount))}}, call.maxBytes};
    auto receipt = database(ledger, request, Fault::AURA_PAYMENT_FAULT);
    Text status = receipt.status;
    Text code = text(receipt.result, "code");
    if (status == "success" && !approved) {
        status = "refused";
        code = "declined";
    }
    const bool success = status == "success";
    return {status, {{"code",Value(code)},{"order",Value(success ? order : "")},
                     {"amount",Value(success ? amount : Int{0})}}};
}
}
int main(int argc, char** argv) {
    return worker::serve(argc, argv, pay_manifest, charge);
}
