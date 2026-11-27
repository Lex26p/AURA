#pragma once
#include "value.hpp"

namespace aura {
struct PaymentBinding {
    Text service;  // Immutable provider-ledger incarnation, pinned by the owner.
    int port;
    Text policy;   // idempotent or manual
};
struct PaymentReply {
    Text status;   // success, refused, unknown; a query can also return absent.
    Text receipt;
};
PaymentReply exchange_payment(const PaymentBinding&, const Text& operation,
                              const Value& charge, bool query);
} // namespace aura
