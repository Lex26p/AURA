#pragma once
#include "value.hpp"
namespace aura {
struct PaymentBinding {
    Text service;
    int port;
    Text policy;
    Text key;
};
struct PaymentReply { Text status, receipt; };
PaymentReply exchange_payment(const PaymentBinding&, const Text& operation, const Value& charge, bool query);
}
