// Test fixture with one fixed fictitious charge, used only by tests/payment_service.py.
#include "payment_adapter.hpp"
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 5) return 2;
    const aura::PaymentBinding binding{argv[2],std::stoi(argv[1]),argv[3]};
    const aura::Text verb = argv[4];
    if (verb != "query" && verb != "charge") return 2;
    const aura::Value charge(aura::Value::Object{{"order",aura::Value("probe/42")},
                                                {"amount",aura::Value(std::int64_t{37})}});
    const auto reply = aura::exchange_payment(binding, aura::Text(64,'a'), charge, verb=="query");
    std::cout << aura::json(aura::Value(aura::Value::Object{
        {"status",aura::Value(reply.status)},{"receipt",aura::Value(reply.receipt)}})) << '\n';
}
