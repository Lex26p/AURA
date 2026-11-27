#include "worker.hpp"
#include "pay_manifest.hpp"
#include <charconv>
#include <limits>

namespace {
using namespace worker;

bool approved(Int amount) { return amount>0 && amount<=1000; }
Reply no_receipt(const Text& status) {
    return {status,{{"code",Value(status)},{"order",Value("")},{"amount",Value(Int{0})}}};
}

Reply charge(const Resource& ledger,const Call& call) {
#ifdef AURA_DELAYED_RECEIPT
    if(call.query && fixture_receipt_visibility(ledger,call.id)!="visible")
        return no_receipt("absent");
#endif
    const auto& order=text(call.request,"order");
    const auto amount=std::get<Int>(call.request.at("amount").data);
    Call original{call.id,"add",call.query,{{"key",Value(order)},{"value",Value(std::to_string(amount))}},call.maxBytes};
    auto stored=database(ledger,original,Fault::AURA_PAYMENT_FAULT);
    Text status=stored.status;
    Text code=text(stored.result,"code");
    if(status=="success" && !approved(amount)) {status="refused";code="declined";}
    const bool paid=status=="success";
    return {status,{{"code",Value(code)},{"order",Value(paid?order:"")},{"amount",Value(paid?amount:Int{0})}}};
}

Object lookup(const Resource& ledger,const Call& call,const Text& attempt,const Text& adapter) {
    Text mode="visible";
#ifdef AURA_DELAYED_RECEIPT
    mode=fixture_receipt_visibility(ledger,call.id);
#endif
    auto reply=no_receipt("absent");
    // The provider reads the operation's own record. A query's suggested amount or order
    // cannot rewrite the original receipt, even for a final decline.
    if(mode!="hidden") {
        const auto stored=read_receipt(ledger,call.id);
        if(stored) {
            Int amount=0;
            const auto* end=stored->value.data()+stored->value.size();
            const auto parsed=std::from_chars(stored->value.data(),end,amount);
            if(stored->code=="ok" && parsed.ec==std::errc{} && parsed.ptr==end && amount>0) {
                reply={approved(amount)?"success":"refused",
                       {{"code",Value(approved(amount)?"ok":"declined")},{"order",Value(stored->key)},{"amount",Value(amount)}}};
            } else reply=no_receipt("unknown");
        }
    }
    Object answer{{"kind",Value("receipt")},{"id",Value(call.id)},{"attempt",Value(attempt)},
                  {"adapter",Value(adapter)},{"operation",Value(call.operation)},
                  {"status",Value(reply.status)},{"result",Value(std::move(reply.result))}};
#ifdef AURA_DELAYED_RECEIPT
    // Only the test worker can publish deliberately inconsistent source evidence.
    auto& body=std::get<Object>(answer.at("result").data);
    if(mode=="wrong-amount") {
        auto& amount=std::get<Int>(body.at("amount").data);
        amount=amount==std::numeric_limits<Int>::max()?amount-1:amount+1;
    } else if(mode=="wrong-source")answer["adapter"]=Value("another-provider");
    else if(mode=="wrong-operation")answer["id"]=Value(Text(64,'0'));
    else if(mode=="wrong-method")answer["operation"]=Value("other");
    else if(mode=="wrong-order")body["order"]=Value(text(body,"order")+"-other");
    else if(mode=="wrong-attempt")answer["attempt"]=Value(attempt+"-other");
#endif
    return answer;
}
}

int main(int argc,char** argv) {
    return worker::serve(argc,argv,pay_manifest,charge,lookup);
}
