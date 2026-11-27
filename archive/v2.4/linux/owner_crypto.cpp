#include "owner.hpp"
#include "development.hpp"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <fcntl.h>
#include <unistd.h>
#include <memory>
#include <vector>

namespace aura {
namespace {
template<class T,void (*D)(T*)> using Handle=std::unique_ptr<T,decltype(D)>;
using Key=Handle<EVP_PKEY,EVP_PKEY_free>;
using Ctx=Handle<EVP_PKEY_CTX,EVP_PKEY_CTX_free>;
using BN=Handle<BIGNUM,BN_clear_free>;
using Params=Handle<OSSL_PARAM,OSSL_PARAM_free>;
Key import_key(const Value::Object& fields,bool secret){
    Handle<OSSL_PARAM_BLD,OSSL_PARAM_BLD_free> builder(OSSL_PARAM_BLD_new(),OSSL_PARAM_BLD_free);
    need(bool(builder),"owner: parameter allocation");
    std::vector<BN> numbers;
    auto add=[&](const char* name,const Text& hex){
        const auto bytes=owner_bytes(hex);
        numbers.emplace_back(BN_bin2bn(bytes.data(),static_cast<int>(bytes.size()),nullptr),BN_clear_free);
        need(numbers.back() && OSSL_PARAM_BLD_push_BN(builder.get(),name,numbers.back().get())==1,"owner: RSA parameter");
    };
    auto field=[&](const char* k)->const Text&{return std::get<Text>(fields.at(k).data);};
    add(OSSL_PKEY_PARAM_RSA_N,field("n"));add(OSSL_PKEY_PARAM_RSA_E,"010001");
    if(secret){
        add(OSSL_PKEY_PARAM_RSA_D,field("d"));
        add(OSSL_PKEY_PARAM_RSA_FACTOR1,field("p"));add(OSSL_PKEY_PARAM_RSA_FACTOR2,field("q"));
    }
    Params params(OSSL_PARAM_BLD_to_param(builder.get()),OSSL_PARAM_free);
    Ctx context(EVP_PKEY_CTX_new_from_name(nullptr,"RSA",nullptr),EVP_PKEY_CTX_free);
    EVP_PKEY* raw=nullptr;
    need(params && context && EVP_PKEY_fromdata_init(context.get())>0 &&
         EVP_PKEY_fromdata(context.get(),&raw,secret?EVP_PKEY_KEYPAIR:EVP_PKEY_PUBLIC_KEY,params.get())>0,"owner: invalid RSA key");
    return Key(raw,EVP_PKEY_free);
}
Text number(EVP_PKEY* key,const char* field,int width){
    BIGNUM* raw=nullptr;need(EVP_PKEY_get_bn_param(key,field,&raw)==1,"owner: cannot export key");
    BN bn(raw,BN_clear_free);Bytes bytes(static_cast<size_t>(width));
    need(BN_bn2binpad(raw,bytes.data(),width)==width,"owner: parameter size");
    return owner_hex(bytes.data(),bytes.size());
}
Ctx prepared(EVP_PKEY* key,bool sign){
    Ctx ctx(EVP_PKEY_CTX_new(key,nullptr),EVP_PKEY_CTX_free);
    need(ctx && (sign?EVP_PKEY_sign_init(ctx.get()):EVP_PKEY_verify_init(ctx.get()))>0 &&
         EVP_PKEY_CTX_set_rsa_padding(ctx.get(),RSA_PKCS1_PADDING)>0 &&
         EVP_PKEY_CTX_set_signature_md(ctx.get(),EVP_sha256())>0,"owner: signature setup");
    return ctx;
}
}
Value owner_generate(){
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr,"RSA",nullptr),EVP_PKEY_CTX_free);
    EVP_PKEY* raw=nullptr;
    need(ctx && EVP_PKEY_keygen_init(ctx.get())>0 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(),2048)>0 &&
         EVP_PKEY_keygen(ctx.get(),&raw)>0,"owner: RSA generation failed");
    Key key(raw,EVP_PKEY_free);
    return Value(Value::Object{{"n",Value(number(raw,OSSL_PKEY_PARAM_RSA_N,256))},{"p",Value(number(raw,OSSL_PKEY_PARAM_RSA_FACTOR1,128))},
        {"q",Value(number(raw,OSSL_PKEY_PARAM_RSA_FACTOR2,128))},{"d",Value(number(raw,OSSL_PKEY_PARAM_RSA_D,256))}});
}
Text owner_signature(const Value& privateKey,const Text& digestHex){
    auto key=import_key(std::get<Value::Object>(privateKey.data),true);
    auto ctx=prepared(key.get(),true);auto hash=owner_bytes(digestHex);
    Bytes sig(256);size_t n=sig.size();
    need(EVP_PKEY_sign(ctx.get(),sig.data(),&n,hash.data(),hash.size())==1 && n==sig.size(),"owner: signing failed");
    return owner_hex(sig.data(),n);
}
bool owner_verify(const Text& modulus,const Text& digestHex,const Text& signature){
    auto key=import_key({{"n",Value(modulus)}},false);auto ctx=prepared(key.get(),false);
    const auto hash=owner_bytes(digestHex),sig=owner_bytes(signature);
    return EVP_PKEY_verify(ctx.get(),sig.data(),sig.size(),hash.data(),hash.size())==1;
}
void owner_write_new(const std::filesystem::path& file,const Text& data){
    const int fd=open(file.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    need(fd>=0,"owner: key path must be new and writable");
    std::size_t n=0;
    while(n<data.size()){
        const auto written=write(fd,data.data()+n,data.size()-n);
        if(written<=0)break;
        n+=static_cast<std::size_t>(written);
    }
    const bool ok=n==data.size() && fsync(fd)==0;
    const int closed=close(fd);
    if(!ok || closed!=0){unlink(file.c_str());need(false,"owner: cannot save key");}
}
}
