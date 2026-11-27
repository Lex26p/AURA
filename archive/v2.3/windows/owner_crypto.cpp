#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#include "owner.hpp"
#include "development.hpp"
#include <cstring>

namespace aura {
namespace {
struct Provider {
    BCRYPT_ALG_HANDLE value=nullptr;
    Provider(){need(BCryptOpenAlgorithmProvider(&value,BCRYPT_RSA_ALGORITHM,nullptr,0)>=0,"owner: RSA provider");}
    ~Provider(){BCryptCloseAlgorithmProvider(value,0);}
};
struct Key {
    BCRYPT_KEY_HANDLE value=nullptr;
    ~Key(){if(value)BCryptDestroyKey(value);}
};
void import(Provider& p,Key& key,const Value::Object& o,bool priv){
    const ULONG magic=priv?BCRYPT_RSAPRIVATE_MAGIC:BCRYPT_RSAPUBLIC_MAGIC;
    BCRYPT_RSAKEY_BLOB header{magic,2048,3,256,priv?128u:0u,priv?128u:0u};
    Bytes buffer(sizeof(header));std::memcpy(buffer.data(),&header,sizeof(header));
    buffer.insert(buffer.end(),{1,0,1});
    auto append=[&](const char* name,size_t width){
        auto bytes=owner_bytes(std::get<Text>(o.at(name).data));need(bytes.size()==width,"owner: key width");
        buffer.insert(buffer.end(),bytes.begin(),bytes.end());
    };
    append("n",256);if(priv){append("p",128);append("q",128);}
    need(BCryptImportKeyPair(p.value,nullptr,priv?BCRYPT_RSAPRIVATE_BLOB:BCRYPT_RSAPUBLIC_BLOB,&key.value,
         buffer.data(),static_cast<ULONG>(buffer.size()),0)>=0,"owner: invalid RSA key");
}
}
Value owner_generate(){
    Provider p;Key k;
    need(BCryptGenerateKeyPair(p.value,&k.value,2048,0)>=0 && BCryptFinalizeKeyPair(k.value,0)>=0,"owner: RSA generation failed");
    ULONG n=0;need(BCryptExportKey(k.value,nullptr,BCRYPT_RSAFULLPRIVATE_BLOB,nullptr,0,&n,0)>=0,"owner: key export");
    Bytes bytes(n);need(BCryptExportKey(k.value,nullptr,BCRYPT_RSAFULLPRIVATE_BLOB,bytes.data(),n,&n,0)>=0,"owner: key export");
    BCRYPT_RSAKEY_BLOB h{};std::memcpy(&h,bytes.data(),sizeof(h));
    need(h.cbPublicExp==3 && h.cbModulus==256 && h.cbPrime1==128 && h.cbPrime2==128 &&
         n==sizeof(h)+3+256+5*128+256 && bytes[sizeof(h)]==1 && bytes[sizeof(h)+1]==0 && bytes[sizeof(h)+2]==1,
         "owner: unexpected RSA parameters");
    const auto* at=bytes.data()+sizeof(h)+3;
    return Value(Value::Object{{"n",Value(owner_hex(at,256))},{"p",Value(owner_hex(at+256,128))},
           {"q",Value(owner_hex(at+384,128))},{"d",Value(owner_hex(bytes.data()+n-256,256))}});
}
Text owner_signature(const Value& secret,const Text& digestHex){
    Provider p;Key k;import(p,k,std::get<Value::Object>(secret.data),true);
    auto hash=owner_bytes(digestHex);Bytes sig(256);ULONG size=0;
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    need(BCryptSignHash(k.value,&padding,hash.data(),static_cast<ULONG>(hash.size()),sig.data(),256,&size,BCRYPT_PAD_PKCS1)>=0 &&
         size==sig.size(),"owner: signing failed");
    return owner_hex(sig.data(),size);
}
bool owner_verify(const Text& modulus,const Text& digestHex,const Text& signature){
    Provider p;Key k;import(p,k,{{"n",Value(modulus)}},false);
    auto hash=owner_bytes(digestHex),sig=owner_bytes(signature);
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    return BCryptVerifySignature(k.value,&padding,hash.data(),static_cast<ULONG>(hash.size()),sig.data(),
                                 static_cast<ULONG>(sig.size()),BCRYPT_PAD_PKCS1)>=0;
}
void owner_write_new(const std::filesystem::path& path,const Text& data){
    PSECURITY_DESCRIPTOR acl=nullptr;
    need(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)",SDDL_REVISION_1,&acl,nullptr)!=FALSE,
         "owner: cannot restrict key access");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes),acl,FALSE};
    const auto file=CreateFileW(path.c_str(),GENERIC_WRITE,0,&attributes,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    LocalFree(acl);need(file!=INVALID_HANDLE_VALUE,"owner: key path must be new and writable");
    DWORD written=0;
    const bool ok=WriteFile(file,data.data(),static_cast<DWORD>(data.size()),&written,nullptr) && written==data.size() && FlushFileBuffers(file);
    CloseHandle(file);
    if(!ok){DeleteFileW(path.c_str());need(false,"owner: cannot save key");}
}
}
