#include "development.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <charconv>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace aura {
void need(bool condition, const Text& why) { if (!condition) throw std::runtime_error(why); }
Text name(const Text& v) {
    need(!v.empty() && v.size() <= 64 && v != "-" &&
        v.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")==Text::npos,
        "invalid name: "+v);
    return v;
}
int integer(const Text& text,int maximum) {
    int v=0;
    auto r=std::from_chars(text.data(),text.data()+text.size(),v);
    need(r.ec==std::errc{} && r.ptr==text.data()+text.size() && v>=0 && v<=maximum,"invalid nonnegative integer");
    return v;
}
Text digest(const Bytes& bytes) {
    BCRYPT_ALG_HANDLE h=nullptr;
    need(BCryptOpenAlgorithmProvider(&h,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0,"SHA256 unavailable");
    unsigned char result[32];
    auto rc=BCryptHash(h,nullptr,0,const_cast<unsigned char*>(bytes.data()),static_cast<ULONG>(bytes.size()),result,32);
    BCryptCloseAlgorithmProvider(h,0);
    need(rc>=0,"SHA256 failed");
    std::ostringstream out; out<<std::hex<<std::setfill('0');
    for (auto b:result) out<<std::setw(2)<<static_cast<unsigned>(b);
    return out.str();
}
Text hash_text(const Text& s) { return digest(Bytes(s.begin(),s.end())); }
}
