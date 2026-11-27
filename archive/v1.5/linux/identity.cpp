#include "development.hpp"
#include <array>
#include <charconv>
#include <stdexcept>
#include <openssl/evp.h>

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

namespace {
Text sha256(const void* data, size_t length) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> output{};
    unsigned int size = 0;
    need(EVP_Digest(data, length, output.data(), &size, EVP_sha256(), nullptr) == 1 && size == 32,
         "SHA256 failed");
    static constexpr char hex[] = "0123456789abcdef";
    Text result;
    result.reserve(2 * size);
    for (unsigned int i = 0; i < size; ++i) {
        result.push_back(hex[output[i] >> 4]);
        result.push_back(hex[output[i] & 15]);
    }
    return result;
}
}
Text digest(const Bytes& bytes) { return sha256(bytes.data(), bytes.size()); }
Text hash_text(const Text& s) { return sha256(s.data(), s.size()); }
} // namespace aura

