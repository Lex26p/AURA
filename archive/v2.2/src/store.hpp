#pragma once
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace aura {
using Bytes=std::vector<unsigned char>;
using Project=std::map<std::string,std::string>;
std::string digest(const Bytes&);
std::string hash_text(const std::string&);
class Store {
    std::filesystem::path directory_;
    void* lock_;
public:
    explicit Store(const std::filesystem::path&, bool wait_for_writer=true);
    ~Store();
    Store(const Store&)=delete;
    Store& operator=(const Store&)=delete;
    bool exists() const;
    Project load() const;
    void save(const Project&) const;
};
}
