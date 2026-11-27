#pragma once
#include <filesystem>
#include <cstdint>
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
    Bytes read_file(const std::filesystem::path&) const;
    void publish_file(const std::filesystem::path&,const std::filesystem::path&,const Bytes&,bool) const;
public:
    explicit Store(const std::filesystem::path&, bool wait_for_writer=true);
    ~Store();
    Store(const Store&)=delete;
    Store& operator=(const Store&)=delete;
    bool exists() const;
    std::string data_frame(std::int64_t position) const;
    void write_data_frame(std::int64_t position,const std::string& bytes) const;
    Project load() const;
    void save(const Project&) const;
};
}
