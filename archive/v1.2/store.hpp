#pragma once

#include "model.hpp"

#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace aura {

struct Revision {
    std::string parent;
    Bytes model, contract;
};

struct Task {
    std::string base;
    Bytes contract;
    int q, e;
};

struct Candidate {
    std::string task;
    Bytes model;
};

struct Record {
    int e, o, next;
};

struct Run {
    std::string revision;
    int initial;
    std::vector<Record> records;
};

struct Project {
    std::string head;
    std::map<std::string, Revision> revisions;
    std::map<std::string, Task> tasks;
    std::map<std::string, Candidate> candidates;
    std::map<std::string, Run> runs;
    std::map<std::string, std::string> reports;
};

// Hold the guard across the complete load/edit/save transaction.
class Store {
public:
    explicit Store(const std::filesystem::path& directory);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    bool exists() const;
    Project load() const;
    void save(const Project& project) const;

private:
    std::filesystem::path directory_;
    void* lock_;
};

Record advance(Run& run, const std::string& expected_revision, const Model& model,
               unsigned position, int event);
void replay(const Run& run, const Model& model, const std::vector<Record>& expected);

} // namespace aura
