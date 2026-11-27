#pragma once
#include "store.hpp"
#include <filesystem>
#include <string>

namespace aura {
Bytes read_input(const std::filesystem::path& path);
std::string digest(const Bytes& bytes);
std::string boundary(const Model& m);
std::string describe_model(const Model& m);
std::string describe_contract(const Contract& c);
std::string describe_verdict(const Verdict& v, const Bytes& model, const Bytes& contract);
int number(const std::string& s, int max_value);
std::string identifier(const std::string& s);
Candidate apply_proposal(const Project& p, const Bytes& proposal);
Verdict judge(const Bytes& model, const Bytes& contract);
std::string review_boundary(const std::string& base_name, const Revision& base,
                            const Bytes& target_model, const Bytes& target_contract);
std::string checked_report(const Project& p, const std::string& name, const Verdict& v);
}
