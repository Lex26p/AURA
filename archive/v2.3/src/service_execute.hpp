#pragma once
#include "store.hpp"

namespace aura {
// With drain=true the coordinator releases its lease once all accepted work is published.
std::string service_execute(const std::filesystem::path& directory, const std::string& application, bool drain=false);
std::string service_pump(const std::filesystem::path& directory,const std::string& application);
std::string service_trace(const Project& project, const std::string& application);
} // namespace aura
