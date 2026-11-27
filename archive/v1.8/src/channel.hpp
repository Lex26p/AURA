#pragma once
#include <filesystem>
#include <string>

namespace aura {
int serve_development(const std::filesystem::path& project, const std::string& session);
int call_development(const std::string& endpoint, const std::string& request);
} // namespace aura