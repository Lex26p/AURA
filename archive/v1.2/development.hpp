#pragma once

#include "workflow.hpp"

namespace aura {
// Callers hold the project guard for the complete operation and publish once.
// A protocol ERROR is an audited response; it must be saved like a verdict.
void open_development(Project& p, const std::string& session, const std::string& task,
                      const std::string& provider, const std::string& goal);
std::string development_request(Project& p, const std::string& session, const std::string& request);
std::string development_history(const Project& p, const std::string& session);
std::string accept_development(Project& p, const std::string& session,
                               const std::string& candidate, const std::string& newrev);
bool development_candidate(const Project& p, const std::string& candidate);
std::string replay_development(const Project& p, const std::string& session);
} // namespace aura
