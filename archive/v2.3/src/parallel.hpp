#pragma once
#include "development.hpp"

namespace aura {
void parallel_image_budget(const Project&);
Text parallel_prepare(Project&, const Text& run, const Text& revision);
Text parallel_execute(const std::filesystem::path&, const Text& run);
Text parallel_show(const Project&, const Text& run);
Text parallel_replay(const Project&, const Text& run);
Text parallel_cancel(Project&, const Text& run, const Text& task);
Text parallel_trace(const Project&, const Text& run);
}
