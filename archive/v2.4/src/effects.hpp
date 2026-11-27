#pragma once
#include "model.hpp"
#include "run.hpp"

namespace aura {
void effect_crash_point(const char* point,int code);
// The public part of each issuance is retained for offline replay. The private
// binding exists only for the current active generation and never enters a run.
Text authority_prefix(const Text& revision, const Text& capability);
Value current_authority(const Project&, const Text& revision, const Text& capability);
Value current_binding(const Project&, const Text& revision, const Text& capability);

// Reducers use recorded inputs and typed observations without calling an adapter.
class RunLog {
    Project& project_;
    Text prefix_, run_, revision_, revisionHash_;
    App app_;
    Value state_;
    int position_, sequence_;
    int append(Value::Object row);
    void checkpoint(int position);
    void write_operation(const Value::Object& op);
public:
    RunLog(Project&, const Text& run);
    int position() const { return position_; }
    const Text& revision() const { return revision_; }
    const Capability& capability(const Text& id) const { return app_.capabilities.at(id); }
    Text input(const Value& event, int position, const Value* historicalAuthority = nullptr);
    Value::Object operation(const Text& id) const;
    void require_idle() const;
    void sent(const Text& id);
    void observed(const Text& id, const Text& source, const Text& status, const Value& outcome);
};

Text run_prefix(const Text& run);
} // namespace aura
