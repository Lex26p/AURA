#pragma once
#include "model.hpp"
#include "run.hpp"

namespace aura {
// Deterministic reducers shared by live execution and offline replay.
// The only caller that can access a payment service is manage_external.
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
    Text input(const Value& event, int position);
    Value::Object operation(const Text& id) const;
    void require_idle() const;
    void sent(const Text& id);
    void observed(const Text& id, const Text& source, const Text& status, const Text& receipt);
};

Text run_prefix(const Text& run);
} // namespace aura
