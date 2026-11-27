#include "effects.hpp"
#include "adapters.hpp"
#include "registry.hpp"
#include "capability_catalog.hpp"
#include <climits>
#include <stdexcept>

namespace aura {
namespace {
using Object = Value::Object;
using List = Value::List;

const Text& field(const Object& object, const char* key) {
    return std::get<Text>(object.at(key).data);
}
const Object& envelope(const Value& event) {
    const auto* o = std::get_if<Object>(&event.data);
    need(o && o->size() == 2 && o->count("event") && o->count("input") &&
         std::holds_alternative<Text>(o->at("event").data), "expected event and input");
    return *o;
}
Value number(int n) { return Value(static_cast<std::int64_t>(n)); }
int count(const Project& p, const Text& key) { return integer(p.at(key), INT_MAX); }
int next(int current) {
    need(current < INT_MAX, "run journal limit");
    return current + 1;
}
struct Step {
    Text report;
    List intents;
};
Step transition(const App& app, Value& state, const Object& event, int position,
                bool allowIntents = true) {
    const Text label = "position=" + std::to_string(position);
    try {
        auto step = execute(app, state, field(event, "event"), event.at("input"));
        need(allowIntents || step.intents.empty(), "external result may not issue another intent");
        Text report = label + " status=ok output=" + json(step.output) +
                      " state-sha256=" + hash_text(json(step.state));
        if (!step.intents.empty())
            report += " via=" + json(Value(app.events.at(field(event, "event")).capability)) +
                      " intents=" + json(Value(step.intents));
        state = std::move(step.state);
        return {std::move(report), std::move(step.intents)};
    } catch (const std::runtime_error& e) {
        return {label + " status=error error=" + e.what() +
                " state-sha256=" + hash_text(json(state)), {}};
    }
}
Text journal_key(const Text& prefix, int seq) { return prefix + "j/" + std::to_string(seq); }
Text op_key(const Text& prefix, const Text& id) { return prefix + "op/" + name(id); }
bool has_prefix(const Text& key, const Text& prefix) {
    return key.compare(0, prefix.size(), prefix) == 0;
}
Text row_kind(const Object& row) { return field(row, "kind"); }
} // namespace

Text run_prefix(const Text& run) { return "run/" + name(run) + "/"; }

Text observe(const App& app, Value& state, const Value& event, int position) {
    return transition(app, state, envelope(event), position).report;
}

void start_run(Project& p, const Text& run, const Text& revision) {
    const Text k = run_prefix(run);
    const Text rev = name(revision);
    need(!p.count(k + "revision"), "run already exists");
    const Text& wire = p.at("rev/" + rev);
    const auto app = decode(parse_json(wire),revision_catalog(p,rev));
    if (!app.capabilities.empty())
        need(p.count("external/instance") > 0, "effectful run requires owner binding");
    p[k + "revision"] = rev;
    p[k + "revisionHash"] = hash_text(wire);
    p[k + "count"] = "0";
    p[k + "sequence"] = "0";
    p[k + "state"] = json(app.initial);
}

RunLog::RunLog(Project& p, const Text& run)
    : project_(p), prefix_(run_prefix(run)), run_(run), revision_(p.at(prefix_ + "revision")),
      revisionHash_(hash_text(p.at("rev/" + revision_))),
      app_(decode(parse_json(p.at("rev/" + revision_)),revision_catalog(p,revision_))),
      state_(parse_json(p.at(prefix_ + "state"))), position_(count(p, prefix_ + "count")),
      sequence_(count(p, prefix_ + "sequence")) {
    need(revisionHash_ == p.at(prefix_ + "revisionHash"), "pinned revision hash mismatch");
}
int RunLog::append(Object row) {
    const int seq = next(sequence_);
    row.emplace("sequence", number(seq));
    const auto [it, inserted] = project_.emplace(journal_key(prefix_, seq), json(Value(std::move(row))));
    (void)it;
    need(inserted, "journal slot already occupied");
    sequence_ = seq;
    project_.at(prefix_ + "sequence") = std::to_string(seq);
    return seq;
}
void RunLog::checkpoint(int position) {
    position_ = position;
    project_.at(prefix_ + "count") = std::to_string(position_);
    project_.at(prefix_ + "state") = json(state_);
}
Value::Object RunLog::operation(const Text& id) const {
    auto entry = project_.find(op_key(prefix_, id));
    need(entry != project_.end(), "unknown external operation");
    return std::get<Object>(parse_json(entry->second).data);
}
void RunLog::write_operation(const Object& op) {
    project_[op_key(prefix_, field(op, "id"))] = json(Value(op));
}

Text RunLog::input(const Value& event, int position, const Value* historicalAuthority) {
    const auto& e = envelope(event);
    const Text& eventName = field(e, "event");
    for (const auto& item : app_.capabilities)
        need(item.second.resultEvent != eventName, "reserved external result event");
    const Text indexKey = prefix_ + "public/" + std::to_string(position);
    if (position <= position_) {
        need(project_.count(indexKey) > 0, "position reserved for external result");
        auto old = std::get<Object>(parse_json(project_.at(journal_key(prefix_, count(project_, indexKey)))).data);
        need(old.at("event") == event, "position already used by different input");
        return field(old, "result");
    }
    require_idle();
    need(position == next(position_), "position gap");
    auto step = transition(app_, state_, e, position);
    List ids;
    Object row{{"kind", Value("input")}, {"position", number(position)}, {"event", event},
               {"result", Value(step.report)}};
    if (!step.intents.empty()) {
        need(step.intents.size() == 1, "invalid intent count");
        const Text& cap = app_.events.at(eventName).capability;
        const auto& declaration = app_.capabilities.at(cap);
        Value stamp;
        if (historicalAuthority) {
            // Resolve against the immutable public issuance. No active grant,
            // private binding, external root or key is required for replay.
            const auto& fields = std::get<Object>(historicalAuthority->data);
            const auto generation = std::get<std::int64_t>(fields.at("generation").data);
            need(generation > 0 && generation <= INT_MAX, "invalid historical grant generation");
            const Text issued = authority_prefix(revision_, cap) + "issued/" + std::to_string(generation);
            need(project_.at(issued) == json(*historicalAuthority), "historical grant mismatch");
            stamp = *historicalAuthority;
        } else {
            stamp = current_authority(project_, revision_, cap);
        }
        const auto& proof = std::get<Object>(stamp.data);
        need(field(proof, "revision") == revision_ && field(proof, "revisionHash") == revisionHash_ &&
             field(proof, "capability") == cap && field(proof, "adapter") == declaration.adapter &&
             field(proof, "operation") == declaration.operation && field(proof,"manifestHash")==declaration.manifestHash, "grant descriptor mismatch");
        const Text denial = authorize_request(declaration, proof.at("scope"), step.intents.front());
        need(denial.empty(), "permission denied: " + denial);
        const Text id = hash_text(json(Value(List{Value("AURA19"), Value(project_.at("external/instance")),
            Value(run_), Value(revision_), Value(revisionHash_), number(position), Value(cap),
            proof.at("generation"), proof.at("manifestHash")})));
        row.emplace("authority", stamp);
        need(!project_.count(op_key(prefix_, id)), "operation ID already present");
        write_operation({{"id", Value(id)}, {"capability", Value(cap)}, {"position", number(position)},
            {"request", step.intents.front()}, {"status", Value("prepared")}, {"attempts", number(0)},
            {"authority", std::move(stamp)}, {"lastSignal", Value("")}, {"delivery", Value("")}});
        ids.emplace_back(id);
    }
    row.emplace("operations", Value(std::move(ids)));
    int seq = append(std::move(row));
    project_[indexKey] = std::to_string(seq);
    checkpoint(position);
    return step.report;
}

void RunLog::require_idle() const {
    auto inFlight = project_.find(prefix_ + "inflight");
    if (inFlight != project_.end())
        throw std::runtime_error("recover interrupted dispatch first: " + inFlight->second);
}

void RunLog::sent(const Text& id) {
    require_idle();
    auto op = operation(id);
    const auto status = field(op, "status");
    need(status == "prepared" ||
         (status == "unknown" && std::get<bool>(std::get<Object>(op.at("authority").data).at("retry").data)),
         "unsafe external retry: query status or retain unknown");
    const auto attempt = std::get<std::int64_t>(op.at("attempts").data);
    need(attempt < INT_MAX, "external attempt limit");
    project_.emplace(prefix_ + "inflight", id);
    op.at("status") = Value("sent");
    op.at("attempts") = Value(attempt + 1);
    append({{"kind", Value("dispatch")}, {"operation", Value(id)}, {"attempt", op.at("attempts")}});
    write_operation(op);
}

void RunLog::observed(const Text& id, const Text& source, const Text& status, const Value& outcome) {
    auto op = operation(id);
    const Text before = field(op, "status");
    if (source == "query") {
        require_idle();
    } else {
        const auto inFlight = project_.find(prefix_ + "inflight");
        need(inFlight != project_.end() && inFlight->second == id, "unmatched dispatch");
    }
    need((source == "submit" && before == "sent") ||
         (source == "query" && before == "unknown") ||
         (source == "recovery" && before == "sent" && status == "unknown"),
         "observation violates operation lifecycle");
    need(status == "success" || status == "refused" || status == "unknown" ||
         (source == "query" && status == "absent"), "invalid external outcome");
    const auto& cap = app_.capabilities.at(field(op, "capability"));
    need(conforms(app_, cap.result, outcome), "adapter result type mismatch");
    const auto& result = std::get<Object>(outcome.data);
    need((status == "absent") == (field(result, "code") == "absent"),
         "external status and result code disagree");
    const Text effective = status == "absent" ? "unknown" : status;
    need(source != "query" || supports_query(cap), "operation has no authoritative status lookup");
    // Both the declaration and this issuance bound the accepted observable result.
    const auto& scope = std::get<Object>(std::get<Object>(op.at("authority").data).at("scope").data);
    auto granted = cap;
    granted.limits.at("maxBytes") = scope.at("maxBytes");
    const auto violation = outcome_violation(granted, effective, outcome);
    need(violation.empty(), "invalid adapter result: " + violation);
    op.at("status") = Value(effective);
    op["outcome"] = outcome;
    Object row{{"kind", Value("observation")}, {"operation", Value(id)}, {"source", Value(source)},
               {"status", Value(status)}, {"outcome", outcome}, {"delivered", Value(false)}};
    if (field(op, "lastSignal") != effective) {
        Object payload{{"operation", Value(id)}, {"status", Value(effective)},
                       {"request", op.at("request")}, {"result", outcome}};
        Object event{{"event", Value(cap.resultEvent)}, {"input", Value(std::move(payload))}};
        int pos = next(position_);
        auto step = transition(app_, state_, event, pos, false);
        op.at("lastSignal") = Value(effective);
        op.at("delivery") = Value(step.report);
        row.at("delivered") = Value(true);
        row.emplace("event", Value(std::move(event)));
        row.emplace("position", number(pos));
        row.emplace("result", Value(step.report));
        checkpoint(pos);
    }
    if (source != "query") project_.erase(prefix_ + "inflight");
    append(std::move(row));
    write_operation(op);
}

Text current_state(const Project& p, const Text& run) { return p.at(run_prefix(run) + "state"); }

Text run_events(Project& p, const Text& run, int first, const List& events) {
    RunLog log(p, run);
    const auto start = first == 0 ? static_cast<long long>(log.position()) + 1 : first;
    need(start >= 1 && start <= static_cast<long long>(log.position()) + 1, "position gap");
    need(!events.empty() && start + static_cast<long long>(events.size()) - 1 <= INT_MAX,
         "empty batch or journal limit");
    Text last;
    for (size_t i = 0; i < events.size(); ++i)
        last = log.input(events[i], static_cast<int>(start + i));
    return last;
}

Text operations(const Project& p, const Text& run) {
    const Text prefix = run_prefix(run);
    need(p.count(prefix + "revision") > 0, "unknown run");
    const auto opPrefix = prefix + "op/";
    Text out = "[";
    for (auto it = p.lower_bound(opPrefix); it != p.end() && has_prefix(it->first, opPrefix); ++it) {
        if (out.size() > 1) out += ",";
        out += it->second;
    }
    return out + "]";
}

Text external_journal(const Project& p, const Text& run) {
    const Text prefix = run_prefix(run);
    const int end = count(p, prefix + "sequence");
    Text out = "[";
    for (long long i = 1; i <= end; ++i) {
        if (i > 1) out += ",";
        out += p.at(journal_key(prefix, static_cast<int>(i)));
    }
    return out + "]";
}

Text replay(const Project& original, const Text& run) {
    const Text prefix = run_prefix(run);
    const Text rev = original.at(prefix + "revision");
    Project rebuilt{{"rev/" + rev, original.at("rev/" + rev)}};
    if(original.count("revcatalog/"+rev)) rebuilt.emplace("revcatalog/"+rev,original.at("revcatalog/"+rev));
    if (original.count("external/instance")) rebuilt.emplace("external/instance", original.at("external/instance"));
    const Text authorityNamespace = "authority/" + rev + "/";
    // Public issuance records are sufficient. Do not copy active grants or bindings.
    for (auto it = original.lower_bound(authorityNamespace);
         it != original.end() && has_prefix(it->first, authorityNamespace); ++it)
        if (it->first.find("/issued/", authorityNamespace.size()) != Text::npos) rebuilt.insert(*it);
    start_run(rebuilt, run, rev);
    RunLog log(rebuilt, run);
    const int end = count(original, prefix + "sequence");
    for (long long i = 1; i <= end; ++i) {
        const Text key = journal_key(prefix, static_cast<int>(i));
        const auto row = std::get<Object>(parse_json(original.at(key)).data);
        const auto kind = row_kind(row);
        if (kind == "input") log.input(row.at("event"), next(log.position()),
                                       row.count("authority") ? &row.at("authority") : nullptr);
        else if (kind == "dispatch") log.sent(field(row, "operation"));
        else if (kind == "observation")
            log.observed(field(row, "operation"), field(row, "source"), field(row, "status"), row.at("outcome"));
        else throw std::runtime_error("unknown journal entry kind");
        need(rebuilt.at(key) == original.at(key), "replay mismatch at journal entry " + std::to_string(i));
    }
    // Compare the derived operation table, checkpoint and all indices in both directions.
    auto a = rebuilt.lower_bound(prefix);
    auto b = original.lower_bound(prefix);
    while (a != rebuilt.end() && has_prefix(a->first, prefix)) {
        need(b != original.end() && *a == *b, "run checkpoint or operation mismatch");
        ++a;
        ++b;
    }
    need(b == original.end() || !has_prefix(b->first, prefix), "unexpected run entry");
    return "match run=" + run + " revision=" + rev + " steps=" + std::to_string(log.position()) +
           " state-sha256=" + hash_text(current_state(rebuilt, run));
}
} // namespace aura
