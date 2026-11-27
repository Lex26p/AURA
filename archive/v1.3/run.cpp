#include "run.hpp"
#include "development.hpp"

#include <sstream>
#include <utility>
#include <stdexcept>

namespace aura {
namespace {
constexpr int max_steps = 4096;

std::vector<Action> schedule(const Text& data) {
    need(data.size() <= 1024 * 1024, "input schedule exceeds 1 MiB");
    std::istringstream in(data);
    std::vector<Action> result;
    for (Text line; std::getline(in,line);) {
        const auto first = line.find_first_not_of(" \r\t");
        if (first == Text::npos || line[first] == '#') continue;
        need(result.size() < max_steps,"input schedule exceeds 4096 steps");
        try { result.push_back(parse_action(line)); }
        catch (const std::exception& e) {
            throw std::runtime_error("invalid schedule step " + std::to_string(result.size()+1) + ": " + e.what());
        }
    }
    return result;
}

bool available(const App& a,const Config& c,const Action& action) {
    if (action.external) return a.external.count(action.port) != 0;
    return c.emitted.count({action.component,action.port,action.key}) != 0;
}

Text observation_line(std::size_t step,const Action& action,const Text& obs) {
    return "step=" + std::to_string(step) + " action=[" + action_text(action) + "] observation=[" + obs + "]";
}

Text run_prefix(const Text& id) { return "run/" + name(id) + "/"; }

struct RunBase {
    Text prefix,revision;
    App app;
    int steps;
};

RunBase run_base(const Project& p,const Text& run) {
    const Text prefix = run_prefix(run);
    const auto rev = p.find(prefix+"revision");
    need(rev != p.end(), "unknown run: " + run);
    App app = snapshot(p,rev->second);
    need(hash_text(encode(app)) == p.at(prefix+"manifest-hash"), "run manifest differs from pinned revision");
    return {prefix, rev->second, std::move(app), integer(p.at(prefix+"steps"),max_steps)};
}

Text event_prefix(const Text& prefix,int i) {
    return prefix + "log/" + std::to_string(i) + "/";
}

// A restart can reconstruct even hidden per-order state and emitted facts. Each
// journal step and the final checkpoint are verified before accepting another input.
Config restore(const Project& p,const RunBase& run) {
    Config c = initial(run.app);
    for (int i=1; i<=run.steps; ++i) {
        Text prefix = event_prefix(run.prefix,i);
        auto action = parse_action(p.at(prefix+"action"));
        c = advance(run.app,c,action);
        need(observe(run.app,c) == p.at(prefix+"observation") &&
             hash_text(state_key(c)) == p.at(prefix+"state-hash"), "run replay mismatch at step " + std::to_string(i));
    }
    need(state_key(c) == p.at(run.prefix+"checkpoint"),"run checkpoint differs from verified journal");
    return c;
}
} // namespace

Text run_trace(const App& app,const Text& trace) {
    auto cfg = initial(app);
    std::ostringstream out;
    int steps = 0;
    for (const auto& action : schedule(trace)) {
        ++steps;
        if (!available(app,cfg,action))
            throw std::runtime_error("disabled schedule step " + std::to_string(steps) + ": " + action_text(action));
        cfg = advance(app,cfg,action);
        out << observation_line(steps,action,observe(app,cfg)) << '\n';
    }
    return out.str();
}

Text compare_trace(const App& left,const App& right,const Text& trace) {
    // The names of public observations and ingress points make up the compared interface.
    // Port destinations may change across revisions; their event types must still agree.
    need(left.root == right.root && left.public_state == right.public_state &&
         left.public_resource == right.public_resource && left.external.size() == right.external.size(),
         "incompatible public boundary");
    for (const auto& [key,port] : left.external) {
        auto it = right.external.find(key);
        need(it != right.external.end(), "incompatible public input: " + key);
        const Port& r = it->second;
        need(left.components.at(port.component).inputs.at(port.port) == right.components.at(r.component).inputs.at(r.port),
             "incompatible public input type: " + key);
    }
    auto a = initial(left), b = initial(right);
    std::ostringstream out;
    std::size_t steps=0, differences=0;
    int first=-1, first_observation=-1;
    auto remember = [&](bool observable) {
        ++differences;
        if (first==-1) first=static_cast<int>(steps);
        if (observable && first_observation==-1) first_observation=static_cast<int>(steps);
    };
    // An initial difference is position zero, distinct from both absent and step one.
    if (observe(left,a) != observe(right,b)) {
        remember(true);
        out << "step=0 left=[" << observe(left,a) << "] right=[" << observe(right,b) << "] different=1\n";
    }
    for (const auto& action : schedule(trace)) {
        ++steps;
        const bool available_a=available(left,a,action), available_b=available(right,b,action);
        if (!available_a && !available_b)
            throw std::runtime_error("schedule step disabled on both revisions: " + std::to_string(steps) + " " + action_text(action));
        if (!available_a || !available_b) {
            remember(false);
            out << "step=" << steps << " left=[" << (available_a?"enabled":"disabled")
                << "] right=[" << (available_b?"enabled":"disabled") << "] different=1 schedule-ended action=["
                << action_text(action) << "]\n";
            break;
        }
        a = advance(left,a,action);
        b = advance(right,b,action);
        const Text x=observe(left,a), y=observe(right,b);
        if (x != y) remember(true);
        out << "step=" << steps << " left=[" << x << "] right=[" << y << "] different=" << (x!=y) << '\n';
    }
    out << "differences=" << differences << " first=" << (first<0?"none":std::to_string(first))
        << " first-observation=" << (first_observation<0?"none":std::to_string(first_observation)) << " steps=" << steps;
    return out.str();
}

void start_run(Project& p,const Text& run) {
    const Text prefix=run_prefix(run);
    need(!p.count(prefix+"revision"),"run already exists");
    const auto revision = p.at("active");
    need(revision != "-", "no deployed application revision");
    const auto app = snapshot(p,revision);
    const auto c = initial(app);
    p.emplace(prefix+"revision",revision);
    p.emplace(prefix+"manifest-hash",hash_text(encode(app)));
    p.emplace(prefix+"steps","0");
    p.emplace(prefix+"checkpoint",state_key(c));
}

Text step_run(Project& p,const Text& run,const Text& input) {
    const auto info=run_base(p,run);
    need(info.steps < max_steps,"run exceeds 4096 steps");
    const auto before = restore(p,info);
    const auto action = parse_action(input);
    const auto after = advance(info.app,before,action);
    const Text obs = observe(info.app,after);
    const Text encoded = state_key(after);
    const auto i=info.steps+1;
    const Text entry = event_prefix(info.prefix,i);
    p.emplace(entry+"action",action_text(action));
    p.emplace(entry+"observation",obs);
    p.emplace(entry+"state-hash",hash_text(encoded));
    p.at(info.prefix+"checkpoint")=encoded;
    p.at(info.prefix+"steps")=std::to_string(i);
    return observation_line(i,action,obs);
}

Text replay_run(const Project& p,const Text& run) {
    const auto info = run_base(p,run);
    (void)restore(p,info);
    return "match run=" + run + " revision=" + info.revision + " steps=" + std::to_string(info.steps);
}
} // namespace aura
