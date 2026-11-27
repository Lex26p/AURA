#include "model.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <queue>
#include <set>
#include <stdexcept>
#include <utility>

namespace aura {
namespace {
using Key = std::pair<int,int>;
using Tuple = std::array<int,4>;

Tuple tuple_of(const Row& r) { return {r.q, r.e, r.o, r.next}; }

bool contains(const std::vector<int>& domain, int value) {
    return std::find(domain.begin(), domain.end(), value) != domain.end();
}

struct Parent {
    int q, event;
};
} // namespace

// Input records have passed the shared format loader. Build independent indexes
// directly from their tuples. No executor, journal or sampled output is consulted.
Verdict validate(const Model& m, const Contract& c) {
    if (!contains(m.Q, m.initial)) throw std::runtime_error("undeclared strategy initial state");
    std::map<Key, Row> transitions;
    for (const auto& r : m.rows) {
        if (!contains(m.Q, r.q) || !contains(m.E, r.e) ||
            !contains(m.O, r.o) || !contains(m.Q, r.next))
            throw std::runtime_error("undeclared strategy element in validation");
        if (!transitions.emplace(Key{r.q, r.e}, r).second)
            throw std::runtime_error("duplicate strategy transition in validation");
    }
    if (transitions.size() != m.Q.size() * m.E.size())
        throw std::runtime_error("incomplete strategy in validation");

    Verdict v;
    if (!contains(c.initial, m.initial)) {
        v.reason = "forbidden initial state";
        v.offending.q = m.initial;
        return v;
    }

    std::set<Tuple> allowed;
    for (const auto& r : c.rows) allowed.insert(tuple_of(r));

    std::queue<int> pending;
    std::map<int, Parent> parents;
    parents.emplace(m.initial, Parent{m.initial, -1});
    pending.push(m.initial);
    while (!pending.empty()) {
        const int q = pending.front();
        pending.pop();
        ++v.states;
        for (int e : m.E) {
            const Row& r = transitions.at({q, e});
            ++v.edges;
            if (allowed.count(tuple_of(r)) == 0) {
                v.reason = "transition outside contract";
                v.offending = r;
                v.witness.push_back(e);
                for (int at = q; at != m.initial; at = parents.at(at).q)
                    v.witness.push_back(parents.at(at).event);
                std::reverse(v.witness.begin(), v.witness.end());
                return v;
            }
            if (parents.emplace(r.next, Parent{q, e}).second) pending.push(r.next);
        }
    }
    v.ok = true;
    v.reason = "all reachable transitions satisfy contract";
    return v;
}
} // namespace aura
