#include "model.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <tuple>

namespace aura {
namespace {
using Ids = std::vector<int>;
constexpr unsigned char profile = 1;
constexpr unsigned domain_limit = 16;
constexpr unsigned strategy_limit = domain_limit * domain_limit;
constexpr unsigned relation_limit = strategy_limit * strategy_limit;

class Reader {
    const Bytes& wire;
    std::size_t pos = 0;
public:
    explicit Reader(const Bytes& value) : wire(value) {}

    unsigned char byte() {
        if (pos == wire.size()) throw std::runtime_error("truncated V1 record");
        return wire[pos++];
    }

    void header(const char* magic) {
        for (int i = 0; i < 4; ++i)
            if (byte() != magic[i]) throw std::runtime_error("incorrect V1 record kind");
        if (byte() != profile) throw std::runtime_error("unsupported profile");
    }

    unsigned count(unsigned maximum) {
        std::uint32_t n = 0;
        for (int i = 0; i < 4; ++i) n = (n << 8) | byte();
        if (n > maximum) throw std::runtime_error("count exceeds V1 profile");
        return n;
    }

    Ids ids() {
        const unsigned n = count(domain_limit);
        Ids result;
        result.reserve(n);
        for (unsigned i = 0; i < n; ++i) result.push_back(byte());
        return result;
    }

    std::vector<Row> rows(unsigned maximum) {
        const unsigned n = count(maximum);
        if (n > (wire.size() - pos) / 4) throw std::runtime_error("truncated row table");
        std::vector<Row> result;
        result.reserve(n);
        for (unsigned i = 0; i < n; ++i)
            result.push_back({byte(), byte(), byte(), byte()});
        return result;
    }

    void finish() const {
        if (pos != wire.size()) throw std::runtime_error("trailing V1 data");
    }
};

void put_count(Bytes& wire, std::size_t count) {
    for (int shift = 24; shift >= 0; shift -= 8)
        wire.push_back(static_cast<unsigned char>(count >> shift));
}

void put_id(Bytes& wire, int id) {
    if (id < 0 || id > 255) throw std::runtime_error("element ID outside byte range");
    wire.push_back(static_cast<unsigned char>(id));
}

void put_ids(Bytes& wire, const Ids& ids) {
    put_count(wire, ids.size());
    for (int id : ids) put_id(wire, id);
}

void put_rows(Bytes& wire, const std::vector<Row>& rows) {
    put_count(wire, rows.size());
    for (const auto& row : rows) {
        put_id(wire, row.q);
        put_id(wire, row.e);
        put_id(wire, row.o);
        put_id(wire, row.next);
    }
}

auto row_key(const Row& r) { return std::make_tuple(r.q, r.e, r.o, r.next); }

bool row_less(const Row& left, const Row& right) { return row_key(left) < row_key(right); }

bool has(const Ids& ids, int id) { return std::binary_search(ids.begin(), ids.end(), id); }

void check_ids(const Ids& ids, bool allow_empty) {
    if (ids.size() > domain_limit || (!allow_empty && ids.empty()))
        throw std::runtime_error("invalid V1 domain size");
    int previous = -1;
    for (int id : ids) {
        if (id <= previous || id > 255) throw std::runtime_error("invalid or unordered element IDs");
        previous = id;
    }
}

void check_model(const Model& m) {
    check_ids(m.Q, false);
    check_ids(m.E, false);
    check_ids(m.O, false);
    if (!has(m.Q, m.initial)) throw std::runtime_error("undeclared initial state");
    if (m.rows.size() != m.Q.size() * m.E.size())
        throw std::runtime_error("strategy must contain one row for every state and input");
    std::size_t index = 0;
    for (int q : m.Q) {
        for (int e : m.E) {
            const auto& r = m.rows[index++];
            if (q != r.q || e != r.e)
                throw std::runtime_error("missing, duplicate or unordered strategy key");
            if (!has(m.O, r.o) || !has(m.Q, r.next))
                throw std::runtime_error("undeclared strategy result or state");
        }
    }
}

void check_contract_order(const Contract& c) {
    check_ids(c.initial, true);
    if (c.rows.size() > relation_limit) throw std::runtime_error("contract exceeds V1 size");
    for (std::size_t i = 1; i < c.rows.size(); ++i)
        if (!row_less(c.rows[i - 1], c.rows[i]))
            throw std::runtime_error("duplicate or unordered contract tuple");
}
} // namespace

Bytes encode_model(const Model& draft) {
    Model m = draft;
    for (auto* domain : {&m.Q, &m.E, &m.O}) std::sort(domain->begin(), domain->end());
    std::sort(m.rows.begin(), m.rows.end(), row_less);
    check_model(m);
    Bytes wire{'A', 'U', 'R', 'M', profile};
    put_ids(wire, m.Q);
    put_ids(wire, m.E);
    put_ids(wire, m.O);
    put_id(wire, m.initial);
    put_rows(wire, m.rows);
    return wire;
}

Model decode_model(const Bytes& wire) {
    Reader reader(wire);
    reader.header("AURM");
    Model m;
    m.Q = reader.ids();
    m.E = reader.ids();
    m.O = reader.ids();
    m.initial = reader.byte();
    m.rows = reader.rows(strategy_limit);
    reader.finish();
    check_model(m);
    return m;
}

Bytes encode_contract(const Contract& draft) {
    Contract c = draft;
    std::sort(c.initial.begin(), c.initial.end());
    std::sort(c.rows.begin(), c.rows.end(), row_less);
    check_contract_order(c);
    Bytes wire{'A', 'U', 'R', 'C', profile};
    put_ids(wire, c.initial);
    put_rows(wire, c.rows);
    return wire;
}

Contract decode_contract(const Bytes& wire, const Model& m) {
    Reader reader(wire);
    reader.header("AURC");
    Contract c;
    c.initial = reader.ids();
    c.rows = reader.rows(relation_limit);
    reader.finish();
    check_contract_order(c);
    for (int q : c.initial)
        if (!has(m.Q, q)) throw std::runtime_error("undeclared contract initial state");
    for (const auto& r : c.rows)
        if (!has(m.Q, r.q) || !has(m.Q, r.next) || !has(m.E, r.e) || !has(m.O, r.o))
            throw std::runtime_error("undeclared element in contract tuple");
    return c;
}

Row step(const Model& m, int q, int e) {
    const auto state = std::lower_bound(m.Q.begin(), m.Q.end(), q);
    const auto event = std::lower_bound(m.E.begin(), m.E.end(), e);
    if (state == m.Q.end() || *state != q || event == m.E.end() || *event != e)
        throw std::runtime_error("state or input outside boundary");
    const std::size_t index = (state - m.Q.begin()) * m.E.size() + (event - m.E.begin());
    return m.rows.at(index);
}
} // namespace aura
