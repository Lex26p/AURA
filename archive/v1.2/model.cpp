#include "model.hpp"

#include <algorithm>
#include <cstdint>
#include <set>
#include <stdexcept>
#include <utility>
#include <tuple>

namespace aura {
namespace {
using Ids = std::vector<int>;
constexpr unsigned char profile = 1;
constexpr unsigned domain_limit = 16;
constexpr unsigned key_limit = 64;
constexpr unsigned description_limit = 512;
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

    unsigned char header(const char* magic) {
        for (int i = 0; i < 4; ++i)
            if (byte() != magic[i]) throw std::runtime_error("incorrect V1 record kind");
        return byte();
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

    std::string field(unsigned maximum) {
        const unsigned n = count(maximum);
        if (n > wire.size() - pos) throw std::runtime_error("truncated boundary field");
        auto first = wire.begin() + pos;
        pos += n;
        return std::string(first, first + n);
    }

    std::vector<Meaning> meanings(std::size_t count) {
        std::vector<Meaning> records;
        records.reserve(count);
        for (std::size_t i = 0; i < count; ++i)
            records.push_back({field(key_limit), field(description_limit)});
        return records;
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

void put_domains(Bytes& wire, const Model& m) {
    put_ids(wire, m.Q);
    put_ids(wire, m.E);
    put_ids(wire, m.O);
}

void put_meanings(Bytes& wire, const Model& m) {
    for (const auto* group : {&m.q_meanings, &m.e_meanings, &m.o_meanings}) {
        for (const Meaning& meaning : *group) {
            for (const auto* field : {&meaning.key, &meaning.description}) {
                put_count(wire, field->size());
                wire.insert(wire.end(), field->begin(), field->end());
            }
        }
    }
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

bool valid_key(const std::string& key) {
    if (key.empty() || key.size() > key_limit || key.front() < 'a' || key.front() > 'z')
        return false;
    return key.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == std::string::npos;
}

// Decode one Unicode scalar, rejecting overlong encodings, surrogates and > U+10FFFF.
std::uint32_t scalar(const std::string& s, std::size_t& i) {
    const auto first = static_cast<unsigned char>(s[i++]);
    if (first < 0x80) return first;
    unsigned tails;
    std::uint32_t value, minimum;
    if (first >= 0xc2 && first <= 0xdf) { tails = 1; value = first & 0x1f; minimum = 0x80; }
    else if (first >= 0xe0 && first <= 0xef) { tails = 2; value = first & 0x0f; minimum = 0x800; }
    else if (first >= 0xf0 && first <= 0xf4) { tails = 3; value = first & 0x07; minimum = 0x10000; }
    else throw std::runtime_error("invalid UTF-8 in boundary description");
    for (unsigned n = 0; n < tails; ++n) {
        if (i == s.size()) throw std::runtime_error("truncated UTF-8 in boundary description");
        const auto next = static_cast<unsigned char>(s[i++]);
        if ((next & 0xc0) != 0x80) throw std::runtime_error("invalid UTF-8 continuation");
        value = (value << 6) | (next & 0x3f);
    }
    if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
        throw std::runtime_error("invalid UTF-8 scalar in boundary description");
    return value;
}

bool space(std::uint32_t c) {
    return c == 0x20 || c == 0xa0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200a)
        || c == 0x202f || c == 0x205f || c == 0x3000;
}

void check_description(const std::string& s) {
    if (s.empty() || s.size() > description_limit)
        throw std::runtime_error("boundary description must contain 1..512 bytes");
    bool has_content = false;
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = scalar(s, i);
        if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x061c
            || c == 0x200e || c == 0x200f || (c >= 0x2028 && c <= 0x202e)
            || (c >= 0x2066 && c <= 0x2069) || c == 0xfeff || c == 0x200b)
            throw std::runtime_error("control character in boundary description");
        if (!space(c)) has_content = true;
    }
    if (!has_content) throw std::runtime_error("blank boundary description");
}

void check_meanings(int format, const Ids& domain, const std::vector<Meaning>& records) {
    if (format == 1) {
        if (!records.empty()) throw std::runtime_error("legacy boundary cannot contain meanings");
        return;
    }
    if (records.size() != domain.size()) throw std::runtime_error("boundary needs a meaning for every ID");
    std::set<std::string> keys;
    for (const Meaning& meaning : records) {
        if (!valid_key(meaning.key)) throw std::runtime_error("invalid boundary key");
        if (!keys.insert(meaning.key).second) throw std::runtime_error("duplicate boundary key in domain");
        check_description(meaning.description);
    }
}

void check_boundary(const Model& m) {
    if (m.format != 1 && m.format != 2) throw std::runtime_error("unsupported model format");
    check_ids(m.Q, false);
    check_ids(m.E, false);
    check_ids(m.O, false);
    check_meanings(m.format, m.Q, m.q_meanings);
    check_meanings(m.format, m.E, m.e_meanings);
    check_meanings(m.format, m.O, m.o_meanings);
}

void sort_domain(Ids& domain, std::vector<Meaning>& meanings) {
    if (meanings.empty()) {
        std::sort(domain.begin(), domain.end());
        return;
    }
    if (domain.size() != meanings.size()) throw std::runtime_error("boundary meaning count mismatch");
    std::vector<std::pair<int, Meaning>> entries;
    entries.reserve(domain.size());
    for (std::size_t i = 0; i < domain.size(); ++i)
        entries.emplace_back(domain[i], std::move(meanings[i]));
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    for (std::size_t i = 0; i < entries.size(); ++i) {
        domain[i] = entries[i].first;
        meanings[i] = std::move(entries[i].second);
    }
}

void sort_boundary(Model& m) {
    sort_domain(m.Q, m.q_meanings);
    sort_domain(m.E, m.e_meanings);
    sort_domain(m.O, m.o_meanings);
}

void check_model(const Model& m) {
    check_boundary(m);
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
    sort_boundary(m);
    std::sort(m.rows.begin(), m.rows.end(), row_less);
    check_model(m);
    Bytes wire{'A', 'U', 'R', 'M', static_cast<unsigned char>(m.format)};
    put_domains(wire, m);
    put_id(wire, m.initial);
    put_rows(wire, m.rows);
    put_meanings(wire, m);
    return wire;
}

Model decode_model(const Bytes& wire) {
    Reader reader(wire);
    Model m;
    m.format = reader.header("AURM");
    if (m.format != 1 && m.format != 2) throw std::runtime_error("unsupported model format");
    m.Q = reader.ids();
    m.E = reader.ids();
    m.O = reader.ids();
    m.initial = reader.byte();
    m.rows = reader.rows(strategy_limit);
    if (m.format == 2) {
        m.q_meanings = reader.meanings(m.Q.size());
        m.e_meanings = reader.meanings(m.E.size());
        m.o_meanings = reader.meanings(m.O.size());
    }
    reader.finish();
    check_model(m);
    return m;
}

Bytes boundary_identity(const Model& draft) {
    Model m = draft;
    sort_boundary(m);
    check_boundary(m);
    Bytes wire{'A', 'U', 'R', 'B', static_cast<unsigned char>(m.format)};
    put_domains(wire, m);
    put_meanings(wire, m);
    return wire;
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
    if (reader.header("AURC") != profile) throw std::runtime_error("unsupported contract profile");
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
