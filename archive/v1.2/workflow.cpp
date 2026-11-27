#include "workflow.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <charconv>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace aura {
namespace {
std::string ids(const std::vector<int>& values) {
    std::ostringstream out;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) out << ',';
        out << values[i];
    }
    return out.str();
}

std::string rows(const std::vector<Row>& values, const char* tag) {
    std::ostringstream out;
    for (const Row& row : values)
        out << tag << ' ' << row.q << ' ' << row.e << ' ' << row.o << ' ' << row.next << '\n';
    return out.str();
}

void write_meaning(std::ostream& out, const Meaning& meaning) {
    out << "key=" << meaning.key << " description=" << std::quoted(meaning.description);
}

void describe_domain(std::ostream& out, char kind, const std::vector<int>& domain,
                     const std::vector<Meaning>& meanings) {
    for (std::size_t i = 0; i < domain.size(); ++i) {
        out << kind << ' ' << domain[i] << ' ';
        write_meaning(out, meanings.at(i));
        out << '\n';
    }
}

void describe_domain_changes(std::ostream& out, char kind, const std::vector<int>& domain,
                             const std::vector<Meaning>& before, const std::vector<Meaning>& after) {
    for (std::size_t i = 0; i < domain.size(); ++i) {
        const Meaning& current = after.at(i);
        if (!before.empty() && before[i].key == current.key && before[i].description == current.description)
            continue;
        out << kind << ' ' << domain[i] << " old: ";
        if (before.empty()) out << "undeclared";
        else write_meaning(out, before[i]);
        out << '\n' << kind << ' ' << domain[i] << " new: ";
        write_meaning(out, current);
        out << '\n';
    }
}

auto row_tuple(const Row& r) { return std::tie(r.q, r.e, r.o, r.next); }

void contract_difference(std::ostream& out, const std::vector<Row>& first,
                         const std::vector<Row>& second, const char* label) {
    const auto less = [](const Row& a, const Row& b){ return row_tuple(a) < row_tuple(b); };
    for (const Row& row : first) {
        if (!std::binary_search(second.begin(), second.end(), row, less))
            out << label << ' ' << row.q << ' ' << row.e << ' ' << row.o << ' ' << row.next << '\n';
    }
}

class HashProvider {
public:
    BCRYPT_ALG_HANDLE handle = nullptr;
    HashProvider() {
        if (BCryptOpenAlgorithmProvider(&handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
            throw std::runtime_error("cannot open SHA-256 provider");
    }
    ~HashProvider() { BCryptCloseAlgorithmProvider(handle, 0); }
    HashProvider(const HashProvider&) = delete;
    HashProvider& operator=(const HashProvider&) = delete;
};
} // namespace

Bytes read_input(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) throw std::runtime_error("cannot open input file");
    auto size = file.tellg();
    if (size < 0 || size > 1024 * 1024) throw std::runtime_error("input exceeds profile limit");
    Bytes bytes(static_cast<std::size_t>(size));
    file.seekg(0);
    if (!bytes.empty() && !file.read(reinterpret_cast<char*>(bytes.data()), size))
        throw std::runtime_error("incomplete input file");
    return bytes;
}

std::string digest(const Bytes& bytes) {
    HashProvider provider;
    unsigned char hash[32]{};
    if (BCryptHash(provider.handle, nullptr, 0, const_cast<PUCHAR>(bytes.data()),
        static_cast<ULONG>(bytes.size()), hash, sizeof(hash)) < 0)
        throw std::runtime_error("cannot calculate SHA-256");
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned char byte : hash) out << std::setw(2) << static_cast<unsigned>(byte);
    return out.str();
}

int number(const std::string& s, int max_value) {
    int n = 0;
    auto result = std::from_chars(s.data(), s.data() + s.size(), n);
    if (s.empty() || result.ec != std::errc{} || result.ptr != s.data() + s.size() || n < 0 || n > max_value)
        throw std::runtime_error("invalid unsigned integer");
    return n;
}

std::string identifier(const std::string& s) {
    if (s.empty() || s.size() > 64 || s.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string::npos)
        throw std::runtime_error("invalid identifier");
    return s;
}

std::string boundary(const Model& m) {
    return "Q=" + ids(m.Q) + " E=" + ids(m.E) + " O=" + ids(m.O);
}

std::string describe_model(const Model& m) {
    std::ostringstream out;
    out << boundary(m) << " initial=" << m.initial << '\n';
    if (m.format == 2) {
        out << "model-format=2 boundary=" << digest(boundary_identity(m)) << '\n';
        describe_domain(out, 'Q', m.Q, m.q_meanings);
        describe_domain(out, 'E', m.E, m.e_meanings);
        describe_domain(out, 'O', m.O, m.o_meanings);
    }
    out << rows(m.rows, "S");
    return out.str();
}

std::string describe_contract(const Contract& c) {
    return "allowed-initial=" + ids(c.initial) + "\n" + rows(c.rows, "C");
}

Verdict judge(const Bytes& model, const Bytes& contract) {
    auto m = decode_model(model);
    auto c = decode_contract(contract, m);
    return validate(m, c);
}

std::string describe_verdict(const Verdict& v, const Bytes& model, const Bytes& contract) {
    std::ostringstream out;
    out << (v.ok ? "valid" : "invalid") << " states=" << v.states << " edges=" << v.edges
        << " profile=1 model=" << digest(model) << " contract=" << digest(contract);
    if (!v.ok) {
        out << " witness=" << (v.witness.empty() ? "epsilon" : ids(v.witness)) << " q=" << v.offending.q;
        if (v.offending.e >= 0)
            out << " event=" << v.offending.e << " output=" << v.offending.o << " state=" << v.offending.next;
        out << " reason=" << v.reason;
    }
    return out.str();
}

Candidate apply_proposal(const Project& p, const Bytes& proposal) {
    // Only replacements are understood here. Contracts, verdicts and revision names
    // to publish are absent from the proposal grammar.
    std::istringstream in(std::string(proposal.begin(), proposal.end()));
    auto token = [&in]() {
        std::string value;
        if (!(in >> value)) throw std::runtime_error("incomplete proposal");
        return value;
    };
    auto need = [&token](const char* expected) {
        if (token() != expected) throw std::runtime_error("unexpected proposal field");
    };
    need("AURA-PATCH");
    const std::string patch_format = token();
    need("task");
    const std::string task_name = identifier(token());
    auto found = p.tasks.find(task_name);
    if (found == p.tasks.end()) throw std::runtime_error("unknown task");
    const Task& task = found->second;
    need("base");
    if (identifier(token()) != task.base || p.head != task.base)
        throw std::runtime_error("stale base");
    Model m = decode_model(p.revisions.at(task.base).model);
    const Bytes base_boundary = boundary_identity(m);
    if (patch_format != std::to_string(m.format))
        throw std::runtime_error("proposal version does not match base model format");
    if (m.format == 2) {
        need("boundary");
        if (token() != digest(base_boundary)) throw std::runtime_error("proposal boundary digest mismatch");
    }
    std::set<std::pair<int, int>> changed;
    std::string field;
    while (in >> field) {
        if (field != "replace") throw std::runtime_error("unexpected proposal field");
        int q = number(token(), 255);
        int e = number(token(), 255);
        int old_o = number(token(), 255);
        int old_next = number(token(), 255);
        int new_o = number(token(), 255);
        int new_next = number(token(), 255);
        if (q != task.q || e != task.e) throw std::runtime_error("replacement outside approved scope");
        if (!changed.emplace(q, e).second) throw std::runtime_error("duplicate replacement");
        auto it = std::find_if(m.rows.begin(), m.rows.end(), [q,e](const Row& r){ return r.q == q && r.e == e; });
        if (it == m.rows.end() || it->o != old_o || it->next != old_next)
            throw std::runtime_error("old pair does not match base revision");
        it->o = new_o;
        it->next = new_next;
    }
    if (changed.empty()) throw std::runtime_error("empty proposal");
    Bytes encoded = encode_model(m);
    if (boundary_identity(decode_model(encoded)) != base_boundary)
        throw std::runtime_error("proposal changed the base boundary");
    return Candidate{task_name, std::move(encoded)};
}

std::string review_boundary(const std::string& base_name, const Revision& base,
                            const Bytes& target_model, const Bytes& target_contract) {
    const Model before = decode_model(base.model);
    const Model after = decode_model(target_model);
    if (after.format != 2) throw std::runtime_error("target must declare boundary meanings in model format 2");
    if (before.Q != after.Q || before.E != after.E || before.O != after.O)
        throw std::runtime_error("boundary review cannot change numeric domains");
    if (before.initial != after.initial || !std::equal(before.rows.begin(), before.rows.end(),
            after.rows.begin(), after.rows.end(), [](const Row& a, const Row& b){ return row_tuple(a) == row_tuple(b); }))
        throw std::runtime_error("boundary review cannot change strategy or initial state");
    const Bytes old_boundary = boundary_identity(before), new_boundary = boundary_identity(after);
    if (old_boundary == new_boundary) throw std::runtime_error("unchanged boundary");
    const auto old_contract = decode_contract(base.contract, before);
    const auto new_contract = decode_contract(target_contract, after);
    std::ostringstream out;
    out << "AURA boundary review 1\nbase=" << base_name << '\n'
        << "old-format=" << before.format << " old-boundary=" << digest(old_boundary)
        << " old-model=" << digest(base.model) << " old-contract=" << digest(base.contract) << '\n'
        << "new-format=" << after.format << " new-boundary=" << digest(new_boundary)
        << " new-model=" << digest(target_model) << " new-contract=" << digest(target_contract) << '\n';
    if (before.format == 1) out << "legacy-meanings=undeclared\n";
    describe_domain_changes(out, 'Q', before.Q, before.q_meanings, after.q_meanings);
    describe_domain_changes(out, 'E', before.E, before.e_meanings, after.e_meanings);
    describe_domain_changes(out, 'O', before.O, before.o_meanings, after.o_meanings);
    if (base.contract == target_contract) {
        out << "contract-tuples=unchanged\n";
    } else {
        out << "contract-data=changed\n";
        if (old_contract.initial != new_contract.initial)
            out << "old-allowed-initial=" << ids(old_contract.initial)
                << " new-allowed-initial=" << ids(new_contract.initial) << '\n';
        contract_difference(out, old_contract.rows, new_contract.rows, "removed-C");
        contract_difference(out, new_contract.rows, old_contract.rows, "added-C");
    }
    return out.str();
}

std::string checked_report(const Project& p, const std::string& name, const Verdict& v) {
    const auto& candidate = p.candidates.at(name);
    const auto& task = p.tasks.at(candidate.task);
    return describe_verdict(v, candidate.model, task.contract) + " candidate=" + name + " task=" +
        candidate.task + " base=" + task.base;
}
} // namespace aura
