#pragma once

#include <string>
#include <vector>

namespace aura {
using Bytes = std::vector<unsigned char>;

struct Row {
    int q, e, o, next;
};

struct Meaning {
    std::string key, description;
};

struct Model {
    std::vector<int> Q, E, O;
    int initial;
    std::vector<Row> rows;
    int format = 1;
    // Each meaning is paired with the ID at the same index in its domain.
    std::vector<Meaning> q_meanings, e_meanings, o_meanings;
};

struct Contract {
    std::vector<int> initial;
    std::vector<Row> rows;
};

// Encoders canonicalize a draft. Decoders require the canonical wire form.
Bytes encode_model(const Model& draft);
Model decode_model(const Bytes& wire);
// Canonical B only: format, domains and declared meanings. Excludes q0, S and C.
Bytes boundary_identity(const Model& model);
Bytes encode_contract(const Contract& draft);
Contract decode_contract(const Bytes& wire, const Model& model);

// Expects the canonical model returned by the loader.
Row step(const Model& model, int q, int e);

struct Verdict {
    bool ok = false;
    int states = 0, edges = 0;
    std::vector<int> witness;
    std::string reason;
    Row offending{-1, -1, -1, -1};
};

Verdict validate(const Model& model, const Contract& contract);
} // namespace aura
