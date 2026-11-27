#pragma once

#include <string>
#include <vector>

namespace aura {
using Bytes = std::vector<unsigned char>;

struct Row {
    int q, e, o, next;
};

struct Model {
    std::vector<int> Q, E, O;
    int initial;
    std::vector<Row> rows;
};

struct Contract {
    std::vector<int> initial;
    std::vector<Row> rows;
};

// Encoders canonicalize a draft. Decoders require the canonical wire form.
Bytes encode_model(const Model& draft);
Model decode_model(const Bytes& wire);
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
