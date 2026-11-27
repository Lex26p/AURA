#pragma once
#include "data_model.hpp"
#include "store.hpp"

namespace aura::adf {
// The project Store lease must outlive the data view; it serializes every publisher.
class DataStore {
    Store& store_;
    Project& metadata_;
    Database db_;
    Text head_;
    Value::List contracts_;
    struct Receipt { Text request; Value outcome; };
    std::map<Text,Receipt> receipts_;
    void load();
public:
    DataStore(Store&,Project&);
    const Database& database() const {return db_;}
    Value info() const;
    Value audit(bool replay) const;
    Value preview(const Value& command) const;
    Value commit(const Value& command,const Text& actor="owner",const Value& origin=Value(false));
};
void export_data(Store& source,const Project&,Store& dest);
Value data_event(const Project&,const Text& revision,const Text& event,const Value& input);
Value as_data_command(const Value&,const Text& kind);
}
