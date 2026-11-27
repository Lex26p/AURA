#pragma once
#include "store.hpp"
#include "value.hpp"

namespace aura {
struct LifeRuntime;
Value owner_generate(); // portable private key, never stored in the project
Text owner_signature(const Value& key,const Text& digestHex);
bool owner_verify(const Text& modulus,const Text& digestHex,const Text& signature);
Text owner_hex(const unsigned char* data,std::size_t length);
Bytes owner_bytes(const Text& hex);
void owner_write_new(const std::filesystem::path&,const Text&);
void owner_bind(Project&,const Text& identity,const Value& publicKey);
void verify_owner_decision(const Project&,const Text& instance,const Value& decision);
void verify_query_actor(const Project&,const Text& instance,const Text& operation,const Value& command);
Value sign_owner_decision(const Project&,const LifeRuntime&,const Text& operation,const Value& draft,const Value& key);
Value enable_query_actor(Project&,const LifeRuntime&,const Text& session,const Text& operation,const Value& key);
Value current_query_grant(const Project&,const Text& instance,const Text& session,const Text& operation);
}
