#pragma once
#include "adapters.hpp"

namespace aura {
// Both implementations resolve a child relative to an open, identity-checked root.
Text file_root_identity(const Text& root);
AdapterReply access_file(const Text& root, const Text& identity, const Text& name,
                         bool metadataOnly, size_t byteLimit);
inline AdapterReply file_reply(const Text& status, const Text& code, Text content = {},
                               std::int64_t size = 0) {
    return {status,Value(Value::Object{{"code",Value(code)},{"content",Value(std::move(content))},
                                      {"size",Value(size)}})};
}
}
