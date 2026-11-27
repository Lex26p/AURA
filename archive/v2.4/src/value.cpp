#include "value.hpp"
#include <charconv>
#include <stdexcept>

namespace aura {
namespace {
[[noreturn]] void fail(const Text &s) {
    throw std::runtime_error(s);
}

void utf8(Text &out, unsigned n) {
    if (n < 0x80)
        out.push_back(static_cast<char>(n));
    else if (n < 0x800) {
        out.push_back(static_cast<char>(0xc0 | (n >> 6)));
        out.push_back(static_cast<char>(0x80 | (n & 63)));
    } else if (n < 0x10000) {
        out.push_back(static_cast<char>(0xe0 | (n >> 12)));
        out.push_back(static_cast<char>(0x80 | ((n >> 6) & 63)));
        out.push_back(static_cast<char>(0x80 | (n & 63)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (n >> 18)));
        out.push_back(static_cast<char>(0x80 | ((n >> 12) & 63)));
        out.push_back(static_cast<char>(0x80 | ((n >> 6) & 63)));
        out.push_back(static_cast<char>(0x80 | (n & 63)));
    }
}

class Reader {
    const Text &in;
    size_t pos = 0, nodes = 0;
    [[noreturn]] void invalid(const Text &detail) const {
        fail("JSON at byte " + std::to_string(pos) + ": " + detail);
    }
    bool eat(char c) {
        if (pos == in.size() || in[pos] != c)
            return false;
        ++pos;
        return true;
    }
    void space() {
        while (pos < in.size() && (in[pos] == ' ' || in[pos] == '\r' || in[pos] == '\n' || in[pos] == '\t'))
            ++pos;
    }
    unsigned hex4() {
        unsigned n = 0;
        for (int i = 0; i < 4; ++i) {
            if (pos == in.size())
                invalid("truncated escape");
            const char c = in[pos++];
            if (c >= '0' && c <= '9')
                n = n * 16 + (c - '0');
            else if (c >= 'a' && c <= 'f')
                n = n * 16 + (c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                n = n * 16 + (c - 'A' + 10);
            else
                invalid("invalid Unicode escape");
        }
        return n;
    }
    Text string() {
        if (!eat('"'))
            invalid("expected quoted string");
        Text out;
        while (pos < in.size()) {
            const auto c = static_cast<unsigned char>(in[pos++]);
            if (c == '"')
                return out;
            if (c < 32)
                invalid("raw control in string");
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos == in.size())
                invalid("truncated string escape");
            switch (in[pos++]) {
            case '"':
                out += '"';
                break;
            case '\\':
                out += '\\';
                break;
            case '/':
                out += '/';
                break;
            case 't':
                out += '\t';
                break;
            case 'r':
                out += '\r';
                break;
            case 'n':
                out += '\n';
                break;
            case 'b':
                out += '\b';
                break;
            case 'f':
                out += '\f';
                break;
            case 'u': {
                unsigned n = hex4();
                if (n >= 0xd800 && n <= 0xdbff) {
                    if (!eat('\\') || !eat('u'))
                        invalid("missing low surrogate");
                    unsigned m = hex4();
                    if (m < 0xdc00 || m > 0xdfff)
                        invalid("invalid low surrogate");
                    n = 0x10000 + ((n - 0xd800) << 10) + (m - 0xdc00);
                } else if (n >= 0xdc00 && n <= 0xdfff)
                    invalid("unpaired low surrogate");
                utf8(out, n);
                break;
            }
            default:
                invalid("unknown escape");
            }
        }
        invalid("unterminated string");
    }
    Value integer() {
        const size_t start = pos;
        eat('-');
        if (pos == in.size() || in[pos] < '0' || in[pos] > '9')
            invalid("expected integer");
        if (in[pos++] != '0')
            while (pos < in.size() && in[pos] >= '0' && in[pos] <= '9')
                ++pos;
        std::int64_t n = 0;
        if (std::from_chars(in.data() + start, in.data() + pos, n).ec != std::errc{})
            invalid("Int overflow");
        return Value(n);
    }
    Value value(unsigned depth) {
        if (depth > 96 || ++nodes > max_value_nodes)
            invalid("value limit");
        space();
        if (pos == in.size())
            invalid("missing value");
        if (in[pos] == '"')
            return Value(string());
        if (in.compare(pos, 4, "true") == 0) {
            pos += 4;
            return Value(true);
        }
        if (in.compare(pos, 5, "false") == 0) {
            pos += 5;
            return Value(false);
        }
        if (eat('[')) {
            Value::List a;
            space();
            if (eat(']'))
                return Value(std::move(a));
            do {
                a.push_back(value(depth + 1));
                space();
            } while (eat(','));
            if (!eat(']'))
                invalid("expected ]");
            return Value(std::move(a));
        }
        if (eat('{')) {
            Value::Object a;
            space();
            if (eat('}'))
                return Value(std::move(a));
            do {
                space();
                auto key = string();
                space();
                if (!eat(':'))
                    invalid("expected colon");
                auto child = value(depth + 1);
                if (!a.emplace(std::move(key), std::move(child)).second)
                    invalid("duplicate key");
                space();
            } while (eat(','));
            if (!eat('}'))
                invalid("expected }");
            return Value(std::move(a));
        }
        return integer();
    }

  public:
    explicit Reader(const Text &t) : in(t) {}
    Value run() {
        if (in.size() > max_json_bytes)
            invalid("input too large");
        require_utf8(in);
        auto result = value(0);
        space();
        if (pos != in.size())
            invalid("trailing data");
        return result;
    }
};

struct Writer {
    Text out;
    size_t nodes = 0;
    void add(char c) {
        if (out.size() >= max_json_bytes)
            fail("encoded value exceeds byte budget");
        out.push_back(c);
    }
    void string(const Text &s) {
        require_utf8(s);
        static const char hex[] = "0123456789abcdef";
        add('"');
        for (unsigned char c : s) {
            if (c == '"' || c == '\\') {
                add('\\');
                add(static_cast<char>(c));
            } else if (c < 32) {
                for (char v : Text("\\u00"))
                    add(v);
                add(hex[c >> 4]);
                add(hex[c & 15]);
            } else
                add(static_cast<char>(c));
        }
        add('"');
    }
    void value(const Value &v, unsigned depth) {
        if (depth > 96 || ++nodes > max_value_nodes)
            fail("encoded value limit");
        if (auto x = std::get_if<bool>(&v.data)) {
            for (char c : Text(*x ? "true" : "false"))
                add(c);
        } else if (auto i = std::get_if<std::int64_t>(&v.data)) {
            for (char c : std::to_string(*i))
                add(c);
        } else if (auto s = std::get_if<Text>(&v.data)) {
            string(*s);
        } else if (auto a = std::get_if<Value::List>(&v.data)) {
            add('[');
            bool first = true;
            for (auto &child : *a) {
                if (!first)
                    add(',');
                first = false;
                value(child, depth + 1);
            }
            add(']');
        } else {
            add('{');
            bool first = true;
            for (auto &[k, child] : std::get<Value::Object>(v.data)) {
                if (!first)
                    add(',');
                first = false;
                string(k);
                add(':');
                value(child, depth + 1);
            }
            add('}');
        }
    }
};
} // namespace

void require_utf8(const Text &s) {
    size_t i = 0;
    while (i < s.size()) {
        const unsigned first = static_cast<unsigned char>(s[i++]);
        if (first < 128)
            continue;
        unsigned n, c, min;
        if (first >= 0xc2 && first <= 0xdf) {
            n = 1;
            c = first & 31;
            min = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            n = 2;
            c = first & 15;
            min = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            n = 3;
            c = first & 7;
            min = 0x10000;
        } else
            fail("invalid UTF-8 lead byte");
        while (n--) {
            if (i == s.size())
                fail("truncated UTF-8");
            const unsigned t = static_cast<unsigned char>(s[i++]);
            if ((t & 0xc0) != 0x80)
                fail("invalid UTF-8 continuation");
            c = (c << 6) | (t & 63);
        }
        if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
            fail("invalid UTF-8 scalar");
    }
}
Value parse_json(const Text &s) {
    return Reader(s).run();
}
Text json(const Value &v) {
    Writer w;
    w.value(v, 0);
    return std::move(w.out);
}
} // namespace aura
