#include "model.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace aura {
namespace {
constexpr std::size_t max_bytes = 8 * 1024 * 1024;
constexpr int max_amount = 32;
constexpr std::size_t max_components = 16;
constexpr std::size_t max_ports_or_states = 32;

void need(bool ok, const Text& message) {
    if (!ok) throw std::runtime_error(message);
}

std::vector<Text> tokens(const Text& line) {
    std::istringstream in(line);
    std::vector<Text> result;
    for (Text s; in >> s;) result.push_back(s);
    return result;
}

const Id& ident(const Text& value, bool optional = false) {
    need(!value.empty() && value.size() <= 64 &&
         (optional || value != "-") &&
         value.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") == Text::npos,
         "invalid identifier: " + value);
    return value;
}

int integer(const Text& value, int maximum = max_amount) {
    int n = -1;
    auto p = std::from_chars(value.data(), value.data() + value.size(), n);
    need(p.ec == std::errc{} && p.ptr == value.data() + value.size() &&
         n >= 0 && n <= maximum && std::to_string(n) == value, "invalid integer: " + value);
    return n;
}

void arity(const std::vector<Text>& w, std::size_t count) {
    need(w.size() == count, "wrong field count for " + w.front());
}

template<class Map, class K, class V>
void insert(Map& map, const K& key, const V& value) {
    need(map.emplace(key, value).second, "duplicate declaration");
}

const Text& signature(const Text& text) {
    if (text == "-") return text;
    need(!text.empty() && text.size() <= 2048, "public signature exceeds 2048 bytes or is empty");
    std::tuple<int,Id,int> previous;
    std::size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find(',',start);
        const Text field = text.substr(start,end == Text::npos ? Text::npos : end-start);
        const auto equals = field.find('=');
        need(equals != Text::npos, "public signature field needs '='");
        const Text label = field.substr(0,equals), value = field.substr(equals+1);
        const auto bracket = label.find('[');
        std::tuple<int,Id,int> key;
        if (bracket == Text::npos) {
            key = {1,ident(label),0};
            (void)integer(value);
        } else {
            const Text sub = label.substr(bracket);
            need(sub == "[0]" || sub == "[1]", "invalid public signature order key");
            key = {0,ident(label.substr(0,bracket)),sub[1]-'0'};
            ident(value);
        }
        need(start == 0 || previous < key, "duplicate or noncanonical public signature field");
        previous = std::move(key);
        if (end == Text::npos) break;
        start = end+1;
        need(start < text.size(), "trailing comma in public signature");
    }
    return text;
}

void read_line(App& app, bool& root_seen, std::size_t& root_rows, const std::vector<Text>& w) {
    const Text& tag = w.front();
    if (tag == "ROOT") {
        arity(w, 2);
        need(!root_seen, "duplicate root");
        app.root = ident(w[1]);
        root_seen = true;
    } else if (tag == "ROOT-INITIAL") {
        arity(w,2);
        need(++root_rows <= 65536, "too many root tuples");
        need(app.root_initial.insert(signature(w[1])).second, "duplicate root initial signature");
    } else if (tag == "ROOT-EDGE") {
        need(w.size() == 6 || w.size() == 7, "invalid root edge field count");
        need(++root_rows <= 65536, "too many root tuples");
        Text action;
        for (std::size_t i=2; i+1<w.size(); ++i) {
            if (!action.empty()) action += ' ';
            action += w[i];
        }
        action = action_text(parse_action(action));
        const auto key = std::make_pair(signature(w[1]),action);
        need(app.root_edges[key].insert(signature(w.back())).second, "duplicate root transition");
    } else if (tag == "ROLE" || tag == "SHOWSTATE" || tag == "SHOWRESOURCE") {
        arity(w, 3);
        auto& items = tag == "ROLE" ? app.roles : (tag == "SHOWSTATE" ? app.public_state : app.public_resource);
        insert(items, ident(w[1]), ident(w[2]));
        need(items.size() <= 128, "too many declarations");
    } else if (tag == "RESOURCE") {
        arity(w, 5);
        insert(app.resources, ident(w[1]), Resource{ident(w[2]), integer(w[3]), integer(w[4])});
        need(app.resources.size() <= max_components, "too many resources");
    } else if (tag == "COMP") {
        arity(w, 4);
        Component c;
        c.id = ident(w[1]); c.initial = ident(w[2]); c.resource = ident(w[3], true);
        insert(app.components, c.id, c);
        need(app.components.size() <= max_components, "too many components");
    } else if (tag == "WIRE") {
        arity(w, 5);
        insert(app.wires, Port{ident(w[1]),ident(w[2])}, Port{ident(w[3]),ident(w[4])});
        need(app.wires.size() <= max_ports_or_states * max_components, "too many wires");
    } else if (tag == "IN") {
        arity(w, 4);
        insert(app.external, ident(w[1]), Port{ident(w[2]),ident(w[3])});
        need(app.external.size() <= max_ports_or_states * max_components, "too many ingress points");
    } else {
        need(w.size() >= 2, "missing record operand");
        auto found = app.components.find(w[1]);
        need(found != app.components.end(), "unknown component: " + w[1]);
        auto& c = found->second;
        if (tag == "STATE") {
            arity(w,3);
            need(c.states.insert(ident(w[2])).second, "duplicate local state");
            need(c.states.size() <= max_ports_or_states, "too many local states");
        } else if (tag == "INPUT" || tag == "OUTPUT") {
            arity(w,4);
            auto& ports = tag == "INPUT" ? c.inputs : c.outputs;
            insert(ports,ident(w[2]),ident(w[3]));
            need(ports.size() <= max_ports_or_states, "too many component ports");
        } else if (tag == "S" || tag == "C") {
            arity(w,8);
            const Key k{ident(w[2]),ident(w[3]),integer(w[4])};
            const Effect e{ident(w[5]),integer(w[6]),ident(w[7], true)};
            if (tag == "S") insert(c.strategy, k, e);
            else need(c.contract[k].insert(e).second, "duplicate contract tuple");
        } else throw std::runtime_error("unknown record: " + tag);
    }
}

void put_row(std::ostream& out, char kind, const Id& component, const Key& key, const Effect& effect) {
    out << kind << ' ' << component << ' ' << key.input << ' ' << key.state << ' ' << key.amount
        << ' ' << effect.state << ' ' << effect.amount << ' ' << effect.output << '\n';
}
} // namespace

Text component_text(const Component& c) {
    std::ostringstream out;
    out << "COMP " << c.id << ' ' << c.initial << ' ' << c.resource << '\n';
    for (const auto& state : c.states) out << "STATE " << c.id << ' ' << state << '\n';
    for (const auto& [port,type] : c.inputs) out << "INPUT " << c.id << ' ' << port << ' ' << type << '\n';
    for (const auto& [port,type] : c.outputs) out << "OUTPUT " << c.id << ' ' << port << ' ' << type << '\n';
    for (const auto& [key,effect] : c.strategy) put_row(out,'S',c.id,key,effect);
    for (const auto& [key,allowed] : c.contract)
        for (const auto& effect : allowed) put_row(out,'C',c.id,key,effect);
    return out.str();
}

Text encode(const App& app) {
    std::ostringstream out;
    out << "AURA-APP 1\nROOT " << app.root << '\n';
    for (const auto& sig : app.root_initial) out << "ROOT-INITIAL " << sig << '\n';
    for (const auto& [key,allowed] : app.root_edges)
        for (const auto& next : allowed)
            out << "ROOT-EDGE " << key.first << ' ' << key.second << ' ' << next << '\n';
    for (const auto& [name,value] : app.roles) out << "ROLE " << name << ' ' << value << '\n';
    for (const auto& [name,r] : app.resources)
        out << "RESOURCE " << name << ' ' << r.owner << ' ' << r.initial << ' ' << r.capacity << '\n';
    for (const auto& [id,c] : app.components) {
        need(id == c.id, "component key differs from its identity");
        out << component_text(c);
    }
    for (const auto& [from,to] : app.wires)
        out << "WIRE " << from.component << ' ' << from.port << ' ' << to.component << ' ' << to.port << '\n';
    for (const auto& [id,to] : app.external) out << "IN " << id << ' ' << to.component << ' ' << to.port << '\n';
    for (const auto& [name,id] : app.public_state) out << "SHOWSTATE " << name << ' ' << id << '\n';
    for (const auto& [name,id] : app.public_resource) out << "SHOWRESOURCE " << name << ' ' << id << '\n';
    return out.str();
}

App decode(const Text& data) {
    need(data.size() <= max_bytes, "manifest exceeds 8 MiB");
    App app;
    std::istringstream stream(data);
    bool header = false, root_seen = false;
    std::size_t root_rows = 0;
    unsigned lineno = 0;
    for (Text line; std::getline(stream,line);) {
        ++lineno;
        if (line.size() > 8192) throw std::runtime_error("manifest line exceeds 8192 bytes");
        auto w = tokens(line);
        if (w.empty() || w.front().front() == '#') continue;
        try {
            if (!header) {
                need(w == std::vector<Text>{"AURA-APP","1"}, "expected AURA-APP 1");
                header = true;
            } else read_line(app,root_seen,root_rows,w);
        } catch (const std::runtime_error& ex) {
            throw std::runtime_error("manifest line " + std::to_string(lineno) + ": " + ex.what());
        }
    }
    need(header && root_seen, "missing header or ROOT declaration");
    return app;
}
Config initial(const App& app) {
    Config c;
    for (const auto& [id,r] : app.resources) {
        need(r.initial >= 0 && r.initial <= r.capacity && r.capacity <= max_amount, "invalid initial resource: " + id);
        need(app.components.count(r.owner) != 0, "undeclared resource owner: " + r.owner);
        c.stock.emplace(id,r.initial);
    }
    for (const auto& [id,component] : app.components) {
        need(component.states.count(component.initial) != 0, "invalid initial state: " + id);
        need(component.resource == "-" || c.stock.count(component.resource), "unavailable resource: " + id);
        c.local.emplace(id,std::array<Id,2>{component.initial,component.initial});
    }
    return c;
}

std::vector<Action> enabled(const App& app, const Config& c) {
    std::vector<Action> result;
    for (const auto& item : app.external) {
        for (int k = 0; k < 2; ++k) result.push_back({true,"",item.first,k});
    }
    for (const Message& m : c.emitted) result.push_back({false,m.component,m.port,m.key});
    return result;
}

namespace {
const Port& route(const App& app,const Port& source) {
    const auto wire = app.wires.find(source);
    need(wire != app.wires.end(), "unconnected output: " + source.component + "." + source.port);
    const auto& target = wire->second;
    const auto src = app.components.find(source.component);
    const auto dst = app.components.find(target.component);
    need(src != app.components.end() && dst != app.components.end(), "wire references absent component");
    const auto out = src->second.outputs.find(source.port);
    const auto in = dst->second.inputs.find(target.port);
    need(out != src->second.outputs.end() && in != dst->second.inputs.end(), "wire references absent port");
    need(out->second == in->second, "incompatible wire payload types");
    return target;
}
} // namespace

Config advance(const App& app,const Config& current,const Action& action) {
    need(action.key == 0 || action.key == 1, "correlation key outside profile");
    Port target;
    if (action.external) {
        const auto ingress = app.external.find(action.port);
        need(action.component.empty() && ingress != app.external.end(), "unknown external event: " + action.port);
        target = ingress->second;
    } else {
        need(current.emitted.count({action.component,action.port,action.key}) != 0, "delivery has no emitted message");
        target = route(app,{action.component,action.port});
    }
    const auto component = app.components.find(target.component);
    need(component != app.components.end(), "absent destination: " + target.component);
    const Component& c = component->second;
    need(c.inputs.count(target.port) != 0, "absent input: " + target.port);
    const int amount = c.resource == "-" ? 0 : current.stock.at(c.resource);
    const auto& state = current.local.at(c.id).at(action.key);
    auto row = c.strategy.find({target.port,state,amount});
    need(row != c.strategy.end(), "strategy undefined for selected event");
    const Effect& effect = row->second;
    need(c.states.count(effect.state) != 0, "strategy selected undeclared state");
    if (c.resource == "-") need(effect.amount == 0, "write without resource binding");
    else {
        const auto& resource = app.resources.at(c.resource);
        need(effect.amount >= 0 && effect.amount <= resource.capacity, "resource out of bounds");
        need(effect.amount == amount || resource.owner == c.id, "resource write by nonowner");
    }
    if (effect.output != "-") (void)route(app,{c.id,effect.output});

    // All effects of this event become visible together. Previously emitted facts
    // remain available to model both delayed and duplicate deliveries.
    Config next = current;
    next.local.at(c.id).at(action.key) = effect.state;
    if (c.resource != "-") next.stock.at(c.resource) = effect.amount;
    if (effect.output != "-") next.emitted.insert({c.id,effect.output,action.key});
    return next;
}

Text observe(const App& app,const Config& c) {
    std::ostringstream out;
    bool first = true;
    auto separate = [&] { if (!first) out << ' '; first = false; };
    for (const auto& [name,id] : app.public_state) {
        for (int k = 0; k < 2; ++k) {
            separate();
            out << name << '[' << k << "]=" << c.local.at(id).at(k);
        }
    }
    for (const auto& [name,id] : app.public_resource) {
        separate();
        out << name << '=' << c.stock.at(id);
    }
    return out.str();
}

Text view_key(const App& app,const Config& c) {
    Text value = observe(app,c);
    std::replace(value.begin(),value.end(),' ',',');
    return value.empty() ? "-" : value;
}

Text action_text(const Action& a) {
    const Text suffix = a.port + " " + std::to_string(a.key);
    return a.external ? "IN " + suffix : "DELIVER " + a.component + " " + suffix;
}

Action parse_action(const Text& line) {
    const auto w = tokens(line);
    if (w.size() == 3 && w[0] == "IN") return {true,"",ident(w[1]),integer(w[2],1)};
    if (w.size() == 4 && w[0] == "DELIVER") return {false,ident(w[1]),ident(w[2]),integer(w[3],1)};
    throw std::runtime_error("expected IN event key or DELIVER component output key");
}

Text state_key(const Config& c) {
    std::ostringstream out;
    // Delimiters cannot occur in an identifier.
    for (const auto& [id,pair] : c.local) out << "L:" << id << ':' << pair[0] << ':' << pair[1] << ';';
    for (const auto& [id,amount] : c.stock) out << "R:" << id << ':' << amount << ';';
    for (const auto& m : c.emitted) out << "M:" << m.component << ':' << m.port << ':' << m.key << ';';
    return out.str();
}
} // namespace aura
