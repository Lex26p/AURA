#include "validation.hpp"
#include <algorithm>
#include <deque>
#include <optional>
#include <sstream>
#include <stdexcept>

namespace aura {
namespace {
struct Problem {
    Text contract, component, chain, expected, actual;
    Text seed = "epsilon";
};
using Check = std::optional<Problem>;
Text endpoint(const Port& p) { return p.component + "." + p.port; }
Text effect_text(const Effect& e) {
    return e.state + "," + std::to_string(e.amount) + "," + e.output;
}
Finding failure(const Problem& p, const Text& witness = "") {
    return {"VIOLATION", "contract=" + p.contract + " component=" + p.component +
        " chain=" + p.chain + " witness=" + (witness.empty() ? p.seed : witness) + " expected=[" + p.expected + "] actual=[" + p.actual + "]"};
}
Check inspect_local(const App& app, const Id& id) {
    const auto found = app.components.find(id);
    if (found == app.components.end()) return Problem{"local.reference",id,id,"declared component","absent"};
    const auto& c = found->second;
    auto bad = [&](Text label, Text want, Text got) -> Check {
        return Problem{std::move(label),id,"B."+id+">S."+id+">C."+id,std::move(want),std::move(got)};
    };
    if (c.id != id || c.states.empty() || !c.states.count(c.initial) || c.inputs.empty())
        return bad("local.boundary","named component with initial state and incoming port","incomplete boundary");
    int cap = 0;
    bool writable = false;
    if (c.resource != "-") {
        const auto r = app.resources.find(c.resource);
        if (r == app.resources.end()) return bad("resource.reference","resource declaration",c.resource);
        cap = r->second.capacity;
        if (cap < 0 || cap > 16 || r->second.initial < 0 || r->second.initial > cap)
            return bad("resource.range","0 <= initial <= capacity <= 16",c.resource);
        writable = r->second.owner == id;
    }
    // A local contract quantifies over every local input context, even when that
    // seed is unreachable from the application start. It is not a global trace.
    auto local_seed = [&](const Key& k) {
        return "LOCAL " + id + " initial-state=" + k.state + " initial-amount=" +
            std::to_string(k.amount) + " input=" + k.input;
    };
    auto typed = [&](const Key& k, const Effect& e) -> Check {
        if (!c.states.count(k.state) || !c.inputs.count(k.input) || k.amount < 0 || k.amount > cap ||
            !c.states.count(e.state) || e.amount < 0 || e.amount > cap || (e.output != "-" && !c.outputs.count(e.output)))
            return bad("local.type","declared key, state, output and legal resource amount",k.input+"/"+k.state+" -> "+effect_text(e));
        if (!writable && k.amount != e.amount)
            return Problem{"resource.write",id,id+">resource:"+c.resource,"only resource owner may change value",effect_text(e),local_seed(k)};
        return {};
    };
    for (const auto& row : c.strategy)
        if (const auto issue = typed(row.first,row.second)) return issue;
    for (const auto& row : c.contract) {
        if (row.second.empty()) return bad("local.contract","at least one allowed effect","empty choice");
        for (const auto& e : row.second)
            if (const auto issue = typed(row.first,e)) return issue;
    }
    for (const auto& input : c.inputs) for (const auto& state : c.states) for (int n = 0; n <= cap; ++n) {
        const Key k{input.first,state,n};
        const auto row = c.strategy.find(k);
        const auto allowed = c.contract.find(k);
        const Text key = input.first+"/"+state+"/"+std::to_string(n);
        if (row == c.strategy.end() || allowed == c.contract.end()) return bad("local.coverage","S and C for "+key,"missing relation");
        if (!allowed->second.count(row->second)) {
            std::ostringstream expected;
            expected << "C for " << key << " permits";
            for (const auto& e : allowed->second) expected << ' ' << effect_text(e);
            return Problem{"local."+id,id,"B."+id+">S."+id+">C."+id,expected.str(),
                "S for "+key+" gives "+effect_text(row->second),local_seed(k)};
        }
    }
    return {};
}

const Id* port_type(const App& a, const Port& p, bool input) {
    const auto c = a.components.find(p.component);
    if (c == a.components.end()) return nullptr;
    const auto& ports = input ? c->second.inputs : c->second.outputs;
    const auto it = ports.find(p.port);
    return it == ports.end() ? nullptr : &it->second;
}
Check structure(const App& a) {
    for (const auto& entry : a.components) if (const auto p = inspect_local(a,entry.first)) return p;
    for (const auto& [id,r] : a.resources) {
        const auto c = a.components.find(r.owner);
        if (c == a.components.end() || c->second.resource != id)
            return Problem{"resource.owner",r.owner,"resource:"+id+">"+r.owner,"one declared owner bound to resource",r.owner};
    }
    std::map<Port,int> feeds;
    for (const auto& [from,to] : a.wires) {
        const auto offer = port_type(a,from,false), need = port_type(a,to,true);
        const Text edge = endpoint(from)+">"+endpoint(to);
        if (!offer || !need) return Problem{"connection.port",to.component,edge,"existing outgoing and incoming port","undefined endpoint"};
        if (*offer != *need) return Problem{"connection.type",to.component,edge,*need,*offer};
        ++feeds[to];
    }
    for (const auto& [external,to] : a.external) {
        if (!port_type(a,to,true))
            return Problem{"connection.external",to.component,external+">"+endpoint(to),"existing input","undefined endpoint"};
        ++feeds[to];
    }
    for (const auto& [id,c] : a.components) {
        for (const auto& output : c.outputs) {
            const Port p{id,output.first};
            if (!a.wires.count(p)) return Problem{"connection.route",id,endpoint(p),"one destination","unconnected"};
        }
        for (const auto& input : c.inputs) {
            const Port p{id,input.first};
            if (feeds[p] != 1)
                return Problem{"connection.authority",id,endpoint(p),"one incoming source",std::to_string(feeds[p])};
        }
    }
    for (const auto& item : a.public_state)
        if (!a.components.count(item.second))
            return Problem{"root.observation",item.second,item.first,"existing visible state",item.second};
    for (const auto& item : a.public_resource)
        if (!a.resources.count(item.second))
            return Problem{"root.observation",item.second,item.first,"existing visible resource",item.second};
    return {};
}
struct Roles {Id warehouse, orders, stock;};
Id lookup(const std::map<Id,Id>& t,const Id& k) {
    const auto f=t.find(k);
    return f == t.end() ? "" : f->second;
}
Check bindings(const App& a,const Roles& r) {
    auto bad = [&](Text component, Text expected, Text got) -> Check {
        return Problem{"root.boundary",component,"root:"+a.root+">"+component,std::move(expected),std::move(got)};
    };
    if (!a.components.count(r.warehouse) || !a.components.count(r.orders) || !a.resources.count(r.stock) || r.warehouse == r.orders)
        return bad("application","two distinct role components and declared shared stock","missing or aliased role");
    const auto& stock = a.resources.at(r.stock);
    if (stock.owner != r.warehouse || stock.capacity != 2 || stock.initial != 0)
        return bad(r.warehouse,"empty resource of capacity 2 owned by Warehouse",stock.owner+"/"+std::to_string(stock.initial)+"/"+std::to_string(stock.capacity));
    if (lookup(a.public_state,"order") != r.orders || lookup(a.public_resource,"stock") != r.stock)
        return bad("application","visible order states and stock","missing or substituted observation");
    for (const auto& name : {"order","supply"}) {
        const Port target{name == Text("order") ? r.orders : r.warehouse,name};
        const auto i = a.external.find(name);
        if (i == a.external.end() || !(i->second == target)) return bad(target.component,name,"incorrect root ingress");
    }
    const auto& w = a.components.at(r.warehouse);
    const auto& o = a.components.at(r.orders);
    if (o.initial != "new" || !o.states.count("pending") || !o.states.count("done") || !o.states.count("failed"))
        return bad(r.orders,"new,pending,done,failed, initial new",o.initial);
    const std::vector<std::tuple<const std::map<Id,Id>*,Id,Id>> types{
        {&w.inputs,"supply","stock.supply2"}, {&w.inputs,"ask","stock.request1"},
        {&w.outputs,"grant","stock.issued1"}, {&w.outputs,"deny","stock.refused"},
        {&o.inputs,"order","order.create"}, {&o.inputs,"grant","stock.issued1"},
        {&o.inputs,"deny","stock.refused"}, {&o.outputs,"ask","stock.request1"}};
    for (const auto& [ports,id,t] : types)
        if (lookup(*ports,id) != t) return bad("application",id+" type "+t,lookup(*ports,id));
    // The monitor's fair-delivery argument uses these exact producer/consumer pairs.
    for (const auto& [src,dst] : std::vector<std::pair<Port,Port>>{
             {{r.orders,"ask"},{r.warehouse,"ask"}}, {{r.warehouse,"grant"},{r.orders,"grant"}},
             {{r.warehouse,"deny"},{r.orders,"deny"}}}) {
        const auto found = a.wires.find(src);
        if (found == a.wires.end() || !(found->second == dst))
            return bad(src.component,endpoint(src)+">"+endpoint(dst),"incorrect service route");
    }
    return {};
}

// Reference transition uses the declarative row and durable tuple set directly.
// Its successor is cross-checked with the executable transition on every reachable edge.
Config reference_step(const App& a,const Config& before,const Action& e,const Port& p) {
    const auto& c = a.components.at(p.component);
    const auto& state = before.local.at(c.id).at(e.key);
    const int amount = c.resource == "-" ? 0 : before.stock.at(c.resource);
    const auto& row = c.strategy.at({p.port,state,amount});
    Config next = before;
    next.local.at(c.id).at(e.key) = row.state;
    if (c.resource != "-") next.stock.at(c.resource) = row.amount;
    if (row.output != "-") next.emitted.insert({c.id,row.output,e.key});
    return next;
}

std::vector<Action> available(const App& a,const Config& state) {
    std::vector<Action> choices;
    for (const auto& input : a.external) for (int key : {0,1})
        choices.push_back({true,"",input.first,key});
    for (const auto& m : state.emitted)
        choices.push_back({false,m.component,m.port,m.key});
    return choices;
}

std::set<Message> service_messages(const Roles& r,const Config& c) {
    std::set<Message> values;
    for (const auto& m : c.emitted)
        if ((m.component == r.orders && m.port == "ask") ||
            (m.component == r.warehouse && (m.port == "grant" || m.port == "deny"))) values.insert(m);
    return values;
}

Text public_state_text(const Roles& r,const Config& c) {
    const auto& orders = c.local.at(r.orders);
    std::ostringstream out;
    out << "stock=" << c.stock.at(r.stock) << " order0=" << orders[0] << " order1=" << orders[1] << " durable=";
    for (const auto& m : service_messages(r,c)) out << m.component << '.' << m.port << '(' << m.key << ") ";
    return out.str();
}

Check obligation(const Config& before,const Action& event,const Port& dest,const Config& after,const Roles& r) {
    const int key = event.key, amount = before.stock.at(r.stock);
    int low = amount, high = amount;
    auto statuses = before.local.at(r.orders);
    auto messages = service_messages(r,before);
    const Message ask{r.orders,"ask",key}, grant{r.warehouse,"grant",key}, deny{r.warehouse,"deny",key};
    Text contract = "root.isolation", wanted = "no other public effect";
    if (event.external && event.port == "supply") {
        low += (amount < 2 ? 1 : 0);
        high = 2;
        contract = "root.replenishment";
        wanted = "fresh supply raises stock to "+std::to_string(low)+".."+std::to_string(high)+" with orders unchanged";
    } else if (event.external && event.port == "order") {
        if (statuses[key] == "new") {
            statuses[key] = "pending";
            messages.insert(ask);
            contract = "root.request";
            wanted = "pending order and durable matching request";
        } else {
            contract = "root.duplicate-order";
            wanted = "same order and original request, no extra effects";
        }
    } else if (!event.external && event.component == r.orders && event.port == "ask") {
        if (!messages.count(grant) && !messages.count(deny)) {
            contract = "root.positive-service";
            if (amount > 0) {
                --low; --high;
                messages.insert(grant);
                wanted = "issue exactly one, stock="+std::to_string(low)+" and publish grant("+std::to_string(key)+")";
            } else {
                messages.insert(deny);
                wanted = "empty stock stays zero and durable deny("+std::to_string(key)+")";
            }
        } else {
            contract = "root.duplicate-request";
            wanted = "preserve recorded decision and stock";
        }
    } else if (!event.external && event.component == r.warehouse && (event.port == "grant" || event.port == "deny")) {
        contract = "root.confirmation";
        if (statuses[key] == "pending") {
            statuses[key] = event.port == "grant" ? "done" : "failed";
            wanted = "settle only matching pending order to "+statuses[key];
        } else {
            contract = "root.duplicate-result";
            wanted = "matching terminal order unchanged";
        }
    }
    const int actual_amount = after.stock.at(r.stock);
    if (actual_amount >= low && actual_amount <= high && statuses == after.local.at(r.orders)
        && messages == service_messages(r,after)) return {};
    const Text source = event.external ? "external."+event.port : event.component+"."+event.port;
    return Problem{contract,dest.component,source+">"+endpoint(dest)+">resource:"+r.stock+">"+contract,
                   wanted,public_state_text(r,after)};
}

using ViewSchema = std::vector<std::pair<Text,std::set<Text>>>;
ViewSchema view_schema(const App& a) {
    ViewSchema result;
    for (const auto& [alias,id] : a.public_state)
        for (int k : {0,1}) result.emplace_back(alias+"["+std::to_string(k)+"]=",a.components.at(id).states);
    for (const auto& [alias,id] : a.public_resource) {
        std::set<Text> values;
        for (int n = 0; n <= a.resources.at(id).capacity; ++n) values.insert(std::to_string(n));
        result.emplace_back(alias+"=",std::move(values));
    }
    return result;
}

bool valid_view(const ViewSchema& schema,const Text& view) {
    if (schema.empty()) return view == "-";
    std::size_t from = 0;
    for (std::size_t i = 0; i < schema.size(); ++i) {
        const auto delimiter = view.find(',',from);
        if ((delimiter == Text::npos) != (i+1 == schema.size())) return false;
        const auto value = view.substr(from,delimiter == Text::npos ? Text::npos : delimiter-from);
        const auto& [prefix,allowed] = schema[i];
        if (value.compare(0,prefix.size(),prefix) || !allowed.count(value.substr(prefix.size()))) return false;
        if (delimiter != Text::npos) from = delimiter+1;
    }
    return true;
}

Check table_structure(const App& a) {
    const auto schema = view_schema(a);
    std::set<Text> labels;
    for (int key : {0,1}) {
        for (const auto& [name,p] : a.external) labels.insert(action_text({true,"",name,key}));
        for (const auto& [src,dst] : a.wires) labels.insert(action_text({false,src.component,src.port,key}));
    }
    auto invalid = [&](const Text& view) -> Check {
        return Problem{"root.table.schema","application","public-projection>root.table","canonical declared observation",view};
    };
    for (const auto& v : a.root_initial) if (!valid_view(schema,v)) return invalid(v);
    for (const auto& [selector,results] : a.root_edges) {
        if (!valid_view(schema,selector.first)) return invalid(selector.first);
        if (!labels.count(selector.second)) return Problem{"root.table.action","application","ports>root.table",
            "existing input or routed delivery with legal correlation key",selector.second};
        for (const auto& v : results) if (!valid_view(schema,v)) return invalid(v);
    }
    return {};
}

Text alternatives(const std::set<Text>& values) {
    std::ostringstream out;
    for (const auto& v : values) out << '{' << v << "} ";
    return out.str();
}

Check table_obligation(const App& a,const Config& before,const Action& event,const Port& dest,const Config& next) {
    const Text from = view_key(a,before), action = action_text(event), to = view_key(a,next);
    const auto match = a.root_edges.find({from,action});
    if (match != a.root_edges.end() && match->second.count(to)) return {};
    const auto expected = match == a.root_edges.end() ? "no transition authorized by table" : alternatives(match->second);
    return Problem{"root.table.transition",dest.component,action+">"+endpoint(dest)+">root.table.transition",
        "before="+from+" event="+action+" allowed="+expected,"after="+to};
}

struct Node {
    Config config;
    std::size_t parent;
    Text via;
};
Text schedule(const std::vector<Node>& nodes,std::size_t pos,const Text& last) {
    std::vector<Text> actions{last};
    while (pos) {
        actions.push_back(nodes[pos].via);
        pos = nodes[pos].parent;
    }
    std::ostringstream out;
    for (auto it = actions.rbegin(); it != actions.rend(); ++it) {
        if (it != actions.rbegin()) out << " | ";
        out << *it;
    }
    return out.str();
}

Finding bounded(const App& a,std::size_t count,std::size_t checks,std::size_t limit) {
    return {"INCONCLUSIVE","contract="+a.root+" reason=state-limit states="+std::to_string(count)+
        " transitions="+std::to_string(checks)+" limit="+std::to_string(limit)};
}

} // namespace

Finding local(const App& app,const std::string& component) {
    if (const auto p = inspect_local(app,component)) return failure(*p);
    return {"PROVED","contract=local."+component+" component="+component+
        " rows="+std::to_string(app.components.at(component).strategy.size())+" coverage=all-local-inputs"};
}

Finding validate(const App& a,std::size_t bound) {
    if (const auto p = structure(a)) return failure(*p);
    const bool table = a.root == "observation-table-1";
    const Roles roles{lookup(a.roles,"warehouse"),lookup(a.roles,"orders"),lookup(a.roles,"stock")};
    if (table) {
        if (const auto p = table_structure(a)) return failure(*p);
    } else if (a.root == "warehouse-orders-1") {
        if (!a.root_initial.empty() || !a.root_edges.empty())
            return {"INCONCLUSIVE","contract="+a.root+" reason=unsupported-additional-root-obligations"};
        if (const auto p = bindings(a,roles)) return failure(*p);
        if (a.public_state.size() != 1 || a.public_resource.size() != 1)
            return {"INCONCLUSIVE","contract="+a.root+" reason=unsupported-public-observation"
                   " supported=[state:order resource:stock]"};
    } else return {"INCONCLUSIVE","contract="+a.root+" reason=unknown-root-profile"};
    if (!bound) return bounded(a,0,0,bound);

    Config start;
    for (const auto& [id,c] : a.components) start.local[id] = {c.initial,c.initial};
    for (const auto& [id,r] : a.resources) start.stock[id] = r.initial;
    if (!(initial(a) == start))
        return failure({"execution.initial","application","model>initial","declared start and empty durable messages","executor differs"});
    if (table && !a.root_initial.count(view_key(a,start)))
        return failure({"root.table.initial","application","initial>public-projection>root.table.initial",
                        "allowed initial views "+alternatives(a.root_initial),view_key(a,start)});
    std::set<Config> seen{start};
    std::vector<Node> fifo{{start,0,""}};
    std::size_t transitions = 0;
    for (std::size_t at=0; at < fifo.size(); ++at) {
        // Enqueue may reallocate fifo while the current node is expanded.
        const Config current = fifo[at].config;
        const auto choices = available(a,current);
        std::set<Text> reference,physical;
        for (const auto& e : choices) reference.insert(action_text(e));
        for (const auto& e : enabled(a,current)) physical.insert(action_text(e));
        if (reference != physical)
            return failure({"execution.schedule","application","outbox>scheduler","all and only external inputs and emitted deliveries","executor differs"},
                           at ? schedule(fifo,fifo[at].parent,fifo[at].via) : "epsilon");
        for (const Action& e : choices) {
            const Port& destination = e.external ? a.external.at(e.port) : a.wires.at({e.component,e.port});
            const auto expected = reference_step(a,current,e,destination);
            ++transitions;
            if (!(advance(a,current,e) == expected))
                return failure({"execution.transition",destination.component,endpoint(destination)+">executor",
                                "tuple-table successor","executor differs"},schedule(fifo,at,action_text(e)));
            const auto p = table ? table_obligation(a,current,e,destination,expected)
                                 : obligation(current,e,destination,expected,roles);
            if (p)
                return failure(*p,schedule(fifo,at,action_text(e)));
            if (seen.insert(expected).second) {
                if (fifo.size() >= bound) return bounded(a,fifo.size(),transitions,bound);
                fifo.push_back({expected,at,action_text(e)});
            }
        }
    }
    return {"PROVED","contract="+a.root+" states="+std::to_string(fifo.size())+
        " transitions="+std::to_string(transitions)+" schedules=all-finite-prefixes keys=2"+
        (table ? " property=observable-safety" : " service=two-milestones-under-eventual-delivery")};
}

namespace {
using Graph = std::map<Text,std::set<Text>>;
Text comp(const Id& id) {return "component:"+id;}
Text guarantee(const Id& id) {return "contract:"+id;}
Text res(const Id& id) {return "resource:"+id;}
Text wire(const Port& from,const Port& to) {return "wire:"+endpoint(from)+">"+endpoint(to);}

Graph graph(const App& a) {
    Graph g;
    for (const auto& [id,c] : a.components) {
        g[comp(id)].insert(guarantee(id));
        if (c.resource != "-") g[res(c.resource)].insert(comp(id));
    }
    for (const auto& [id,r] : a.resources)
        g[comp(r.owner)].insert(res(id));
    for (const auto& [from,to] : a.wires) {
        const auto edge = wire(from,to);
        g[guarantee(from.component)].insert(edge);
        g[edge].insert(comp(to.component));
    }
    for (const auto& [ext,p] : a.external)
        g["ingress:"+ext].insert(comp(p.component));
    for (const auto& [alias,id] : a.public_state)
        g[comp(id)].insert("root:root.observation");
    for (const auto& [alias,id] : a.public_resource)
        g[res(id)].insert("root:root.observation");
    if (a.root == "observation-table-1") {
        g["root:root.observation"].insert("root:root.table.initial");
        g["root:root.observation"].insert("root:root.table.transition");
        for (const auto& [id,c] : a.components) g[guarantee(id)].insert("root:root.table.transition");
    }
    if (a.root == "warehouse-orders-1") {
        const auto wh = lookup(a.roles,"warehouse"), ord = lookup(a.roles,"orders"), stock = lookup(a.roles,"stock");
        for (const auto& id : {comp(wh),res(stock)}) {
            g[id].insert("root:root.replenishment");
            g[id].insert("root:root.duplicate-request");
            g[id].insert("root:root.positive-service");
        }
        for (const Text name : {"request","confirmation","duplicate-order","duplicate-result","positive-service"})
            g[comp(ord)].insert("root:root."+name);
    }
    return g;
}

std::set<Id> components_in(const App& a,const App& b) {
    std::set<Id> ids;
    for (const auto& item : a.components) ids.insert(item.first);
    for (const auto& item : b.components) ids.insert(item.first);
    return ids;
}
bool same_boundary(const Component& a,const Component& b) {
    return a.inputs == b.inputs && a.outputs == b.outputs && a.states == b.states && a.resource == b.resource;
}
} // namespace

std::string dependencies(const App& a) {
    std::ostringstream out;
    for (const auto& [from,dests] : graph(a))
        for (const auto& to : dests) out << from << " -> " << to << '\n';
    return out.str();
}

std::string impact(const App& before,const App& after) {
    Graph union_graph = graph(before);
    for (const auto& [node,edges] : graph(after)) union_graph[node].insert(edges.begin(),edges.end());
    std::set<Text> reached;
    std::ostringstream out;
    for (const auto& id : components_in(before,after)) {
        auto left = before.components.find(id), right = after.components.find(id);
        auto changed = [&](const Text& kind) {
            out << "change=" << kind << " component=" << id << '\n';
            reached.insert(comp(id));
        };
        if (left == before.components.end()) {changed("added"); continue;}
        if (right == after.components.end()) {changed("removed"); continue;}
        const auto& a = left->second;
        const auto& b = right->second;
        if (!same_boundary(a,b)) changed("boundary");
        if (a.strategy != b.strategy || a.initial != b.initial) changed("strategy");
        if (a.contract != b.contract) changed("contract");
    }
    std::set<Id> resources;
    for (const auto& item : before.resources) resources.insert(item.first);
    for (const auto& item : after.resources) resources.insert(item.first);
    for (const auto& id : resources) {
        auto l=before.resources.find(id), r=after.resources.find(id);
        if (l != before.resources.end() && r != after.resources.end() &&
            std::tie(l->second.owner,l->second.initial,l->second.capacity) ==
            std::tie(r->second.owner,r->second.initial,r->second.capacity)) continue;
        out << "change=resource resource=" << id << '\n';
        reached.insert(res(id));
        if (l != before.resources.end()) reached.insert(comp(l->second.owner));
        if (r != after.resources.end()) reached.insert(comp(r->second.owner));
    }
    auto changed_edges = [&](const App& a,const App& b,const char* sign) {
        for (const auto& [from,to] : a.wires) {
            auto it=b.wires.find(from);
            if (it!=b.wires.end() && it->second==to) continue;
            out << "change=connection " << sign << '=' << endpoint(from) << '>' << endpoint(to) << '\n';
            reached.insert(wire(from,to)); reached.insert(comp(from.component)); reached.insert(comp(to.component));
        }
        for (const auto& [in,to] : a.external) {
            auto it=b.external.find(in);
            if (it!=b.external.end() && it->second==to) continue;
            out << "change=ingress " << sign << '=' << in << '>' << endpoint(to) << '\n';
            reached.insert("ingress:"+in); reached.insert(comp(to.component));
        }
    };
    changed_edges(before,after,"old");
    changed_edges(after,before,"new");
    if (before.root_initial != after.root_initial || before.root_edges != after.root_edges) {
        out << "change=root-relation\n";
        reached.insert("root:root.table.initial");
        reached.insert("root:root.table.transition");
    }
    if (before.root != after.root || before.roles != after.roles ||
        before.public_state != after.public_state || before.public_resource != after.public_resource) {
        out << "change=root old=" << before.root << " new=" << after.root << '\n';
        reached.insert("root:root.boundary");
        for (const auto* a : {&before,&after}) {
            for (const auto& [role,id] : a->roles) {
                if (a->components.count(id)) reached.insert(comp(id));
                if (a->resources.count(id)) reached.insert(res(id));
            }
            for (const auto& item : a->public_state) reached.insert(comp(item.second));
            for (const auto& item : a->public_resource) reached.insert(res(item.second));
        }
    }
    std::deque<Text> queue(reached.begin(),reached.end());
    while (!queue.empty()) {
        const auto from = queue.front(); queue.pop_front();
        for (const auto& to : union_graph[from])
            if (reached.insert(to).second) queue.push_back(to);
    }
    if (reached.empty()) return "change=none\n";
    for (const auto& node : reached) {
        const auto pos = node.find(':');
        const auto type = node.substr(0,pos), name = node.substr(pos+1);
        if (type=="component") out << "affected=" << name << '\n';
        else if (type=="resource") out << "resource=" << name << '\n';
        else if (type=="contract") out << "recheck-contract=" << name << '\n';
        else if (type=="root") out << "obligation=" << name << '\n';
    }
    return out.str();
}
} // namespace aura
