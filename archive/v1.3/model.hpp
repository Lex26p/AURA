#pragma once
#include <array>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace aura {
using Id = std::string;
using Text = std::string;
struct Key {
    Id input, state;
    int amount;
    bool operator<(const Key& k) const {return std::tie(input,state,amount)<std::tie(k.input,k.state,k.amount);}
    bool operator==(const Key& k) const {return std::tie(input,state,amount)==std::tie(k.input,k.state,k.amount);}
};
struct Effect {
    Id state;
    int amount;
    Id output;
    bool operator<(const Effect& e) const {return std::tie(state,amount,output)<std::tie(e.state,e.amount,e.output);}
    bool operator==(const Effect& e) const {return std::tie(state,amount,output)==std::tie(e.state,e.amount,e.output);}
};
struct Component {
    Id id, initial, resource;
    std::map<Id,Id> inputs,outputs;
    std::set<Id> states;
    std::map<Key,Effect> strategy;
    std::map<Key,std::set<Effect>> contract;
};
struct Resource { Id owner; int initial,capacity; };
struct Port {
    Id component,port;
    bool operator<(const Port& p) const {return std::tie(component,port)<std::tie(p.component,p.port);}
    bool operator==(const Port& p) const {return component==p.component && port==p.port;}
};
struct App {
    Id root="warehouse-orders-1";
    std::map<Id,Component> components;
    std::map<Id,Resource> resources;
    std::map<Port,Port> wires;
    std::map<Id,Port> external;
    std::map<Id,Id> roles, public_state, public_resource;
    std::set<Text> root_initial;
    std::map<std::pair<Text,Text>,std::set<Text>> root_edges;
};
struct Message {
    Id component,port;
    int key;
    bool operator<(const Message& m) const {return std::tie(component,port,key)<std::tie(m.component,m.port,m.key);}
    bool operator==(const Message& m) const {return component==m.component && port==m.port && key==m.key;}
};
struct Config {
    std::map<Id,std::array<Id,2>> local;
    std::map<Id,int> stock;
    std::set<Message> emitted;
    bool operator<(const Config& c) const {return std::tie(local,stock,emitted)<std::tie(c.local,c.stock,c.emitted);}
    bool operator==(const Config& c) const {return local==c.local && stock==c.stock && emitted==c.emitted;}
};
struct Action { bool external; Id component,port; int key; };
Text encode(const App&);
App decode(const Text&);
Text component_text(const Component&);
Config initial(const App&);
std::vector<Action> enabled(const App&,const Config&);
Config advance(const App&,const Config&,const Action&);
Text observe(const App&,const Config&);
Text view_key(const App&,const Config&);
Text action_text(const Action&);
Action parse_action(const Text&);
Text state_key(const Config&);
} // namespace aura
