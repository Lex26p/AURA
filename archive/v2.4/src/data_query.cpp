#include "data_query.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace aura::adf {
namespace {
using Obj=Value::Object;
using Arr=Value::List;
using Int=std::int64_t;
using Table=std::map<Text,Row>;
constexpr std::size_t max_keys=16, max_nodes=128, max_depth=16, max_groups=65536;
constexpr Int max_page=1000;

void check(bool test,const Text& reason) {
    if(!test)throw std::runtime_error("data query: "+reason);
}
template<class T> const T& read(const Value& v,const char* label) {
    const auto* p=std::get_if<T>(&v.data);
    if(!p)throw std::runtime_error(Text("data query: unexpected type for ")+label);
    return *p;
}
const Value& field(const Obj& o,const Text& name) {
    const auto i=o.find(name);
    check(i!=o.end(),"missing "+name);
    return i->second;
}
void keys(const Obj& o,const std::set<Text>& allowed) {
    for(const auto& entry:o)check(allowed.count(entry.first)!=0,"unknown option "+entry.first);
}
Int integer_option(const Obj& o,const Text& name,Int fallback) {
    const auto it=o.find(name);
    return it==o.end()?fallback:read<Int>(it->second,name.c_str());
}

struct Hop { Text field; Text entity; };
struct Path {
    Text name;
    Text type;
    std::vector<Hop> hops;
};
struct Expr {
    Text op;
    Path path;
    Value literal;
    std::vector<Expr> children;
};
struct Sort {
    Path path;
    bool desc;
};
struct Plan {
    Text entity;
    std::set<Text> entities;
    std::optional<Expr> predicate;
    std::vector<Sort> order;
    std::vector<Path> select, group, sum;
    Int limit=100, offset=0;
    bool aggregated=false;
};

Path path_for(const Database& db,Plan& plan,const Value& input) {
    Path p;
    p.name=read<Text>(input,"field path");
    check(p.name.size()<=384,"field path too long");
    auto entity=plan.entity;
    std::size_t start=0;
    for(;;){
        const auto dot=p.name.find('.',start);
        const auto part=p.name.substr(start,dot-start);
        check(!part.empty() && p.hops.size()<5,"invalid or excessively deep field path");
        plan.entities.insert(entity);
        Text next;
        if(part=="id")p.type="Text";
        else if(part=="rev")p.type="Int";
        else{
            const auto& fields=db.entities.at(entity).fields;
            const auto it=fields.find(part);
            check(it!=fields.end(),"unknown field "+entity+"."+part);
            p.type=it->second.type;
            if(p.type=="Ref")next=it->second.target;
        }
        p.hops.push_back({part,next});
        if(dot==Text::npos)return p;
        check(!next.empty(),"path traverses a non-reference "+part);
        entity=next;
        start=dot+1;
    }
}
const Value* lookup(const Database& db,const Row& root,const Path& path) {
    const Row* row=&root;
    for(std::size_t i=0;i<path.hops.size();++i){
        const auto& hop=path.hops[i];
        const auto found=row->find(hop.field);
        if(found==row->end())return nullptr;
        if(i+1==path.hops.size())return &found->second;
        const auto& parent=db.rows.at(hop.entity);
        const auto linked=parent.find(read<Text>(found->second,"reference"));
        check(linked!=parent.end(),"dangling reference in validated database");
        row=&linked->second;
    }
    return nullptr;
}
bool right_type(const Text& type,const Value& v) {
    if(type=="Int")return std::holds_alternative<Int>(v.data);
    if(type=="Bool")return std::holds_alternative<bool>(v.data);
    return (type=="Text" || type=="Ref") && std::holds_alternative<Text>(v.data);
}
Expr expression(const Database& db,Plan& plan,const Value& raw,std::size_t depth,std::size_t& nodes) {
    check(depth<=max_depth && ++nodes<=max_nodes,"predicate too complex");
    const auto& a=read<Arr>(raw,"predicate");
    check(!a.empty(),"empty predicate");
    Expr e;
    e.op=read<Text>(a.front(),"operator");
    if(e.op=="and" || e.op=="or" || e.op=="not"){
        check(e.op=="not"?a.size()==2:a.size()>=3,"invalid boolean arity");
        for(std::size_t i=1;i<a.size();++i)e.children.push_back(expression(db,plan,a[i],depth+1,nodes));
        return e;
    }
    static const std::set<Text> ops={"eq","ne","lt","le","gt","ge","prefix","contains","exists"};
    check(ops.count(e.op)!=0,"unknown operator "+e.op);
    check(e.op=="exists"?a.size()==2:a.size()==3,"invalid predicate arity");
    e.path=path_for(db,plan,a[1]);
    if(e.op=="exists")return e;
    check(right_type(e.path.type,a[2]),"literal does not match "+e.path.name);
    if(e.op=="prefix" || e.op=="contains")check(e.path.type=="Text","text search requires Text");
    e.literal=a[2];
    return e;
}
std::vector<Path> paths(const Database& db,Plan& plan,const Value& v) {
    const auto& a=read<Arr>(v,"field list");
    check(a.size()<=max_keys,"too many fields");
    std::vector<Path> out;
    std::set<Text> seen;
    for(const auto& item:a){
        auto path=path_for(db,plan,item);
        check(seen.insert(path.name).second,"duplicate field "+path.name);
        out.push_back(std::move(path));
    }
    return out;
}
Plan compile(const Database& db,const Value& raw) {
    const auto& o=read<Obj>(raw,"query");
    keys(o,{"from","where","select","order","limit","offset","snapshot","group"});
    Plan p;
    p.entity=read<Text>(field(o,"from"),"from");
    check(db.entities.count(p.entity)!=0,"unknown entity "+p.entity);
    p.entities.insert(p.entity);
    p.offset=integer_option(o,"offset",0);
    p.limit=integer_option(o,"limit",100);
    check(p.offset>=0 && p.limit>=1 && p.limit<=max_page,"invalid pagination");
    check(!p.offset || o.count("snapshot"),"subsequent pages require snapshot");
    check(integer_option(o,"snapshot",db.sequence)==db.sequence,"stale snapshot");
    if(o.count("where")){
        std::size_t nodes=0;
        p.predicate=expression(db,p,o.at("where"),1,nodes);
    }
    std::map<Text,Text> group_fields;
    if(o.count("group")){
        p.aggregated=true;
        const auto& g=read<Obj>(o.at("group"),"group");
        keys(g,{"by","sum"});
        p.group=paths(db,p,field(g,"by"));
        if(g.count("sum"))p.sum=paths(db,p,g.at("sum"));
        group_fields.emplace("count","Int");
        for(const auto& k:p.group)
            check(group_fields.emplace(k.name,k.type).second,"ambiguous group column "+k.name);
        for(const auto& k:p.sum){
            check(k.type=="Int","sum requires Int");
            check(group_fields.emplace("sum."+k.name,"Int").second,"ambiguous sum column");
        }
    }
    if(o.count("select")){
        check(!p.aggregated,"group defines its own output fields");
        p.select=paths(db,p,o.at("select"));
        check(!p.select.empty(),"empty projection");
    }
    if(o.count("order")){
        const auto& sort=read<Arr>(o.at("order"),"order");
        check(!sort.empty() && sort.size()<=max_keys,"invalid sort length");
        std::set<Text> seen;
        for(const auto& entry:sort){
            const auto& pair=read<Arr>(entry,"sort key");
            check(pair.size()==2,"sort requires field and direction");
            const auto& key=read<Text>(pair[0],"sort column");
            const auto& dir=read<Text>(pair[1],"sort direction");
            check(seen.insert(key).second && (dir=="asc" || dir=="desc"),"invalid sort key");
            if(!p.aggregated)p.order.push_back({path_for(db,p,pair[0]),dir=="desc"});
            else{
                check(group_fields.count(key)!=0,"unavailable grouped sort key");
                p.order.push_back({Path{key,group_fields.at(key),{}},dir=="desc"});
            }
        }
    }
    return p;
}

template<class T> int cmp(const T& a,const T& b) {return a<b?-1:(b<a?1:0);}
int compare(const Value* a,const Value* b) {
    if(!a || !b)return a?1:(b?-1:0);
    if(const auto* n=std::get_if<Int>(&a->data))return cmp(*n,std::get<Int>(b->data));
    if(const auto* s=std::get_if<Text>(&a->data))return cmp(*s,std::get<Text>(b->data));
    return cmp(std::get<bool>(a->data),std::get<bool>(b->data));
}
bool matches(const Database& db,const Row& row,const Expr& e) {
    if(e.op=="and"){
        for(const auto& c:e.children)if(!matches(db,row,c))return false;
        return true;
    }
    if(e.op=="or"){
        for(const auto& c:e.children)if(matches(db,row,c))return true;
        return false;
    }
    if(e.op=="not")return !matches(db,row,e.children[0]);
    const Value* v=lookup(db,row,e.path);
    if(e.op=="exists")return v!=nullptr;
    if(!v)return false;
    if(e.op=="contains" || e.op=="prefix"){
        const auto& hay=std::get<Text>(v->data);
        const auto& needle=std::get<Text>(e.literal.data);
        return e.op=="contains"?hay.find(needle)!=Text::npos:hay.compare(0,needle.size(),needle)==0;
    }
    const int c=compare(v,&e.literal);
    if(e.op=="eq")return c==0;
    if(e.op=="ne")return c!=0;
    if(e.op=="lt")return c<0;
    if(e.op=="le")return c<=0;
    if(e.op=="gt")return c>0;
    return c>=0;
}
struct Candidates {
    Text explain="scan";
    std::size_t cost;
    const Row* single=nullptr;
    const std::set<Text>* postings=nullptr;
};
void choose(const Database& db,const Plan& p,const Expr& e,Candidates& best) {
    if(e.op=="and"){
        for(const auto& child:e.children)choose(db,p,child,best);
        return;
    }
    if(e.op!="eq" || e.path.hops.size()!=1)return;
    const Text& f=e.path.name;
    if(f=="id"){
        const auto& table=db.rows.at(p.entity);
        const auto it=table.find(std::get<Text>(e.literal.data));
        const std::size_t cost=it!=table.end()?1:0;
        if(cost<=best.cost)best={"id",cost,it!=table.end()?&it->second:nullptr,nullptr};
    }else if(f!="rev" && db.entities.at(p.entity).fields.at(f).indexed){
        const auto& hits=index_lookup(db,p.entity,f,e.literal);
        if(hits.size()<best.cost || (hits.size()==best.cost && best.explain=="scan"))
            best={"index:"+f,hits.size(),nullptr,&hits};
    }
}
const Value* member(const Obj& row,const Text& name) {
    const auto it=row.find(name);
    return it==row.end()?nullptr:&it->second;
}
using GroupKey=std::vector<const Value*>;
struct KeyLess {
    bool operator()(const GroupKey& a,const GroupKey& b)const {
        for(std::size_t i=0;i<a.size();++i){
            const int c=compare(a[i],b[i]);
            if(c)return c<0;
        }
        return false;
    }
};
void add(Int& sum,Int n) {
    const auto hi=std::numeric_limits<Int>::max(),lo=std::numeric_limits<Int>::min();
    check((n<=0 || sum<=hi-n) && (n>=0 || sum>=lo-n),"integer sum overflow");
    sum+=n;
}
struct Tally {
    Int count=0;
    std::vector<Int> sums;
};
} // namespace

std::set<Text> query_entities(const Database& db,const Value& raw) {return compile(db,raw).entities;}

Value query(const Database& db,const Value& raw) {
    const auto p=compile(db,raw);
    const auto& table=db.rows.at(p.entity);
    Candidates candidates{"scan",table.size(),nullptr,nullptr};
    if(p.predicate)choose(db,p,*p.predicate,candidates);
    std::vector<const Row*> matches_rows;
    std::map<GroupKey,Tally,KeyLess> groups;
    if(p.aggregated && p.group.empty())groups.emplace(GroupKey{},Tally{0,std::vector<Int>(p.sum.size())});
    Int examined=0, matched=0;
    auto visit=[&](const Row& r){
        ++examined;
        if(p.predicate && !matches(db,r,*p.predicate))return;
        ++matched;
        if(!p.aggregated){matches_rows.push_back(&r);return;}
        GroupKey key;
        for(const auto& col:p.group)key.push_back(lookup(db,r,col));
        auto [it,inserted]=groups.try_emplace(std::move(key));
        if(inserted){
            check(groups.size()<=max_groups,"group budget exceeded");
            it->second.sums.resize(p.sum.size());
        }
        ++it->second.count;
        for(std::size_t i=0;i<p.sum.size();++i){
            const auto* n=lookup(db,r,p.sum[i]);
            if(n)add(it->second.sums[i],std::get<Int>(n->data));
        }
    };
    if(candidates.postings){
        for(const auto& id:*candidates.postings)visit(table.at(id));
    }else if(candidates.explain=="id"){
        if(candidates.single)visit(*candidates.single);
    }else{
        for(const auto& r:table)visit(r.second);
    }
    // Group iteration already has canonical tuple order; stable_sort preserves it for ties.
    std::vector<Row> group_rows;
    if(p.aggregated){
        group_rows.reserve(groups.size());
        for(const auto& g:groups){
            Row row{{"count",Value(g.second.count)}};
            for(std::size_t i=0;i<p.group.size();++i)if(g.first[i])row.emplace(p.group[i].name,*g.first[i]);
            for(std::size_t i=0;i<p.sum.size();++i)row.emplace("sum."+p.sum[i].name,Value(g.second.sums[i]));
            group_rows.push_back(std::move(row));
        }
        for(const auto& row:group_rows)matches_rows.push_back(&row);
    }
    if(!p.order.empty())std::stable_sort(matches_rows.begin(),matches_rows.end(),[&](const Row* a,const Row* b){
        for(const auto& k:p.order){
            const auto* av=p.aggregated?member(*a,k.path.name):lookup(db,*a,k.path);
            const auto* bv=p.aggregated?member(*b,k.path.name):lookup(db,*b,k.path);
            const int c=compare(av,bv);
            if(c)return k.desc?c>0:c<0;
        }
        return false;
    });
    const Int total=static_cast<Int>(matches_rows.size());
    const auto start=std::min(p.offset,total);
    const auto end=start+std::min(p.limit,total-start);
    Arr page;
    std::size_t bytes=512;
    for(Int i=start;i<end;++i){
        const auto& r=*matches_rows[static_cast<std::size_t>(i)];
        Row projected;
        if(p.select.empty())projected=r;
        else for(const auto& k:p.select)if(const auto* v=lookup(db,r,k))projected.emplace(k.name,*v);
        Value item(std::move(projected));
        bytes+=json(item).size()+1;
        check(bytes<=max_json_bytes,"result byte budget exceeded; reduce limit or select fewer fields");
        page.push_back(std::move(item));
    }
    Obj result{{"snapshot",Value(db.sequence)},{"plan",Value(candidates.explain)},{"examined",Value(examined)},
               {"matched",Value(matched)},{"total",Value(total)},{"rows",Value(std::move(page))}};
    if(end<total)result.emplace("nextOffset",Value(end));
    return Value(std::move(result));
}
} // namespace aura::adf
