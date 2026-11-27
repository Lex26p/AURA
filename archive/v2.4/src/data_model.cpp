#include "data_model.hpp"
#include <algorithm>
#include <deque>
#include <limits>
#include <stdexcept>

namespace aura::adf {
namespace {
using Obj=Value::Object;
using List=Value::List;
using Int=std::int64_t;
using Key=std::pair<Text,Text>;
void check(bool ok,const Text& error) {
    if(!ok)throw std::runtime_error("data: "+error);
}
template<typename T> const T& as(const Value& v,const char* context) {
    const auto* result=std::get_if<T>(&v.data);
    check(result!=nullptr,Text("wrong type for ")+context);
    return *result;
}
const Value& get(const Obj& o,const char* key) {
    auto it=o.find(key);check(it!=o.end(),Text("missing ")+key);return it->second;
}
const Text& word(const Obj& o,const char* key) {return as<Text>(get(o,key),key);}
Int number(const Obj& o,const char* key) {return as<Int>(get(o,key),key);}
bool flag(const Obj& o,const char* key,bool defaultValue) {
    auto it=o.find(key);return it==o.end()?defaultValue:as<bool>(it->second,key);
}
void keys(const Obj& o,std::initializer_list<const char*> allowed) {
    for(const auto& [k,v]:o)check(std::find(allowed.begin(),allowed.end(),k)!=allowed.end(),"unexpected key "+k);
}
void symbol(const Text& s) {
    auto letter=[](char c){return (c>='a' && c<='z') || (c>='A' && c<='Z') || c=='_';};
    check(!s.empty() && s.size()<=64 && letter(s.front()) &&
          std::all_of(s.begin(),s.end(),[&](char c){return letter(c) || (c>='0' && c<='9');}),"invalid schema name");
}
void identity(const Text& id) {
    check(!id.empty() && id.size()<=256 &&
          std::none_of(id.begin(),id.end(),[](unsigned char c){return c<32 || c==127;}),"invalid record ID");
    require_utf8(id);
}
void scalar(const Field& f,const Value& v) {
    if(f.type=="Text" || f.type=="Ref"){
        const auto& text=as<Text>(v,"text or reference");
        if(f.type=="Ref")identity(text);
        else {check(text.size()<=65536,"text exceeds 64 KiB");require_utf8(text);}
    }else if(f.type=="Int")(void)as<Int>(v,"integer field");
    else (void)as<bool>(v,"boolean field");
}
void valid_value(const Field& f,const Value& v) {
    scalar(f,v);
    check(f.allowed.empty() || std::find(f.allowed.begin(),f.allowed.end(),v)!=f.allowed.end(),"value outside enumeration");
}
Field parse_field(const Value& v) {
    const auto& o=as<Obj>(v,"field declaration");
    keys(o,{"type","target","onDelete","required","default","enum","index","unique"});
    Field f;
    f.type=word(o,"type");
    check(f.type=="Text" || f.type=="Int" || f.type=="Bool" || f.type=="Ref","unsupported type "+f.type);
    f.required=flag(o,"required",true);
    f.unique=flag(o,"unique",false);
    f.indexed=flag(o,"index",false) || f.unique || f.type=="Ref";
    if(f.type=="Ref"){
        f.target=word(o,"target");symbol(f.target);
        f.onDelete=o.count("onDelete")?word(o,"onDelete"):"restrict";
        check(f.onDelete=="restrict" || f.onDelete=="cascade","invalid delete rule");
    }else check(!o.count("target") && !o.count("onDelete"),"reference-only options for scalar");
    if(o.count("enum")){
        f.allowed=as<List>(get(o,"enum"),"enum");
        check(!f.allowed.empty() && f.allowed.size()<=256,"enum size");
        std::set<Text> seen;
        for(const auto& item:f.allowed){scalar(f,item);check(seen.insert(json(item)).second,"duplicate enum value");}
    }
    if(o.count("default")){f.defaultValue=get(o,"default");valid_value(f,*f.defaultValue);}
    return f;
}
Int version(const Value& schema){return number(as<Obj>(schema,"schema"),"version");}
Database compile(const Value& schema) {
    const auto& root=as<Obj>(schema,"schema");keys(root,{"version","entities"});
    check(version(schema)>0,"schema version must be positive");
    const auto& entries=as<Obj>(get(root,"entities"),"entities");
    check(!entries.empty() && entries.size()<=128,"entity count outside supported range");
    Database db;db.schema=schema;db.sequence=1;
    for(const auto& [name,value]:entries){
        symbol(name);
        const auto& declaration=as<Obj>(value,"entity declaration");keys(declaration,{"fields","unique"});
        const auto& fields=as<Obj>(get(declaration,"fields"),"fields");
        check(fields.size()<=128,"too many fields");
        auto& ent=db.entities[name];
        db.rows.try_emplace(name);
        db.indexes.try_emplace(name);
        for(const auto& [key,field]:fields){
            symbol(key);check(key!="id" && key!="rev","field collides with record metadata");
            auto parsed=parse_field(field);
            if(parsed.indexed)db.indexes.at(name).try_emplace(key);
            ent.fields.emplace(key,std::move(parsed));
        }
        if(declaration.count("unique")){
            const auto& groups=as<List>(get(declaration,"unique"),"compound unique keys");
            check(groups.size()<=32,"too many compound keys");
            std::set<std::set<Text>> distinct;
            for(const auto& g:groups){
                const auto& list=as<List>(g,"compound unique key");
                check(list.size()>=2 && list.size()<=8,"compound key width");
                std::vector<Text> members;
                std::set<Text> group;
                for(const auto& field:list){
                    const auto& key=as<Text>(field,"compound key member");
                    check(ent.fields.count(key) && group.insert(key).second,"invalid compound key member");
                    members.push_back(key);
                }
                check(distinct.insert(group).second,"repeated compound key");
                db.indexes.at(name).try_emplace("#"+std::to_string(ent.unique.size()));
                ent.unique.push_back(std::move(members));
            }
        }
    }
    for(const auto& [name,ent]:db.entities)for(const auto& [key,f]:ent.fields)
        if(f.type=="Ref")check(db.entities.count(f.target)!=0,"unknown reference target "+f.target);
    return db;
}
Int next_sequence(Int current) {
    check(current>=1 && current<(std::numeric_limits<Int>::max)(),"sequence exhausted");
    return current+1;
}
const Entity& definition(const Database& db,const Text& e){
    auto it=db.entities.find(e);check(it!=db.entities.end(),"unknown entity "+e);return it->second;
}
void defaults(const Entity& e,Row& row) {
    for(const auto& [key,f]:e.fields)
        if(!row.count(key) && f.defaultValue)row.emplace(key,*f.defaultValue);
}
void shape(const Entity& e,const Row& row,const Text& id,Int head) {
    identity(id);
    check(word(row,"id")==id,"row disagrees with ID key");
    const auto rev=number(row,"rev");check(rev>1 && rev<=head,"invalid row revision");
    for(const auto& [k,v]:row){
        if(k=="id" || k=="rev")continue;
        auto it=e.fields.find(k);check(it!=e.fields.end(),"unknown field "+k);
        valid_value(it->second,v);
    }
    for(const auto& [k,f]:e.fields)check(!f.required || row.count(k),"missing required field "+k);
}
template<class Visit> void memberships(const Entity& e,const Row& row,Visit visit) {
    for(const auto& [key,f]:e.fields){
        auto it=row.find(key);
        if(f.indexed && it!=row.end())visit(key,json(it->second),f.unique);
    }
    for(std::size_t i=0;i<e.unique.size();++i){
        List tuple;
        for(const auto& key:e.unique[i]){
            auto it=row.find(key);if(it==row.end())break;
            tuple.push_back(it->second);
        }
        if(tuple.size()==e.unique[i].size())visit("#"+std::to_string(i),json(Value(std::move(tuple))),true);
    }
}
void index_row(Database& db,const Text& entity,const Text& id,const Row& row,bool add){
    memberships(db.entities.at(entity),row,[&](const Text& key,const Text& group,bool){
        auto& index=db.indexes.at(entity).at(key);
        if(add)index[group].insert(id);
        else{
            auto it=index.find(group);
            check(it!=index.end() && it->second.erase(id)==1,"inconsistent index on "+entity+"."+key);
            if(it->second.empty())index.erase(it);
        }
    });
}
void replace(Database& db,const Key& key,const Row* row) {
    auto& table=db.rows.at(key.first);
    auto it=table.find(key.second);
    if(it!=table.end()){index_row(db,key.first,key.second,it->second,false);table.erase(it);}
    if(row){
        auto at=table.emplace(key.second,*row).first;
        index_row(db,key.first,key.second,at->second,true);
    }
}
void links_and_uniqueness(const Database& db,const Text& name,const Row& row) {
    const auto& ent=db.entities.at(name);
    for(const auto& [k,f]:ent.fields)if(f.type=="Ref" && row.count(k))
        check(db.rows.at(f.target).count(word(row,k.c_str()))!=0,"missing referenced record for "+name+"."+k);
    memberships(ent,row,[&](const Text& key,const Text& group,bool unique){
        if(unique)check(db.indexes.at(name).at(key).at(group).size()==1,"unique constraint "+name+"."+key);
    });
}
void compare_revision(const Row& row,const Obj& action) {
    check(number(action,"expect")==number(row,"rev"),"record revision conflict");
}
void metadata_free(const Row& values) {
    check(!values.count("id") && !values.count("rev"),"immutable record metadata");
}
Value outcome(Int seq,std::size_t changed,List generated={}) {
    return Value(Obj{{"sequence",Value(seq)},{"changed",Value(static_cast<Int>(changed))},{"generated",Value(std::move(generated))}});
}
}
Database make_database(const Value& schema) {
    check(version(schema)==1,"initial schema version must be 1");
    return compile(schema);
}
const IdSet& index_lookup(const Database& db,const Text& e,const Text& f,const Value& v) {
    static const IdSet empty;
    const auto& ent=definition(db,e);auto it=ent.fields.find(f);
    check(it!=ent.fields.end() && it->second.indexed,"no field index on "+e+"."+f);
    scalar(it->second,v);
    const auto& index=db.indexes.at(e).at(f);
    auto group=index.find(json(v));return group==index.end()?empty:group->second;
}
Value apply_transaction(Database& db,const Value& actions) {
    const auto& list=as<List>(actions,"actions");check(!list.empty() && list.size()<=100000,"transaction size");
    const Int seq=next_sequence(db.sequence);
    using Original=std::optional<Row>;
    std::map<Key,Original> undo;
    std::set<Key> explicitKeys, removal;
    List generated;
    auto remember=[&](const Key& key){
        if(undo.count(key))return;
        auto& table=db.rows.at(key.first);auto it=table.find(key.second);
        if(it==table.end())undo.emplace(key,std::nullopt);
        else undo.emplace(key,it->second);
    };
    try {
        for(std::size_t n=0;n<list.size();++n){
            const auto& a=as<Obj>(list[n],"action");
            const Text& op=word(a,"op");
            const Text& ent=word(a,"entity");
            const auto& schema=definition(db,ent);
            Text id;
            if(op=="create" && !a.count("id")){
                id="@"+std::to_string(seq)+"-"+std::to_string(n+1);
                generated.emplace_back(id);
            }else {
                id=word(a,"id");identity(id);
                check(op!="create" || id.front()!='@',"reserved generated ID");
            }
            const Key key{ent,id};
            check(explicitKeys.insert(key).second,"duplicate record target in transaction");
            const auto& table=db.rows.at(ent);
            auto it=table.find(id);
            if(op=="delete"){
                keys(a,{"op","entity","id","expect"});
                check(it!=table.end(),"unknown record");compare_revision(it->second,a);
                removal.insert(key);continue;
            }
            Row row;
            const auto& values=as<Obj>(get(a,"values"),"field values");
            metadata_free(values);
            if(op=="create"){
                keys(a,{"op","entity","id","values"});
                check(it==table.end(),"record ID already exists");
                row=values;row.emplace("id",Value(id));defaults(schema,row);
            }else{
                check(op=="update","unknown action "+op);
                keys(a,{"op","entity","id","expect","values","unset"});
                check(it!=table.end(),"unknown record");compare_revision(it->second,a);
                row=it->second;
                for(const auto& [k,v]:values)row[k]=v;
                if(a.count("unset")){
                    std::set<Text> distinct;
                    for(const auto& v:as<List>(get(a,"unset"),"unset")){
                        const auto& k=as<Text>(v,"field name");
                        check(schema.fields.count(k) && !schema.fields.at(k).required &&
                              !values.count(k) && distinct.insert(k).second,"invalid unset field "+k);
                        row.erase(k);
                    }
                }
            }
            row["rev"]=Value(seq);shape(schema,row,id,seq);
            remember(key);replace(db,key,&row);
        }
        // Follow reverse Ref indexes through the post-edit graph. Check restrict
        // after the entire cascade closure is known, including explicit deletes.
        std::map<Text,std::vector<Key>> incoming;
        if(!removal.empty())for(const auto& [e,ent]:db.entities)for(const auto& [f,field]:ent.fields)
            if(field.type=="Ref")incoming[field.target].emplace_back(e,f);
        std::deque<Key> queue(removal.begin(),removal.end());
        std::set<Key> blockers;
        while(!queue.empty()){
            const Key target=std::move(queue.front());queue.pop_front();
            const Value targetId(target.second);
            for(const auto& [e,f]:incoming[target.first]){
                const bool cascade=db.entities.at(e).fields.at(f).onDelete=="cascade";
                for(const auto& id:index_lookup(db,e,f,targetId)){
                    Key child{e,id};
                    if(removal.count(child))continue;
                    if(!cascade){blockers.insert(child);continue;}
                    check(!explicitKeys.count(child),"cascade conflicts with explicit write");
                    if(removal.insert(child).second)queue.push_back(std::move(child));
                }
            }
        }
        for(const auto& b:blockers)check(removal.count(b)!=0,"delete restricted by "+b.first+"/"+b.second);
        for(const auto& key:removal){remember(key);replace(db,key,nullptr);}
        for(const auto& [key,old]:undo){
            const auto& table=db.rows.at(key.first);
            auto it=table.find(key.second);
            if(it!=table.end())links_and_uniqueness(db,key.first,it->second);
        }
        auto result=outcome(seq,undo.size(),std::move(generated));
        db.sequence=seq;
        return result;
    }catch(...){
        for(const auto& [key,old]:undo)replace(db,key,old?&*old:nullptr);
        throw;
    }
}

void validate_database(const Database& db) {
    // Re-derive every membership from the persisted schema and raw row set.
    // This path never reads the mutation outcome or trusts the maintained index.
    auto expected=compile(db.schema);
    check(db.sequence>=version(db.schema),"sequence below schema version");
    check(db.rows.size()==expected.entities.size(),"entity tables differ from schema");
    check(db.entities.size()==expected.entities.size(),"compiled entity count differs from schema");
    for(const auto& [e,ent]:expected.entities){
        const auto& table=db.rows.at(e);
        const auto& actual=definition(db,e);
        check(actual.unique==ent.unique && actual.fields.size()==ent.fields.size(),"compiled entity declaration differs");
        for(const auto& [k,f]:ent.fields){
            const auto& old=actual.fields.at(k);
            check(old.type==f.type && old.target==f.target && old.onDelete==f.onDelete && old.required==f.required &&
                  old.indexed==f.indexed && old.unique==f.unique && old.defaultValue==f.defaultValue &&
                  old.allowed==f.allowed,"compiled field differs from stored schema");
        }
        for(const auto& [id,row]:table){
            shape(ent,row,id,db.sequence);
            for(const auto& [k,f]:ent.fields)if(row.count(k)){
                const auto& value=row.at(k);
                if(f.type=="Ref")check(db.rows.at(f.target).count(as<Text>(value,"reference")),"orphan reference");
                if(f.indexed){
                    auto& ids=expected.indexes.at(e).at(k)[json(value)];
                    ids.insert(id);check(!f.unique || ids.size()==1,"duplicate unique value");
                }
            }
            for(std::size_t i=0;i<ent.unique.size();++i){
                List tuple;
                for(const auto& k:ent.unique[i]){
                    auto it=row.find(k);
                    if(it==row.end())break;
                    tuple.push_back(it->second);
                }
                if(tuple.size()!=ent.unique[i].size())continue;
                auto& ids=expected.indexes.at(e).at("#"+std::to_string(i))[json(Value(std::move(tuple)))];
                check(ids.empty(),"duplicate compound value");ids.insert(id);
            }
        }
    }
    check(expected.indexes==db.indexes,"index differs from independent row scan");
}

namespace {
struct Transform {
    Text op,entity,field,to;
    Value argument;
};
std::vector<Transform> plan_migration(const Database& db,const Database& target,const Value& transforms) {
    const auto& list=as<List>(transforms,"migration transforms");check(list.size()<=256,"migration plan too large");
    std::map<Text,std::set<Text>> names;
    for(const auto& [e,ent]:db.entities){
        check(target.entities.count(e)!=0,"entity removal is unsupported");
        for(const auto& [f,definition]:ent.fields)names[e].insert(f);
    }
    std::vector<Transform> plan;
    for(const auto& item:list){
        const auto& o=as<Obj>(item,"transform");
        Transform t;t.op=word(o,"op");t.entity=word(o,"entity");
        check(db.entities.count(t.entity),"transform on unknown source entity");
        auto& valid=names[t.entity];
        if(t.op=="rename"){
            keys(o,{"op","entity","from","to"});
            t.field=word(o,"from");t.to=word(o,"to");symbol(t.to);
            check(t.to!="id" && t.to!="rev" && !valid.count(t.to),"invalid rename target");
            check(valid.erase(t.field)==1,"rename of unknown field");valid.insert(t.to);
        }else if(t.op=="drop"){
            keys(o,{"op","entity","field"});t.field=word(o,"field");
            check(valid.erase(t.field)==1,"drop of unknown field");
        }else if(t.op=="set"){
            keys(o,{"op","entity","field","value"});t.field=word(o,"field");t.argument=get(o,"value");
            const auto& fields=target.entities.at(t.entity).fields;
            check(fields.count(t.field),"set requires a target schema field");
            valid_value(fields.at(t.field),t.argument);valid.insert(t.field);
        }else{
            check(t.op=="map","unknown migration transform");
            keys(o,{"op","entity","field","values"});t.field=word(o,"field");t.argument=get(o,"values");
            check(valid.count(t.field),"map of unknown field");
            const auto& fields=target.entities.at(t.entity).fields;
            check(fields.count(t.field),"map requires a target schema field");
            const auto& mapping=as<Obj>(t.argument,"map replacements");check(!mapping.empty(),"empty migration map");
            for(const auto& [from,value]:mapping)valid_value(fields.at(t.field),value);
        }
        plan.push_back(std::move(t));
    }
    for(const auto& [e,current]:names)for(const auto& f:current)
        check(target.entities.at(e).fields.count(f),"removed field requires explicit drop or rename: "+e+"."+f);
    return plan;
}
void rewrite(Row& row,const Transform& t) {
    if(t.op=="set"){row[t.field]=t.argument;return;}
    auto it=row.find(t.field);if(it==row.end())return;
    if(t.op=="rename"){
        auto node=row.extract(it);node.key()=t.to;
        check(row.insert(std::move(node)).inserted,"rename collides with data");
    }else if(t.op=="drop")row.erase(it);
    else {
        const auto& values=as<Obj>(t.argument,"map replacements");
        const auto& previous=as<Text>(it->second,"map source value");
        auto replacement=values.find(previous);
        if(replacement!=values.end())it->second=replacement->second;
    }
}
}
Value migrate_database(Database& db,const Value& schema,const Value& transforms) {
    check(version(schema)==next_sequence(version(db.schema)),"migration must advance exactly one schema version");
    auto target=compile(schema);target.sequence=next_sequence(db.sequence);
    const auto plan=plan_migration(db,target,transforms);
    std::size_t count=0;
    for(const auto& [e,table]:db.rows){
        const auto& def=target.entities.at(e);
        for(const auto& [id,old]:table){
            Row row=old;
            for(const auto& transform:plan)if(transform.entity==e)rewrite(row,transform);
            // Defaults backfill newly introduced fields. Existing optional holes
            // must stay absent when an unrelated field is added to the schema.
            for(const auto& [f,field]:def.fields)
                if(!db.entities.at(e).fields.count(f) && !row.count(f) && field.defaultValue)row.emplace(f,*field.defaultValue);
            row["rev"]=Value(target.sequence);
            shape(def,row,id,target.sequence);
            auto it=target.rows.at(e).emplace(id,std::move(row)).first;
            index_row(target,e,id,it->second,true);++count;
        }
    }
    validate_database(target);
    auto result=outcome(target.sequence,count);
    db=std::move(target);
    return result;
}
}
