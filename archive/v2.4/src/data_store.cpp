#include "data_store.hpp"
#include "data_contract.hpp"
#include "development.hpp"
#include "registry.hpp"
#include "validation.hpp"
#include <cstdlib>
#include <limits>

namespace aura {
namespace {
Text frame_name(std::int64_t pos) {
    need(pos>0,"invalid data frame position");
    return "data-"+std::to_string(pos)+".frame";
}
}
Text Store::data_frame(std::int64_t pos) const {
    auto bytes=read_file(frame_name(pos));
    need(bytes.size()<=max_json_bytes,"data frame exceeds size limit");
    return Text(bytes.begin(),bytes.end());
}
void Store::write_data_frame(std::int64_t pos,const Text& wire) const {
    need(wire.size()<=max_json_bytes,"data frame exceeds size limit");
    publish_file(frame_name(pos),"data.pending",Bytes(wire.begin(),wire.end()),false);
}
}
namespace aura::adf {
namespace {
using O=Value::Object;
using I=std::int64_t;
using L=Value::List;
const O& obj(const Value& v) {
    const auto* o=std::get_if<O>(&v.data);need(o!=nullptr,"expected a data object");return *o;
}
const Text& word(const O& o,const char* key){return std::get<Text>(o.at(key).data);}
I num(const O& o,const char* key){return std::get<I>(o.at(key).data);}
const Text genesis=hash_text("AURA/DataFoundation/1");
std::size_t record_count(const Database& db){
    std::size_t n=0;for(const auto& table:db.rows)n+=table.second.size();return n;
}
// Chunking keeps the ordinary Value codec's per-message bounds independent of dataset size.
Text state_hash(const Database& db){
    Text root=hash_text("ADF1/state/"+std::to_string(db.sequence)+"/"+json(db.schema)),chunk;
    auto flush=[&](){root=hash_text(root+chunk);chunk.clear();};
    for(const auto& [entity,rows]:db.rows){
        for(const auto& [id,row]:rows){
            (void)id;
            chunk+=json(Value(entity));chunk.push_back('\t');
            chunk+=json(Value(row));chunk.push_back('\n');
            if(chunk.size()>=65536)flush();
        }
    }
    if(!chunk.empty())flush();
    return root;
}
void crash(const char* where,int code){
#ifdef _WIN32
    char value[16]{};
    std::size_t count=0;
    if(getenv_s(&count,value,sizeof(value),"AURA_DATA_CRASH")==0 && count && Text(value)==where)std::_Exit(code);
#else
    const char* selected=std::getenv("AURA_DATA_CRASH");
    if(selected && Text(selected)==where)std::_Exit(code);
#endif
}
Value apply(Database& db,Value::List& contracts,const Value& command){
    const auto& m=obj(command);
    const auto& kind=word(m,"kind");
    const auto& id=word(m,"id");
    need(!id.empty() && id.size()<=128 && id.find_first_of("\r\n\t")==Text::npos &&
         id.find('\0')==Text::npos,"invalid transaction id");
    need(num(m,"base")==db.sequence,"data conflict: stale base");
    if(kind=="init"){
        need(m.size()==4 && db.sequence==0,"data schema is already initialized or command is invalid");
        db=make_database(m.at("schema"));
        return Value(O{{"sequence",Value(db.sequence)},{"changed",Value(I{0})},{"generated",Value(L{})}});
    }
    need(db.sequence>0,"initialize data schema first");
    if(kind=="contract"){
        need(contracts.size()<32 && db.sequence<std::numeric_limits<int>::max(),"data contract budget reached");
        validate_data_contract(db,command);
        contracts.push_back(command);++db.sequence;
        return Value(O{{"sequence",Value(db.sequence)},{"changed",Value(I{0})},{"generated",Value(L{})}});
    }
    if(kind=="tx"){
        need(m.size()==4,"unexpected transaction keys");return apply_transaction(db,m.at("actions"));
    }
    need(kind=="migrate" && m.size()==5,"unknown or malformed data operation");
    return migrate_database(db,m.at("schema"),m.at("transforms"));
}
Text request_hash(const Value& cmd,const Text& actor,const Value& origin){
    return hash_text(json(Value(L{Value("ADF1/request"),Value(actor),origin,cmd})));
}
void check_origin(const Project& p,const Text& actor,const Value& origin,const Value& command){
    if(actor=="owner" && origin==Value(false))return;
    need(word(obj(command),"kind")!="contract","only the owner can bind a data contract");
    const auto& o=obj(origin);
    if(actor=="model"){
        const auto& rev=word(o,"revision");
        need(o.size()==4 && hash_text(p.at("rev/"+name(rev)))==word(o,"revisionHash"),"unavailable source revision");
        const auto out=data_event(p,rev,word(o,"event"),o.at("input"));
        need(as_data_command(out,"tx")==command,"model event did not produce the committed transaction");
        return;
    }
    need(actor.compare(0,3,"ai/")==0 && o.size()==2 && word(o,"approvedBy")=="owner" &&
         word(o,"proposal")==hash_text(json(Value(L{Value("ADF1/proposal"),Value(actor.substr(3)),command}))) &&
         p.count("session/"+name(actor.substr(3))+"/actor"),"invalid data proposal provenance");
}
}
Value as_data_command(const Value& v,const Text& kind){
    auto o=obj(v);auto it=o.emplace("kind",Value(kind));
    need(it.second || it.first->second==Value(kind),"command kind mismatch");return Value(std::move(o));
}
Value data_event(const Project& p,const Text& revision,const Text& event,const Value& input){
    const auto& source=p.at("rev/"+name(revision));const auto catalog=revision_catalog(p,revision);
    const auto app=checked_model(parse_json(source),catalog);
    const auto& handler=app.events.at(event);
    need(handler.capability.empty(),"data event must be pure");
    auto step=execute(app,app.initial,event,input);
    need(step.intents.empty() && step.state==app.initial,"data event changed private state or emitted an external effect");
    return step.output;
}
DataStore::DataStore(Store& store,Project& metadata):store_(store),metadata_(metadata){load();}
void DataStore::load(){
    db_=Database{};head_=genesis;receipts_.clear();contracts_.clear();
    const auto count=metadata_.find("data/sequence");
    if(count==metadata_.end()){
        need(!metadata_.count("data/head") && !metadata_.count("data/stateHash"),"incomplete data checkpoint");return;
    }
    const auto end=integer(count->second,std::numeric_limits<int>::max());
    need(end>0,"invalid data checkpoint sequence");
    for(I pos=1;pos<=end;++pos){
        const auto wire=store_.data_frame(pos);
        auto frame=parse_json(wire);const auto& f=obj(frame);
        need(f.size()==6 && word(f,"format")=="ADF1" && word(f,"previous")==head_ && num(f,"sequence")==pos,
             "broken data commit chain");
        const auto& cmd=f.at("command");const auto& actor=word(f,"actor");
        const auto& origin=f.at("origin");
        check_origin(metadata_,actor,origin,cmd);
        const auto out=apply(db_,contracts_,cmd);
        for(const auto& contract:contracts_)validate_data_contract(db_,contract);
        need(db_.sequence==pos,"invalid data revision");
        need(receipts_.emplace(word(obj(cmd),"id"),Receipt{request_hash(cmd,actor,origin),out}).second,"duplicate committed transaction id");
        head_=hash_text(wire);
    }
    need(head_==metadata_.at("data/head") && state_hash(db_)==metadata_.at("data/stateHash"),"data checkpoint digest mismatch");
}
Value DataStore::info() const{
    return Value(O{{"sequence",Value(db_.sequence)},{"head",Value(head_)},{"schema",db_.schema},{"contracts",Value(contracts_)},
                   {"records",Value(static_cast<I>(record_count(db_)))}});
}
Value DataStore::audit(bool replay) const{
    if(db_.sequence)validate_database(db_);
    return Value(O{{"sequence",Value(db_.sequence)},{"records",Value(static_cast<I>(record_count(db_)))},
                   {"head",Value(head_)},{"stateHash",Value(state_hash(db_))},{"status",Value(replay?"match":"consistent")}});
}
Value DataStore::preview(const Value& command) const{
    auto staged=db_;
    need(!receipts_.count(word(obj(command),"id")),"transaction id already committed");
    auto constraints=contracts_;
    auto result=apply(staged,constraints,command);validate_database(staged);
    for(const auto& contract:constraints)validate_data_contract(staged,contract);
    std::get<O>(result.data).emplace("entities",data_impact(db_,staged));
    return result;
}
Value DataStore::commit(const Value& cmd,const Text& actor,const Value& origin){
    need(!metadata_.count("offline"),"offline data is read-only");
    const auto& id=word(obj(cmd),"id");
    const auto request=request_hash(cmd,actor,origin);
    auto existing=receipts_.find(id);
    if(existing!=receipts_.end()){
        need(existing->second.request==request,"transaction id reused with different content or origin");
        return existing->second.outcome;
    }
    check_origin(metadata_,actor,origin,cmd);
    need(db_.sequence<std::numeric_limits<int>::max(),"data sequence exhausted");
    auto frame=Value(O{{"format",Value("ADF1")},{"previous",Value(head_)},{"sequence",Value(db_.sequence+1)},
                       {"actor",Value(actor)},{"origin",origin},{"command",cmd}});
    const auto wire=json(frame);
    const auto digest=hash_text(wire);
    try{
        const auto outcome=apply(db_,contracts_,cmd);
        for(const auto& contract:contracts_)validate_data_contract(db_,contract);
        validate_database(db_);
        auto next=metadata_;
        next["data/head"]=digest;next["data/sequence"]=std::to_string(db_.sequence);
        next["data/stateHash"]=state_hash(db_);
        store_.write_data_frame(db_.sequence,wire);
        crash("before",81);
        store_.save(next);
        crash("after",82);
        metadata_.swap(next);head_=digest;
        receipts_.emplace(id,Receipt{request,outcome});
        return outcome;
    }catch(...){
        // A failed durable write can be ambiguous. Re-read the authoritative pointer under the same lease.
        metadata_=store_.load();load();throw;
    }
}
void export_data(Store& source,const Project& p,Store& dest){
    auto it=p.find("data/sequence");if(it==p.end())return;
    const auto count=integer(it->second,std::numeric_limits<int>::max());
    for(I n=1;n<=count;++n)dest.write_data_frame(n,source.data_frame(n));
}
}
