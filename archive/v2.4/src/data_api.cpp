#include "data_api.hpp"
#include "data_store.hpp"
#include "data_query.hpp"
#include "development.hpp"
#include <fstream>
namespace aura::adf {
namespace {
using O=Value::Object;
using L=Value::List;
const O& obj(const Value& v){return std::get<O>(v.data);}
const Text& word(const O& o,const char* k){return std::get<Text>(o.at(k).data);}
Value read(const Text& path){
    std::ifstream f(std::filesystem::u8path(path),std::ios::binary|std::ios::ate);
    need(bool(f),"cannot open data document");const auto end=f.tellg();
    need(end>=0 && end<=static_cast<std::streamoff>(max_json_bytes),"data document size limit");
    Text wire(static_cast<size_t>(end),'\0');f.seekg(0);
    need(bool(f.read(wire.data(),static_cast<std::streamsize>(wire.size()))),"incomplete data document");return parse_json(wire);
}
Text scope(const Text& sid){return "data-grant/"+name(sid)+"/";}
Text draft(const Text& sid){return "data-draft/"+name(sid);}
Text fingerprint(const Text& sid,const Value& cmd){
    return hash_text(json(Value(L{Value("ADF1/proposal"),Value(sid),cmd})));
}
bool granted(const Project& p,const Text& sid,const Text& ability,const Text& entity="*"){
    const auto prefix=scope(sid)+ability+"/";
    return p.count(prefix+"*") || p.count(prefix+entity);
}
void arguments(const std::vector<Text>& args,std::size_t n){need(args.size()==n,"incorrect data operation arguments");}
}
Text data_development(Store& store,Project& p,const Text& sid,const Text& request){
    need(!p.count("offline") && p.count("session/"+name(sid)+"/actor"),"inactive data session");
    const auto pos=request.find(' ');const auto verb=request.substr(0,pos);
    if(verb=="DATA-INFO"){
        need(pos==Text::npos && granted(p,sid,"inspect"),"data inspection is not granted");
        return json(DataStore(store,p).info());
    }
    need(pos!=Text::npos,"data request requires a structured argument");
    const auto payload=parse_json(request.substr(pos+1));
    if(verb=="DATA-QUERY"){
        const Text& from=word(obj(payload),"from");
        need(granted(p,sid,"query",from),"data query is outside the issued grant");
        DataStore data(store,p);
        for(const auto& entity:query_entities(data.database(),payload))
            need(granted(p,sid,"query",entity),"related entity is outside the issued grant");
        return json(query(data.database(),payload));
    }
    need(verb=="DATA-PROPOSE" && granted(p,sid,"propose"),"data proposal is not granted");
    DataStore data(store,p);
    need(word(obj(payload),"kind")!="contract","only the owner can bind a data contract");
    const auto impact=data.preview(payload);
    const auto hash=fingerprint(sid,payload);
    p[draft(sid)]=json(payload);
    return json(Value(O{{"status",Value("validated")},{"hash",Value(hash)},{"base",Value(data.database().sequence)},{"impact",impact}}));
}
Value data_cli(Store& store,Project& p,const Text& op,const std::vector<Text>& args){
    const bool live=!p.count("offline");
    if(op=="d-grant" || op=="d-revoke"){
        need(live && !args.empty(),"expected a live project and session");
        const auto key=scope(args[0]);need(p.count("session/"+args[0]+"/actor"),"unknown data session");
        if(op=="d-revoke"){
            arguments(args,1);
            auto it=p.lower_bound(key);
            while(it!=p.end() && it->first.compare(0,key.size(),key)==0)it=p.erase(it);
            p.erase(draft(args[0]));
        }else{
            need(args.size()==2 || args.size()==3,"expected SESSION ABILITY [ENTITY]");
            const auto& cap=args[1];
            need(cap=="inspect" || cap=="query" || cap=="propose","unknown data capability");
            need(args.size()==2 || cap=="query","entity scope is available for queries");
            const auto entity=args.size()==2?"*":name(args[2]);p[key+cap+"/"+entity]="issued";
        }
        store.save(p);return Value(O{{"status",Value(op=="d-grant"?"granted":"revoked")}});
    }
    DataStore data(store,p);
    if(op=="d-info"){arguments(args,0);return data.info();}
    if(op=="d-audit" || op=="d-replay"){arguments(args,0);return data.audit(op=="d-replay");}
    if(op=="d-query"){arguments(args,1);return query(data.database(),read(args[0]));}
    if(op=="d-preview"){arguments(args,1);return data.preview(read(args[0]));}
    if(op=="d-call"){
        arguments(args,4);const auto input=read(args[2]);const auto result=data_event(p,args[0],args[1],input);
        if(args[3]=="query")return query(data.database(),result);
        need(live && args[3]=="tx","expected query or an authorized transaction");
        const auto origin=Value(O{{"revision",Value(args[0])},{"revisionHash",Value(hash_text(p.at("rev/"+args[0])))},
                                 {"event",Value(args[1])},{"input",input}});
        return data.commit(as_data_command(result,"tx"),"model",origin);
    }
    need(live,"offline data is read-only");
    if(op=="d-accept"){
        arguments(args,2);const auto sid=name(args[0]);
        need(granted(p,sid,"propose") && p.count(draft(sid)),"no authorized data proposal");
        const auto cmd=parse_json(p.at(draft(sid)));const auto hash=fingerprint(sid,cmd);
        need(hash==args[1],"candidate digest mismatch");
        return data.commit(cmd,"ai/"+sid,Value(O{{"proposal",Value(hash)},{"approvedBy",Value("owner")}}));
    }
    arguments(args,1);
    if(op=="d-init")return data.commit(Value(O{{"kind",Value("init")},{"id",Value("schema-init")},{"base",Value(std::int64_t{0})},{"schema",read(args[0])}}));
    if(op=="d-contract")return data.commit(as_data_command(read(args[0]),"contract"));
    need(op=="d-migrate" || op=="d-tx","unknown data command");
    return data.commit(as_data_command(read(args[0]),op=="d-tx"?"tx":"migrate"));
}
}
