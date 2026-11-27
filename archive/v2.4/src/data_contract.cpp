#include "data_contract.hpp"
#include "data_query.hpp"
#include "development.hpp"
namespace aura::adf {
namespace {
using O=Value::Object;
using L=Value::List;
using I=std::int64_t;
const O& obj(const Value& v){return std::get<O>(v.data);}
const auto& array(const O& o,const char* key){return std::get<L>(o.at(key).data);}
const Text& text(const O& o,const char* key){return std::get<Text>(o.at(key).data);}
void add(O& summary,const char* kind,const Text& id,L& sample){
    auto& counter=std::get<I>(summary.at(kind).data);++counter;
    if(sample.size()<16)sample.emplace_back(O{{"id",Value(id)},{"effect",Value(kind)}});
}
}
void validate_data_contract(const Database& db,const Value& spec){
    const auto& contract=obj(spec);
    need(contract.size()==5 && text(contract,"kind")=="contract" &&
         contract.count("id") && contract.count("base"),"invalid owner data contract");
    const auto& requirements=array(contract,"requires");const auto& forbidden=array(contract,"forbid");
    need(requirements.size()+forbidden.size()>0 && requirements.size()<=64 && forbidden.size()<=16,"data contract size");
    for(const auto& requirement:requirements){
        const auto& r=obj(requirement);
        const auto& entity=db.entities.at(text(r,"entity"));
        const auto& field=entity.fields.at(text(r,"field"));
        need(field.type==text(r,"type"),"data contract: field type changed");
        for(const auto& [k,v]:r){
            if(k=="entity" || k=="field" || k=="type")continue;
            if(k=="required")need(v==Value(field.required),"data contract: required flag changed");
            else if(k=="unique")need(v==Value(field.unique),"data contract: uniqueness changed");
            else if(k=="target")need(field.type=="Ref" && v==Value(field.target),"data contract: relation target changed");
            else throw std::runtime_error("unknown data contract requirement");
        }
    }
    for(const auto& plan:forbidden){
        auto q=obj(plan);need(q.size()==2 && q.count("from") && q.count("where"),"forbidden-row rule requires from/where");
        q.emplace("limit",Value(I{1}));
        const auto result=query(db,Value(std::move(q)));
        need(std::get<I>(obj(result).at("total").data)==0,"data contract: forbidden rows exist");
    }
}
Value data_impact(const Database& before,const Database& after){
    O result;std::set<Text> entities;
    for(const auto& t:before.rows)entities.insert(t.first);
    for(const auto& t:after.rows)entities.insert(t.first);
    const std::map<Text,Row> empty;
    for(const auto& e:entities){
        const auto left=before.rows.find(e),right=after.rows.find(e);
        const auto& a=left==before.rows.end()?empty:left->second;
        const auto& b=right==after.rows.end()?empty:right->second;
        O counts{{"created",Value(I{0})},{"updated",Value(I{0})},{"deleted",Value(I{0})}};L sample;
        auto i=a.begin(),j=b.begin();
        while(i!=a.end() || j!=b.end()){
            if(j==b.end() || (i!=a.end() && i->first<j->first)){add(counts,"deleted",i->first,sample);++i;}
            else if(i==a.end() || j->first<i->first){add(counts,"created",j->first,sample);++j;}
            else{if(i->second!=j->second)add(counts,"updated",j->first,sample);++i;++j;}
        }
        if(!sample.empty()){
            counts.emplace("sample",Value(std::move(sample)));result.emplace(e,Value(std::move(counts)));
        }
    }
    return Value(std::move(result));
}
}
