#include "data_model.hpp"
#include <iostream>
#include <stdexcept>

using namespace aura;
using namespace aura::adf;
namespace {
const char* model=R"({
  "version":1,"entities":{
    "User":{"fields":{"contact":{"type":"Text","unique":true},"role":{"type":"Text","enum":["active","retired"],"default":"active"},
                       "note":{"type":"Text","required":false,"default":"initial"}}},
    "Profile":{"fields":{"owner":{"type":"Ref","target":"User","unique":true,"onDelete":"cascade"}}},
    "Project":{"fields":{"owner":{"type":"Ref","target":"User"}}},
    "Task":{"fields":{"project":{"type":"Ref","target":"Project","onDelete":"cascade"},"rank":{"type":"Int","index":true}}},
    "Link":{"fields":{"lhs":{"type":"Ref","target":"Task","onDelete":"cascade"},"rhs":{"type":"Ref","target":"Task","onDelete":"cascade"}},
            "unique":[["lhs","rhs"]]}
  }})";
void require(bool good,const char* diagnostic){if(!good)throw std::runtime_error(diagnostic);}
Value tx(Database& db,const char* actions){return apply_transaction(db,parse_json(actions));}
void reject(Database& db,const char* actions,const char* reason){
    auto before=db;
    try{tx(db,actions);}
    catch(const std::exception& e){
        require(Text(e.what()).find(reason)!=Text::npos,e.what());
        require(before.sequence==db.sequence && before.rows==db.rows && before.indexes==db.indexes,"rollback lost data");
        validate_database(db);return;
    }
    throw std::runtime_error("accepted invalid transaction");
}
void test() {
    auto db=make_database(parse_json(model));
    tx(db,R"([
      {"op":"create","entity":"Task","id":"a","values":{"project":"work","rank":2}},
      {"op":"create","entity":"Task","id":"b","values":{"project":"work","rank":1}},
      {"op":"create","entity":"User","id":"u","values":{"contact":"U"}},
      {"op":"create","entity":"User","id":"v","values":{"contact":"V"}},
      {"op":"create","entity":"Profile","id":"prof","values":{"owner":"u"}},
      {"op":"create","entity":"Project","id":"work","values":{"owner":"u"}},
      {"op":"create","entity":"Link","id":"ab","values":{"lhs":"a","rhs":"b"}}
    ])");
    require(db.sequence==2 && index_lookup(db,"Task","project",Value("work")).size()==2,"reverse index unavailable");
    validate_database(db);
    reject(db,R"([{"op":"create","entity":"Profile","values":{"owner":"u"}}])","unique");
    reject(db,R"([{"op":"create","entity":"Link","values":{"lhs":"a","rhs":"b"}}])","unique");
    reject(db,R"([{"op":"update","entity":"User","id":"u","expect":2,"values":{"contact":"U2"}},
                 {"op":"create","entity":"Project","id":"bad","values":{"owner":"absent"}}])","referenced");
    reject(db,R"([{"op":"delete","entity":"User","id":"u","expect":2}])","restricted");
    reject(db,R"([{"op":"update","entity":"Task","id":"a","expect":2,"values":{"rank":true}}])","wrong type");
    reject(db,R"([{"op":"update","entity":"User","id":"u","expect":2,"values":{"role":"bogus"}}])","enumeration");
    tx(db,R"([{"op":"update","entity":"User","id":"u","expect":2,"values":{"contact":"V"},"unset":["note"]},
              {"op":"update","entity":"User","id":"v","expect":2,"values":{"contact":"U"}}])");
    require(index_lookup(db,"User","contact",Value("U"))==IdSet{"v"},"unique swap");
    reject(db,R"([{"op":"update","entity":"User","id":"u","expect":2,"values":{"contact":"old"}}])","conflict");
    tx(db,R"([{"op":"delete","entity":"Project","id":"work","expect":2}])");
    require(db.rows.at("Task").empty() && db.rows.at("Link").empty(),"cascade closure");
    const auto autoRow=tx(db,R"([{"op":"create","entity":"User","values":{"contact":"generated"}}])");
    require(json(std::get<Value::Object>(autoRow.data).at("generated"))=="[\"@5-1\"]","generated ID");
    tx(db,R"([{"op":"delete","entity":"User","id":"v","expect":3}])");
    tx(db,R"([{"op":"create","entity":"User","id":"v","values":{"contact":"again"}}])");
    reject(db,R"([{"op":"update","entity":"User","id":"v","expect":3,"values":{"contact":"stale"}}])","conflict");
    auto next=db.schema;
    auto& root=std::get<Value::Object>(next.data);root["version"]=Value(std::int64_t{2});
    auto& entities=std::get<Value::Object>(root.at("entities").data);
    auto& fields=std::get<Value::Object>(std::get<Value::Object>(entities.at("User").data).at("fields").data);
    fields["email"]=fields.at("contact");fields.erase("contact");
    fields["tag"]=parse_json(R"({"type":"Int","default":3})");
    fields["role"]=parse_json(R"({"type":"Text","enum":["online","retired"],"default":"online"})");
    const auto before=db;
    try{migrate_database(db,next,parse_json(R"([{"op":"rename","entity":"User","from":"contact","to":"email"}])"));
        throw std::logic_error("migration accepted invalid enum");
    }catch(const std::runtime_error& e){require(Text(e.what()).find("enumeration")!=Text::npos,e.what());}
    require(db.rows==before.rows && db.indexes==before.indexes && db.schema==before.schema,"migration rollback");
    migrate_database(db,next,parse_json(R"([{"op":"rename","entity":"User","from":"contact","to":"email"},
                                            {"op":"map","entity":"User","field":"role","values":{"active":"online"}}])"));
    const auto& user=db.rows.at("User").at("u");
    require(!user.count("note") && user.at("tag")==Value(std::int64_t{3}) && user.at("role")==Value("online"),"migration backfill");
    validate_database(db);
    db.indexes.at("User").at("email").clear();
    try{validate_database(db);throw std::logic_error("undetected index loss");}
    catch(const std::runtime_error& e){require(Text(e.what()).find("independent row scan")!=Text::npos,e.what());}
}
}
int main(){
    try{test();std::cout<<"PASS schema, defaults, indexed constraints, relations, rollback, conflicts, migration and independent audit\n";return 0;}
    catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
