#include "data_query.hpp"
#include <iostream>
#include <stdexcept>

using namespace aura;
using namespace aura::adf;
namespace {
using Obj=Value::Object;
using Arr=Value::List;
using Int=std::int64_t;
void check(bool ok,const char* msg) {if(!ok)throw std::runtime_error(msg);}
const Obj& obj(const Value& v) {return std::get<Obj>(v.data);}
const Arr& arr(const Value& v) {return std::get<Arr>(v.data);}
Obj ask(const Database& db,const char* q) {return obj(query(db,parse_json(q)));}
void denied(const Database& db,const char* q) {
    try {ask(db,q);}catch(const std::exception&){return;}
    throw std::runtime_error("invalid empty-table query accepted");
}
}
int main() {
    try{
        auto db=make_database(parse_json(R"({"version":1,"entities":{"People":{"fields":{"label":{"type":"Text","unique":true}}},"Items":{"fields":{"owner":{"type":"Ref","target":"People"},"estimate":{"type":"Int","required":false},"rank":{"type":"Int"},"status":{"type":"Text","index":true}}}}})"));
        denied(db,R"({"from":"Items","where":["eq","estimate","3"]})");
        denied(db,R"({"from":"Items","where":["or",["eq","rank",1],["eq","owner.unknown","bad"]]})");
        denied(db,R"({"from":"Items","order":[["rank","sideways"]]})");
        denied(db,R"({"from":"Items","group":{"by":[],"sum":["status"]}})");
        denied(db,R"({"from":"Items","offset":1})");
        denied(db,R"({"from":"Items","limit":0})");
        auto empty=ask(db,R"({"from":"Items","group":{"by":[],"sum":["estimate"]}})");
        check(arr(empty.at("rows"))==arr(parse_json(R"([{"count":0,"sum.estimate":0}])")),"empty aggregate");
        apply_transaction(db,parse_json(R"([{"op":"create","entity":"People","id":"p","values":{"label":"Kim"}},{"op":"create","entity":"Items","id":"b","values":{"owner":"p","rank":2,"estimate":4,"status":"open"}},{"op":"create","entity":"Items","id":"a","values":{"owner":"p","rank":2,"status":"open"}},{"op":"create","entity":"Items","id":"c","values":{"owner":"p","rank":9,"status":"done"}}])"));
        auto q=parse_json(R"({"from":"Items","where":["and",["eq","status","open"],["prefix","owner.label","Ki"]],"order":[["rank","desc"]],"select":["id","estimate","owner.label"],"limit":1})");
        check(query_entities(db,q)==std::set<Text>{"Items","People"},"missing navigation read scope");
        auto first=obj(query(db,q));
        check(first.at("plan")==Value("index:status") && first.at("examined")==Value(Int{2}) &&
              first.at("rows")==parse_json(R"([{"id":"a","owner.label":"Kim"}])"),"indexed filter or tie order");
        auto second=obj(q);second["offset"]=first.at("nextOffset");second["snapshot"]=first.at("snapshot");
        auto next=obj(query(db,Value(second)));
        check(next.at("rows")==parse_json(R"([{"id":"b","owner.label":"Kim","estimate":4}])") && !next.count("nextOffset"),"pagination");
        auto group=ask(db,R"({"from":"Items","group":{"by":["owner.label","status"],"sum":["estimate"]},"order":[["count","desc"]]})");
        check(group.at("rows")==parse_json(R"([{"owner.label":"Kim","status":"open","count":2,"sum.estimate":4},{"owner.label":"Kim","status":"done","count":1,"sum.estimate":0}])"),"group and aggregate order");
        auto absent=ask(db,R"({"from":"Items","where":["not",["exists","estimate"]],"select":["id"]})");
        check(absent.at("rows")==parse_json(R"([{"id":"a"},{"id":"c"}])"),"missing field semantics");
        auto or_query=ask(db,R"({"from":"Items","where":["or",["eq","id","c"],["eq","status","open"]],"select":["id"]})");
        check(or_query.at("total")==Value(Int{3}) && or_query.at("plan")==Value("scan"),"incorrect pushdown across OR");
        check(ask(db,R"({"from":"Items","where":["eq","id","no-such-id"]})").at("examined")==Value(Int{0}),"id miss scanned rows");
        apply_transaction(db,parse_json(R"([{"op":"update","entity":"Items","id":"b","expect":2,"values":{"status":"done","estimate":9223372036854775807}},{"op":"update","entity":"Items","id":"c","expect":2,"values":{"estimate":2}}])"));
        denied(db,json(Value(second)).c_str());
        denied(db,R"({"from":"Items","group":{"by":[],"sum":["estimate"]}})");
        check(ask(db,R"({"from":"Items","where":["eq","status","open"]})").at("total")==Value(Int{1}),"stale index after update");
        validate_database(db);
        std::cout<<"PASS schema checking, scopes, filter planning, projection, stable paging, relation navigation, grouping and overflow\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
