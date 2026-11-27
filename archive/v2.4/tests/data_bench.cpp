#include "data_query.hpp"
#include "data_store.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <limits>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

namespace {
using namespace aura;
using namespace aura::adf;
using Int=std::int64_t;
using Obj=Value::Object;
using Arr=Value::List;
using Clock=std::chrono::steady_clock;
namespace fs=std::filesystem;

void check(bool ok,const char* detail) {if(!ok)throw std::runtime_error(detail);}
Int micros(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
}
Int peak_bytes() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    check(K32GetProcessMemoryInfo(GetCurrentProcess(),&counters,sizeof(counters))!=0,"GetProcessMemoryInfo failed");
    return static_cast<Int>(counters.PeakWorkingSetSize);
#else
    rusage stats{};
    check(getrusage(RUSAGE_SELF,&stats)==0,"getrusage failed");
    return static_cast<Int>(stats.ru_maxrss)*1024;
#endif
}
const Obj& obj(const Value& v) {return std::get<Obj>(v.data);}
template<class Fn> Int median(int repetitions,Fn operation) {
    std::vector<Int> times;
    for(int i=0;i<repetitions;++i){
        auto start=Clock::now();
        operation(i);
        times.push_back(micros(start));
    }
    std::sort(times.begin(),times.end());
    return times[times.size()/2];
}
Text row_id(Int i){return "T"+std::to_string(i);}
Value transaction(const Database& db,const Text& id,Arr actions) {
    return Value(Obj{{"kind",Value("tx")},{"id",Value(id)},{"base",Value(db.sequence)},{"actions",Value(std::move(actions))}});
}
Value search(const Text& field,const Text& value) {
    return Value(Obj{{"from",Value("Tasks")},{"select",Value(Arr{Value("id"),Value("priority")})},
                     {"where",Value(Arr{Value("eq"),Value(field),Value(value)})}});
}
Value run(const fs::path& dir,Int n) {
    check(n>=1000 && n<=100000 && n%1000==0,"expected a multiple of 1000 in the implemented benchmark range");
    check(fs::create_directory(dir),"benchmark requires a new directory");
    Store lease(dir);
    Project metadata{{"head","-"},{"active","-"},{"catalog",""}};
    lease.save(metadata);
    DataStore store(lease,metadata);
    store.commit(parse_json(R"({"kind":"init","id":"schema","base":0,"schema":{"version":1,"entities":{"Tasks":{"fields":{"title":{"type":"Text"},"code":{"type":"Text","unique":true},"priority":{"type":"Int"},"status":{"type":"Text","index":true}}}}}})"));
    const auto create_start=Clock::now();
    constexpr Int batch_size=4000;
    for(Int base=0;base<n;base+=batch_size){
        const Int count=std::min(batch_size,n-base);
        Arr ops;ops.reserve(static_cast<std::size_t>(count));
        for(Int j=0;j<count;++j){
            const Int i=base+j;
            Obj values{{"title",Value((i%5==0?"Review ":"Plan ")+std::to_string(i))},
                       {"code",Value("CODE-"+std::to_string(i))},{"priority",Value(i%13)},
                       {"status",Value(i%4==0?"closed":"open")}};
            ops.emplace_back(Obj{{"op",Value("create")},{"entity",Value("Tasks")},{"id",Value(row_id(i))},
                                 {"values",Value(std::move(values))}});
        }
        store.commit(transaction(store.database(),"batch-"+std::to_string(base),std::move(ops)));
    }
    const Int create_us=micros(create_start);
    const auto& db=store.database();
    check(static_cast<Int>(db.rows.at("Tasks").size())==n,"missing inserted rows");
    const auto filter=parse_json(R"({"from":"Tasks","where":["and",["prefix","title","Review "],["ge","priority",6]],"select":["id"],"limit":10})");
    const auto order=parse_json(R"({"from":"Tasks","order":[["priority","desc"],["title","asc"]],"select":["id","priority"],"limit":10})");
    Int filtered=0;
    const Int read_us=median(9,[&](int k){
        for(Int i=0;i<100;++i){
            const auto result=query(db,search("id",row_id((i*509+k)%n)));
            check(obj(result).at("examined")==Value(Int{1}) && obj(result).at("total")==Value(Int{1}),"primary read missed");
        }
    });
    const Int filter_us=median(5,[&](int){
        const auto result=query(db,filter);
        filtered=std::get<Int>(obj(result).at("total").data);
        check(filtered>0 && obj(result).at("examined")==Value(n),"predicate scan incomplete");
    });
    const Int sort_us=median(3,[&](int){
        const auto result=query(db,order);
        const auto& rows=std::get<Arr>(obj(result).at("rows").data);
        check(obj(result).at("total")==Value(n) && rows.size()==10 && obj(rows.front()).at("priority")==Value(Int{12}),"bad sort");
    });
    const Int search_us=median(9,[&](int k){
        for(Int i=0;i<100;++i){
            auto result=query(db,search("code","CODE-"+std::to_string((i*509+k)%n)));
            check(obj(result).at("plan")==Value("index:code") && obj(result).at("examined")==Value(Int{1}),"secondary index not used");
        }
    });
    const Int tx_us=median(7,[&](int i){
        Arr ops;
        for(Int id:{Int{0},n-1}){
            const auto& row=db.rows.at("Tasks").at(row_id(id));
            ops.emplace_back(Obj{{"op",Value("update")},{"entity",Value("Tasks")},{"id",Value(row_id(id))},
                                 {"expect",row.at("rev")},{"values",Value(Obj{{"priority",Value(static_cast<Int>(20+i))}})}});
        }
        store.commit(transaction(db,"edit-"+std::to_string(i),std::move(ops)));
    });
    const auto validate_start=Clock::now();
    validate_database(db);
    const Int validate_us=micros(validate_start);
    const auto peak=peak_bytes();
    std::uintmax_t disk=0;
    for(const auto& item:fs::directory_iterator(dir))if(item.is_regular_file())disk+=item.file_size();
    return Value(Obj{{"records",Value(n)},{"createUs",Value(create_us)},{"read100Us",Value(read_us)},
        {"filterUs",Value(filter_us)},{"filterMatches",Value(filtered)},{"sortUs",Value(sort_us)},{"search100Us",Value(search_us)},
        {"tx2RowsUs",Value(tx_us)},{"auditModelUs",Value(validate_us)},{"peakRssBytes",Value(peak)},
        {"projectBytes",Value(static_cast<Int>(disk))},{"sequence",Value(db.sequence)}});
}
}
int main(int argc,char** argv) {
    try{
        if(argc!=3)throw std::runtime_error("usage: aura_data_bench NEW_DIRECTORY RECORD_COUNT");
        auto result=run(std::filesystem::u8path(argv[1]),std::stoll(argv[2]));
        std::cout<<aura::json(result)<<"\n";
        return 0;
    }catch(const std::exception& ex){std::cerr<<ex.what()<<"\n";return 1;}
}
