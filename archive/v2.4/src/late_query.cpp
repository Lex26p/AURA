#include "late_query.hpp"
#include "resolution.hpp"
#include "effects.hpp"
#include "registry.hpp"
#include "process_adapter.hpp"

namespace aura {
namespace {
using Object=Value::Object;

const Object& fields(const Value& v) { return std::get<Object>(v.data); }
const Text& text_field(const Object& v,const char* key) { return std::get<Text>(v.at(key).data); }
Value unavailable(const char* reason) {
    return Value(Object{{"transport",Value(reason)},{"reply",Value(false)}});
}
}

Value late_query(const Project& project,const LifeRuntime& live,const Value& caseRecord,const Text& attempt) {
    need(!project.count("offline"),"an offline image cannot contact a receipt provider");
    const auto& c=fields(caseRecord);
    const auto& revision=text_field(c,"revision");
    const auto& alias=text_field(c,"alias");
    const auto& payment=text_field(c,"operation");
    const auto& wire=project.at("rev/"+name(revision));
    need(hash_text(wire)==text_field(c,"revisionHash"),"receipt source revision mismatch");
    const auto catalog=revision_catalog(project,revision);
    const auto app=decode(parse_json(wire),catalog);
    const auto& cap=app.capabilities.at(alias);
    const auto& manifest=fields(catalog).at(cap.adapter);
    const auto digest=hash_text(json(manifest));
    need(cap.adapter==text_field(c,"adapter") && digest==cap.manifestHash && digest==text_field(c,"manifestHash"),
         "receipt source declaration mismatch");
    const auto grantKey=authority_prefix(revision,alias);
    if(!supports_query(cap) || !project.count(grantKey+"active"))return unavailable("no-grant");
    const auto grant=current_authority(project,revision,alias);
    if(grant!=c.at("authority"))return unavailable("no-grant");

    const auto binding=current_binding(project,revision,alias);
    if(!authorize_request(cap,binding,c.at("request")).empty())return unavailable("no-grant");
    const auto installation=installed_adapter(project,cap.adapter);
    const auto registered=parse_json(project.at("registry/manifest/"+cap.adapter));
    const auto registryStamp=parse_json(project.at("registry/origin/"+cap.adapter));
    need(registered==manifest && fields(registryStamp).at("manifestSha256")==Value(digest) &&
         fields(registryStamp).at("installationSha256")==Value(hash_text(json(installation))),
         "receipt source installation mismatch");
    need(project.at("service/instance")==live.instance,"receipt instance mismatch");
    try {
        auto envelope=query_process_receipt(installation,manifest,cap.operation,payment,attempt,c.at("request"),binding);
        Value evidence(Object{{"transport",Value("reply")},{"authority",grant},{"manifestHash",Value(digest)},
                              {"reply",std::move(envelope)}});
        if(json(evidence).size()>48*1024)return unavailable("unavailable");
        return evidence;
    } catch(const std::exception&) {
        // Failure to contact the original pinned source cannot establish either financial outcome.
        return unavailable("unavailable");
    }
}

Text finish_interrupted_query(Project& project,const Text& instance) {
    const auto key="live/"+instance+"/receiptPending";
    const auto it=project.find(key);
    if(it==project.end())return {};
    const auto pending=parse_json(it->second);
    const auto& saved=fields(pending);
    auto command=fields(saved.at("header"));
    command["evidence"]=Value(Object{{"transport",Value("interrupted")},{"reply",Value(false)},{"starts",saved.at("starts")}});
    const auto live=life_runtime(project,instance);
    const Value interrupted(std::move(command));
    const auto result=resolution_apply(project,live,text_field(saved,"operation"),interrupted);
    project.erase(key);
    return result;
}

Text run_late_query(Store& store,Project& project,const Text& instance,const Text& operation,const Text& attempt,
                    const Text& actor,const Value& delegation) {
    need(!project.count("offline"),"an offline image cannot contact a receipt provider");
    const auto live=life_runtime(project,instance);
    const auto id=name(attempt);
    Object command{{"kind",Value("query")},{"id",Value(id)},{"actor",Value(actor)},{"delegation",delegation}};
    const Value header(command);
    if(resolution_query_duplicate(project,live,operation,header))
        return json(Value(Object{{"status",Value("duplicate")},{"operation",Value(operation)},{"id",Value(id)}}));
    const Text key="live/"+instance+"/receiptPending";
    std::int64_t starts=1;
    if(const auto it=project.find(key);it!=project.end()){
        const auto prior=parse_json(it->second);
        const auto& saved=fields(prior);
        if(text_field(saved,"operation")==operation && text_field(fields(saved.at("header")),"id")==id){
            need(saved.at("header")==header,"receipt attempt already bound to another authority");
            const auto previous=std::get<std::int64_t>(saved.at("starts").data);
            need(previous>0 && previous<=32,"receipt start counter out of range");
            if(previous==32)return finish_interrupted_query(project,instance);
            starts=previous+1;
        }else{
            finish_interrupted_query(project,instance);
            store.save(project);
            resolution_query_duplicate(project,live,operation,header);
        }
    }
    const auto source=resolution_case(project,live,operation);
    project[key]=json(Value(Object{{"operation",Value(operation)},{"header",header},{"starts",Value(starts)}}));
    store.save(project);
    effect_crash_point("late-started",87);
    auto evidence=late_query(project,live,source,id);
    effect_crash_point("late-read",88);
    std::get<Object>(evidence.data)["starts"]=Value(starts);
    command["evidence"]=std::move(evidence);
    const auto result=resolution_apply(project,live,operation,Value(std::move(command)));
    project.erase(key);
    return result;
}
} // namespace aura
