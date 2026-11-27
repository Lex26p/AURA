#include "service_model.hpp"
#include "obligation_validation.hpp"
#include "capability_catalog.hpp"
#include "development.hpp"
#include "parallel_validation.hpp"
#include <algorithm>
#include <functional>
#include <stdexcept>
#include <string_view>

namespace aura {
namespace {
using Object = Value::Object;
using List = Value::List;

void require(bool ok, const Text& reason) {
    if (!ok) throw std::runtime_error("service: " + reason);
}

template<class T> const T& read(const Value& value, std::string_view label) {
    const auto* result = std::get_if<T>(&value.data);
    if (!result) throw std::runtime_error("service: expected valid " + Text(label));
    return *result;
}

Text identifier(const Value& value, const Text& label) {
    return name(read<Text>(value,label));
}

void shape(const Object& object, std::initializer_list<const char*> keys,const char* optional=nullptr) {
    const std::size_t extra=optional?object.count(optional):0;
    require(object.size()==keys.size()+extra, "unexpected or missing fields");
    for (const char* key : keys) require(object.count(key)!=0, Text("missing field ")+key);
}

std::size_t limit(const Value& value, std::size_t maximum, const Text& label) {
    const auto n=read<std::int64_t>(value,label);
    require(n>=1 && n<=static_cast<std::int64_t>(maximum),label+" outside 1.."+std::to_string(maximum));
    return static_cast<std::size_t>(n);
}

const Event& handler(const App& app, const Text& id) {
    const auto it=app.events.find(id);
    require(it!=app.events.end(),"unknown handler "+id);
    require(it->second.capability.empty() && it->second.choices.empty(),"handler emits untracked intentions: "+id);
    return it->second;
}

void read_limits(ServiceModel& service, const App& app, const Object& section) {
    service.workers=limit(section.at("workers"),8,"workers");
    service.pending=limit(section.at("pending"),128,"pending");
    service.maxEvents=limit(section.at("maxEvents"),64,"maxEvents");
    service.maxTasks=limit(section.at("maxTasks"),32,"maxTasks");
    std::set<Text> adapters;
    for (const auto& [id,cap] : app.capabilities) adapters.insert(cap.adapter);
    for (const auto& [id,count] : read<Object>(section.at("adapterLimits"),"adapter limit table")) {
        require(adapters.count(id)!=0,"quota for undeclared adapter "+id);
        service.adapterLimits.emplace(id,limit(count,service.workers,"quota for "+id));
    }
    for (const auto& item : read<List>(section.at("sharedReads"),"shared read list")) {
        auto alias=identifier(item,"shared read capability");
        const auto cap=app.capabilities.find(alias);
        require(cap!=app.capabilities.end() && cap->second.descriptor.access=="read",
                "shared read requires a declared read: "+alias);
        require(service.sharedReads.insert(alias).second,"duplicate shared read "+alias);
    }
}

ServiceRoute read_route(const App& app, const ServiceModel& service, const Object& spec,
                        const std::set<Text>& noticeEvents) {
    ServiceRoute route;
    if (spec.count("compute")) {
        shape(spec,{"compute","publish","emit"});
        route.compute=identifier(spec.at("compute"),"compute event");
        route.publish=identifier(spec.at("publish"),"publication event");
        require(!noticeEvents.count(route.compute) && !noticeEvents.count(route.publish),
                "adapter observation may only be published by its call");
        const auto& worker=handler(app,route.compute);
        require(worker.next==Value(List{Value("var"),Value("state")}),"worker must preserve its immutable snapshot");
        const auto& reducer=handler(app,route.publish);
        require(worker.result==reducer.input,"worker output and publication input types differ");
        route.inputType=worker.input;
    } else {
        shape(spec,{"call","emit"});
        route.call=identifier(spec.at("call"),"call capability");
        auto cap=app.capabilities.find(route.call);
        require(cap!=app.capabilities.end(),"undeclared capability "+route.call);
        require(service.adapterLimits.count(cap->second.adapter)!=0,"missing installation quota for "+route.call);
        require(capability_limit(cap->second)<=static_cast<std::int64_t>(parallel_value_bytes),
                "call request/result ceiling exceeds service value limit");
        require(parallel_value_fits(neutral_result(cap->second.descriptor,"unknown")),
                "adapter uncertainty cannot be represented within service limits");
        route.publish=cap->second.resultEvent;
        route.inputType=cap->second.request;
    }
    route.outputType=handler(app,route.publish).result;
    require(app.types.count(route.outputType)!=0,"publication output must be a declared record");
    const auto& edges=read<Object>(spec.at("emit"),"emission field table");
    require(edges.size()<=8,"at most eight emission fields per route");
    for (const auto& [field,target] : edges) {
        name(field);
        route.emit.emplace(field,identifier(target,"child route"));
    }
    return route;
}

void check_edges_and_reserves(ServiceModel& model, const App& app) {
    std::set<Text> visiting;
    std::function<std::size_t(const Text&)> subtree=[&](const Text& id) -> std::size_t {
        auto cached=model.worstCase.find(id);
        if (cached!=model.worstCase.end()) return cached->second;
        require(visiting.insert(id).second,"cycle in emitted task routes at "+id);
        const auto& route=model.routes.at(id);
        const auto& fields=app.types.at(route.outputType);
        std::size_t count=1;
        for (const auto& [field,child] : route.emit) {
            auto target=model.routes.find(child);
            require(target!=model.routes.end(),"unknown child route "+child);
            auto payload=fields.find(field);
            require(payload!=fields.end() && payload->second=="List:"+target->second.inputType,
                    "publication field "+field+" must be List:"+target->second.inputType);
            count+=subtree(child);
            require(count<=model.maxTasks,"tree exceeds per-root maxTasks at "+id);
        }
        visiting.erase(id);
        model.worstCase.emplace(id,count);
        return count;
    };
    for (const auto& [id,type] : model.ingress) {
        auto target=model.routes.find(id);
        require(target!=model.routes.end() && target->second.inputType==type,
                "ingress route is missing or disagrees with owner input type: "+id);
        require(subtree(id)<=model.pending,"ingress reservation exceeds pending limit: "+id);
    }
    require(model.worstCase.size()==model.routes.size(),"route is unreachable from declared ingress");
}
} // namespace

ServiceModel check_service_model(const App& app, const Value& section) {
    const auto& root=read<Object>(section,"service section");
    for(const char* field:{"workers","pending","maxEvents","maxTasks","adapterLimits","sharedReads","ingress","routes"})
        require(root.count(field)!=0,Text("missing field ")+field);
    require(root.size()==8+root.count("nonnegative")+root.count("obligations"),"unexpected service fields");
    require(parallel_state_fits(app.initial),"initial service state exceeds state limit");
    ServiceModel result;
    read_limits(result,app,root);
    if(root.count("nonnegative")){
        for(const auto& v:read<List>(root.at("nonnegative"),"nonnegative fields")){
            const Text field=identifier(v,"nonnegative field");
            const auto state=app.types.find(app.stateType);
            require(state!=app.types.end() && state->second.count(field),"unknown nonnegative field "+field);
            const auto& type=state->second.at(field);
            require(type=="Int" || type=="Map:Int","nonnegative field must be Int or Map:Int: "+field);
            require(result.nonnegative.insert(field).second,"duplicate nonnegative field "+field);
        }
        check_service_state(result,app.initial);
    }
    std::set<Text> noticeEvents;
    for (const auto& [alias,cap] : app.capabilities) noticeEvents.insert(cap.resultEvent);
    const auto& routes=read<Object>(root.at("routes"),"route table");
    require(!routes.empty() && routes.size()<=32,"expected 1..32 route templates");
    for (const auto& [id,spec] : routes)
        result.routes.emplace(name(id),read_route(app,result,read<Object>(spec,"route"),noticeEvents));
    const auto& ingress=read<Object>(root.at("ingress"),"ingress declarations");
    require(!ingress.empty() && ingress.size()<=routes.size(),"expected nonempty ingress matched to routes");
    for (const auto& [id,type] : ingress) result.ingress.emplace(name(id),read<Text>(type,"ingress input type"));
    check_edges_and_reserves(result,app);
    if(root.count("obligations"))
        result.obligation=check_obligation_declaration(app,result,root.at("obligations"));
    return result;
}

void check_service_state(const ServiceModel& service,const Value& state) {
    for(const auto& field:service.nonnegative) {
        const auto& value=read<Object>(state,"service state").at(field);
        bool allowed=true;
        if(const auto* scalar=std::get_if<std::int64_t>(&value.data)) allowed=*scalar>=0;
        else for(const auto& item:read<Object>(value,"nonnegative map"))
            if(read<std::int64_t>(item.second,"stock or counter")<0){allowed=false;break;}
        require(allowed,"nonnegative invariant: "+field);
    }
}

void validate_service_model(const App& app, const Value& manifest) {
    const auto& root=read<Object>(manifest,"application model");
    auto section=root.find("service");
    if (section==root.end()) return;
    require(!root.count("parallel"),"choose one execution policy per model");
    require(json(manifest).size()<=parallel_model_bytes,"service model exceeds 1 MiB");
    (void)check_service_model(app,section->second);
}

std::vector<ServiceChild> service_children(const App& app, const ServiceModel& service, const Text& parent,
                                           const Value& output) {
    const auto& route=service.routes.at(parent);
    require(parallel_value_fits(output),"publication output exceeds resource-limit");
    require(conforms(app,route.outputType,output),"unexpected publication output type");
    const auto& fields=read<Object>(output,"publication output record");
    std::vector<ServiceChild> batch;
    for (const auto& [field,target] : route.emit) {
        const auto& values=read<List>(fields.at(field),"child input list");
        require(values.size()<=1,"fanout-limit");
        if (values.empty()) continue;
        // The nominal record check covers target type. Its elements are still subject
        // to the smaller runtime request budget chosen for an individual capability.
        const auto& child=service.routes.at(target);
        const auto& value=values.front();
        if (!child.call.empty()) {
            auto violation=intent_violation(app.capabilities.at(child.call),{value});
            require(violation.empty(),"emitted call input exceeds capability limit");
        }
        batch.push_back({target,field,0,value});
    }
    return batch;
}
} // namespace aura
