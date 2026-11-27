#include "registry.hpp"
#include "capability_catalog.hpp"
#include "process_adapter.hpp"
#include "development.hpp"
namespace aura {
namespace {const Text prefix="registry/manifest/";}
Value registered_catalog(const Project& p) {
    Value::Object result;
    for(auto it=p.lower_bound(prefix);it!=p.end() && it->first.compare(0,prefix.size(),prefix)==0;++it)
        result.emplace(it->first.substr(prefix.size()),parse_json(it->second));
    return Value(std::move(result));
}
Value revision_catalog(const Project& p,const Text& rev) {
    const auto found=p.find("revcatalog/"+name(rev));
    return found==p.end()?Value(Value::Object{}):parse_json(found->second);
}
Value installed_adapter(const Project& p,const Text& id) {
    return parse_json(p.at("registry/installation/"+name(id)));
}
void register_adapter(Project& p,const Value& manifest,const Value& installation) {
    validate_adapter_manifest(manifest);
    const auto& id=std::get<Text>(std::get<Value::Object>(manifest.data).at("adapter").data);
    const Text descriptor=json(manifest),physical=json(installation);
    const auto previous=p.find(prefix+id);
    if(previous!=p.end()) {
        need(previous->second==descriptor && p.at("registry/installation/"+id)==physical,"adapter identity already registered");
    }
    need(probe_process(installation)==manifest,"live adapter declaration differs from owner manifest");
    p[prefix+id]=descriptor;
    p["registry/installation/"+id]=physical;
    p["registry/origin/"+id]=json(Value(Value::Object{{"actor",Value("owner")},{"protocol",Value("AURA-ADAPTER/1")},
            {"manifestSha256",Value(hash_text(descriptor))},{"installationSha256",Value(hash_text(physical))}}));
}
}
