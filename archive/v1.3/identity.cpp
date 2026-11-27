#include "development.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <charconv>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace aura {
void need(bool condition, const Text& why) { if (!condition) throw std::runtime_error(why); }
Text name(const Text& v) {
    need(!v.empty() && v.size() <= 64 && v != "-" &&
        v.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")==Text::npos,
        "invalid name: "+v);
    return v;
}
int integer(const Text& text,int maximum) {
    int v=0;
    auto r=std::from_chars(text.data(),text.data()+text.size(),v);
    need(r.ec==std::errc{} && r.ptr==text.data()+text.size() && v>=0 && v<=maximum,"invalid nonnegative integer");
    return v;
}
Text digest(const Bytes& bytes) {
    BCRYPT_ALG_HANDLE h=nullptr;
    need(BCryptOpenAlgorithmProvider(&h,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0,"SHA256 unavailable");
    unsigned char result[32];
    auto rc=BCryptHash(h,nullptr,0,const_cast<unsigned char*>(bytes.data()),static_cast<ULONG>(bytes.size()),result,32);
    BCryptCloseAlgorithmProvider(h,0);
    need(rc>=0,"SHA256 failed");
    std::ostringstream out; out<<std::hex<<std::setfill('0');
    for (auto b:result) out<<std::setw(2)<<static_cast<unsigned>(b);
    return out.str();
}
Text hash_text(const Text& s) { return digest(Bytes(s.begin(),s.end())); }
App snapshot(const Project& p,const Text& revision) {
    if(revision=="-") { auto a=decode(p.at("catalog")); a.components.clear(); a.wires.clear(); return a; }
    auto i=p.find("rev/"+name(revision)); need(i!=p.end(),"unknown revision: "+revision);
    return decode(i->second);
}
Text manifest(const App& a) {
    std::ostringstream out;
    const auto wire=encode(a);
    out<<"application="<<hash_text(wire)<<'\n';
    Text connections,resources,root;
    std::istringstream data(wire);
    for(Text line;std::getline(data,line);) {
        const auto tag=line.substr(0,line.find(' '));
        if(tag=="WIRE") connections+=line+"\n";
        if(tag=="RESOURCE") resources+=line+"\n";
        if(tag=="ROOT"||tag=="ROOT-INITIAL"||tag=="ROOT-EDGE"||tag=="ROLE"||tag=="SHOWSTATE"||tag=="SHOWRESOURCE"||tag=="IN") root+=line+"\n";
    }
    out<<"connections="<<hash_text(connections)<<" resources="<<hash_text(resources)<<" root-contract="<<hash_text(root)<<'\n';
    for(const auto& [id,c]:a.components) {
        const Text rows=component_text(c);
        Text b,s,contract;
        std::istringstream stream(rows);
        for(Text line;std::getline(stream,line);) {
            if(line.rfind("COMP ",0)==0){ b+="COMP "+id+" RESOURCE "+c.resource+"\n"; s+="INITIAL "+c.initial+"\n"; }
            else if(line.rfind("S ",0)==0) s+=line+"\n";
            else if(line.rfind("C ",0)==0) contract+=line+"\n";
            else b+=line+"\n";
        }
        out<<"component="<<id<<" version="<<hash_text(rows)<<" B="<<hash_text(b)<<" S="<<hash_text(s)<<" C="<<hash_text(contract)<<'\n';
    }
    return out.str();
}
}
