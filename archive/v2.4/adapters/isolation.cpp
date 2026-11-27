#include "worker.hpp"
#include "isolation_manifest.hpp"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <sys/prctl.h>
#include <linux/seccomp.h>
#endif

namespace {
using namespace worker;
Reply inspect(const Resource&,const Call&) {
    bool restricted=false,contained=false;
#ifdef _WIN32
    HANDLE token=nullptr;
    if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) {
        DWORD isApp=0,bytes=0;
        restricted=GetTokenInformation(token,TokenIsAppContainer,&isApp,sizeof(isApp),&bytes) && isApp!=0;
        CloseHandle(token);
    }
    BOOL inJob=FALSE;
    contained=IsProcessInJob(GetCurrentProcess(),nullptr,&inJob) && inJob;
#else
    restricted=prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1;
    contained=prctl(PR_GET_SECCOMP,0,0,0,0)==SECCOMP_MODE_FILTER;
#endif
    return {"success",{{"code",Value("ok")},{"restricted",Value(restricted)},{"contained",Value(contained)}}};
}
}
int main(int argc,char** argv) {return worker::serve(argc,argv,isolation_manifest,inspect);}
