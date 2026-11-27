#include "worker.hpp"
#include "budget_manifest.hpp"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace {
worker::Reply budget(const worker::Resource&, const worker::Call&) {
    using namespace worker;
    Int cpu=0, memory=0;
#ifdef _WIN32
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    const auto flags=JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_PROCESS_TIME;
    const bool ok=QueryInformationJobObject(nullptr,JobObjectExtendedLimitInformation,
                                            &limits,sizeof(limits),nullptr) &&
        (limits.BasicLimitInformation.LimitFlags & flags)==flags;
    if(ok) {
        cpu=limits.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart/10000000;
        memory=static_cast<Int>(limits.ProcessMemoryLimit/(1024*1024));
    }
#else
    rlimit cpuLimit{}, memoryLimit{};
    const bool ok=syscall(SYS_getrlimit,RLIMIT_CPU,&cpuLimit)==0 &&
                  syscall(SYS_getrlimit,RLIMIT_AS,&memoryLimit)==0 &&
                  cpuLimit.rlim_cur==cpuLimit.rlim_max && memoryLimit.rlim_cur==memoryLimit.rlim_max;
    if(ok) {
        cpu=static_cast<Int>(cpuLimit.rlim_cur);
        memory=static_cast<Int>(memoryLimit.rlim_cur/(1024*1024));
    }
#endif
    return {ok?"success":"refused",{{"code",Value(ok?"ok":"io-error")},
            {"cpuSeconds",Value(cpu)},{"memoryMiB",Value(memory)}}};
}
}

int main(int argc,char** argv) {return worker::serve(argc,argv,budget_manifest,budget);}
