#include "process_adapter.hpp"
#include "development.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstddef>
#include <csignal>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/landlock.h>
#include <linux/memfd.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace aura::process_detail {
namespace {
using Clock=std::chrono::steady_clock;
[[noreturn]] void fail(const char* what){throw std::runtime_error(Text("adapter: ")+what);}
struct Fd {
    int fd=-1;
    explicit Fd(int n=-1):fd(n){}
    Fd(const Fd&)=delete;
    Fd(Fd&& other) noexcept:fd(other.fd){other.fd=-1;}
    ~Fd(){if(fd>=0) close(fd);}
};
Fd resolve(const Text& path) {
    open_how how{};
    how.flags=O_PATH|O_NOFOLLOW|O_CLOEXEC;
    how.resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS;
    return Fd(static_cast<int>(syscall(SYS_openat2,AT_FDCWD,path.c_str(),&how,sizeof how)));
}
Fd open_file(const Text& path,bool writable,bool single,Text* identity=nullptr) {
    auto entry=resolve(path);
    struct stat s{};
    if(entry.fd<0 || fstat(entry.fd,&s) || !S_ISREG(s.st_mode) || (single && s.st_nlink!=1))
        fail("expected local regular file without links");
    const Text object="/proc/self/fd/"+std::to_string(entry.fd);
    Fd io(open(object.c_str(),(writable?O_RDWR:O_RDONLY)|O_NONBLOCK|O_CLOEXEC));
    struct stat actual{};
    if(io.fd<0 || fstat(io.fd,&actual) || actual.st_dev!=s.st_dev || actual.st_ino!=s.st_ino ||
       (single && actual.st_nlink!=1)) fail("cannot open pinned file");
    if(identity){
        struct statx x{}; struct statfs fs{};
        if(fstatfs(io.fd,&fs) || (fs.f_type!=EXT4_SUPER_MAGIC && fs.f_type!=TMPFS_MAGIC &&
            fs.f_type!=BTRFS_SUPER_MAGIC && fs.f_type!=XFS_SUPER_MAGIC && fs.f_type!=OVERLAYFS_SUPER_MAGIC) ||
            statx(io.fd,"",AT_EMPTY_PATH,STATX_BASIC_STATS|STATX_BTIME,&x) || !(x.stx_mask&STATX_BTIME))
            fail("resource needs a supported local filesystem and birth time");
        *identity=std::to_string(x.stx_dev_major)+":"+std::to_string(x.stx_dev_minor)+":"+
            std::to_string(x.stx_ino)+":"+std::to_string(x.stx_btime.tv_sec)+":"+std::to_string(x.stx_btime.tv_nsec);
    }
    return io;
}
Fd executable(const Spec& spec) {
    auto input=open_file(spec.executable,false,false);
    struct stat s{};
    if(fstat(input.fd,&s) || s.st_size<static_cast<off_t>(sizeof(Elf64_Ehdr)) || s.st_size>32*1024*1024)
        fail("invalid image size");
    Bytes bytes(static_cast<size_t>(s.st_size));
    size_t pos=0;
    while(pos<bytes.size()){
        const auto got=read(input.fd,bytes.data()+pos,bytes.size()-pos);
        if(got<0 && errno==EINTR) continue;
        if(got<=0) fail("cannot read installed image");
        pos+=static_cast<size_t>(got);
    }
    if(digest(bytes)!=spec.sha256) fail("installed executable digest mismatch");
    Elf64_Ehdr header{}; std::memcpy(&header,bytes.data(),sizeof header);
    if(std::memcmp(header.e_ident,ELFMAG,SELFMAG) || header.e_ident[EI_CLASS]!=ELFCLASS64 ||
       header.e_ident[EI_DATA]!=ELFDATA2LSB || header.e_machine!=EM_X86_64 ||
       header.e_phentsize!=sizeof(Elf64_Phdr) || header.e_phoff>bytes.size() ||
       header.e_phnum>(bytes.size()-header.e_phoff)/sizeof(Elf64_Phdr)) fail("expected static Linux x86_64 ELF");
    for (unsigned i=0;i<header.e_phnum;++i){
        Elf64_Phdr p{};std::memcpy(&p,bytes.data()+header.e_phoff+i*sizeof p,sizeof p);
        if(p.p_type==PT_INTERP) fail("dynamic ELF adapter is outside the isolation profile");
    }
    Fd out(static_cast<int>(syscall(SYS_memfd_create,"aura-adapter",MFD_ALLOW_SEALING|MFD_CLOEXEC)));
    if(out.fd<0) fail("cannot create verified image");
    pos=0;
    while(pos<bytes.size()){
        auto n=write(out.fd,bytes.data()+pos,bytes.size()-pos);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) fail("cannot stage verified image");
        pos+=static_cast<size_t>(n);
    }
    if(fchmod(out.fd,0500) || fcntl(out.fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL))
        fail("cannot seal installed image");
    return out;
}
bool cap(int type,rlim_t value){
    rlimit r{value,value};return setrlimit(type,&r)==0;
}
#define PERMIT(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
bool restrict_syscalls(){
    // No open, socket creation, fork/clone, ptrace, ioctl, execve, namespaces or process signalling.
    // The one execveat exception is the bootstrap FD, closed atomically at exec.
    const sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_execveat,0,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,4,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[4])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AT_EMPTY_PATH,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prctl,0,5),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_GET_SECCOMP,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_GET_NO_NEW_PRIVS,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        PERMIT(read),PERMIT(write),PERMIT(readv),PERMIT(writev),PERMIT(pread64),PERMIT(pwrite64),
        PERMIT(lseek),PERMIT(fstat),PERMIT(fsync),PERMIT(fdatasync),PERMIT(ftruncate),
        PERMIT(close),PERMIT(brk),PERMIT(mmap),PERMIT(mprotect),PERMIT(munmap),PERMIT(mremap),
        PERMIT(madvise),PERMIT(arch_prctl),PERMIT(set_tid_address),PERMIT(set_robust_list),PERMIT(rseq),
        PERMIT(rt_sigaction),PERMIT(rt_sigprocmask),PERMIT(rt_sigreturn),PERMIT(sigaltstack),
        PERMIT(futex),PERMIT(getrandom),PERMIT(clock_gettime),PERMIT(nanosleep),PERMIT(clock_nanosleep),
        PERMIT(getpid),PERMIT(gettid),PERMIT(getrlimit),
        PERMIT(exit),PERMIT(exit_group),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
    };
    sock_fprog filter{static_cast<unsigned short>(sizeof code/sizeof code[0]),const_cast<sock_filter*>(code)};
    // A pathname supplied to execveat could be absolute, even with a closed dirfd.
    // Deny execution from every mounted filesystem. The bootstrap image is an anonymous sealed memfd.
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) return false;
    landlock_ruleset_attr rights{};
    rights.handled_access_fs=LANDLOCK_ACCESS_FS_EXECUTE;
    Fd landlock(static_cast<int>(syscall(SYS_landlock_create_ruleset,&rights,sizeof rights,0)));
    if(landlock.fd<0 || syscall(SYS_landlock_restrict_self,landlock.fd,0))return false;
    return prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter)==0;
}
#undef PERMIT
Fd high(int fd){Fd copy(fcntl(fd,F_DUPFD_CLOEXEC,10));if(copy.fd<0)fail("cannot reserve child descriptor");return copy;}
class Session final:public Child {
    Fd channel_,resource_;
    pid_t pid_;
    Clock::time_point deadline_;
    void wait_io(short event){
        pollfd p{channel_.fd,event,0};
        for(;;){
            const auto left=std::chrono::ceil<std::chrono::milliseconds>(deadline_-Clock::now()).count();
            if(left<=0)fail("timeout");
            int rc=poll(&p,1,static_cast<int>(left));
            if(rc<0 && errno==EINTR) continue;
            if(!rc)fail("timeout");
            if(rc<0)fail("protocol channel unavailable");
            return;
        }
    }
public:
    Session(Fd channel,Fd resource,Clock::time_point end):channel_(std::move(channel)),resource_(std::move(resource)),pid_(-1),deadline_(end){}
    void adopt(pid_t pid) noexcept {pid_=pid;}
    ~Session() override{
        if(pid_>0){
            kill(pid_,SIGKILL);
            while(waitpid(pid_,nullptr,0)<0 && errno==EINTR){}
        }
    }
    void read_exact(void* out,size_t n) override{
        auto pos=static_cast<char*>(out);
        while(n){
            wait_io(POLLIN); auto got=recv(channel_.fd,pos,n,MSG_DONTWAIT);
            if(got<0 && (errno==EINTR || errno==EAGAIN))continue;
            if(got<=0)fail("adapter disconnected");
            n-=static_cast<size_t>(got);pos+=got;
        }
    }
    void write_exact(const void* in,size_t n) override{
        auto pos=static_cast<const char*>(in);
        while(n){
            wait_io(POLLOUT); auto sent=send(channel_.fd,pos,n,MSG_DONTWAIT|MSG_NOSIGNAL);
            if(sent<0 && (errno==EINTR || errno==EAGAIN))continue;
            if(sent<=0)fail("adapter disconnected");
            n-=static_cast<size_t>(sent);pos+=sent;
        }
    }
    void finish() override{
        shutdown(channel_.fd,SHUT_WR);
        for(;;){
            int status=0;
            auto r=waitpid(pid_,&status,WNOHANG);
            if(r==pid_){pid_=-1;if(!WIFEXITED(status)||WEXITSTATUS(status))fail("adapter failed at shutdown");return;}
            if(r<0 && errno!=EINTR)fail("cannot reap adapter");
            if(Clock::now()>=deadline_)fail("timeout");
            poll(nullptr,0,1);
        }
    }
};
}
Text resource_identity(const Text& path,bool writable) {
    Text pin;
    auto descriptor=open_file(path,writable,true,&pin);
    // Admission pins the same access mode the worker will use. A conflicting live
    // holder makes a new grant temporarily unavailable on both supported platforms.
    if(flock(descriptor.fd,(writable?LOCK_EX:LOCK_SH)|LOCK_NB))fail("resource is busy");
    return pin;
}
std::unique_ptr<Child> launch(const Spec& spec,const Value::Object* binding,bool writable){
    const auto end=Clock::now()+std::chrono::milliseconds(spec.timeoutMs);
    auto image=executable(spec);
    auto imageFd=high(image.fd);
    Fd resource;
    if(binding){
        Text identity;
        auto io=open_file(std::get<Text>(binding->at("resource").data),writable,true,&identity);
        if(identity!=std::get<Text>(binding->at("pin").data))fail("resource identity changed");
        if(flock(io.fd,(writable?LOCK_EX:LOCK_SH)|LOCK_NB))fail("resource is busy");
        resource.fd=fcntl(io.fd,F_DUPFD_CLOEXEC,10);
        if(resource.fd<0)fail("cannot duplicate granted descriptor");
    }
    int pair[2]{};
    if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair))fail("cannot create private protocol channel");
    Fd parent(pair[0]),child(pair[1]);auto channel=high(child.fd);
    // Allocate the supervisor before fork. After a successful fork, the parent only
    // installs the PID and returns: an allocation failure cannot orphan a worker.
    const int resourceFd=resource.fd;
    auto session=std::make_unique<Session>(std::move(parent),std::move(resource),end);
    const auto memory=static_cast<rlim_t>(spec.memoryMiB)*1024*1024;
    const auto cpu=static_cast<rlim_t>(spec.cpuSeconds);
    const pid_t host=getpid();
    pid_t pid=fork();
    if(pid<0)fail("cannot fork adapter");
    if(pid==0){
        // Until exec: no C++ allocations, logging, exceptions, or user-space locks.
        // PDEATHSIG refers to the creating thread. That thread owns the session
        // and remains alive for its entire protocol exchange.
        if(prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=host || dup2(channel.fd,0)<0 || dup2(channel.fd,1)<0) _exit(125);
        close(2);
        if(binding){if(dup2(resourceFd,3)<0)_exit(125);}else close(3);
        if(dup3(imageFd.fd,4,O_CLOEXEC)<0 || syscall(SYS_close_range,5,~0u,0)<0 ||
           !cap(RLIMIT_AS,memory) || !cap(RLIMIT_FSIZE,16*1024*1024) ||
           !cap(RLIMIT_CORE,0) || !cap(RLIMIT_CPU,cpu) || !cap(RLIMIT_NOFILE,5) || !restrict_syscalls())_exit(125);
        const char* argv[]={"aura-adapter",binding?"--resource":"--probe",binding?"3":nullptr,nullptr};
        const char* env[]={nullptr};
        syscall(SYS_execveat,4,"",argv,env,AT_EMPTY_PATH);
        _exit(126);
    }
    // Keep the host's lock as well as the one inherited through fd 3. A worker cannot
    // unlock it with flock or replace the working descriptor through an open syscall.
    session->adopt(pid);
    return session;
}
}
