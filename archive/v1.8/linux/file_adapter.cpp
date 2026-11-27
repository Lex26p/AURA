#include "file_adapter.hpp"
#include "capability_catalog.hpp"
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdexcept>

namespace aura {
namespace {
struct Fd {
    int fd;
    explicit Fd(int f):fd(f) {}
    Fd(const Fd&)=delete;
    ~Fd(){ if(fd>=0) ::close(fd); }
};
int secure_open(int base,const char* name,uint64_t flags,uint64_t resolve) {
    struct open_how how{};
    how.flags=flags|O_CLOEXEC;
    how.resolve=resolve;
    return static_cast<int>(::syscall(SYS_openat2,base,name,&how,sizeof how));
}
Fd root_handle(const Text& path) {
    return Fd(secure_open(AT_FDCWD,path.c_str(),O_PATH|O_DIRECTORY,RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS));
}
Text identity(int dir) {
    struct statfs fs{};
    struct statx s{};
    if (dir<0 || ::fstatfs(dir,&fs)<0 || (fs.f_type!=EXT4_SUPER_MAGIC && fs.f_type!=XFS_SUPER_MAGIC &&
        fs.f_type!=BTRFS_SUPER_MAGIC && fs.f_type!=TMPFS_MAGIC && fs.f_type!=OVERLAYFS_SUPER_MAGIC) ||
        ::statx(dir,"",AT_EMPTY_PATH,STATX_BASIC_STATS|STATX_BTIME,&s)<0 || !(s.stx_mask&STATX_BTIME))
        throw std::runtime_error("file grant requires a supported local directory with a stable identity");
    return std::to_string(s.stx_dev_major)+":"+std::to_string(s.stx_dev_minor)+":"+
           std::to_string(s.stx_ino)+":"+std::to_string(s.stx_btime.tv_sec)+":"+std::to_string(s.stx_btime.tv_nsec);
}
AdapterReply failed(int err) {
    const char* code=err==ENOENT?"not-found":(err==EACCES || err==EPERM || err==EXDEV || err==ELOOP)
                    ?"denied":"io-error";
    return file_reply("refused",code);
}
bool same_file(const struct stat& a,const struct stat& b) {
    return a.st_dev==b.st_dev && a.st_ino==b.st_ino && b.st_nlink==1 && S_ISREG(b.st_mode);
}
bool same_version(const struct stat& a,const struct stat& b) {
    return same_file(a,b) && a.st_size==b.st_size && a.st_mtim.tv_sec==b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec==b.st_mtim.tv_nsec && a.st_ctim.tv_sec==b.st_ctim.tv_sec &&
           a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;
}
}
Text file_root_identity(const Text& root) {
    auto dir=root_handle(root);
    return identity(dir.fd);
}
AdapterReply access_file(const Text& root,const Text& pin,const Text& name,bool statOnly,size_t limit) {
    if (!portable_file_name(name)) return file_reply("refused","denied");
    auto dir=root_handle(root);
    try { if(identity(dir.fd)!=pin) return file_reply("refused","denied"); }
    catch(const std::runtime_error&) { return file_reply("refused","denied"); }

    // O_PATH obtains an object reference without activating special file operations.
    Fd child(secure_open(dir.fd,name.c_str(),O_PATH|O_NOFOLLOW,
                         RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV));
    if(child.fd<0) return failed(errno);
    struct stat before{};
    if(fstat(child.fd,&before)<0) return failed(errno);
    if(!S_ISREG(before.st_mode) || before.st_nlink!=1) return file_reply("refused","denied");
    if(before.st_size<0 || static_cast<uint64_t>(before.st_size)>limit) return file_reply("refused","too-large");
    if(statOnly) return file_reply("success","ok",{},before.st_size);

    // The kernel link addresses our still-open O_PATH descriptor, never a second user-controlled path.
    const Text proc="/proc/self/fd/"+std::to_string(child.fd);
    Fd contents(::open(proc.c_str(),O_RDONLY|O_NONBLOCK|O_CLOEXEC));
    if(contents.fd<0) return failed(errno);
    struct stat linked{};
    if(fstat(contents.fd,&linked)<0) return failed(errno);
    if(!same_version(before,linked)) return file_reply("refused","changed");
    Text bytes(limit+1,'\0');
    size_t n=0;
    while(n<bytes.size()) {
        auto rc=::read(contents.fd,bytes.data()+n,bytes.size()-n);
        if(rc<0 && errno==EINTR) continue;
        if(rc<0) return failed(errno);
        if(!rc) break;
        n+=static_cast<size_t>(rc);
    }
    if(n>limit) return file_reply("refused","too-large");
    if(fstat(contents.fd,&linked)<0) return failed(errno);
    if(!same_version(before,linked) || n!=static_cast<size_t>(before.st_size)) return file_reply("refused","changed");
    bytes.resize(n);
    try { require_utf8(bytes); } catch(const std::runtime_error&) { return file_reply("refused","invalid-utf8"); }
    return file_reply("success","ok",std::move(bytes),static_cast<std::int64_t>(n));
}
}
