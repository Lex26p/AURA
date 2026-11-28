/* Linux process and pipe adapter for the Stage 0-linked Core0 compiler.
 * Each request to advance or finish compilation is issued to the AURA driver. */
#include "host.h"
#include "symbols.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef AURA_INSTALL_ROOT
#define AURA_INSTALL_ROOT "/mnt/c/Projects/AURA"
#endif

enum { PIN=1, FRONT, SEM, OIR, MIR, BACKEND, ASSEMBLE, LINK, ELF, PUBLISH };
enum { ACCEPTED=2, REJECTED=3, UNKNOWN=4 };
enum { VERDICT=0, LAST=2, STATUS=4, TARGET=26, PROFILE=36, EXPECTED_KEY=42, CACHED_KEY=50 };
enum { ARENA_WORDS=2000000, FRAME_BYTES=2048 };
static const char *stages[] = {"driver","pin","frontend","semantic","oir","mir","backend","assemble","link","elf","publish"};
static const char *states[] = {"Pending","Running","Accepted","Rejected","Unknown","Skipped"};
static Word control[80];
Word *arena;
static int request_fd = -1, reply_fd = -1, transport_failed, oir_reused;
static pid_t child = -1;
static long long deadline;
static sigjmp_buf stage_deadline;
static volatile sig_atomic_t in_core, budget_expired;

static void budget_signal(int signum) {
    (void)signum;
    budget_expired=1;
    if (in_core) {
        in_core=0;
        siglongjmp(stage_deadline,1);
    }
}

void enter_core(void) {
    in_core=1;
    if (budget_expired) siglongjmp(stage_deadline,1);
}

Word leave_core(Word result) {
    in_core=0;
    return result;
}

struct options {
    const char *source, *output, *target, *profile, *diagnostics, *cache;
    const char *project, *revision, *store;
    int clean;
    char default_output[PATH_MAX], default_cache[PATH_MAX];
};
static struct options opts;

static int fits(int n, size_t cap) { return n >= 0 && (size_t)n < cap; }

static long long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int write_bytes(int fd, const void *ptr, size_t size) {
    const char *data = ptr;
    while (size) {
        ssize_t n = write(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        data += n;
        size -= (size_t)n;
    }
    return 0;
}

static int response(char *out, size_t capacity) {
    size_t used = 0;
    while (used < capacity - 1) {
        struct pollfd p = {reply_fd, POLLIN, 0};
        long long left = deadline - now_ms();
        if (left <= 0) return -1;
        int ready = poll(&p, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return -1;
        ssize_t n = read(reply_fd, out + used, capacity - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        used += (size_t)n;
        if (memchr(out, 0, used)) return -1;
        char *end = memchr(out, '\n', used);
        if (end) {
            if (end != out + used - 1) return -1;
            *end = '\0';
            return 0;
        }
    }
    return -1;
}

int rpc(const char *name, unsigned argc, const Word *args, unsigned nret, Word *values) {
    char frame[FRAME_BYTES];
    if (transport_failed) return UNKNOWN;
    size_t length = strlen(name);
    if (!length || length > 80 || argc > 32 || nret > 32) goto bad;
    memcpy(frame, name, length);
    for (unsigned i = 0; i < argc; i++) {
        int n = snprintf(frame + length, sizeof(frame) - length, " %u", args[i]);
        if (!fits(n, sizeof(frame) - length)) goto bad;
        length += (unsigned)n;
    }
    frame[length++] = '\n';
    if (write_bytes(request_fd, frame, length) || response(frame, sizeof(frame))) goto bad;
    if (!strcmp(frame, "ERR 3")) return REJECTED;
    if (!strcmp(frame, "ERR 4")) return UNKNOWN;
    if (strncmp(frame, "OK", 2)) goto bad;
    const char *p = frame + 2;
    for (unsigned i = 0; i < nret; i++) {
        if (*p != ' ' || !isdigit((unsigned char)p[1])) goto bad;
        char *end = NULL;
        errno = 0;
        unsigned long x = strtoul(p + 1, &end, 10);
        if (errno || x > UINT32_MAX) goto bad;
        values[i] = (Word)x;
        p = end;
    }
    if (*p) goto bad;
    return 0;
bad:
    transport_failed = 1;
    return UNKNOWN;
}

int failure(const char *code) {
    char name[80];
    if (!fits(snprintf(name, sizeof(name), "fail_%s", code), sizeof(name))) return UNKNOWN;
    int decision = rpc(name, 0, NULL, 0, NULL);
    return decision ? decision : REJECTED;
}

int cache_probe(int *hit) {
    Word keys[17];
    *hit = 0;
    if (!*opts.cache || opts.clean) return 0;
    int err = rpc("cache_probe", 0, NULL, 17, keys);
    if (err || !keys[0]) return err;
    memcpy(control + EXPECTED_KEY, keys + 1, 8 * sizeof(Word));
    memcpy(control + CACHED_KEY, keys + 9, 8 * sizeof(Word));
    if (keys[0] != 1 || D_dReuse(control, OIR) != 1) return failure("CacheIdentity");
    *hit = oir_reused = 1;
    return 0;
}

int cache_store(void) {
    return (*opts.cache && !oir_reused) ? rpc("cache_store", 0, NULL, 0, NULL) : 0;
}

static const char *value(int *i, int argc, char **argv, const char *option, const char *s) {
    size_t n = strlen(option);
    if (!strncmp(s, option, n) && s[n] == '=' && s[n + 1]) return s + n + 1;
    if (strcmp(s, option) || *i + 1 >= argc || argv[*i+1][0] == '-') return NULL;
    return argv[++*i];
}

static int has_positional_after(int i, int argc, char **argv) {
    for (; i<argc; i++) {
        const char *s=argv[i];
        if (s[0]!='-') return 1;
        if (!strchr(s,'=') && strcmp(s,"--clean") && strcmp(s,"--cache")) i++;
    }
    return 0;
}

static int parse(int argc, char **argv) {
    if (argc < 3 || strcmp(argv[1],"build")) return -1;
    opts = (struct options){.target="linux-x64",.profile="core0",.diagnostics="",.cache="",
                            .project="",.revision="",.store=""};
    for (int i=2; i<argc; i++) {
        const char *s = argv[i], *v;
        if (*s != '-') {
            if (opts.source) return -1;
            opts.source = s;
        } else if ((v=value(&i, argc,argv,"--output",s))) opts.output = v;
        else if ((v=value(&i,argc,argv,"--target",s))) opts.target = v;
        else if ((v=value(&i,argc,argv,"--profile",s))) opts.profile = v;
        else if ((v=value(&i,argc,argv,"--diagnostics",s))) opts.diagnostics = v;
        else if ((v=value(&i,argc,argv,"--project",s))) opts.project = v;
        else if ((v=value(&i,argc,argv,"--revision",s))) opts.revision = v;
        else if ((v=value(&i,argc,argv,"--store",s))) opts.store = v;
        else if (!strcmp(s,"--clean")) opts.clean = 1;
        else if (!strcmp(s,"--cache")) {
            int have_dir = i+1 < argc && argv[i+1][0] != '-' &&
                           (opts.source || has_positional_after(i+2,argc,argv));
            opts.cache = have_dir ? argv[++i] : opts.default_cache;
        } else if ((v=value(&i,argc,argv,"--cache",s))) opts.cache = v;
        else return -1;
    }
    if (!opts.source || !*opts.source) return -1;
    if (!opts.output) {
        const char *base = strrchr(opts.source, '/');
        base = base ? base + 1 : opts.source;
        const char *dot = strrchr(base, '.');
        size_t size = dot && dot != base ? (size_t)(dot-base) : strlen(base);
        if (!size || size >= PATH_MAX || !fits(snprintf(opts.default_output, PATH_MAX, "build/%.*s", (int)size,base),PATH_MAX))
            return -1;
        opts.output = opts.default_output;
    }
    if (opts.cache == opts.default_cache &&
        !fits(snprintf(opts.default_cache,PATH_MAX,"%s.cache",opts.output),PATH_MAX)) return -1;
    return 0;
}

static int limit_resource(int kind, rlim_t limit) {
    struct rlimit r;
    if (getrlimit(kind, &r)) return -1;
    if (r.rlim_max < limit) limit = r.rlim_max;
    if (r.rlim_cur < limit) limit = r.rlim_cur;
    r.rlim_cur = limit;
    return setrlimit(kind, &r);
}

static int start_adapter(const char *work, const char *self) {
    int input[2], output[2];
    if (pipe2(input,O_CLOEXEC)) return -1;
    if (pipe2(output,O_CLOEXEC)) { close(input[0]); close(input[1]); return -1; }
    pid_t parent = getpid();
    child = fork();
    if (child == 0) {
        if (setpgid(0,0) || prctl(PR_SET_PDEATHSIG,SIGKILL) || parent != getppid() ||
            dup2(input[0], STDIN_FILENO) < 0 || dup2(output[1], STDOUT_FILENO) < 0) _exit(126);
        close(input[0]); close(input[1]); close(output[0]); close(output[1]);
        execl("/usr/bin/python3","/usr/bin/python3","-I","-B", AURA_INSTALL_ROOT "/native/stage1/adapter.py",
              work,opts.source,opts.output,opts.cache,self,opts.project,opts.revision,opts.store,
              opts.diagnostics,opts.clean ? "1" : "0", (char *)NULL);
        _exit(127);
    }
    close(input[0]);
    close(output[1]);
    if (child < 0) { close(input[1]); close(output[0]); return -1; }
    request_fd=input[1]; reply_fd=output[0];
    return 0;
}

static int stop_adapter(int abandon) {
    if (request_fd >= 0) close(request_fd);
    if (reply_fd >= 0) close(reply_fd);
    if (child <= 0) return -1;
    int status;
    for (;;) {
        if (abandon || now_ms() >= deadline) { kill(-child,SIGKILL); kill(child,SIGKILL); }
        pid_t n=waitpid(child,&status,WNOHANG);
        if (n==child) break;
        if (n<0 && errno!=EINTR) return -1;
        struct timespec delay = {.tv_nsec=5*1000*1000};
        nanosleep(&delay,NULL);
    }
    return WIFEXITED(status) && WEXITSTATUS(status)==0 ? 0 : -1;
}

static int remove_private(const char *s, const struct stat *st, int type, struct FTW *ftw) {
    (void)st; (void)type; (void)ftw;
    return remove(s);
}

static int perform(Word id) {
    int status = rpc("stage", 1, &id, 0, NULL);
    if (status) return status;
    switch (id) {
    case PIN: return rpc("pin",0,NULL,0,NULL);
    case FRONT: return stage1_frontend();
    case SEM: return stage1_semantic();
    case OIR: return stage1_oir();
    case MIR: return stage1_mir();
    case BACKEND: return stage1_backend();
    case ASSEMBLE: {
        Word facts[4];
        status = rpc("hosted",0,NULL,4,facts);
        if (status) return status;
        Word gate = D_dHosted(control,facts[0],facts[1],facts[2],facts[3]);
        if (gate) {
            Word reason = gate == 1 ? 2 : 3;
            status = rpc("reject",1,&reason,0,NULL);
            return status ? status : REJECTED;
        }
        return rpc("assemble",0,NULL,0,NULL);
    }
    case LINK: return rpc("link",0,NULL,0,NULL);
    case ELF: return rpc("elf",0,NULL,0,NULL);
    case PUBLISH: return rpc("publish",10,control+STATUS+1,0,NULL);
    default: return failure("InvalidEvidence");
    }
}

static int initialize_control(void) {
    size_t target = strlen(opts.target), profile = strlen(opts.profile);
    for (size_t i=0; i<target && i<9; i++) control[TARGET+i] = (unsigned char)opts.target[i];
    for (size_t i=0; i<profile && i<5; i++) control[PROFILE+i] = (unsigned char)opts.profile[i];
    return D_dInit(control,target<10?(Word)target:10,profile<6?(Word)profile:6)==1 ? 0 : -1;
}

static int guarded_stage(Word id) {
    if (sigsetjmp(stage_deadline,1)==0) return perform(id);
    in_core=0;
    alarm(0);
    /* The timed-out arena is discarded. Only bounded control and the
     * independent diagnostic service are used during the remaining grace. */
    deadline=now_ms()+3000;
    failure("ResourceLimit");
    return UNKNOWN;
}

static int compile(void) {
    if (control[VERDICT] == REJECTED) {
        Word reason=1;
        rpc("reject",1,&reason,0,NULL);
    }
    for (Word id; (id=D_dNext(control))!=0;) {
        if (id>PUBLISH) return -1;
        int status = guarded_stage(id);
        if (status != 0 && status != REJECTED && status != UNKNOWN) status = UNKNOWN;
        if (D_dFinish(control,id,status ? (Word)status : ACCEPTED,
                      id==OIR && !status && oir_reused) != 1) return -1;
    }
    Word out[12] = {control[VERDICT],control[LAST]};
    memcpy(out+2, control+STATUS+1,10*sizeof(Word));
    if (out[0]<ACCEPTED || out[0]>UNKNOWN || rpc("result",12,out,0,NULL)) return -1;
    return (int)out[0]-ACCEPTED;
}

static int read_result(const char *work) {
    char path[PATH_MAX], data[8192];
    if (!fits(snprintf(path,sizeof(path),"%s/result.json",work),sizeof(path))) return -1;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return -1;
    struct stat st;
    int ok=!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=16*1024*1024;
    off_t remaining=ok ? st.st_size : 0;
    while (remaining>0) {
        ssize_t count=read(fd,data,remaining>(off_t)sizeof(data)? sizeof(data):(size_t)remaining);
        if (count<0 && errno==EINTR) continue;
        if (count<=0 || write_bytes(STDOUT_FILENO,data,(size_t)count)) {ok=0;break;}
        remaining-=count;
    }
    close(fd);
    if (ok) write_bytes(STDOUT_FILENO,"\n",1);
    return ok?0:-1;
}

/* Without the platform service, create a private new receipt. Never follow a
 * final symlink or replace an input, a release, or an earlier failure record. */
static int record_fallback(const char *message, size_t length) {
    if (!opts.output) return -1;
    int fd=-1;
    if (opts.diagnostics && *opts.diagnostics && strcmp(opts.diagnostics,opts.source) &&
        strcmp(opts.diagnostics,opts.output)) {
        fd=open(opts.diagnostics,O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY|O_CLOEXEC,0600);
    }
    if (fd<0) {
        char folder[PATH_MAX],file[96];
        if (!fits(snprintf(folder,sizeof(folder),"%s.failures",opts.output),sizeof(folder))) return -1;
        if (mkdir(folder,0700) && errno!=EEXIST) return -1;
        int directory=open(folder,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (directory<0) return -1;
        for (unsigned i=0;i<16;i++) {
            snprintf(file,sizeof(file),"platform-%ld-%lld-%u.json",(long)getpid(),now_ms(),i);
            fd=openat(directory,file,O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY|O_CLOEXEC,0600);
            if (fd>=0 || errno!=EEXIST) break;
        }
        close(directory);
    }
    if (fd<0) return -1;
    int rc=write_bytes(fd,message,length) || fsync(fd);
    if (close(fd)) rc=-1;
    return rc;
}

static int unavailable(const char *code) {
    if (control[VERDICT]<ACCEPTED) {
        Word pending=D_dNext(control);
        if (pending && pending<=PUBLISH) D_dFinish(control,pending,UNKNOWN,0);
    }
    Word current=control[LAST];
    current = current < PUBLISH ? current+1 : PUBLISH;
    char message[2048];
    const char *last = control[LAST] && control[LAST]<=PUBLISH ? stages[control[LAST]] : NULL;
    int n=snprintf(message,sizeof(message),
        "{\"status\":\"Unknown\",\"mode\":\"stage1\",\"lastAccepted\":%s%s%s,"
        "\"diagnostics\":[{\"code\":\"%s\",\"stage\":\"%s\"}],\"stages\":{",
        last?"\"":"",last?last:"null",last?"\"":"",code,stages[current]);
    for (unsigned i=1;i<=PUBLISH && n>0 && (unsigned)n<sizeof(message);i++) {
        Word state=control[STATUS+i];
        int written=snprintf(message+n,sizeof(message)-(unsigned)n,"%s\"%s\":\"%s\"",
                             i==1?"":",",stages[i],state<6?states[state]:"Unknown");
        if (written<0) break;
        n+=written;
    }
    if (n<0 || !fits(n+4,sizeof(message))) return 2;
    memcpy(message+n,"}}\n",4);
    n+=3;
    if (record_fallback(message,(size_t)n))
        fprintf(stderr,"Stage 1 could not store its failure report: %s\n",strerror(errno));
    write_bytes(STDOUT_FILENO,message,(size_t)n);
    return 2;
}

int main(int argc,char **argv) {
    if (argc==2 && (!strcmp(argv[1],"--version") || !strcmp(argv[1],"--help"))) {
        puts(!strcmp(argv[1],"--version") ? "aura-stage1 W8.9 linux-x64 core0" :
             "aura-stage1 build PROJECT [--target linux-x64] [--profile core0] [--output ELF] "
             "[--diagnostics FILE] [--cache[=DIR]] [--clean] [--project ID] [--revision ID] [--store DIR]");
        return 0;
    }
    if (parse(argc,argv)) {
        puts("{\"status\":\"Rejected\",\"diagnostics\":[{\"stage\":\"pin\",\"code\":\"InvalidConfiguration\"}]}");
        return 1;
    }
    if (initialize_control()) return unavailable("InvalidEvidence");
    if (limit_resource(RLIMIT_AS,1UL<<30) || limit_resource(RLIMIT_CPU,180) || limit_resource(RLIMIT_CORE,0))
        return unavailable("ResourceLimit");
    struct sigaction action={.sa_handler=budget_signal};
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask,SIGALRM);
    sigaddset(&action.sa_mask,SIGXCPU);
    if (sigaction(SIGALRM,&action,NULL) || sigaction(SIGXCPU,&action,NULL)) return unavailable("PlatformUnavailable");
    signal(SIGPIPE,SIG_IGN);
    deadline=now_ms()+180000;
    alarm(180);
    char work[]="/tmp/aura-stage1-XXXXXX", filename[PATH_MAX], self[PATH_MAX];
    ssize_t length=readlink("/proc/self/exe",self,sizeof(self)-1);
    if (length<=0 || (size_t)length>=sizeof(self)-1 || !mkdtemp(work)) return unavailable("BuildIO");
    self[length]=0;
    int rc=-1;
    const char *error="PlatformUnavailable";
    snprintf(filename,sizeof(filename),"%s/arena",work);
    size_t bytes=(size_t)ARENA_WORDS*sizeof(Word);
    int fd=open(filename,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    if (fd>=0) {
        if (!ftruncate(fd,(off_t)bytes)) arena=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
        close(fd);
    }
    if (arena && arena!=MAP_FAILED && !start_adapter(work,self)) {
        rc=compile();
        if (stop_adapter(transport_failed) || rc<0 || read_result(work)) rc=-1;
        if (budget_expired || now_ms()>=deadline) error="ResourceLimit";
    }
    if (arena && arena!=MAP_FAILED) munmap(arena,bytes);
    alarm(0);
    nftw(work,remove_private,16,FTW_DEPTH|FTW_PHYS);
    return rc<0?unavailable(error):rc;
}
