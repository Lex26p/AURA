#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <userenv.h>
#include <sddl.h>
#include <bcrypt.h>
#include "process_adapter.hpp"
#include "development.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aura::process_detail {
namespace {
using Path=std::filesystem::path;
using Clock=std::chrono::steady_clock;
[[noreturn]] void win(const char* action,DWORD e=GetLastError()){
    throw std::runtime_error(Text("adapter: ")+action+" (Win32 "+std::to_string(e)+")");
}
struct H {
    HANDLE h=nullptr;
    explicit H(HANDLE v=nullptr):h(v){}
    H(const H&)=delete;
    H(H&& o) noexcept:h(std::exchange(o.h,nullptr)){}
    H& operator=(H&& o) noexcept {if(this!=&o){reset();h=std::exchange(o.h,nullptr);}return *this;}
    bool valid() const{return h && h!=INVALID_HANDLE_VALUE;}
    void reset(){if(valid())CloseHandle(h);h=nullptr;}
    ~H(){reset();}
};
struct FreeLocal { void operator()(void* p) const {if(p)LocalFree(p);} };
using Local=std::unique_ptr<void,FreeLocal>;
struct FreeSID {void operator()(void* p) const{if(p)FreeSid(p);} };
using Sid=std::unique_ptr<void,FreeSID>;
std::wstring random_name(){
    std::array<unsigned char,16> random{};
    if(BCryptGenRandom(nullptr,random.data(),static_cast<ULONG>(random.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)
        win("random identity");
    static const wchar_t digits[]=L"0123456789abcdef";
    std::wstring s; for(auto v:random){s+=digits[v>>4];s+=digits[v&15];}return s;
}
std::wstring sid_text(PSID sid){
    LPWSTR text=nullptr;
    if(!ConvertSidToStringSidW(sid,&text))win("format identity");
    Local release(text);return text;
}
std::wstring own_sid(){
    H token;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))win("owner token");
    DWORD size=0;GetTokenInformation(token.h,TokenUser,nullptr,0,&size);
    std::vector<BYTE> buffer(size);
    if(!size || !GetTokenInformation(token.h,TokenUser,buffer.data(),size,&size))win("owner identity");
    return sid_text(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid);
}
Local security(const std::wstring& text){
    PSECURITY_DESCRIPTOR sd=nullptr;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(),SDDL_REVISION_1,&sd,nullptr))
        win("private object ACL");
    return Local(sd);
}
H open_local(const Path& path,bool writable) {
    // Start at the fixed drive root. Object-manager resolution may expand NTFS short
    // names but must stop at every filesystem reparse point in the relative walk.
    H root(CreateFileW(path.root_path().c_str(),FILE_READ_ATTRIBUTES|SYNCHRONIZE,
        FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!root.valid())win("open local drive");
    auto leaf=path.relative_path().make_preferred().wstring();
    if(leaf.empty() || leaf.size()>32760)win("invalid resource path",ERROR_INVALID_NAME);
    UNICODE_STRING pathName{};
    pathName.Length=pathName.MaximumLength=static_cast<USHORT>(leaf.size()*sizeof(wchar_t));
    pathName.Buffer=leaf.data();
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes,&pathName,OBJ_CASE_INSENSITIVE|OBJ_DONT_REPARSE,root.h,nullptr);
    using Open=NTSTATUS(NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,
        PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
    using ToWin=ULONG(NTAPI*)(NTSTATUS);
    const auto lib=GetModuleHandleW(L"ntdll.dll");
    auto open=reinterpret_cast<Open>(GetProcAddress(lib,"NtCreateFile"));
    auto toWin=reinterpret_cast<ToWin>(GetProcAddress(lib,"RtlNtStatusToDosError"));
    if(!open || !toWin)win("file resolution unavailable",ERROR_NOT_SUPPORTED);
    H h; IO_STATUS_BLOCK io{};
    // FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_NON_DIRECTORY_FILE, FILE_SYNCHRONOUS_IO_NONALERT
    const auto rc=open(&h.h,GENERIC_READ|SYNCHRONIZE|(writable?GENERIC_WRITE:0),&attributes,&io,nullptr,0,
        writable?0:FILE_SHARE_READ,1,0x00200000u|0x40u|0x20u,nullptr,0);
    if(rc<0)win("open local file without redirection",toWin(rc));
    return h;
}
std::wstring long_spelling(const Path& path){
    auto normalized=path.lexically_normal().make_preferred();
    const auto supplied=L"\\\\?\\"+normalized.wstring();
    const DWORD count=GetLongPathNameW(supplied.c_str(),nullptr,0);
    if(!count || count>32768)win("expand file name");
    std::vector<wchar_t> data(count);
    const DWORD length=GetLongPathNameW(supplied.c_str(),data.data(),count);
    if(!length || length>=count)win("expand file name");
    return std::wstring(data.data(),length);
}
H file(const Text& name,bool writable,bool image,Text* pin){
    const Path path=std::filesystem::u8path(name);
    auto drive=path.root_name().wstring();
    if(!path.is_absolute()||drive.size()!=2||drive[1]!=L':'||
       GetDriveTypeW(path.root_path().c_str())!=DRIVE_FIXED)win("local file required",ERROR_INVALID_NAME);
    for(const auto& element:path.relative_path()){
        const auto s=element.wstring();
        if(s.empty()||s==L"."||s==L".."||s.find(L':')!=s.npos||s.back()==L'.'||s.back()==L' ')
            win("ambiguous file path",ERROR_INVALID_NAME);
    }
    const auto wanted=long_spelling(path);
    auto handle=open_local(path,writable);
    BY_HANDLE_FILE_INFORMATION i{};
    if(GetFileType(handle.h)!=FILE_TYPE_DISK || !GetFileInformationByHandle(handle.h,&i) ||
       (i.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_DEVICE|FILE_ATTRIBUTE_REPARSE_POINT)) ||
       (!image && i.nNumberOfLinks!=1))win("resource must be a regular file",ERROR_ACCESS_DENIED);
    wchar_t fs[32]{};
    if(!GetVolumeInformationByHandleW(handle.h,nullptr,0,nullptr,nullptr,nullptr,fs,32)||std::wstring(fs)!=L"NTFS")
        win("local NTFS required",ERROR_ACCESS_DENIED);
    const DWORD size=GetFinalPathNameByHandleW(handle.h,nullptr,0,FILE_NAME_NORMALIZED);
    if(!size || size>32768)win("cannot identify path");
    std::vector<wchar_t> actual(size);
    const DWORD n=GetFinalPathNameByHandleW(handle.h,actual.data(),size,FILE_NAME_NORMALIZED);
    if(!n||n>=size)win("cannot identify path");
    if(CompareStringOrdinal(actual.data(),static_cast<int>(n),wanted.c_str(),-1,TRUE)!=CSTR_EQUAL)
        win("redirected path",ERROR_ACCESS_DENIED);
    if(pin)*pin=std::to_string(i.dwVolumeSerialNumber)+":"+std::to_string(i.nFileIndexHigh)+":"+
        std::to_string(i.nFileIndexLow)+":"+std::to_string(i.ftCreationTime.dwHighDateTime)+":"+
        std::to_string(i.ftCreationTime.dwLowDateTime);
    return handle;
}
Bytes image_bytes(const Spec& spec){
    auto src=file(spec.executable,false,true,nullptr);LARGE_INTEGER size{};
    if(!GetFileSizeEx(src.h,&size) || size.QuadPart<=0 || size.QuadPart>32*1024*1024)win("image size",ERROR_BAD_LENGTH);
    Bytes bytes(static_cast<size_t>(size.QuadPart));
    DWORD n=0;
    if(!ReadFile(src.h,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr) || n!=bytes.size())
        win("read adapter image");
    if(digest(bytes)!=spec.sha256)win("installed image digest mismatch",ERROR_INVALID_DATA);
    return bytes;
}
struct Profile {
    std::wstring name;
    Sid sid;
    bool created=false;
    void create(const std::wstring& unique) {
        name=L"Aura.Adapter."+unique;
        PSID raw=nullptr;
        const HRESULT result=CreateAppContainerProfile(name.c_str(),L"AURA private adapter",
            L"Temporary isolated adapter process",nullptr,0,&raw);
        if(FAILED(result)) win("create isolated profile",HRESULT_CODE(result));
        sid.reset(raw);created=true;
    }
    ~Profile(){if(created)DeleteAppContainerProfile(name.c_str());}
};
struct Stage {
    Path dir,image;
    bool created=false;
    ~Stage(){
        // An outstanding image mapping can briefly hold the file after process exit.
        if(created){DeleteFileW(image.c_str());RemoveDirectoryW(dir.c_str());}
    }
    void write(const Bytes& bytes,const std::wstring& key,PSID sid){
        wchar_t tmp[MAX_PATH+1]{};const auto len=GetTempPathW(MAX_PATH,tmp);
        if(!len||len>=MAX_PATH)win("temporary staging location");
        dir=Path(tmp)/(L"aura20-"+key);image=dir/L"adapter.exe";
        const auto acl=L"D:P(A;OICI;FA;;;"+own_sid()+L")(A;OICI;FA;;;SY)(A;OICI;GRGX;;;"+sid_text(sid)+L")";
        auto sd=security(acl);
        SECURITY_ATTRIBUTES a{sizeof(a),sd.get(),FALSE};
        if(!CreateDirectoryW(dir.c_str(),&a))win("create private verification stage");
        created=true;
        H out(CreateFileW(image.c_str(),GENERIC_WRITE,0,&a,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if(!out.valid())win("stage verified image");
        DWORD n=0;
        if(!WriteFile(out.h,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr)||n!=bytes.size())
            win("write verified image");
    }
};
struct Attr {
    std::vector<BYTE> data;
    PPROC_THREAD_ATTRIBUTE_LIST list;
    explicit Attr(DWORD count):list(nullptr){
        SIZE_T size=0;
        InitializeProcThreadAttributeList(nullptr,count,0,&size);
        if(!size)win("attribute size");
        data.resize(size);list=reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(data.data());
        if(!InitializeProcThreadAttributeList(list,count,0,&size))win("attribute list");
    }
    ~Attr(){DeleteProcThreadAttributeList(list);}
    void put(DWORD_PTR key,void* value,SIZE_T size){
        if(!UpdateProcThreadAttribute(list,0,key,value,size,nullptr,nullptr))win("sandbox attribute");
    }
};
struct Pipe {H host,child;};
Pipe pipe_ends(const std::wstring& name,bool write){
    // First-instance named pipes provide deadline-aware overlapped I/O on the parent end.
    const auto unique=L"\\\\.\\pipe\\aura20-"+name;
    auto sd=security(L"D:P(A;;GA;;;"+own_sid()+L")(A;;GA;;;SY)");
    SECURITY_ATTRIBUTES own{sizeof(own),sd.get(),FALSE};
    Pipe p;
    p.host=H(CreateNamedPipeW(unique.c_str(),(write?PIPE_ACCESS_OUTBOUND:PIPE_ACCESS_INBOUND)|
        FILE_FLAG_OVERLAPPED|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|
        PIPE_REJECT_REMOTE_CLIENTS,1,4096,4096,0,&own));
    if(!p.host.valid())win("create private protocol pipe");
    SECURITY_ATTRIBUTES pass{sizeof(pass),nullptr,TRUE};
    p.child=H(CreateFileW(unique.c_str(),write?GENERIC_READ:GENERIC_WRITE,0,&pass,OPEN_EXISTING,0,nullptr));
    if(!p.child.valid())win("open private protocol pipe");
    return p;
}
class Session final:public Child {
    Profile profile_;
    Stage stage_;
    H process_,job_,resource_,input_,output_,imageLock_;
    Clock::time_point deadline_;
    DWORD remaining() const {
        const auto ms=std::chrono::ceil<std::chrono::milliseconds>(deadline_-Clock::now()).count();
        if(ms<=0)win("timeout",WAIT_TIMEOUT);
        return static_cast<DWORD>(ms);
    }
    [[noreturn]] void disconnected(DWORD err){
        if(WaitForSingleObject(process_.h,200)==WAIT_OBJECT_0){
            DWORD status=0;GetExitCodeProcess(process_.h,&status);
            throw std::runtime_error("adapter disconnected: process exit "+std::to_string(status));
        }
        win("adapter disconnected",err);
    }
    void transfer(bool writing,void* p,size_t n) {
        auto b=static_cast<BYTE*>(p);
        H event(CreateEventW(nullptr,TRUE,FALSE,nullptr));
        if(!event.valid())win("I/O event");
        HANDLE pipe=writing?input_.h:output_.h;
        while(n){
            (void)remaining();
            OVERLAPPED ov{};ov.hEvent=event.h;ResetEvent(event.h);
            DWORD count=0;
            const auto size=static_cast<DWORD>(std::min<size_t>(n,65536));
            BOOL done=writing?WriteFile(pipe,b,size,&count,&ov):ReadFile(pipe,b,size,&count,&ov);
            if(!done){
                const auto err=GetLastError();
                if(err!=ERROR_IO_PENDING)disconnected(err);
                DWORD wait=0;
                try { wait=WaitForSingleObject(event.h,remaining()); }
                catch(...){
                    CancelIoEx(pipe,&ov); GetOverlappedResult(pipe,&ov,&count,TRUE); throw;
                }
                if(wait!=WAIT_OBJECT_0){
                    CancelIoEx(pipe,&ov); GetOverlappedResult(pipe,&ov,&count,TRUE);
                    win("timeout",wait);
                }
                if(!GetOverlappedResult(pipe,&ov,&count,FALSE))disconnected(GetLastError());
            }
            if(!count)win("incomplete adapter frame",ERROR_HANDLE_EOF);
            b+=count;n-=count;
        }
    }
public:
    ~Session() override{
        if(process_.valid()){
            if(WaitForSingleObject(process_.h,0)!=WAIT_OBJECT_0){
                TerminateJobObject(job_.h,124);WaitForSingleObject(process_.h,5000);
            }
        }
    }
    void start(const Spec& spec,const Value::Object* binding,bool writable){
        deadline_=Clock::now()+std::chrono::milliseconds(spec.timeoutMs);
        const auto image=image_bytes(spec);
        const auto unique=random_name();
        profile_.create(unique);
        stage_.write(image,unique,profile_.sid.get());
        // Keep an image handle denying replacement for the entire lifetime of the child.
        imageLock_=H(CreateFileW(stage_.image.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
        if(!imageLock_.valid())win("lock verified image");
        auto stdinPipe=pipe_ends(unique+L"-in",true);
        auto stdoutPipe=pipe_ends(unique+L"-out",false);
        std::vector<HANDLE> inherited{stdinPipe.child.h,stdoutPipe.child.h};
        std::wstring args=L"\""+stage_.image.wstring()+L"\"";
        if(binding){
            Text pin;resource_=file(std::get<Text>(binding->at("resource").data),writable,false,&pin);
            if(pin!=std::get<Text>(binding->at("pin").data))win("resource identity changed",ERROR_ACCESS_DENIED);
            if(!SetHandleInformation(resource_.h,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))win("pass granted resource");
            inherited.push_back(resource_.h);
            args+=L" --resource "+std::to_wstring(reinterpret_cast<ULONG_PTR>(resource_.h));
        }else args+=L" --probe";
        job_=H(CreateJobObjectW(nullptr,nullptr));
        if(!job_.valid())win("create adapter job");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|
            JOB_OBJECT_LIMIT_PROCESS_MEMORY|JOB_OBJECT_LIMIT_PROCESS_TIME;
        limits.BasicLimitInformation.ActiveProcessLimit=1;
        limits.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart=10000000LL*spec.cpuSeconds;
        limits.ProcessMemoryLimit=static_cast<SIZE_T>(spec.memoryMiB)*1024u*1024u;
        if(!SetInformationJobObject(job_.h,JobObjectExtendedLimitInformation,&limits,sizeof limits))win("adapter job limits");
        SECURITY_CAPABILITIES cap{};cap.AppContainerSid=profile_.sid.get();
        DWORD childPolicy=PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        Attr attributes(4);
        attributes.put(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&cap,sizeof cap);
        attributes.put(PROC_THREAD_ATTRIBUTE_JOB_LIST,&job_.h,sizeof(HANDLE));
        attributes.put(PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited.data(),inherited.size()*sizeof(HANDLE));
        attributes.put(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,&childPolicy,sizeof childPolicy);
        STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof si;
        si.StartupInfo.dwFlags=STARTF_USESTDHANDLES|STARTF_USESHOWWINDOW;
        si.StartupInfo.wShowWindow=SW_HIDE;
        si.StartupInfo.hStdInput=stdinPipe.child.h;
        si.StartupInfo.hStdOutput=si.StartupInfo.hStdError=stdoutPipe.child.h;
        si.lpAttributeList=attributes.list;
        // Windows locates the lowbox profile using standard profile variables.
        // Do not pass PATH, arbitrary user variables, credentials or parent working directory.
        std::wstring env;
        for(const auto name:{L"ALLUSERSPROFILE",L"APPDATA",L"HOMEDRIVE",L"HOMEPATH",L"LOCALAPPDATA",
             L"ProgramData",L"ProgramFiles",L"ProgramFiles(x86)",L"ProgramW6432",L"SystemDrive",L"SystemRoot",
             L"TEMP",L"TMP",L"USERPROFILE",L"windir"}){
            DWORD n=GetEnvironmentVariableW(name,nullptr,0);
            if(!n)continue;
            std::vector<wchar_t> val(n);
            if(GetEnvironmentVariableW(name,val.data(),n)!=n-1)win("profile environment");
            env+=name;env+=L'=';env+=val.data();env.push_back(L'\0');
        }
        env.push_back(L'\0');
        PROCESS_INFORMATION pi{};
        if(!CreateProcessW(stage_.image.c_str(),args.data(),nullptr,nullptr,TRUE,
            DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED,
            env.data(),stage_.dir.c_str(),&si.StartupInfo,&pi))win("start AppContainer adapter");
        process_=H(pi.hProcess);H thread(pi.hThread);
        H token;DWORD isolated=0,size=0;BOOL included=FALSE;
        if(!OpenProcessToken(process_.h,TOKEN_QUERY,&token.h)||
           !GetTokenInformation(token.h,TokenIsAppContainer,&isolated,sizeof isolated,&size)||!isolated||
           !IsProcessInJob(process_.h,job_.h,&included)||!included)win("invalid worker isolation");
        if(ResumeThread(thread.h)==DWORD(-1))win("resume sandboxed adapter");
        input_=std::move(stdinPipe.host);output_=std::move(stdoutPipe.host);
    }
    void read_exact(void* p,size_t n) override{transfer(false,p,n);}
    void write_exact(const void* p,size_t n) override{transfer(true,const_cast<void*>(p),n);}
    void finish() override{
        input_.reset();
        if(WaitForSingleObject(process_.h,remaining())!=WAIT_OBJECT_0)win("timeout",WAIT_TIMEOUT);
        DWORD code=0;
        if(!GetExitCodeProcess(process_.h,&code)||code)win("adapter failed at shutdown",code);
    }
};
}
Text resource_identity(const Text& path,bool writable){Text pin;file(path,writable,false,&pin);return pin;}
std::unique_ptr<Child> launch(const Spec& spec,const Value::Object* binding,bool writable){
    auto session=std::make_unique<Session>();
    session->start(spec,binding,writable);
    return session;
}
}
