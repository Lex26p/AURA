#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include "file_adapter.hpp"
#include "capability_catalog.hpp"
#include <filesystem>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aura {
namespace {
struct Handle {
    HANDLE h=INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE v=INVALID_HANDLE_VALUE):h(v) {}
    Handle(const Handle&)=delete;
    Handle(Handle&& b) noexcept:h(std::exchange(b.h,INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& b) noexcept {
        if(this!=&b) {
            if(valid()) CloseHandle(h);
            h=std::exchange(b.h,INVALID_HANDLE_VALUE);
        }
        return *this;
    }
    ~Handle(){if(valid()) CloseHandle(h);}
    bool valid() const {return h && h!=INVALID_HANDLE_VALUE;}
};
struct FileError { DWORD error; };
[[noreturn]] void denied(){throw FileError{ERROR_ACCESS_DENIED};}
class Native {
    using Open=NTSTATUS (NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,
                                 PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
    using ToWin=ULONG (NTAPI*)(NTSTATUS);
    HMODULE lib=GetModuleHandleW(L"ntdll.dll");
    Open open_=reinterpret_cast<Open>(GetProcAddress(lib,"NtCreateFile"));
    ToWin toWin_=reinterpret_cast<ToWin>(GetProcAddress(lib,"RtlNtStatusToDosError"));
public:
    Handle child(HANDLE root,const std::wstring& name,bool directory,bool read) const {
        if(!open_ || !toWin_ || name.empty() || name.size()>32760) denied();
        UNICODE_STRING unicode{};
        unicode.Length=unicode.MaximumLength=static_cast<USHORT>(name.size()*sizeof(wchar_t));
        unicode.Buffer=const_cast<wchar_t*>(name.data());
        OBJECT_ATTRIBUTES attributes{};
        InitializeObjectAttributes(&attributes,&unicode,OBJ_CASE_INSENSITIVE,root,nullptr);
        IO_STATUS_BLOCK ios{};
        HANDLE out=INVALID_HANDLE_VALUE;
        // FILE_OPEN_REPARSE_POINT and a root handle constrain the single component lookup.
        const ULONG options=0x00200000u|0x20u|(directory?1u:0u);
        const auto rc=open_(&out,FILE_READ_ATTRIBUTES|SYNCHRONIZE|(read?FILE_READ_DATA:0),
                            &attributes,&ios,nullptr,0,directory?(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE):FILE_SHARE_READ,
                            1u,options,nullptr,0);
        if(rc<0) throw FileError{toWin_(rc)};
        return Handle(out);
    }
};
BY_HANDLE_FILE_INFORMATION metadata(const Handle& h) {
    BY_HANDLE_FILE_INFORMATION info{};
    if(!h.valid() || GetFileType(h.h)!=FILE_TYPE_DISK || !GetFileInformationByHandle(h.h,&info)) denied();
    if(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE)) denied();
    return info;
}
Handle open_root(const Text& root) {
    const auto path=std::filesystem::u8path(root);
    const auto drive=path.root_name().wstring();
    if(drive.size()!=2 || drive[1]!=L':' || !path.has_root_directory()) denied();
    const auto rootPath=path.root_path().wstring();
    if(GetDriveTypeW(rootPath.c_str())!=DRIVE_FIXED) denied();
    Handle dir(CreateFileW(rootPath.c_str(),FILE_READ_ATTRIBUTES|SYNCHRONIZE,
                           FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!(metadata(dir).dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) denied();
    wchar_t fs[32]{};
    if(!GetVolumeInformationByHandleW(dir.h,nullptr,0,nullptr,nullptr,nullptr,fs,32) ||
       std::wstring(fs)!=L"NTFS") denied();
    Native native;
    for(const auto& piece:path.relative_path()) {
        const auto n=piece.wstring();
        if(n.empty()) continue;
        if(n==L"." || n==L".." || n.find(L':')!=std::wstring::npos ||
           n.back()==L'.' || n.back()==L' ') denied();
        dir=native.child(dir.h,n,true,false);
        if(!(metadata(dir).dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) denied();
    }
    return dir;
}
Text identity(const Handle& h) {
    auto i=metadata(h);
    return std::to_string(i.dwVolumeSerialNumber)+":"+std::to_string(i.nFileIndexHigh)+":"+
           std::to_string(i.nFileIndexLow)+":"+std::to_string(i.ftCreationTime.dwHighDateTime)+":"+
           std::to_string(i.ftCreationTime.dwLowDateTime);
}
bool exact_leaf(const Handle& file,const std::wstring& name) {
    const DWORD size=GetFinalPathNameByHandleW(file.h,nullptr,0,FILE_NAME_NORMALIZED);
    if(!size || size>32768) return false;
    std::vector<wchar_t> text(size);
    const DWORD n=GetFinalPathNameByHandleW(file.h,text.data(),size,FILE_NAME_NORMALIZED);
    if(!n || n>=size) return false;
    return std::filesystem::path(std::wstring(text.data(),n)).filename().native()==name;
}
}
Text file_root_identity(const Text& root) {
    try {return identity(open_root(root));}
    catch(const FileError&){throw std::runtime_error("file grant requires a local NTFS directory without reparse points");}
}
AdapterReply access_file(const Text& root,const Text& pin,const Text& name,bool statOnly,size_t limit) {
    try {
        if(!portable_file_name(name)) denied();
        Handle dir;
        try {dir=open_root(root);} catch(const FileError&) {denied();}
        if(identity(dir)!=pin) denied();
        const std::wstring leaf(name.begin(),name.end());
        auto file=Native{}.child(dir.h,leaf,false,!statOnly);
        auto info=metadata(file);
        if((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) || info.nNumberOfLinks!=1 || !exact_leaf(file,leaf)) denied();
        if(info.nFileSizeHigh || info.nFileSizeLow>limit) return file_reply("refused","too-large");
        if(statOnly) return file_reply("success","ok",{},info.nFileSizeLow);
        Text content(limit+1,'\0');
        size_t n=0;
        while(n<content.size()) {
            DWORD got=0;
            if(!ReadFile(file.h,content.data()+n,static_cast<DWORD>(content.size()-n),&got,nullptr))
                throw FileError{GetLastError()};
            if(!got) break;
            n+=got;
        }
        if(n>limit) return file_reply("refused","too-large");
        if(n!=info.nFileSizeLow || metadata(file).nNumberOfLinks!=1) return file_reply("refused","changed");
        content.resize(n);
        try {require_utf8(content);} catch(const std::runtime_error&){return file_reply("refused","invalid-utf8");}
        return file_reply("success","ok",std::move(content),static_cast<std::int64_t>(n));
    } catch(const FileError& error) {
        const auto n=error.error;
        const char* code=(n==ERROR_FILE_NOT_FOUND || n==ERROR_PATH_NOT_FOUND)?"not-found":
                         (n==ERROR_ACCESS_DENIED || n==ERROR_SHARING_VIOLATION || n==ERROR_CANT_ACCESS_FILE)
                         ?"denied":"io-error";
        return file_reply("refused",code);
    }
}
}
