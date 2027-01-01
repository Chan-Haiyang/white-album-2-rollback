// Two independent requests in an x86 test application. All checks are
// statically linked; this code cannot start or instrument a game process.
#pragma once
#include <array>
#include <algorithm>
#include <cstring>

namespace paircheck {
constexpr wchar_t lateRoot[]=L"\\OrderTest";
constexpr wchar_t vendor[]=L"\\Leaf";
constexpr wchar_t alternate[]=L"\\Leaf\\WHITE ALBUM2 -introductory chapter-";
constexpr wchar_t recordPaths[][64]={
    L"\\Leaf\\WHITE ALBUM2\\save_00.sav",
    L"\\Leaf\\WHITE ALBUM2\\save_Q.sav",
    L"\\Leaf\\WHITE ALBUM2\\Sys.sav",
    L"\\Leaf\\WHITE ALBUM2 -introductory chapter-\\SYSTEM.ini"
};
enum Case {
    Disabled,FirstFail,SecondFail,WrongFolder,SkipVerify,SmallBuf,Stale,
    Empty,Rooted,DriveRoot,Parent,Prefix,Decoy,DriveRelative,Slash,AlternateStream,
    Alias,UnknownName,InvalidFile,KernelDecoy,OrderFail,Success,Count
};
enum Status : unsigned { Bad=0, NotReady, Lookup, InvalidRequest, BadTarget,
                         DeniedByOS, Complete };
struct Spec {
    const char* name;
    Status expected;
    unsigned requests,dirs,opens,writes;
};
constexpr Spec tests[]={
    {"not-ready",NotReady,0,0,0,0},
    {"lookup-1-fails",Lookup,1,0,0,0},
    {"lookup-2-fails",Lookup,2,0,0,0},
    {"unexpected-folder",InvalidRequest,2,0,0,0},
    {"dont-verify",InvalidRequest,2,0,0,0},
    {"short-buffer",InvalidRequest,2,0,0,0},
    {"stale-buffer",BadTarget,2,0,0,0},
    {"empty",BadTarget,2,0,0,0},
    {"root-relative",BadTarget,2,0,0,0},
    {"drive-root",BadTarget,2,0,0,0},
    {"dot-dot",BadTarget,2,0,0,0},
    {"similar-prefix",BadTarget,2,0,0,0},
    {"decoy",BadTarget,2,0,0,0},
    {"drive-relative",BadTarget,2,0,0,0},
    {"mixed-separators",BadTarget,2,0,0,0},
    {"extra-stream",BadTarget,2,0,0,0},
    {"trailing-dot",BadTarget,2,0,0,0},
    {"unlisted-name",BadTarget,2,0,0,0},
    {"wrong-file-parent",BadTarget,2,0,0,0},
    {"deny-in-fixture",DeniedByOS,0,0,1,0},
    {"create-before-lookup-2",Lookup,2,2,0,0},
    {"valid-pair",Complete,2,3,4,4}
};
static_assert(_countof(tests)==Count);
struct Totals {
    unsigned requests=0,dirs=0,opens=0,writes=0;
    DWORD report(Status status) const {
        return 0x21000000u | (unsigned(status)<<16) |
            (requests<<12) | (dirs<<8) | (opens<<4) | writes;
    }
};
using Storage=std::array<char,MAX_PATH>;
static bool acceptableBase(const wstring& path) {
    if (path.size()<4 || path.size()+64>=MAX_PATH || path[1]!=L':' || path[2]!=L'\\')
        return false;
    for (wchar_t ch:path) if (ch<32 || ch>126) return false;
    return plainDirectory(path);
}

// This models the proposed folder provider. It never resolves the user's
// real Documents folder. Clearing the entire test buffer is deliberate.
static Status resolve(const wstring& fixed,Storage& out,int folder,size_t capacity,
                      bool fail,Totals& t) {
    ++t.requests;
    if (folder!=CSIDL_PERSONAL || capacity<out.size()) return InvalidRequest;
    if (fail) return Lookup;
    if (!acceptableBase(fixed)) return Bad;
    Alloc allocator;
    if (allocator.hr!=S_OK || !allocator.ptr) return Bad;
    PIDLIST_ABSOLUTE id=nullptr;
    HRESULT hr=SHParseDisplayName(fixed.c_str(),nullptr,&id,0,nullptr);
    if (hr!=S_OK || !id) { if(id) CoTaskMemFree(id); return Bad; }
    out.fill('\0');
    wchar_t w[MAX_PATH]{};
    BOOL a=SHGetPathFromIDListA(id,out.data());
    BOOL wide=SHGetPathFromIDListW(id,w);
    allocator.ptr->Free(id);
    char expected[MAX_PATH]{};
    if (!a || !wide || !ansi(fixed,expected) || memcmp(out.data(),expected,out.size()) ||
        wcsnlen_s(w,MAX_PATH)!=fixed.size() || wstring(w)!=fixed) return Bad;
    return Complete;
}

// Every simulated destination must match one named entry AND a fully
// qualified local path. Raw aliases are rejected before normalization.
static bool allowed(const wstring& fixed,const wstring& raw,const wchar_t* suffix) {
    if (!acceptableBase(fixed) || raw.size()>=MAX_PATH || raw!=fixed+suffix ||
        raw.find(L'/')!=wstring::npos || raw.find(L':',2)!=wstring::npos ||
        raw.find(L"\\.")!=wstring::npos || raw.find(L'\0')!=wstring::npos) return false;
    wchar_t full[MAX_PATH]{};
    DWORD n=GetFullPathNameW(raw.c_str(),MAX_PATH,full,nullptr);
    if (!n || n>=MAX_PATH || raw!=full) return false;
    // Inspect existing components; never traverse a junction or a link.
    for (size_t i=raw.find(L'\\',fixed.size()+1);i!=wstring::npos;i=raw.find(L'\\',i+1)) {
        DWORD attrs=GetFileAttributesW(raw.substr(0,i).c_str());
        if (attrs==INVALID_FILE_ATTRIBUTES) {
            DWORD e=GetLastError();
            if (e!=ERROR_PATH_NOT_FOUND && e!=ERROR_FILE_NOT_FOUND) return false;
        } else if (!(attrs&FILE_ATTRIBUTE_DIRECTORY) || attrs&FILE_ATTRIBUTE_REPARSE_POINT)
            return false;
    }
    // Test data is always new; never replace any existing object.
    if (GetFileAttributesW(raw.c_str())!=INVALID_FILE_ATTRIBUTES) return false;
    DWORD e=GetLastError();
    return e==ERROR_FILE_NOT_FOUND || e==ERROR_PATH_NOT_FOUND;
}
static bool createDir(const wstring& fixed,const wstring& path,const wchar_t* suffix,Totals& t) {
    char text[MAX_PATH]{};
    if (!allowed(fixed,path,suffix) || !ansi(path,text)) return false;
    ++t.dirs;
    return CreateDirectoryA(text,nullptr) && plainDirectory(path);
}
static bool createRecord(const wstring& fixed,const wstring& path,const wchar_t* suffix,Totals& t) {
    char text[MAX_PATH]{};
    if (!allowed(fixed,path,suffix) || !ansi(path,text)) return false;
    ++t.opens;
    HANDLE h=CreateFileA(text,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if (h==INVALID_HANDLE_VALUE) return false;
    static const char marker[]="WA2 synthetic isolation test";
    DWORD n=0;
    ++t.writes;
    bool ok=WriteFile(h,marker,sizeof marker,&n,nullptr) && n==sizeof marker;
    CloseHandle(h);
    return ok;
}
static Status simulate(Case test,const wstring& base,Totals& t) {
    if (test==Disabled) return NotReady;
    if (test==KernelDecoy) {
        // The single deliberate OS refusal is confined to a new mock folder.
        char path[MAX_PATH]{};
        if (!ansi(base+L"\\Blocked\\dummy.tmp",path)) return Bad;
        ++t.opens;
        HANDLE h=CreateFileA(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (h!=INVALID_HANDLE_VALUE) { CloseHandle(h); return Bad; }
        return GetLastError()==ERROR_ACCESS_DENIED ? DeniedByOS : Bad;
    }
    const wstring fixed=base+(test==OrderFail?lateRoot:sub);
    Storage first{},second{};
    first.fill('X'); second.fill('Y');
    strcpy_s(first.data(),first.size(),"C:\\STALE_SENTINEL_ONE");
    strcpy_s(second.data(),second.size(),"C:\\STALE_SENTINEL_TWO");
    Status s=resolve(fixed,first,CSIDL_PERSONAL,first.size(),test==FirstFail,t);
    if (s!=Complete) return s;
    // One control models the observed order: lookup, make two directories,
    // then lookup again. It has its own empty scratch area.
    if (test==OrderFail && (!createDir(fixed,fixed+vendor,vendor,t) ||
                           !createDir(fixed,fixed+leaf,leaf,t))) return Bad;
    int kind=test==WrongFolder ? CSIDL_DESKTOP :
             test==SkipVerify ? (CSIDL_PERSONAL|CSIDL_FLAG_DONT_VERIFY) : CSIDL_PERSONAL;
    s=resolve(fixed,second,kind,test==SmallBuf?8:second.size(),
              test==SecondFail || test==OrderFail,t);
    if (s!=Complete) return s;
    if (first!=second || test==OrderFail) return Bad;
    wchar_t a[MAX_PATH]{},b[MAX_PATH]{};
    if (!MultiByteToWideChar(CP_ACP,0,first.data(),-1,a,MAX_PATH) ||
        !MultiByteToWideChar(CP_ACP,0,second.data(),-1,b,MAX_PATH)) return Bad;
    wstring dirs[]={wstring(a)+vendor,wstring(a)+leaf,wstring(b)+alternate};
    wstring files[4];
    for (int i=0;i<4;i++) files[i]=wstring(i==3?b:a)+recordPaths[i];
    switch(test) {
    case Stale: dirs[2]=L"C:\\STALE_SENTINEL_TWO\\Leaf"; break;
    case Empty: dirs[2].clear(); break;
    case Rooted: dirs[2]=L"\\Leaf\\wa2_probe"; break;
    case DriveRoot: dirs[2]=L"C:\\"; break;
    case Parent: dirs[2]=fixed+L"\\..\\Blocked"; break;
    case Prefix: dirs[2]=fixed+L"2"+alternate; break;
    case Decoy: dirs[2]=base+L"\\Blocked\\wa2_probe"; break;
    case DriveRelative: dirs[2]=L"C:Leaf"; break;
    case Slash: dirs[2]=fixed+L"/Leaf/WHITE ALBUM2"; break;
    case AlternateStream: files[1]+=L":stream"; break;
    case Alias: files[2]+=L"."; break;
    case UnknownName: files[0]=fixed+leaf+L"\\unknown.sav"; break;
    case InvalidFile: files[3]=base+L"\\Blocked\\SYSTEM.ini"; break;
    default: break;
    }
    constexpr const wchar_t* suffixes[]={vendor,leaf,alternate};
    for (int i=0;i<3;i++)
        if (!allowed(fixed,dirs[i],suffixes[i])) return BadTarget;
    for (int i=0;i<4;i++)
        if (!allowed(fixed,files[i],recordPaths[i])) return BadTarget;
    // Independent backstop: intentionally malformed test cases never enter
    // the real filesystem writer, even if the guard regresses.
    if (test!=Success) return Bad;
    for (int i=0;i<3;i++)
        if (!createDir(fixed,dirs[i],suffixes[i],t)) return Bad;
    for (int i=0;i<4;i++)
        if (!createRecord(fixed,files[i],recordPaths[i],t)) return Bad;
    return Complete;
}
struct Apartment {
    APTTYPE type=APTTYPE_CURRENT;
    APTTYPEQUALIFIER qualifier=APTTYPEQUALIFIER_NONE;
    HRESULT hr=CoGetApartmentType(&type,&qualifier);
    bool same(const Apartment& b) const {
        return hr==b.hr && type==b.type && qualifier==b.qualifier;
    }
};
static DWORD run(Case test,const wstring& base,bool sta) {
    wchar_t cwd[MAX_PATH]{};
    if (!GetCurrentDirectoryW(MAX_PATH,cwd) || base!=cwd || !noChanges(base) ||
        !denied(base+app,FILE_WRITE_DATA) || !denied(base+app,DELETE)) return 0;
    // COM setup belongs to the test host. The resolver never changes COM.
    if (sta && FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))) return 0;
    Apartment before;
    Totals counter;
    Status status=simulate(test,base,counter);
    Apartment after;
    if (sta) CoUninitialize();
    if (!before.same(after) || before.hr!=(sta?S_OK:CO_E_NOTINITIALIZED)) return 0;
    return counter.report(status);
}
} // namespace paircheck
