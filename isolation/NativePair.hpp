// Actual default Shell lookups in a 32-bit test child. The destination
// must independently match a fixed fixture beneath the test executable.
#pragma once

namespace nativepair {
using profilequery::Mode;
using paircheck::Totals;
constexpr char marker[]="WA2 synthetic isolation test";
constexpr DWORD success=0x27000000;

static bool readMarker(const wstring& path) {
    DWORD attrs=GetFileAttributesW(path.c_str());
    char name[MAX_PATH]{};
    if (attrs==INVALID_FILE_ATTRIBUTES || (attrs & (FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) ||
        !ansi(path,name)) return false;
    HANDLE h=CreateFileA(name,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (h==INVALID_HANDLE_VALUE) return false;
    char bytes[sizeof marker+1]{};
    DWORD n=0;
    bool ok=ReadFile(h,bytes,sizeof bytes,&n,nullptr) && n==sizeof marker &&
            !memcmp(bytes,marker,sizeof marker);
    CloseHandle(h);
    return ok;
}

static bool exercise(const wstring& fixed,const wstring& host,Mode mode,Totals& t,unsigned& reads) {
    using namespace profilequery;
    wstring first,second;
    ++t.requests;
    Location a=lookup(CSIDL_PERSONAL,host,fixed,&first);
    if (mode==Mode::First) return a==Denied;
    if (a!=Fixture) return false;
    const bool reopen=mode==Mode::Reopen;
    for (auto suffix : {paircheck::vendor,leaf}) {
        if (reopen) {
            if (!plainDirectory(first+suffix)) return false;
        } else if (!paircheck::createDir(fixed,first+suffix,suffix,t)) return false;
    }
    ++t.requests;
    if (lookup(CSIDL_PERSONAL,host,fixed,&second)!=Fixture || first!=second) return false;
    // Simulate a rejected second result. Do not claim the OS failed.
    if (mode==Mode::Interrupted) return true;
    const auto alt=paircheck::alternate;
    if (reopen) {
        if (!plainDirectory(second+alt)) return false;
    } else if (!paircheck::createDir(fixed,second+alt,alt,t)) return false;
    for (int i=0;i<4;i++) {
        const auto suffix=paircheck::recordPaths[i];
        const wstring file=(i==3?second:first)+suffix;
        if (file!=fixed+suffix) return false;
        if (reopen) {
            if (!readMarker(file)) return false;
            ++reads;
        } else if (!paircheck::createRecord(fixed,file,suffix,t)) return false;
    }
    return true;
}

static DWORD worker(const wstring& base,const wstring& host,bool sta,Mode mode) {
    wchar_t cwd[MAX_PATH]{},expanded[MAX_PATH]{};
    const auto root=profilequery::profileRoot(base,mode);
    const auto fixed=root+sub;
    const DWORD n=ExpandEnvironmentStringsW(L"%USERPROFILE%\\Documents",expanded,MAX_PATH);
    if (!n || n>MAX_PATH || expanded!=(mode==Mode::First ? host : fixed) ||
        !GetCurrentDirectoryW(MAX_PATH,cwd) || base!=cwd || fixed==host ||
        !paircheck::acceptableBase(fixed) || !plainDirectory(root)) return 1;
    if (!noChanges(base) || (root!=base && !noChanges(root)) ||
        !denied(base+app,FILE_WRITE_DATA) || !denied(base+app,DELETE)) return 2;
    if (!noChanges(host) || !noChanges(host+paircheck::vendor)) return 3;
    if (!denied(L"C:\\",FILE_ADD_SUBDIRECTORY)) return 4;
    if (!denied(L"D:\\",FILE_ADD_SUBDIRECTORY)) return 5;
    if (sta && FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))) return 6;
    paircheck::Apartment before;
    Totals t;
    unsigned reads=0;
    bool ok=exercise(fixed,host,mode,t,reads);
    paircheck::Apartment after;
    if (sta) CoUninitialize();
    if (!before.same(after) || before.hr!=(sta?S_OK:CO_E_NOTINITIALIZED)) return 7;
    if (!ok) return 8;
    return success | (t.requests<<16) | (t.dirs<<12) | (t.opens<<8) | (t.writes<<4) | reads;
}

static bool report(Mode mode,DWORD result) {
    constexpr const char* stages[]={"worker/protected areas","environment","RX","host parents",
        "C root rights","D root rights","STA init","COM mismatch","native I/O"};
    if (result<_countof(stages)) {
        printf("%ls STOP at %s\n",profilequery::option(mode),stages[result]);
        return false;
    }
    DWORD expect{};
    switch (mode) {
    case Mode::First:       expect=0x10000; break; // native E_ACCESSDENIED
    case Mode::Interrupted: expect=0x22000; break; // deliberate stop, two empty dirs
    case Mode::Create:      expect=0x23440; break;
    case Mode::Reopen:      expect=0x20004; break;
    default: return false;
    }
    const bool ok=result==(success|expect);
    printf("%ls %s queries=%lu mkdir=%lu openW=%lu write=%lu readBack=%lu\n",
        profilequery::option(mode),ok?"PASS":"FAIL",(result>>16)&15,(result>>12)&15,
        (result>>8)&15,(result>>4)&15,result&15);
    return ok;
}
} // namespace nativepair
