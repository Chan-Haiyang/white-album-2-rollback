// Used only by Probe32.cpp. No modification of game code or Shell settings.
// Log classifications and result codes, never paths returned by Windows.
#pragma once
#include <cstdarg>

struct Trace {
    std::string text;
    void log(const char* fmt,...) {
        char buf[1024]{};
        va_list args;
        va_start(args,fmt);
        const int n=vsnprintf(buf,sizeof(buf),fmt,args);
        va_end(args);
        text += (n >= 0 && n < int(sizeof(buf))) ? buf : "FORMAT_ERROR";
        text += "\n";
    }
    bool save(const wstring& fixture) const {
        const wstring p=fixture+L"\\diagnostic.txt";
        HANDLE h=CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (h==INVALID_HANDLE_VALUE) return false;
        DWORD n=0;
        bool ok=WriteFile(h,text.data(),static_cast<DWORD>(text.size()),&n,nullptr)
            && n==text.size();
        CloseHandle(h);
        return ok;
    }
};

static bool exactDirectory(wstring value,const wstring& expected) {
    if (!value.empty() && value.back()==L'\\') value.pop_back();
    return !expected.empty() && expected.size()==value.size() &&
        CompareStringOrdinal(value.c_str(),int(value.size()),expected.c_str(),
                             int(expected.size()),TRUE)==CSTR_EQUAL;
}
static const char* label(const wstring& value,const wstring& host,const wstring& fixture) {
    if (value.empty()) return "empty";
    if (exactDirectory(value,host)) return "host";
    return exactDirectory(value,fixture) ? "test" : "other";
}
static void apartment(Trace& t,const char* phase) {
    APTTYPE apt=APTTYPE_CURRENT;
    APTTYPEQUALIFIER qualifier=APTTYPEQUALIFIER_NONE;
    HRESULT rc=CoGetApartmentType(&apt,&qualifier);
    t.log("COM %s hr=0x%08lX type=%d qual=%d",phase,rc,int(apt),int(qualifier));
}
struct Alloc {
    IMalloc* ptr=nullptr;
    HRESULT hr=SHGetMalloc(&ptr);
    ~Alloc() { if (ptr) ptr->Release(); }
};
struct Converted {
    wstring a,w;
    bool freed=false;
    bool matches(const wstring& expected) const {
        return freed && exactDirectory(a,expected) && exactDirectory(w,expected);
    }
};

// Capture the last-error slot immediately, for context only. The documented
// success indicator for SHGetPathFromIDList is its BOOL, not GetLastError().
static Converted convertPidl(Trace& t,PIDLIST_ABSOLUTE id,IMalloc* alloc,
                             bool il,const wstring& host,const wstring& expected) {
    Converted out;
    if (!id) {
        t.log("  pidl=null step2=skipped free=not-needed");
        return out;
    }
    unsigned cb=id->mkid.cb;
    char ansiPath[MAX_PATH]{};
    wchar_t widePath[MAX_PATH]{},decoded[MAX_PATH]{};
    SetLastError(0);
    BOOL a=SHGetPathFromIDListA(id,ansiPath);
    DWORD aerr=GetLastError();
    SetLastError(0);
    BOOL w=SHGetPathFromIDListW(id,widePath);
    DWORD werr=GetLastError();
    size_t lenA=strnlen_s(ansiPath,MAX_PATH),lenW=wcsnlen_s(widePath,MAX_PATH);
    if (a && lenA<MAX_PATH &&
        MultiByteToWideChar(CP_ACP,0,ansiPath,-1,decoded,MAX_PATH)) out.a=decoded;
    if (w && lenW<MAX_PATH) out.w=widePath;
    if (il) ILFree(id);
    else if (alloc) alloc->Free(id);
    else CoTaskMemFree(id);
    out.freed=il || alloc!=nullptr;
    t.log("  pidl=set cb=%u A=%d gle=%lu bytes=%zu class=%s W=%d gle=%lu chars=%zu class=%s free=%s",
          cb,a,aerr,lenA,label(out.a,host,expected),w,werr,lenW,label(out.w,host,expected),
          il?"ILFree":(alloc?"IMalloc":"CoTaskMemFree"));
    return out;
}
static void nativeQueries(Trace& t,const wstring& host,const wstring& target,bool diagnostic) {
    int flags=CSIDL_PERSONAL | (diagnostic?CSIDL_FLAG_DONT_VERIFY:0);
    const char* option=diagnostic?"no-verify":"default";
    for (bool desktop : {true,false}) {
        Alloc alloc;
        PIDLIST_ABSOLUTE id=nullptr;
        HRESULT hr=SHGetSpecialFolderLocation(desktop?GetDesktopWindow():nullptr,flags,&id);
        t.log("Location %s hwnd=%s malloc=0x%08lX hr=0x%08lX",option,
              desktop?"desktop":"null",alloc.hr,hr);
        if (hr==S_OK) (void)convertPidl(t,id,alloc.ptr,false,host,target);
        else {
            t.log("  pidl=%s step2=skipped",id?"set":"null");
            if (id) CoTaskMemFree(id);
        }
    }
    wchar_t buf[MAX_PATH]{};
    HRESULT hr=SHGetFolderPathW(nullptr,flags,nullptr,SHGFP_TYPE_CURRENT,buf);
    t.log("FolderPathW %s hr=0x%08lX chars=%zu class=%s",option,hr,
          wcsnlen_s(buf,MAX_PATH),label(buf,host,target));
    PWSTR path=nullptr;
    hr=SHGetKnownFolderPath(FOLDERID_Documents,diagnostic?KF_FLAG_DONT_VERIFY:0,nullptr,&path);
    t.log("KnownFolderPath %s hr=0x%08lX ptr=%s class=%s",option,hr,path?"set":"null",
          label(path?path:L"",host,target));
    CoTaskMemFree(path);
}
static Converted roundTrip(Trace& t,const char* group,const wstring& host,
                           const wstring& target,bool il) {
    PIDLIST_ABSOLUTE id=nullptr;
    if (il) {
        SetLastError(0);
        id=ILCreateFromPathW(target.c_str());
        DWORD err=GetLastError();
        t.log("%s ILCreateFromPathW gle=%lu",group,err);
        return convertPidl(t,id,nullptr,true,host,target);
    }
    Alloc alloc;
    HRESULT hr=SHParseDisplayName(target.c_str(),nullptr,&id,0,nullptr);
    t.log("%s SHParseDisplayName malloc=0x%08lX hr=0x%08lX",group,alloc.hr,hr);
    if (hr!=S_OK && id) { CoTaskMemFree(id); return {}; }
    return convertPidl(t,id,alloc.ptr,false,host,target);
}

// Refuse path aliases and unexpected names, including prefix lookalikes.
// Only the two agreeing conversions of an explicitly requested fixture can
// enable the write control. Native Documents query output never reaches it.
static bool approved(const Converted& result,const wstring& fixed,int folder,size_t capacity) {
    if (folder!=CSIDL_PERSONAL || capacity<MAX_PATH || fixed.size()+64>=MAX_PATH ||
        !result.matches(fixed) || !plainDirectory(fixed)) return false;
    for (wchar_t ch:fixed) if (ch<32 || ch>126) return false;
    return true;
}
static bool rejectionChecks(const wstring& fixed,const wstring& host) {
    for (const wstring& bad : std::vector<wstring>{
        L"",host,fixed+L"2",fixed+L"\\..",fixed+L"\\extra",fixed+L"\\..\\Documents"}) {
        if (approved({bad,bad,true},fixed,CSIDL_PERSONAL,MAX_PATH)) return false;
    }
    Converted ok{fixed,fixed,true};
    return approved(ok,fixed,CSIDL_PERSONAL,MAX_PATH) &&
        !approved({fixed,host,true},fixed,CSIDL_PERSONAL,MAX_PATH) &&
        !approved({fixed,fixed,false},fixed,CSIDL_PERSONAL,MAX_PATH) &&
        !approved(ok,fixed,CSIDL_PERSONAL,2) && !approved(ok,fixed,CSIDL_DESKTOP,MAX_PATH) &&
        !approved(ok,fixed,CSIDL_PERSONAL|CSIDL_FLAG_DONT_VERIFY,MAX_PATH);
}

static DWORD diagnosePaths(const wstring& base,const wstring& host,bool sta) {
    const wstring target=base+sub;
    if (!plainDirectory(target) || !plainDirectory(base)) return 0;
    Trace t;
    t.log("mode=%s ACP=%u",sta?"STA":"no-init",GetACP());
    apartment(t,"entry");
    HRESULT co=E_FAIL;
    if (sta) {
        co=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
        t.log("CoInitializeEx hr=0x%08lX",co);
    }
    apartment(t,"pre-shell");
    nativeQueries(t,host,target,false);
    nativeQueries(t,host,target,true);
    apartment(t,"post-native");
    for (bool listed : {false,true}) {
        wstring parent=base+(listed?L"\\Listed":L"\\Unlisted");
        const char* group=listed?"listed":"unlisted";
        t.log("%s parent listDenied=%d traverseDenied=%d",group,
              denied(parent,FILE_LIST_DIRECTORY),denied(parent,FILE_TRAVERSE));
        for (bool il : {false,true})
            (void)roundTrip(t,group,host,parent+L"\\Docs",il);
    }
    const auto parsed=roundTrip(t,"fixture",host,target,false);
    const auto created=roundTrip(t,"fixture",host,target,true);
    apartment(t,"post-controls");
    bool reject=rejectionChecks(target,host);
    bool real=approved(parsed,target,CSIDL_PERSONAL,MAX_PATH);
    bool alt=approved(created,target,CSIDL_PERSONAL,MAX_PATH);
    bool allow=(!sta || SUCCEEDED(co)) && reject && (real || alt);
    // Write only to the fixed, independently derived folder after exact
    // validation. Never retry a failed write at another location.
    bool records=allow && testFiles(target);
    t.log("Checks negative=%d parse=%d ilcreate=%d writes=%d",reject,real,alt,records);
    if (sta && SUCCEEDED(co)) CoUninitialize();
    DWORD flags=records?256:0;
    if (t.save(target)) flags|=512;
    return flags;
}
