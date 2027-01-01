// Local, synthetic write-protection experiment. No game launcher, no external
// executable argument. Only the test profile contains new writable data.
#pragma warning(push)
#pragma warning(disable:4505) // Shared header also contains other standalone probes.
#include "BoxCommon.hpp"
#include "LaunchSteps.hpp"
#pragma warning(pop)

namespace {
constexpr wchar_t self[]=L"\\LowProbe32.exe";
constexpr wchar_t fixedImage[]=L"\\Fixed.exe";
constexpr wchar_t inventory[]=L"\\protected.txt";
constexpr DWORD measured=0x39000000;
constexpr DWORD passed=0x39010000;

struct Handle {
    HANDLE h=nullptr;
    Handle()=default;
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    ~Handle(){ if (h && h!=INVALID_HANDLE_VALUE) CloseHandle(h); }
};

bool tokenMatches(HANDLE token,bool low) {
    alignas(void*) BYTE il[256]{};
    TOKEN_MANDATORY_POLICY policy{};
    TOKEN_ELEVATION elevated{};
    DWORD appContainer=1,ui=1,n{};
    return GetTokenInformation(token,TokenIntegrityLevel,il,sizeof(il),&n)
        && IsWellKnownSid(reinterpret_cast<TOKEN_MANDATORY_LABEL*>(il)->Label.Sid,
                          low?WinLowLabelSid:WinMediumLabelSid)
        && GetTokenInformation(token,TokenMandatoryPolicy,&policy,sizeof(policy),&n)
        && (policy.Policy & TOKEN_MANDATORY_POLICY_NO_WRITE_UP)
        && GetTokenInformation(token,TokenElevation,&elevated,sizeof(elevated),&n) && !elevated.TokenIsElevated
        && GetTokenInformation(token,TokenIsAppContainer,&appContainer,sizeof(appContainer),&n) && !appContainer
        && GetTokenInformation(token,TokenUIAccess,&ui,sizeof(ui),&n) && !ui;
}

bool lowProcess(HANDLE process) {
    Handle child,caller;
    alignas(void*) BYTE a[256]{},b[256]{};
    DWORD n{};
    return OpenProcessToken(process,TOKEN_QUERY,&child.h) && tokenMatches(child.h,true)
        && OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&caller.h)
        && GetTokenInformation(caller.h,TokenUser,a,sizeof(a),&n)
        && GetTokenInformation(child.h,TokenUser,b,sizeof(b),&n)
        && EqualSid(reinterpret_cast<TOKEN_USER*>(a)->User.Sid,reinterpret_cast<TOKEN_USER*>(b)->User.Sid);
}

bool makeLowToken(Handle& result) {
    Handle source;
    // CreateRestrictedToken preserves the source handle's access mask.
    // Only the new, restricted copy is adjusted and assigned to a child.
    constexpr DWORD rightsNeeded=TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_ADJUST_DEFAULT;
    if (!OpenProcessToken(GetCurrentProcess(),rightsNeeded,&source.h)
        || !tokenMatches(source.h,false)) return false;
    // Only reduce our own disposable token. No fallback to the caller's token.
    if (!launchsteps::checked("CreateRestrictedToken",CreateRestrictedToken(source.h,
        DISABLE_MAX_PRIVILEGE,0,nullptr,0,nullptr,0,nullptr,&result.h)!=FALSE)) return false;
    alignas(void*) BYTE sid[SECURITY_MAX_SID_SIZE]{};
    DWORD size=sizeof(sid);
    if (!CreateWellKnownSid(WinLowLabelSid,nullptr,sid,&size)) return false;
    TOKEN_MANDATORY_LABEL label{{sid,SE_GROUP_INTEGRITY}};
    return launchsteps::checked("SetTokenInformation(child IL)",SetTokenInformation(
               result.h,TokenIntegrityLevel,&label,sizeof(label)+size)!=FALSE)
        && tokenMatches(result.h,true);
}

struct Label {
    bool explicitLabel=false;
    DWORD rid=SECURITY_MANDATORY_MEDIUM_RID;
    DWORD mask=SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;
    BYTE flags=0;
    bool protectedObject() const {
        return rid>=SECURITY_MANDATORY_MEDIUM_RID && (mask&SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    }
    bool query(HANDLE h,SE_OBJECT_TYPE kind) {
        PSECURITY_DESCRIPTOR sd{};
        PACL acl{};
        const DWORD rc=GetSecurityInfo(h,kind,LABEL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,&acl,&sd);
        if (rc!=ERROR_SUCCESS || !sd) {
            printf("  label query error=%lu\n",rc);
            return false;
        }
        struct Owner { PSECURITY_DESCRIPTOR p; ~Owner(){LocalFree(p);} } owner{sd};
        if (!IsValidSecurityDescriptor(sd)) return false;
        if (!acl) return true;  // successful query, default Medium
        if (!IsValidAcl(acl)) return false;
        const SID_IDENTIFIER_AUTHORITY authority=SECURITY_MANDATORY_LABEL_AUTHORITY;
        for (DWORD i=0;i<acl->AceCount;i++) {
            void* raw=nullptr;
            if (!GetAce(acl,i,&raw)) return false;
            auto ace=static_cast<SYSTEM_MANDATORY_LABEL_ACE*>(raw);
            if (ace->Header.AceType!=SYSTEM_MANDATORY_LABEL_ACE_TYPE ||
                (ace->Header.AceFlags&INHERIT_ONLY_ACE)) continue;
            PSID sid=&ace->SidStart;
            if (explicitLabel || ace->Header.AceSize<offsetof(SYSTEM_MANDATORY_LABEL_ACE,SidStart)+GetSidLengthRequired(1)
                || !IsValidSid(sid) || *GetSidSubAuthorityCount(sid)!=1
                || memcmp(GetSidIdentifierAuthority(sid),&authority,sizeof(authority))) return false;
            explicitLabel=true;
            rid=*GetSidSubAuthority(sid,0);
            mask=ace->Mask;
            flags=ace->Header.AceFlags;
        }
        return true;
    }
    bool file(const wstring& path) {
        Handle file;
        file.h=CreateFileW(path.c_str(),READ_CONTROL,shareAll,nullptr,OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        return file.h!=INVALID_HANDLE_VALUE && query(file.h,SE_FILE_OBJECT);
    }
};

struct Entry { wstring path; bool dir; };
// The list is generated from all four baseline trees and their parent
// directories. No item from the list is ever passed to the fixture writer.
bool readInventory(const wstring& root,std::vector<Entry>& list) {
    Handle f;
    f.h=CreateFileW((root+inventory).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (f.h==INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER len{};
    if (!GetFileSizeEx(f.h,&len) || len.QuadPart<8 || len.QuadPart>1024*1024 || len.QuadPart%2) return false;
    wstring rows(size_t(len.QuadPart/2),0);
    DWORD bytes{};
    if (!ReadFile(f.h,rows.data(),len.LowPart,&bytes,nullptr) || bytes!=len.LowPart ||
        rows.find(L'\0')!=wstring::npos) return false;
    size_t start=0;
    while (start<rows.size()) {
        size_t end=rows.find(L'\n',start);
        if (end==wstring::npos || end-start<4) return false;
        bool dir=rows[start]==L'D';
        auto path=rows.substr(start+1,end-start-1);
        if ((!dir && rows[start]!=L'F') || (path[0]!=L'C' && path[0]!=L'D') ||
            path[1]!=L':' || path[2]!=L'\\' || path.find(L':',2)!=wstring::npos ||
            path.find(L"..")!=wstring::npos || path.size()>=MAX_PATH) return false;
        DWORD attr=GetFileAttributesW(path.c_str());
        if (attr==INVALID_FILE_ATTRIBUTES || (attr&FILE_ATTRIBUTE_REPARSE_POINT) ||
            dir!=bool(attr&FILE_ATTRIBUTE_DIRECTORY)) return false;
        list.push_back({path,dir});
        start=end+1;
    }
    return !list.empty();
}

bool checkLabels(const std::vector<Entry>& list) {
    unsigned implicit=0,dirs=0;
    for (size_t i=0;i<list.size();++i) {
        Label label;
        if (!label.file(list[i].path) || !label.protectedObject()) {
            printf("STOP label or policy verification failed at row=%zu\n",i+1);
            return false;
        }
        if (!label.explicitLabel) ++implicit;
        if (list[i].dir) ++dirs;
    }
    for (REGSAM view:{KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
        HKEY k{};
        if (RegOpenKeyExW(HKEY_CURRENT_USER,L"Software",0,READ_CONTROL|view,&k)!=ERROR_SUCCESS) return false;
        Label l;
        bool ok=l.query(k,SE_REGISTRY_KEY) && l.protectedObject();
        RegCloseKey(k);
        if (!ok) return false;
    }
    printf("MIC checked=%zu defaultMedium=%u explicit=%zu HKCU_Software_views=2 "
           "expectedFileRights=%zu\n",list.size(),implicit,list.size()-implicit,list.size()*7+dirs);
    return true;
}

constexpr DWORD rights[]={FILE_WRITE_DATA,FILE_APPEND_DATA,FILE_WRITE_EA,FILE_WRITE_ATTRIBUTES,
                           DELETE,WRITE_DAC,WRITE_OWNER,FILE_DELETE_CHILD};
constexpr REGSAM keyRights[]={KEY_SET_VALUE,KEY_CREATE_SUB_KEY,DELETE,WRITE_DAC,WRITE_OWNER};
DWORD accessTest(const wstring& root,const wstring& user) {
    std::vector<Entry> list;
    if (!readInventory(root,list)) return 11;
    // Ask for one right at a time. A missing file or sharing error is not a denial.
    for (size_t i=0;i<list.size();++i) {
        for (unsigned j=0;j<_countof(rights);++j) {
            if (rights[j]==FILE_DELETE_CHILD && !list[i].dir) continue;
            HANDLE h=CreateFileW(list[i].path.c_str(),rights[j],shareAll,nullptr,OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            const DWORD rc=h==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
            if (h!=INVALID_HANDLE_VALUE) CloseHandle(h);
            if (rc!=ERROR_ACCESS_DENIED)
                return 0x40000000u | (DWORD(i+1)<<16) | (j<<12) | (rc&0xfff);
        }
    }
    for (REGSAM view:{KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
        for (unsigned j=0;j<_countof(keyRights);++j) {
            HKEY k{};
            LONG rc=RegOpenKeyExW(HKEY_CURRENT_USER,L"Software",0,keyRights[j]|view,&k);
            if (rc==ERROR_SUCCESS) RegCloseKey(k);
            if (rc!=ERROR_ACCESS_DENIED) return 0x50000000u | (view<<12) | (j<<12) | (DWORD(rc)&0xfff);
        }
    }
    // No directory enumeration, content reads or file creation in LocalLow.
    auto low=profilequery::packageAccess(user+L"\\AppData\\LocalLow");
    if (low!=profilequery::NoAccess && low!=profilequery::Granted) return 12;
    return passed | DWORD(low);
}

bool lowDocs(const wstring& path) {
    Label label;
    constexpr BYTE inherit=OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE;
    return paircheck::acceptableBase(path) && label.file(path)
        && label.explicitLabel && label.rid==SECURITY_MANDATORY_LOW_RID &&
           (label.mask&SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) && (label.flags&inherit)==inherit;
}

DWORD pathTest(const wstring& root,const wstring& home,const wstring& host,bool sta,const wstring& task) {
    const auto docs=home+sub;
    if (docs==host || !lowDocs(docs) || !noChanges(root) || !noChanges(home)) return 21;
    if (sta && CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)!=S_OK) return 22;
    paircheck::Apartment before;
    DWORD result=23;
    if (before.hr==(sta?S_OK:CO_E_NOTINITIALIZED) && (!sta || before.type==APTTYPE_STA || before.type==APTTYPE_MAINSTA)) {
        if (task==L"--check") {
            for (int j=0;j<2;++j) {
                wstring exact;
                auto found=profilequery::lookup(CSIDL_PERSONAL,host,docs,&exact);
                result=passed;
                if (found!=profilequery::Fixture || exact!=docs) {
                    result=100+10*j+DWORD(found);
                    break;
                }
            }
        } else if (task==L"--write" || task==L"--read") {
            const auto mode=task==L"--write"?profilequery::Mode::Create:profilequery::Mode::Reopen;
            paircheck::Totals t;
            unsigned reads=0;
            if (nativepair::exercise(docs,host,mode,t,reads)) {
                result=nativepair::success|(t.requests<<16)|(t.dirs<<12)|(t.opens<<8)|(t.writes<<4)|reads;
            } else result=200+t.requests;
        }
    }
    paircheck::Apartment after;
    if (sta) CoUninitialize();
    return before.same(after)?result:24;
}

wstring profile(const wstring& root,bool sta) {
    return root+(sta?L"\\Sta":L"\\Plain");
}

DWORD worker(const wstring& root,const wstring& user,const wstring& task,bool sta) {
    if (!lowProcess(GetCurrentProcess())) return 1;
    auto home=profile(root,sta);
    wchar_t cwd[MAX_PATH]{},env[MAX_PATH]{};
    DWORD n=GetEnvironmentVariableW(L"USERPROFILE",env,MAX_PATH);
    if (!n || n>=MAX_PATH || home!=env || !plainDirectory(home) ||
        !GetCurrentDirectoryW(MAX_PATH,cwd) || root!=cwd) return 2;
    launchsteps::Policy policy;
    if (!policy.read("child") || policy.value.Flags>0xffff) return 3;
    if (task==L"--policy") return measured|policy.value.Flags;
    if (policy.value.Flags!=1) return 4;
    if (task==L"--access") return accessTest(root,user);
    return pathTest(root,home,user+sub,sta,task);
}

bool run(const wstring& root,const launchsteps::LowFixture& low,const wstring& task,bool sta) {
    const bool empty=task==L"--fixed";
    const auto exe=root+(empty?fixedImage:self);
    wstring args=L"\""+exe+L"\"";
    if (!empty) args+=L" "+task+(sta?L" sta":L" no-init");
    std::vector<wchar_t> env;
    if (!profilequery::environment(profile(root,sta),env)) return false;
    printf("Stage %ls %s\n",task.c_str(),sta?"STA":"no-init");
    launchsteps::Child child;
    if (!child.start(exe,args,root,env,nullptr,nullptr,&low)) return false;
    DWORD rc{};
    if (WaitForSingleObject(child.pi.hProcess,30000)!=WAIT_OBJECT_0 ||
        !GetExitCodeProcess(child.pi.hProcess,&rc)) return false;
    printf("Verified Low IL, same user, no write up, not elevated. Exit=0x%08lX\n",rc);
    if (empty) return rc==0;
    if (task==L"--policy") {
        if ((rc&0xffff0000)!=measured) return false;
        launchsteps::Policy policy;
        policy.value.Flags=rc&0xffff;
        policy.report("low");
        return policy.value.Flags==1;
    }
    if (task==L"--access") {
        if ((rc>>28)==4 || (rc>>28)==5) {
            const unsigned j=(rc>>12)&15;
            if ((rc>>28)==4 && j<_countof(rights))
                printf("STOP file row=%lu right=0x%lX win32=%lu\n",(rc>>16)&0xfff,rights[j],rc&0xfff);
            if ((rc>>28)==5 && j<_countof(keyRights))
                printf("STOP registry view=0x%lX right=0x%lX win32=%lu\n",(rc>>12)&0xf00,keyRights[j],rc&0xfff);
            return false;
        }
        if (rc!=(passed|profilequery::NoAccess) && rc!=(passed|profilequery::Granted)) return false;
        printf("File rights denied and HKCU Software requests denied=10. Host LocalLow ADD_FILE=%s (handle only)\n",
               rc==(passed|profilequery::Granted)?"granted":"denied");
        return true;
    }
    if (task==L"--check") {
        if (rc!=passed) {
            if (rc>=100 && rc<120) printf("Lookup %lu classification=%lu\n",(rc-100)/10+1,rc%10);
            return false;
        }
        printf("Two native Documents lookups, exact A/W paths matched.\n");
        return true;
    }
    return nativepair::report(task==L"--write"?profilequery::Mode::Create:profilequery::Mode::Reopen,rc);
}

bool experiment(const wstring& root,const wstring& user) {
    wchar_t env[MAX_PATH]{};
    DWORD n=GetEnvironmentVariableW(L"USERPROFILE",env,MAX_PATH);
    if (!n || n>=MAX_PATH || user!=env || !launchsteps::idle()) return false;
    // Ensure that the independent measurement refers to the actual known folder.
    PWSTR folder=nullptr;
    HRESULT hr=SHGetKnownFolderPath(FOLDERID_LocalAppDataLow,KF_FLAG_DONT_VERIFY,nullptr,&folder);
    const auto localLow=user+L"\\AppData\\LocalLow";
    bool matches=hr==S_OK && folder && folder==localLow;
    CoTaskMemFree(folder);
    Label cache;
    if (!matches || !plainDirectory(localLow) || !cache.file(localLow)) return false;
    printf("LocalLow host integrity RID=%lu\n",cache.rid);
    std::vector<Entry> list;
    if (!readInventory(root,list) || !checkLabels(list)) return false;
    for (bool sta:{false,true}) {
        if (!plainDirectory(profile(root,sta)) || !lowDocs(profile(root,sta)+sub)) return false;
    }
    launchsteps::Policy parent;
    Handle token;
    if (!parent.read("parent") || !makeLowToken(token)) return false;
    const launchsteps::LowFixture low{token.h,lowProcess};
    for (auto step:{L"--policy",L"--fixed",L"--access"}) {
        if (!run(root,low,step,false)) return false;
    }
    for (bool sta:{false,true}) if (!run(root,low,L"--check",sta)) return false;
    for (bool sta:{false,true}) {
        if (!run(root,low,L"--write",sta) || !run(root,low,L"--read",sta)) return false;
    }
    return true;
}
} // namespace

int wmain(int argc,wchar_t** argv) {
    const wstring exe=module(),root=exe.substr(0,exe.find_last_of(L'\\'));
    const auto pos=root.find_last_of(L'\\');
    if (pos==wstring::npos || exe!=root+self || !paircheck::acceptableBase(root)) return 10;
    const auto user=root.substr(0,pos),tag=root.substr(pos+1);
    constexpr size_t prefix=_countof(L"LowProbe-")-1;
    if (tag.size()!=prefix+32 || tag.find(L"LowProbe-")!=0 ||
        tag.find_first_not_of(L"0123456789abcdef",prefix)!=wstring::npos ||
        !plainDirectory(user)) return 11;
    if (argc==3 && (!wcscmp(argv[2],L"sta") || !wcscmp(argv[2],L"no-init")))
        return int(worker(root,user,argv[1],!wcscmp(argv[2],L"sta")));
    if (argc!=1) return 12;
    return experiment(root,user)?0:13;
}
