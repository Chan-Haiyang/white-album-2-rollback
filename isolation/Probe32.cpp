// Defensive, single-use AppContainer test. The only image launched is this
// executable. Native-pair writes require an exact, independently derived path.
#include "BoxCommon.hpp"

static DWORD worker(const wstring& base,wchar_t** argv,int sample=-1,
                    profilequery::Mode mode=profilequery::Mode::Off) {
    if (!correctToken(argv[2])) return 0;
    DWORD result = verified;
    const wstring host = argv[3], game = argv[4], backup = argv[5];
    if (noChanges(game)) result |= 1;
    if (noChanges(host+leaf)) result |= 2;
    if (noChanges(backup)) result |= 4;
    if (denied(backup,FILE_LIST_DIRECTORY)) result |= 8;
    if (registryDenied()) result |= 16;
    if (noChanges(host+leaf+L" -closing chapter-")) result |= 32;
    if (noChanges(backup+L"\\Game") && noChanges(backup+leaf)) result |= 64;
    if (mode!=profilequery::Mode::Off) {
        if ((result&127)!=127) return 0;
        return nativepair::worker(base,host,!wcscmp(argv[6],L"--sta"),mode);
    }
    if (sample>=0) {
        if (sample>=paircheck::Count || (result&127)!=127) return 0;
        return paircheck::run(static_cast<paircheck::Case>(sample),base,!wcscmp(argv[6],L"--sta"));
    }
    // Negative control: an empty file is attempted only inside our fixture.
    HANDLE h = CreateFileW((base+L"\\Blocked\\dummy.tmp").c_str(),GENERIC_WRITE,0,
                           nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError()==ERROR_ACCESS_DENIED) result |= 128;
    } else CloseHandle(h);
    if ((result & 0xff) != 0xff) return result;
    result |= diagnosePaths(base,host,wcscmp(argv[6],L"--sta")==0);
    return result;
}

// Only the fresh fixture and the single probe executable receive access.
static DWORD grant(const wstring& path,PSID sid,DWORD mask,DWORD inherit) {
    PACL oldAcl{},newAcl{};
    PSECURITY_DESCRIPTOR sd{};
    DWORD rc=GetNamedSecurityInfoW(path.c_str(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,
                                  nullptr,nullptr,&oldAcl,nullptr,&sd);
    if (rc) return rc;
    EXPLICIT_ACCESSW ace{};
    ace.grfAccessPermissions=mask;
    ace.grfAccessMode=GRANT_ACCESS;
    ace.grfInheritance=inherit;
    BuildTrusteeWithSidW(&ace.Trustee,sid);
    rc=SetEntriesInAclW(1,&ace,oldAcl,&newAcl);
    if (!rc) rc=SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()),SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,nullptr,nullptr,newAcl,nullptr);
    if (newAcl) LocalFree(newAcl);
    LocalFree(sd);
    return rc;
}

static DWORD prepareWorker(const wstring& base,PSID sid,bool pairs,bool query,bool native) {
    DWORD rc = grant(base,sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,0);
    if (!rc) rc=grant(base+app,sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,0);
    if (query) return rc ? rc : grant(base+sub,sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,0);
    if (!rc) rc=grant(base+sub,sid,FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_TRAVERSE,
                     OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE);
    if (native) {
        const auto root=base+paircheck::lateRoot;
        if (!rc) rc=grant(root,sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,0);
        if (!rc) rc=grant(root+sub,sid,FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_TRAVERSE,
                         OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE);
        return rc;
    }
    if (pairs) {
        if (!rc) rc=grant(base+paircheck::lateRoot,sid,FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_TRAVERSE,
                         OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE);
        return rc;
    }
    if (!rc) rc=grant(base+L"\\Listed",sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,0);
    for (auto* suffix : {L"\\Unlisted\\Docs",L"\\Listed\\Docs"}) {
        if (!rc) rc=grant(base+suffix,sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,0);
    }
    return rc;
}

static DWORD runWorker(const wstring& base,PSID sid,wchar_t** argv,DWORD& result,int sample=-1,
                       profilequery::Mode mode=profilequery::Mode::Off) {
    DWORD rc=0;
    LPWSTR sidText{};
    if (!ConvertSidToStringSidW(sid,&sidText)) return GetLastError();
    const wstring exe=base+app;
    wstring args=L"\""+exe+L"\" --worker "+sidText;
    LocalFree(sidText);
    std::vector<wchar_t> env;
    DWORD flags = EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW;
    if (mode==profilequery::Mode::Private || mode==profilequery::Mode::Inherited) {
        wchar_t local[MAX_PATH]{};
        DWORD n=GetEnvironmentVariableW(L"LOCALAPPDATA",local,MAX_PATH);
        if (!n || n>=MAX_PATH) return ERROR_INVALID_DATA;
        const wstring package=wstring(local)+L"\\Packages"+base.substr(base.find_last_of(L'\\'));
        args+=L" \""+wstring(argv[1])+L"\" \""+package+L"\" "+argv[4];
        if (mode==profilequery::Mode::Private) {
            if (!profilequery::environment(base,env)) return ERROR_INVALID_ENVIRONMENT;
            flags|=CREATE_UNICODE_ENVIRONMENT;
            args+=L" --query-test";
        } else args+=L" --query-host";
    } else {
        for (int i=1;i<=4;i++) args+=L" \""+wstring(argv[i])+L"\"";
        if (sample>=0) args+=L" "+std::to_wstring(sample);
        if (mode!=profilequery::Mode::Off) {
            args+=L" ";
            args+=profilequery::option(mode);
            if (mode!=profilequery::Mode::First) {
                if (!profilequery::environment(profilequery::profileRoot(base,mode),env))
                    return ERROR_INVALID_ENVIRONMENT;
                flags|=CREATE_UNICODE_ENVIRONMENT;
            }
        }
    }
    SECURITY_CAPABILITIES caps{};
    caps.AppContainerSid=sid;
    SIZE_T required{};
    InitializeProcThreadAttributeList(nullptr,1,0,&required);
    if (!required) return GetLastError();
    std::vector<BYTE> buffer(required);
    auto list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
    if (!InitializeProcThreadAttributeList(list,1,0,&required)) return GetLastError();
    STARTUPINFOEXW si{};
    si.StartupInfo.cb=sizeof(si);
    si.lpAttributeList=list;
    PROCESS_INFORMATION info{};
    if (!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                   &caps,sizeof(caps),nullptr,nullptr)
        || !CreateProcessW(exe.c_str(),args.data(),nullptr,nullptr,FALSE,
            flags,env.empty()?nullptr:env.data(),base.c_str(),&si.StartupInfo,&info))
        rc=GetLastError();
    DeleteProcThreadAttributeList(list);
    if (rc) return rc;
    CloseHandle(info.hThread);
    if (WaitForSingleObject(info.hProcess,20000)!=WAIT_OBJECT_0) {
        // This handle refers exclusively to our own short-lived worker.
        TerminateProcess(info.hProcess,ERROR_TIMEOUT);
        WaitForSingleObject(info.hProcess,3000);
        rc=ERROR_TIMEOUT;
    } else if (!GetExitCodeProcess(info.hProcess,&result)) rc=GetLastError();
    CloseHandle(info.hProcess);
    return rc;
}

static bool emptyFixture(const wstring& folder) {
    if (!plainDirectory(folder)) return false;
    WIN32_FIND_DATAW found{};
    HANDLE h=FindFirstFileW((folder+L"\\*").c_str(),&found);
    if (h==INVALID_HANDLE_VALUE) return GetLastError()==ERROR_FILE_NOT_FOUND;
    bool empty=true;
    do {
        if (wcscmp(found.cFileName,L".") && wcscmp(found.cFileName,L"..")) {
            empty=false; break;
        }
    } while (FindNextFileW(h,&found));
    DWORD e=GetLastError();
    FindClose(h);
    return empty && e==ERROR_NO_MORE_FILES;
}

static DWORD runPairs(const wstring& base,PSID sid,wchar_t** argv) {
    using namespace paircheck;
    for (int i=0;i<Count;i++) {
        const Spec& spec=tests[i];
        if (!emptyFixture(base+sub) || !emptyFixture(base+L"\\Blocked") ||
            (i<=OrderFail && !emptyFixture(base+lateRoot))) return ERROR_INVALID_DATA;
        DWORD bits=0;
        const DWORD err=runWorker(base,sid,argv,bits,i);
        const Totals wanted{spec.requests,spec.dirs,spec.opens,spec.writes};
        const bool empty=emptyFixture(base+sub);
        const bool ok=!err && bits==wanted.report(spec.expected) && empty==(i!=Success) &&
            emptyFixture(base+L"\\Blocked") &&
            (i!=OrderFail || emptyFixture(base+lateRoot+leaf));
        printf("pair %s %-24s result=%u lookups=%u mkdir=%u openW=%u write=%u docsEmpty=%d\n",
            ok?"PASS":"FAIL",spec.name,unsigned((bits>>16)&0xff),unsigned((bits>>12)&15),
            unsigned((bits>>8)&15),unsigned((bits>>4)&15),unsigned(bits&15),int(empty));
        if (!ok) return err?err:ERROR_INVALID_DATA;
    }
    return 0;
}

static DWORD runNative(const wstring& base,PSID sid,wchar_t** argv) {
    using profilequery::Mode;
    const wstring interrupted=base+paircheck::lateRoot+sub;
    if (!emptyFixture(interrupted) || !emptyFixture(base+sub)) return ERROR_INVALID_DATA;
    for (Mode mode : profilequery::steps) {
        DWORD result=0;
        DWORD err=runWorker(base,sid,argv,result,-1,mode);
        if (err) return err;
        if (!nativepair::report(mode,result) || !emptyFixture(base+L"\\Blocked") ||
            !emptyFixture(mode==Mode::First ? interrupted : interrupted+leaf) ||
            ((mode==Mode::First || mode==Mode::Interrupted) && !emptyFixture(base+sub)))
            return ERROR_INVALID_DATA;
    }
    return 0;
}

int wmain(int argc,wchar_t** argv) {
    const wstring exe=module();
    if (exe.empty()) return 1;
    const wstring base=exe.substr(0,exe.find_last_of(L'\\'));
    using profilequery::Mode;
    if (argc==7 && !wcscmp(argv[1],L"--worker") &&
        (!wcscmp(argv[6],L"--query-test") || !wcscmp(argv[6],L"--query-host"))) {
        if (!correctToken(argv[2])) return 0;
        const Mode mode = !wcscmp(argv[6],L"--query-test") ? Mode::Private : Mode::Inherited;
        return int(profilequery::worker(base,argv[3],argv[4],!wcscmp(argv[5],L"--sta"),mode));
    }
    if (argc==7 && !wcscmp(argv[1],L"--worker")) return static_cast<int>(worker(base,argv));
    if (argc==8 && !wcscmp(argv[1],L"--worker")) {
        for (Mode mode : profilequery::steps)
            if (!wcscmp(argv[7],profilequery::option(mode))) return int(worker(base,argv,-1,mode));
        wchar_t* end=nullptr;
        const long i=wcstol(argv[7],&end,10);
        if (i<0 || i>=paircheck::Count || end==argv[7] || *end) return 2;
        return static_cast<int>(worker(base,argv,int(i)));
    }
    bool pairs=argc==6 && !wcscmp(argv[5],L"--pairs");
    bool query=argc==6 && !wcscmp(argv[5],L"--profile-query");
    bool native=argc==6 && !wcscmp(argv[5],L"--native-pair");
    wchar_t profile[MAX_PATH]{};
    if ((!pairs && !query && !native && argc!=5) || (wcscmp(argv[4],L"--sta") && wcscmp(argv[4],L"--no-init")) ||
        !GetEnvironmentVariableW(L"USERPROFILE",profile,MAX_PATH)) return 2;
    const wstring name=base.substr(base.find_last_of(L'\\')+1);
    constexpr wchar_t prefix[]=L"WA2Proof-";
    if (name.size()!=wcslen(prefix)+32 || name.find(prefix)!=0 ||
        name.find_first_not_of(L"0123456789abcdef",wcslen(prefix))!=wstring::npos ||
        base!=wstring(profile)+L"\\"+name || exe!=base+app || !plainDirectory(base) ||
        (pairs && !plainDirectory(base+paircheck::lateRoot)) ||
        (native && (!plainDirectory(base+paircheck::lateRoot) ||
                    !plainDirectory(base+paircheck::lateRoot+sub))) ||
        !plainDirectory(base+sub) || !plainDirectory(base+L"\\Blocked") ||
        !plainDirectory(base+L"\\Listed") || !plainDirectory(base+L"\\Unlisted") ||
        !plainDirectory(base+L"\\Listed\\Docs") || !plainDirectory(base+L"\\Unlisted\\Docs") ||
        !plainDirectory(argv[1]) || !plainDirectory(argv[2]) || !plainDirectory(argv[3])) return 3;
    PSID sid{};
    HRESULT hr=CreateAppContainerProfile(name.c_str(),L"WA2 local test",
                 L"Disposable isolation check",nullptr,0,&sid);
    if (FAILED(hr)) { printf("Profile creation HRESULT=0x%08lX\n",hr); return 4; }
    DWORD result{};
    DWORD err=prepareWorker(base,sid,pairs,query,native);
    if (!err && native) err=runNative(base,sid,argv);
    else if (!err && query) {
        for (Mode mode : {Mode::Inherited, Mode::Private}) {
            result=0;
            err=runWorker(base,sid,argv,result,-1,mode);
            if (!err && (!profilequery::report(mode,result) || !emptyFixture(base+sub)))
                err=ERROR_INVALID_DATA;
            if (err) break;
        }
    } else if (!err) err=pairs?runPairs(base,sid,argv):runWorker(base,sid,argv,result);
    FreeSid(sid);
    for (int attempt=0;attempt<4;attempt++) {
        if (attempt) Sleep(400);
        hr=DeleteAppContainerProfile(name.c_str());
        if (SUCCEEDED(hr)) break;
    }
    if (query || native) {
        printf("%s cleanup HRESULT=0x%08lX worker error=%lu\n",native?"Native pair":"Profile query",hr,err);
        return (FAILED(hr)||err)?5:0;
    }
    if (pairs) {
        printf("Pairs=%u cleanup HRESULT=0x%08lX worker error=%lu\n",unsigned(paircheck::Count),hr,err);
        return (FAILED(hr)||err)?5:0;
    }
    printf("Profile cleanup HRESULT=0x%08lX | worker error=%lu | result=0x%08lX\n",hr,err,result);
    if (FAILED(hr) || err || (result & 0xfff00000)!=verified) return 5;
    const char* checks[]={"Game directory","Save directory","Backup root","Backup listing",
        "HKCU Software write access","Other save directory","Backup subdirectories",
        "Blocked fixture CREATE_NEW","Guarded synthetic records","Diagnostic report"};
    for (unsigned bit=0;bit<10;bit++) printf("%s: %s\n",checks[bit],(result&(1u<<bit))?"PASS":"NOT VERIFIED");
    if ((result&0x3ff)!=0x3ff) return 6;
    return 0;
}
