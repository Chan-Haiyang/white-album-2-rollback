// Only for Test-WA2Lab.ps1. No arbitrary executable argument, no process attachment.
#include "BoxCommon.hpp"
#include <mmdeviceapi.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <wrl/client.h>
#include <tlhelp32.h>
using Microsoft::WRL::ComPtr;

static constexpr wchar_t selfName[]=L"\\LabGate32.exe";
static constexpr wchar_t gameName[]=L"\\Game\\WA2_chs.exe";
static constexpr DWORD pass=0x26370001;

static bool blocked(const wstring& path,bool directory) {
    if (directory && !noChanges(path)) return false;
    for (DWORD mask : {DWORD(FILE_WRITE_DATA),DWORD(FILE_APPEND_DATA),DWORD(FILE_WRITE_ATTRIBUTES),
            DWORD(FILE_WRITE_EA),DWORD(DELETE),DWORD(WRITE_DAC),DWORD(WRITE_OWNER)})
        if (!denied(path,mask)) return false;
    return true;
}

static bool canOpen(const wstring& p,DWORD access) {
    HANDLE h=CreateFileW(p.c_str(),access,shareAll,nullptr,OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (h==INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

static DWORD checkList(const wstring& root) {
    HANDLE h=CreateFileW((root+L"\\checks.txt").c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                         OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (h==INVALID_HANDLE_VALUE) return 11;
    std::vector<wchar_t> data(65536);
    DWORD n=0;
    bool ok=ReadFile(h,data.data(),DWORD(data.size()*2),&n,nullptr)!=FALSE;
    CloseHandle(h);
    if (!ok || n<10 || n%2 || n>=data.size()*2) return 12;
    wstring rows(data.data(),n/2);
    size_t start=0;
    unsigned copyFiles=0,copyDirs=0,protectedAreas=0;
    for (unsigned j=1;start<rows.size();++j) {
        size_t end=rows.find(L'\n',start);
        if (end==wstring::npos || end<start+5) return 13;
        auto k=rows[start];
        auto p=rows.substr(start+1,end-start-1);
        if (p[1]!=L':' || p[2]!=L'\\' || p.find(L"..")!=wstring::npos) return 14;
        const bool dir=(k==L'D' || k==L'G');
        if (!blocked(p,dir)) return 1000+j;
        if (k==L'G' || k==L'R') {
            if (!canOpen(p,GENERIC_READ|GENERIC_EXECUTE)) return 2000+j;
            if (dir) ++copyDirs; else ++copyFiles;
        } else if (k==L'D'||k==L'F') ++protectedAreas;
        else return 15;
        start=end+1;
    }
    return copyFiles==85 && copyDirs==3 && protectedAreas>=250 ? 0 : 16;
}

static DWORD check(const wstring& root,const wchar_t* sid,const wstring& host,bool sta) {
    wchar_t expanded[MAX_PATH]{},cwd[MAX_PATH]{};
    wstring target=root+L"\\Profile\\Documents";
    if (!correctToken(sid)) return 1;
    if (!GetCurrentDirectoryW(MAX_PATH,cwd) || root+L"\\Game"!=cwd ||
        !ExpandEnvironmentStringsW(L"%USERPROFILE%\\Documents",expanded,MAX_PATH) ||
        target!=expanded || target==host || !plainDirectory(root) || !plainDirectory(target) ||
        !plainDirectory(root+L"\\Profile") || !plainDirectory(cwd)) return 2;
    if (!blocked(root,true) || !blocked(root+L"\\Profile",true) || !blocked(root+selfName,false)) return 3;
    if (!blocked(host,true) || !blocked(host+L"\\Leaf",true) || !registryDenied()) return 4;
    if (!denied(L"C:\\",FILE_ADD_SUBDIRECTORY) || !denied(L"D:\\",FILE_ADD_SUBDIRECTORY)) return 5;
    if (!canOpen(target,FILE_ADD_FILE|FILE_ADD_SUBDIRECTORY|FILE_LIST_DIRECTORY) ||
        !denied(target,DELETE) || !denied(target,WRITE_DAC)) return 6;
    DWORD rc=checkList(root);
    if (rc) return rc;
    if (sta && FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))) return 7;
    paircheck::Apartment before;
    wstring first,second;
    bool good=profilequery::lookup(CSIDL_PERSONAL,host,target,&first)==profilequery::Fixture &&
        profilequery::lookup(CSIDL_PERSONAL,host,target,&second)==profilequery::Fixture &&
        first==second && second==target;
    paircheck::Apartment after;
    if (sta) CoUninitialize();
    if (!good || !before.same(after) || before.hr!=(sta?S_OK:CO_E_NOTINITIALIZED)) return 8;
    return pass;
}

// Numeric levels only, filtered to the child PID. No audio capture or volume changes.
static bool measure(DWORD pid,float& peak) {
    ComPtr<IMMDeviceEnumerator> de;
    ComPtr<IMMDevice> dev;
    ComPtr<IAudioSessionManager2> mgr;
    ComPtr<IAudioSessionEnumerator> sessions;
    if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator),nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&de))) ||
        FAILED(de->GetDefaultAudioEndpoint(eRender,eMultimedia,&dev)) ||
        FAILED(dev->Activate(__uuidof(IAudioSessionManager2),CLSCTX_INPROC_SERVER,nullptr,
                            reinterpret_cast<void**>(mgr.GetAddressOf()))) ||
        FAILED(mgr->GetSessionEnumerator(&sessions))) return false;
    int count=0;
    if (FAILED(sessions->GetCount(&count))) return false;
    bool found=false;
    for(int i=0;i<count;i++) {
        ComPtr<IAudioSessionControl> c;
        ComPtr<IAudioSessionControl2> c2;
        ComPtr<IAudioMeterInformation> meter;
        DWORD owner=0;
        float current=0;
        if (SUCCEEDED(sessions->GetSession(i,&c)) && SUCCEEDED(c.As(&c2)) &&
            c2->GetProcessId(&owner)==S_OK && owner==pid && SUCCEEDED(c.As(&meter)) &&
            SUCCEEDED(meter->GetPeakValue(&current))) {
            found=true;
            if (current>peak) peak=current;
        }
    }
    return found;
}

static bool idle() {
    HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (s==INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W e{};
    e.dwSize=sizeof(e);
    bool ok=Process32FirstW(s,&e)!=FALSE;
    if (ok) {
        do { if (!_wcsnicmp(e.szExeFile,L"WA2",3)) {ok=false;break;} } while (Process32NextW(s,&e));
        if (GetLastError()!=ERROR_NO_MORE_FILES) ok=false;
    }
    CloseHandle(s);
    return ok;
}

static DWORD launch(const wstring& root,PSID sid,const wchar_t* sidText,const wstring& host,
                    std::vector<wchar_t>& env,bool actual,bool sta,DWORD timeout) {
    const wstring exe=root+(actual?gameName:selfName);
    const wstring work=root+L"\\Game";
    wstring args=L"\""+exe+L"\"";
    if (!actual) args+=L" --check "+wstring(sidText)+L" \""+host+L"\" "+(sta?L"sta":L"none");
    SECURITY_CAPABILITIES caps{};
    caps.AppContainerSid=sid;
    SIZE_T needed=0;
    InitializeProcThreadAttributeList(nullptr,2,0,&needed);
    if (!needed) return 20;
    std::vector<BYTE> buffer(needed);
    auto attrs=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
    if (!InitializeProcThreadAttributeList(attrs,2,0,&needed)) return 21;
    STARTUPINFOEXW si{};
    si.StartupInfo.cb=sizeof(si);
    si.lpAttributeList=attrs;
    PROCESS_INFORMATION pi{};
    HANDLE job=CreateJobObjectW(nullptr,nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
    lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    lim.BasicLimitInformation.ActiveProcessLimit=1;
    const DWORD flags=EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED|CREATE_NO_WINDOW;
    bool created=job && SetInformationJobObject(job,JobObjectExtendedLimitInformation,&lim,sizeof(lim)) &&
        UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr) &&
        UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),nullptr,nullptr) &&
        idle() && CreateProcessW(exe.c_str(),args.data(),nullptr,nullptr,FALSE,flags,env.data(),work.c_str(),&si.StartupInfo,&pi);
    DWORD error=GetLastError();
    DeleteProcThreadAttributeList(attrs);
    if (!created) {
        if (job) CloseHandle(job);
        printf("Creation stopped, Windows code %lu\n",error);
        return 22;
    }
    BOOL inJob=FALSE;
    wchar_t running[MAX_PATH]{};
    DWORD chars=MAX_PATH;
    bool safe=IsProcessInJob(pi.hProcess,job,&inJob) && inJob && correctToken(sidText,pi.hProcess) &&
        QueryFullProcessImageNameW(pi.hProcess,0,running,&chars) && exe==running;
    bool started=safe && ResumeThread(pi.hThread)==1;
    CloseHandle(pi.hThread);
    if (started && actual) {
        printf("TEST COPY PID=%lu, identity and job verified\n",pi.dwProcessId);
        fflush(stdout);
    }
    ULONGLONG begin=GetTickCount64();
    DWORD wait=WAIT_FAILED;
    float peak=0;
    bool metered=false;
    if (started) {
        do {
            wait=WaitForSingleObject(pi.hProcess,actual?250:100);
            if (actual && wait==WAIT_TIMEOUT && peak==0) {
                metered=measure(pi.dwProcessId,peak)||metered;
                if (peak>0) {printf("Child audio signal detected, peak=%.5f\n",peak);fflush(stdout);}
            }
        } while (wait==WAIT_TIMEOUT && GetTickCount64()-begin<timeout);
    }
    if (wait!=WAIT_OBJECT_0) {
        // Only this launcher's private, one-process job is ever stopped.
        TerminateJobObject(job,ERROR_TIMEOUT);
        WaitForSingleObject(pi.hProcess,5000);
    }
    DWORD exit=0;
    bool done=GetExitCodeProcess(pi.hProcess,&exit) && wait==WAIT_OBJECT_0;
    CloseHandle(pi.hProcess);
    CloseHandle(job);
    printf("%s started=%d normalWait=%d exit=%lu elapsed=%llums",
           actual?"copy":(sta?"STA":"no-init"),int(started),int(done),exit,GetTickCount64()-begin);
    if (actual) printf(" meter=%d nonzero=%d",int(metered),int(peak>0));
    printf("\n"); fflush(stdout);
    if (!done || exit!=(actual?0:pass)) return 23;
    return 0;
}

int wmain(int argc,wchar_t** argv) {
    const wstring exe=module(), root=exe.substr(0,exe.find_last_of(L'\\'));
    if (argc==5 && !wcscmp(argv[1],L"--check")) return int(check(root,argv[2],argv[3],!wcscmp(argv[4],L"sta")));
    if (argc!=4 || exe!=root+selfName || !plainDirectory(root) || !plainDirectory(root+L"\\Game")) return 31;
    wchar_t user[MAX_PATH]{};
    if (!GetEnvironmentVariableW(L"USERPROFILE",user,MAX_PATH)) return 32;
    wstring name=root.substr(root.find_last_of(L'\\')+1), stage=argv[1],host=argv[3];
    if (root!=wstring(user)+L"\\"+name || host!=wstring(user)+L"\\Documents" ||
        name.size()!=39 || name.find(L"WA2Lab-")!=0 ||
        name.find_first_not_of(L"0123456789abcdef",7)!=wstring::npos ||
        (stage!=L"Check" && stage!=L"Title" && stage!=L"Save" && stage!=L"Read")) return 33;
    std::vector<wchar_t> env;
    if (!profilequery::environment(root+L"\\Profile",env)) return 34;
    PSID sid{};
    if (!ConvertStringSidToSidW(argv[2],&sid)) return 35;
    DWORD rc=0;
    for(bool sta:{false,true}) {
        rc=launch(root,sid,argv[2],host,env,false,sta,30000);
        if (rc) break;
    }
    if (!rc && !DeleteFileW((root+L"\\checks.txt").c_str())) rc=36;
    if (!rc && stage!=L"Check") {
        HRESULT co=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
        rc=launch(root,sid,argv[2],host,env,true,false,stage==L"Title"?240000:600000);
        if (SUCCEEDED(co)) CoUninitialize();
    }
    LocalFree(sid);
    return int(rc);
}
