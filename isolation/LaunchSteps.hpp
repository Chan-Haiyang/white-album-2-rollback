// Shared launch diagnostics. No writes to mitigation policy, no arbitrary target on the CLI.
#pragma once
#include <tlhelp32.h>

namespace launchsteps {
static bool checked(const char* step,bool ok) {
    if (ok) printf("  %s ok\n",step);
    else {
        const DWORD e=GetLastError();
        printf("  %s FAILED win32=%lu\n",step,e);
    }
    return ok;
}

static bool idle() {
    HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (!checked("CreateToolhelp32Snapshot",s!=INVALID_HANDLE_VALUE)) return false;
    PROCESSENTRY32W e{};
    e.dwSize=sizeof(e);
    bool ok=checked("Process32FirstW",Process32FirstW(s,&e)!=FALSE);
    if (ok) {
        do {
            if (!_wcsnicmp(e.szExeFile,L"WA2",3)) {
                printf("  idle STOP game already running\n");
                ok=false;
                break;
            }
        } while (Process32NextW(s,&e));
        if (ok && GetLastError()!=ERROR_NO_MORE_FILES) ok=checked("Process32NextW",false);
    }
    CloseHandle(s);
    if (ok) printf("  idle ok\n");
    return ok;
}

struct Policy {
    PROCESS_MITIGATION_ASLR_POLICY value{};
    bool read(const char* which) {
        if (!checked("GetProcessMitigationPolicy",GetProcessMitigationPolicy(GetCurrentProcess(),
                 ProcessASLRPolicy,&value,sizeof(value))!=FALSE)) return false;
        report(which);
        return true;
    }
    void report(const char* which) const {
        printf("ASLR %s flags=0x%lX bottomUp=%u force=%u highEntropy=%u rejectStripped=%u\n",
            which,value.Flags,unsigned(value.EnableBottomUpRandomization),
            unsigned(value.EnableForceRelocateImages),unsigned(value.EnableHighEntropy),
            unsigned(value.DisallowStrippedImages));
    }
};

static bool ordinary(HANDLE process) {
    HANDLE token{};
    if (!checked("OpenProcessToken",OpenProcessToken(process,TOKEN_QUERY,&token)!=FALSE)) return false;
    DWORD inBox=1,n=0;
    bool read=checked("TokenIsAppContainer",GetTokenInformation(token,TokenIsAppContainer,
                      &inBox,sizeof(inBox),&n)!=FALSE);
    CloseHandle(token);
    return read && !inBox;
}

// Optional only for the two self-built low-integrity fixtures. The lab gate
// always uses the AppContainer path. Verify the child before it can run.
struct LowFixture {
    HANDLE token;
    bool (*verify)(HANDLE process);
};

struct Child {
    HANDLE job{};
    PROCESS_INFORMATION pi{};
    DWORD createError{};
    Child()=default;
    Child(const Child&)=delete;
    Child& operator=(const Child&)=delete;
    ~Child() {
        if (pi.hThread) CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
        if (job) CloseHandle(job);
    }
    // Empty SID is permitted for the self-built control binaries only.
    bool start(const wstring& exe,wstring args,const wstring& work,std::vector<wchar_t>& env,
               PSID sid,const wchar_t* sidText,const LowFixture* low=nullptr) {
        if ((sid==nullptr)!=(sidText==nullptr) || env.empty()) return false;
        if (low && (sid || !low->token || !low->verify ||
                    (exe!=work+L"\\LowProbe32.exe" && exe!=work+L"\\Fixed.exe"))) return false;
        const DWORD count=sid?2:1;
        SIZE_T needed=0;
        BOOL sizeResult=InitializeProcThreadAttributeList(nullptr,count,0,&needed);
        const DWORD sizeError=sizeResult?ERROR_SUCCESS:GetLastError();
        printf("  InitializeProcThreadAttributeList(size) return=%d win32=%lu bytes=%zu\n",
               int(sizeResult),sizeError,needed);
        if (sizeResult || sizeError!=ERROR_INSUFFICIENT_BUFFER || !needed) return false;
        std::vector<BYTE> buf(needed);
        auto attrs=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buf.data());
        if (!checked("InitializeProcThreadAttributeList",
                     InitializeProcThreadAttributeList(attrs,count,0,&needed)!=FALSE)) return false;
        struct Cleanup {
            LPPROC_THREAD_ATTRIBUTE_LIST list;
            ~Cleanup(){DeleteProcThreadAttributeList(list);}
        } cleanup{attrs};
        job=CreateJobObjectW(nullptr,nullptr);
        if (!checked("CreateJobObjectW",job!=nullptr)) return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
        lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        lim.BasicLimitInformation.ActiveProcessLimit=1;
        if (!checked("SetInformationJobObject",
            SetInformationJobObject(job,JobObjectExtendedLimitInformation,&lim,sizeof(lim))!=FALSE)) return false;
        SECURITY_CAPABILITIES caps{};
        caps.AppContainerSid=sid;
        if (sid && !checked("UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
            UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                      &caps,sizeof(caps),nullptr,nullptr)!=FALSE)) return false;
        if (!checked("UpdateProcThreadAttribute(JOB_LIST)",
            UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                      &job,sizeof(job),nullptr,nullptr)!=FALSE)) return false;
        if (!idle()) return false;
        STARTUPINFOEXW si{};
        si.StartupInfo.cb=sizeof(si);
        si.lpAttributeList=attrs;
        const DWORD flags=EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED|CREATE_NO_WINDOW;
        BOOL created=low
            ? CreateProcessAsUserW(low->token,exe.c_str(),args.data(),nullptr,nullptr,FALSE,
                                   flags,env.data(),work.c_str(),&si.StartupInfo,&pi)
            : CreateProcessW(exe.c_str(),args.data(),nullptr,nullptr,FALSE,flags,env.data(),
                             work.c_str(),&si.StartupInfo,&pi);
        const char* api=low?"CreateProcessAsUserW":"CreateProcessW";
        if (!created) {
            createError=GetLastError();
            printf("  %s FAILED win32=%lu\n",api,createError);
            return false;
        }
        printf("  %s ok\n",api);
        BOOL inJob=FALSE;
        if (!checked("IsProcessInJob",IsProcessInJob(pi.hProcess,job,&inJob)!=FALSE)) return false;
        if (!inJob || !(sid?correctToken(sidText,pi.hProcess):ordinary(pi.hProcess)) ||
            (low && !low->verify(pi.hProcess))) {
            printf("  job/token validation FAILED\n"); return false;
        }
        wchar_t image[MAX_PATH]{};
        DWORD n=MAX_PATH;
        if (!checked("QueryFullProcessImageNameW",QueryFullProcessImageNameW(pi.hProcess,0,image,&n)!=FALSE)) return false;
        if (exe!=image) {printf("  wrong child image\n"); return false;}
        const DWORD previous=ResumeThread(pi.hThread);
        if (!checked("ResumeThread",previous!=DWORD(-1))) return false;
        if (previous!=1) {printf("  unexpected suspend count=%lu\n",previous);return false;}
        return true;
    }
};
} // namespace launchsteps
