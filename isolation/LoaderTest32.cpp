// Standalone x86 loader experiment. No installed game paths or arbitrary targets.
#include "ProcessCommon.hpp"
#include "LaunchSteps.hpp"

static constexpr DWORD marker=0x37100000;
static constexpr wchar_t self[]=L"\\LoaderTest32.exe";
static constexpr const wchar_t* cases[]={
    self,L"\\Game\\Dynamic.exe",L"\\Game\\Reloc.exe",L"\\Game\\Fixed.exe"
};
enum class Result { Ran, Rejected623, Unexpected };

static Result sample(const wstring& root,unsigned index,const wchar_t* sidText,PSID sid,
                     std::vector<wchar_t>& env) {
    const wstring exe=root+cases[index];
    const wstring work=root+L"\\Game";
    const char* context=sid?"container":"ordinary";
    wstring args=L"\""+exe+L"\"";
    if (index==0) args+=L" --policy";
    printf("Sample %s %ls\n",context,cases[index]);
    launchsteps::Child child;
    if (!child.start(exe,args,work,env,sid,sidText)) {
        if (index && child.createError==ERROR_ILLEGAL_DLL_RELOCATION)
            return Result::Rejected623;
        return Result::Unexpected;
    }
    DWORD wait=WaitForSingleObject(child.pi.hProcess,15000);
    if (wait!=WAIT_OBJECT_0) {
        if (wait==WAIT_FAILED) launchsteps::checked("WaitForSingleObject",false);
        else printf("  timeout\n");
        return Result::Unexpected;
    }
    DWORD rc{};
    if (!launchsteps::checked("GetExitCodeProcess",GetExitCodeProcess(child.pi.hProcess,&rc)!=FALSE))
        return Result::Unexpected;
    if (index==0) {
        if ((rc&0xffff0000)!=marker) return Result::Unexpected;
        launchsteps::Policy policy;
        policy.value.Flags=rc&0xffff;
        policy.report(context);
    } else if (rc!=0) {
        printf("  unexpected process exit=%lu\n",rc);
        return Result::Unexpected;
    }
    return Result::Ran;
}

int wmain(int argc,wchar_t** argv) {
    if (argc==2 && !wcscmp(argv[1],L"--policy")) {
        launchsteps::Policy policy;
        if (!policy.read("self") || policy.value.Flags>0xffff) return 1;
        return int(marker|policy.value.Flags);
    }
    const wstring exe=module(),root=exe.substr(0,exe.find_last_of(L'\\'));
    wchar_t profile[MAX_PATH]{};
    DWORD n=GetEnvironmentVariableW(L"USERPROFILE",profile,MAX_PATH);
    const wstring tag=root.substr(root.find_last_of(L'\\')+1);
    constexpr wchar_t prefix[]=L"LoaderTest-";
    const size_t len=_countof(prefix)-1;
    if (argc!=2 || !n || n>=MAX_PATH || exe!=root+self || root!=wstring(profile)+L"\\"+tag ||
        tag.size()!=len+32 || tag.find(prefix)!=0 ||
        tag.find_first_not_of(L"0123456789abcdef",len)!=wstring::npos ||
        !plainDirectory(root) || !plainDirectory(root+L"\\Game") ||
        !plainDirectory(root+L"\\Profile") || !plainDirectory(root+L"\\Profile\\Documents")) return 2;
    std::vector<wchar_t> env;
    launchsteps::Policy parent;
    if (!launchsteps::ordinary(GetCurrentProcess()) || !parent.read("parent") ||
        !profilequery::environment(root+L"\\Profile",env)) return 3;
    PSID sid{};
    if (!ConvertStringSidToSidW(argv[1],&sid) || !sid) return 4;
    bool valid=true;
    for (unsigned i=0;valid && i<_countof(cases);++i) {
        for (bool box : {false,true}) {
            Result r=sample(root,i,box?argv[1]:nullptr,box?sid:nullptr,env);
            printf("RESULT %s %ls %s\n",box?"container":"ordinary",cases[i],
                  r==Result::Ran?"ran":r==Result::Rejected623?"CreateProcessW=623":"inconclusive");
            fflush(stdout);
            if (r==Result::Unexpected) {valid=false;break;}
        }
    }
    LocalFree(sid);
    return valid?0:5;
}
