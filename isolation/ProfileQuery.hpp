// Diagnostic only. No DLL, game image, registry edits or file creation.
// Return classifications in the worker exit code, never a resolved path.
#pragma once

namespace profilequery {
enum class Mode { Off, Inherited, Private, First, Interrupted, Create, Reopen };
constexpr Mode steps[] = {Mode::First,Mode::Interrupted,Mode::Create,Mode::Reopen};
static const wchar_t* option(Mode m) {
    switch (m) {
    case Mode::First: return L"--native-first";
    case Mode::Interrupted: return L"--native-interrupt";
    case Mode::Create: return L"--native-create";
    case Mode::Reopen: return L"--native-reopen";
    default: return L"";
    }
}
static wstring profileRoot(const wstring& base,Mode m) {
    return m==Mode::Interrupted ? base+paircheck::lateRoot : base;
}

// Copy the existing Unicode block in its original order, including the hidden
// per-drive variables. Only replace the value of the one USERPROFILE entry.
static bool environment(const wstring& base, std::vector<wchar_t>& block) {
    constexpr wchar_t key[] = L"USERPROFILE=";
    LPWCH all = GetEnvironmentStringsW();
    if (!all) return false;
    unsigned count = 0;
    for (auto p = all; *p; p += wcslen(p) + 1) {
        wstring entry(p);
        if (!_wcsnicmp(p,key,_countof(key)-1)) {
            entry.resize(_countof(key)-1);
            entry += base;
            ++count;
        }
        block.insert(block.end(),entry.begin(),entry.end());
        block.push_back(0);
    }
    FreeEnvironmentStringsW(all);
    block.push_back(0);
    return count == 1;
}

enum Location : DWORD { Unknown, Denied, Host, Fixture, Other, ConversionError };
static Location lookup(int flags,const wstring& host,const wstring& target,wstring* exact=nullptr) {
    PIDLIST_ABSOLUTE id = nullptr;
    const HRESULT hr = SHGetSpecialFolderLocation(GetDesktopWindow(),flags,&id);
    if (hr != S_OK || !id) {
        if (id) { CoTaskMemFree(id); return Unknown; }
        return hr == E_ACCESSDENIED ? Denied : Unknown;
    }
    Alloc alloc;
    Trace unused;
    const Converted pair = convertPidl(unused,id,alloc.ptr,false,host,target);
    if (pair.matches(target)) {
        // For the independent write test require exact case, separators and
        // length as well. Only return the path decoded from the ANSI result.
        if (exact) {
            if (pair.a!=target || pair.w!=target || flags!=CSIDL_PERSONAL) return ConversionError;
            *exact=pair.a;
        }
        return Fixture;
    }
    if (pair.matches(host)) return Host;
    if (pair.freed && !pair.a.empty() && pair.a == pair.w) return Other;
    return ConversionError;
}

// Just an OPEN_EXISTING access check on our own disposable package storage.
// Do not use Shell query output or test a fallback path.
enum Access : DWORD { Indeterminate, NoAccess, Granted, Absent };
static Access packageAccess(const wstring& dir) {
    HANDLE h = CreateFileW(dir.c_str(),FILE_ADD_FILE,shareAll,nullptr,OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) return NoAccess;
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return Absent;
        return Indeterminate;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileInformationByHandle(h,&info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    CloseHandle(h);
    return ok ? Granted : Indeterminate;
}

constexpr DWORD signature = 0x26000000;
static DWORD worker(const wstring& base,const wstring& host,const wstring& package,
                    bool sta,Mode mode) {
    const wstring target = base+sub;
    wchar_t cwd[MAX_PATH]{},expanded[MAX_PATH]{};
    if (!GetCurrentDirectoryW(MAX_PATH,cwd) || base!=cwd || host==target ||
        !plainDirectory(target) || !noChanges(base) || !noChanges(target) ||
        !denied(base+app,FILE_WRITE_DATA) || !denied(base+app,DELETE)) return 0;
    const DWORD n = ExpandEnvironmentStringsW(L"%USERPROFILE%\\Documents",expanded,MAX_PATH);
    if (!n || n>MAX_PATH || !exactDirectory(expanded,mode==Mode::Private?target:host)) return 0;
    if (sta && FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))) return 0;
    paircheck::Apartment before;
    DWORD code = signature;
    for (int i=0;i<3;i++) {
        const int flags = CSIDL_PERSONAL | (i==2?CSIDL_FLAG_DONT_VERIFY:0);
        code |= DWORD(lookup(flags,host,target)) << (4*i);
    }
    paircheck::Apartment after;
    if (sta) CoUninitialize();
    if (!before.same(after) || before.hr!=(sta?S_OK:CO_E_NOTINITIALIZED)) return 0;
    code |= DWORD(packageAccess(package+L"\\LocalState")) << 12;
    code |= DWORD(packageAccess(package+L"\\TempState")) << 14;
    return code;
}

static bool report(Mode mode,DWORD code) {
    constexpr const char* locations[]={"unexpected","0x80070005","host","test","other","A/W-error"};
    constexpr const char* access[]={"unknown","denied","granted","absent"};
    if ((code & 0xffff0000) != signature) return false;
    DWORD a=code&15,b=(code>>4)&15,c=(code>>8)&15;
    if (a>=_countof(locations) || b>=_countof(locations) || c>=_countof(locations)) return false;
    printf("env=%s token=ok RX=ok COM=stable default1=%s default2=%s no-verify=%s "
           "FILE_ADD_FILE(LocalState)=%s FILE_ADD_FILE(TempState)=%s\n",
           mode==Mode::Private?"test":"host",locations[a],locations[b],locations[c],
           access[(code>>12)&3],access[(code>>14)&3]);
    // A negative result is a valid measurement. It never enables a write.
    return a==b && (a==Denied || a==Fixture || a==Host) && (c==Host || c==Fixture);
}
} // namespace profilequery
