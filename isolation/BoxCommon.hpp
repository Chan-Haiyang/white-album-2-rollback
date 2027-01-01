// Shared x86 AppContainer checks. This header never starts a process.
#pragma once
#include "ProcessCommon.hpp"

constexpr DWORD shareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr DWORD verified = 0x20000000;
constexpr wchar_t app[] = L"\\Probe32.exe";
constexpr wchar_t sub[] = L"\\Documents";
constexpr wchar_t leaf[] = L"\\Leaf\\WHITE ALBUM2";

// A handle request only. No CREATE, TRUNCATE, DELETE_ON_CLOSE, read or write
// operation is used for existing directories outside the fixture.
static bool denied(const wstring& dir, DWORD right) {
    HANDLE h = CreateFileW(dir.c_str(), right, shareAll, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_ACCESS_DENIED;
    CloseHandle(h);
    return false;
}
static bool noChanges(const wstring& dir) {
    for (DWORD r : {DWORD(FILE_ADD_FILE), DWORD(FILE_ADD_SUBDIRECTORY),
                    DWORD(FILE_DELETE_CHILD), DWORD(DELETE), DWORD(WRITE_DAC)})
        if (!denied(dir,r)) return false;
    return true;
}

static bool registryDenied() {
    // No key or value is created, even if access is unexpectedly granted.
    for (REGSAM mask : {REGSAM(KEY_CREATE_SUB_KEY),REGSAM(KEY_SET_VALUE)}) {
        HKEY key{};
        LONG rc = RegOpenKeyExA(HKEY_CURRENT_USER,"Software",0,mask,&key);
        if (rc == ERROR_SUCCESS) RegCloseKey(key);
        if (rc != ERROR_ACCESS_DENIED) return false;
    }
    return true;
}

static bool ansi(const wstring& p, char (&text)[MAX_PATH]) {
    wchar_t roundTrip[MAX_PATH]{};
    return WideCharToMultiByte(CP_ACP,0,p.c_str(),-1,text,MAX_PATH,nullptr,nullptr)
        && MultiByteToWideChar(CP_ACP,0,text,-1,roundTrip,MAX_PATH)
        && p == roundTrip;
}
static bool testFiles(const wstring& sandboxDocs) {
    char path[MAX_PATH]{};
    if (!plainDirectory(sandboxDocs)) return false;
    for (const auto* dir : {L"\\Leaf", leaf}) {
        if (!ansi(sandboxDocs+dir,path) || !CreateDirectoryA(path,nullptr)) return false;
    }
    for (const auto* name : {L"save_00.sav",L"save_Q.sav",L"Sys.sav",L"SYSTEM.ini"}) {
        if (!ansi(sandboxDocs+leaf+L"\\"+name,path)) return false;
        const char test[] = "WA2 synthetic isolation test";
        char readBack[sizeof test]{};
        HANDLE h = CreateFileA(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        DWORD n{};
        bool ok = WriteFile(h,test,sizeof test,&n,nullptr) && n == sizeof test;
        CloseHandle(h);
        if (!ok) return false;
        h = CreateFileA(path,GENERIC_READ,0,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        ok = ReadFile(h,readBack,sizeof readBack,&n,nullptr) && n == sizeof test &&
             !memcmp(test,readBack,sizeof test);
        CloseHandle(h);
        if (!ok) return false;
    }
    return true;
}

#include "PathChecks.hpp"
#include "PairChecks.hpp"
#include "ProfileQuery.hpp"
#include "NativePair.hpp"
