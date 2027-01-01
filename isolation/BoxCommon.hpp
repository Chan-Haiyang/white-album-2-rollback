// Shared x86 AppContainer checks. This header never starts a process.
#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <userenv.h>
#include <cstdio>
#include <string>
#include <vector>

using std::wstring;
constexpr DWORD shareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr DWORD verified = 0x20000000;
constexpr wchar_t app[] = L"\\Probe32.exe";
constexpr wchar_t sub[] = L"\\Documents";
constexpr wchar_t leaf[] = L"\\Leaf\\WHITE ALBUM2";

static wstring module() {
    wchar_t name[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, name, MAX_PATH);
    return n && n < MAX_PATH ? wstring(name) : L"";
}

static bool plainDirectory(const wstring& p) {
    DWORD v = GetFileAttributesW(p.c_str());
    return v != INVALID_FILE_ATTRIBUTES && (v & FILE_ATTRIBUTE_DIRECTORY) &&
           !(v & FILE_ATTRIBUTE_REPARSE_POINT);
}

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

static bool correctToken(const wchar_t* expected,HANDLE process=GetCurrentProcess()) {
    HANDLE token{};
    if (!OpenProcessToken(process,TOKEN_QUERY,&token)) return false;
    DWORD inBox{}, size{};
    alignas(void*) BYTE identity[1024]{}, groups[4096]{};
    bool ok = GetTokenInformation(token,TokenIsAppContainer,&inBox,sizeof(inBox),&size)
        && inBox == 1
        && GetTokenInformation(token,TokenAppContainerSid,identity,sizeof(identity),&size)
        && GetTokenInformation(token,TokenCapabilities,groups,sizeof(groups),&size)
        && reinterpret_cast<TOKEN_GROUPS*>(groups)->GroupCount == 0;
    CloseHandle(token);
    if (!ok) return false;
    PSID sid{};
    if (!ConvertStringSidToSidW(expected,&sid)) return false;
    PSID actual = reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION*>(identity)->TokenAppContainer;
    ok = actual && EqualSid(sid,actual);
    LocalFree(sid);
    return ok;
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
