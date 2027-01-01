// Checks shared by the game-free loader test and the lab tools.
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

namespace profilequery {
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

} // namespace profilequery
