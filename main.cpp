#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <string>
#include <vector>
#include <iostream>
#include <algorithm>
#include <cctype>

using namespace std;

struct ProcInfo {
    DWORD pid;
    DWORD ppid;
    wstring name;
    wstring path;
    bool signedBinary;
    DWORD sessionId;
};

wstring ToLower(const wstring& str) {
    wstring lower = str;
    transform(lower.begin(), lower.end(), lower.begin(), towlower);
    return lower;
}

bool IsSigned(const wstring& path) {
    if (path.empty() || path == L"System") return true;

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA trustData{};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &trustData);

    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trustData);

    return status == ERROR_SUCCESS;
}

wstring GetParentName(DWORD ppid, const vector<ProcInfo>& allProcs) {
    for (const auto& proc : allProcs) {
        if (proc.pid == ppid) {
            return proc.name;
        }
    }
    return L"";
}

vector<ProcInfo> EnumerateProcesses() {
    vector<ProcInfo> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION |
                PROCESS_VM_READ, FALSE, pe.th32ProcessID);
            if (!hProc) continue;

            wchar_t buffer[MAX_PATH];
            DWORD size = MAX_PATH;

            if (QueryFullProcessImageNameW(hProc, 0, buffer, &size)) {
                ProcInfo p;
                p.pid = pe.th32ProcessID;
                p.ppid = pe.th32ParentProcessID;
                p.name = pe.szExeFile;
                p.path = buffer;

                ProcessIdToSessionId(p.pid, &p.sessionId);

                if (p.path.find(L"\\Windows\\System32\\") != wstring::npos ||
                    p.path.find(L"\\Windows\\SysWOW64\\") != wstring::npos) {
                    p.signedBinary = true;
                }
                else {
                    p.signedBinary = IsSigned(p.path);
                }

                list.push_back(p);
            }

            CloseHandle(hProc);
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return list;
}

int CalculateRisk(const ProcInfo& p, const vector<ProcInfo>& allProcs) {
    int risk = 0;
    wstring lowerPath = ToLower(p.path);

    if (lowerPath.find(L"appdata") != wstring::npos) risk += 30;
    if (lowerPath.find(L"temp") != wstring::npos) risk += 30;
    if (lowerPath.find(L"\\users\\") != wstring::npos &&
        lowerPath.find(L"\\downloads\\") != wstring::npos) risk += 20;

    if (!p.signedBinary &&
        lowerPath.find(L"\\windows\\") == wstring::npos) {
        risk += 25;
    }

    wstring parentName = GetParentName(p.ppid, allProcs);
    if (!parentName.empty()) {
        wstring lowerParent = ToLower(parentName);
        wstring lowerChild = ToLower(p.name);

        if (lowerParent == L"explorer.exe" &&
            lowerChild != L"explorer.exe" &&
            lowerPath.find(L"\\windows\\") == wstring::npos) {
            risk += 15;
        }
    }

    if (p.name.find(L".exe.exe") != wstring::npos ||
        p.name.find(L".pdf.exe") != wstring::npos) {
        risk += 25;
    }

    return min(risk, 100);
}

int wmain() {
    wcout << L"EDR - Process Scanner\n";
    wcout << L"==========================\n\n";

    auto processes = EnumerateProcesses();
    int alertCount = 0;

    for (auto& p : processes) {
        int risk = CalculateRisk(p, processes);

        if (risk >= 50) {
            alertCount++;
            wcout << L"[!] ALERT\n";
            wcout << L"   PID: " << p.pid << L"\n";
            wcout << L"   Name: " << p.name << L"\n";
            wcout << L"   Path: " << p.path << L"\n";
            wcout << L"   Signed: " << (p.signedBinary ? L"Yes" : L"No") << L"\n";
            wcout << L"   Risk Score: " << risk << L"\n\n";
        }
    }

    wcout << L"Scan complete. " << alertCount << L" alerts found.\n";
    return 0;
}