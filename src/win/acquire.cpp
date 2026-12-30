#include "events.h"
#include <algorithm>
#include <cwchar>

const wchar_t* DEFENDER_LOG = L"Microsoft-Windows-Windows Defender/Operational";
static const size_t MAX_LOG = 256u << 20, MAX_EVENTS = 200000;
static const wchar_t* EVENTS = L"*[System[Provider[@Name='Microsoft-Windows-Windows Defender'] and ((EventID>=1006 and EventID<=1012) or EventID=1015 or (EventID>=1116 and EventID<=1124) or EventID=3002 or (EventID>=5000 and EventID<=5013))]]";

std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), &w[0], n);
    return w;
}
std::string narrow(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring low(std::wstring s) { if (!s.empty()) CharLowerBuffW(&s[0], (DWORD)s.size()); return s; }
static uint64_t u64(const FILETIME& f) { return (uint64_t)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static std::wstring leaf(const std::wstring& p) { return p.substr(p.find_last_of(L"\\/") + 1); }
static bool ends(const std::wstring& s, const wchar_t* e) { size_t n = wcslen(e); return s.size() >= n && s.compare(s.size() - n, n, e) == 0; }

static bool readFile(const std::wstring& path, size_t limit, std::string& out, uint64_t* written, DWORD* error) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) { *error = GetLastError(); return false; }
    FILETIME w{}; GetFileTime(h, nullptr, nullptr, &w); *written = u64(w);
    LARGE_INTEGER size{}; GetFileSizeEx(h, &size);
    out.resize((size_t)std::min<LONGLONG>(size.QuadPart, (LONGLONG)limit));
    DWORD got = 0; size_t n = 0;
    while (n < out.size() && ReadFile(h, &out[n], (DWORD)std::min<size_t>(out.size() - n, 1u << 20), &got, nullptr) && got) n += got;
    out.resize(n);
    CloseHandle(h);
    return true;
}
// Calls each(path) for the files under dir; links are not followed. Returns the error if dir itself cannot be opened.
template <class F> static DWORD walk(const std::wstring& dir, int depth, F&& each) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    do {
        std::wstring n = fd.cFileName, p = dir + L"\\" + n;
        if (n == L"." || n == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (depth > 0 && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) walk(p, depth - 1, each); }
        else each(p);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 0;
}

static void backupPrivilege() {      // lets an administrator read files that only SYSTEM may open
    HANDLE t; TOKEN_PRIVILEGES p{}; p.PrivilegeCount = 1; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    if (LookupPrivilegeValueW(nullptr, L"SeBackupPrivilege", &p.Privileges[0].Luid)) AdjustTokenPrivileges(t, FALSE, &p, 0, nullptr, nullptr);
    CloseHandle(t);
}
static dv::Drives driveMap() {
    dv::Drives d; wchar_t name[3] = L"A:", to[1024];
    for (; name[0] <= L'Z'; name[0]++) if (QueryDosDeviceW(name, to, 1024)) d[dv::lower(narrow(to))] = narrow(name);
    return d;
}
std::wstring defenderFolder() {
    wchar_t b[1024]; DWORD sz = sizeof(b);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender", L"ProductAppDataPath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, b, &sz) == ERROR_SUCCESS && b[0] && b[1] == L':') {
        std::wstring s = b; while (s.back() == L'\\') s.pop_back(); return s;
    }
    DWORD n = ExpandEnvironmentStringsW(L"%ProgramData%\\Microsoft\\Windows Defender", b, 1024);
    return n && n <= 1024 ? b : L"C:\\ProgramData\\Microsoft\\Windows Defender";
}

LONG openKey(const std::wstring& key, HKEY* k) {
    LONG e = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, k);
    return e == ERROR_ACCESS_DENIED ? RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), REG_OPTION_BACKUP_RESTORE, KEY_READ | KEY_WOW64_64KEY, k) : e;
}

struct Loader {
    Loaded out; std::vector<dv::Fact> facts; dv::Drives drives;

    static std::wstring why(DWORD e) { return e == ERROR_ACCESS_DENIED ? L": access denied" : L": could not be read (error " + std::to_wstring(e) + L")"; }
    void log(const std::wstring& name, bool file) {
        EventQuery q = readEvents(name, file, EVENTS, MAX_EVENTS, [&](const dv::Event& e) { dv::eventFacts(e, facts); });
        std::wstring n = file ? leaf(name) : L"Defender event log";
        if (!q.ok) out.notes.push_back(n + (q.error == ERROR_EVT_CHANNEL_NOT_FOUND ? L" does not exist" : why(q.error)));
        else if (q.error) out.notes.push_back(n + L": only a part could be read (error " + std::to_wstring(q.error) + L")");
        if (q.cut) out.notes.push_back(n + L": only the newest " + std::to_wstring(MAX_EVENTS) + L" events were read");
    }
    bool one(const std::wstring& path) {
        std::string b, p = narrow(path); uint64_t written = 0; DWORD e = 0;
        if (!readFile(path, MAX_LOG, b, &written, &e)) { out.notes.push_back(leaf(path) + why(e)); return false; }
        if (dv::parseHistory(b, p, facts) || dv::parseQuarantine(b, p, facts)) return true;
        if (b.size() == MAX_LOG) out.notes.push_back(leaf(path) + L": only the first 256 MB were read");
        std::wstring n = low(leaf(path));
        if (n.find(L"mplog") == std::wstring::npos && n.find(L"mpdetection") == std::wstring::npos && !dv::isLog(b)) return false;
        FILETIME utc{ (DWORD)written, (DWORD)(written >> 32) }; SYSTEMTIME s, l; FILETIME local = utc;
        if (FileTimeToSystemTime(&utc, &s) && SystemTimeToTzSpecificLocalTime(nullptr, &s, &l)) { l.wMilliseconds = s.wMilliseconds; SystemTimeToFileTime(&l, &local); SystemTimeToFileTime(&s, &utc); }
        auto f = dv::parseLog(b, p, drives, written, int64_t(u64(local) - u64(utc)));
        facts.insert(facts.end(), std::make_move_iterator(f.begin()), std::make_move_iterator(f.end()));
        return true;
    }
    void folder(const std::wstring& dir, int depth, const wchar_t* label, bool logs) {
        DWORD e = walk(dir, depth, [&](const std::wstring& p) {
            std::wstring n = low(leaf(p));
            if (!logs || (ends(n, L".log") && (n.compare(0, 5, L"mplog") == 0 || n.compare(0, 11, L"mpdetection") == 0))) one(p);
        });
        if (e && e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) out.notes.push_back(label + why(e));
    }
    bool registry() {                    // false: there is a list that could not be read
        bool all = true;
        for (const std::wstring base : { L"SOFTWARE\\Microsoft\\Windows Defender\\", L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\" })
            for (const wchar_t* sub : { L"Exclusions\\Paths", L"Exclusions\\Processes", L"Exclusions\\Extensions", L"Exclusions\\IpAddresses", L"Exclusions\\TemporaryPaths", L"Threats\\ThreatIDDefaultAction",
                     L"Threats\\ThreatSeverityDefaultAction", L"Windows Defender Exploit Guard\\ASR\\ASROnlyExclusions", L"Windows Defender Exploit Guard\\Controlled Folder Access\\AllowedApplications" }) {
                HKEY k; std::wstring key = base + sub;
                LONG e = openKey(key, &k);
                if (e != ERROR_SUCCESS) { if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) { out.notes.push_back(std::wstring(sub) + why(e)); all = false; } continue; }
                FILETIME changed{}; RegQueryInfoKeyW(k, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &changed);
                std::vector<wchar_t> name(16384); std::vector<BYTE> data(4096);
                for (DWORD i = 0;; i++) {
                    DWORD nl = (DWORD)name.size(), dl = (DWORD)data.size() - 2, type = 0; std::fill(data.begin(), data.end(), 0);
                    LONG r = RegEnumValueW(k, i, name.data(), &nl, nullptr, &type, data.data(), &dl);
                    if (r == ERROR_MORE_DATA) dl = 0; else if (r != ERROR_SUCCESS) break;
                    if (!name[0]) continue;
                    uint32_t v = type == REG_DWORD ? *(uint32_t*)data.data() : type == REG_SZ ? (uint32_t)wcstoul((wchar_t*)data.data(), nullptr, 0) : 0;
                    dv::Fact f; f.source = "Registry";
                    if (!dv::settingFact(narrow(key + L"\\" + name.data()), v, true, f)) continue;
                    f.fields = { { "@List last changed", std::to_string(u64(changed)) }, { "Set by", base.find(L"Policies") != std::wstring::npos ? "Policy" : "Defender settings" }, { "Read from", narrow(L"HKLM\\" + key) } };
                    facts.push_back(f);
                }
                RegCloseKey(k);
            }
        return all;
    }
    Loaded finish(bool lists) { out.items = dv::merge(std::move(facts), lists); return std::move(out); }
};

Loaded loadPC() {
    backupPrivilege();
    Loader l; l.drives = driveMap();
    std::wstring d = defenderFolder();
    bool lists = l.registry();
    l.log(DEFENDER_LOG, false);
    l.folder(d + L"\\Scans\\History\\Service\\DetectionHistory", 3, L"Protection history", false);
    l.folder(d + L"\\Quarantine\\Entries", 0, L"Quarantine", false);
    l.folder(d + L"\\Support", 0, L"MPLog", true);
    return l.finish(lists);
}
Loaded loadPath(const std::wstring& path) {
    Loader l;                                                     // no drive letters: they belong to another PC
    DWORD at = GetFileAttributesW(path.c_str());
    if (at == INVALID_FILE_ATTRIBUTES) { l.out.error = L"Not found: " + path; return std::move(l.out); }
    int used = 0; bool dir = at & FILE_ATTRIBUTE_DIRECTORY;
    auto each = [&](const std::wstring& p) {
        std::wstring n = low(leaf(p));
        if (ends(n, L".evtx")) { if (dir && n.find(L"defender") == std::wstring::npos) return; l.log(p, true); used++; }
        else {                                                    // in a folder only names that Defender uses: logs and {GUID} files
            bool guid = n.size() >= 36 && n.size() <= 38 && n.find(L'-') != std::wstring::npos;
            if (!dir || guid || n.find(L"mplog") != std::wstring::npos || n.find(L"mpdetection") != std::wstring::npos) used += l.one(p);
        }
    };
    if (dir) walk(path, 24, each); else each(path);
    if (!used) l.out.error = L"No Defender files were found there (MPLog, protection history, quarantine or event log).";
    return l.finish(false);
}
