// "Defender Bypass" checks: signs that Defender was turned off, told to look away, or that its records were deleted.
#pragma once
#include "common.h"
#include "events.h"
#include <wbemidl.h>
#include <winioctl.h>
#include <map>
#include <set>

struct Check { int status = 0; std::wstring name, result, detail; };   // status: 0 OK, 1 FAIL, 2 WARN
static const ULONGLONG DAY = 864000000000ULL;                          // in FILETIME units
static const wchar_t* TWEAK_NOTE = L"\nTweak and debloat programs also do this, so it is not proof by itself.";

static bool RegDword(const std::wstring& key, const wchar_t* val, DWORD& out) {
    DWORD sz = sizeof(out);
    return RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), val, RRF_RT_REG_DWORD, nullptr, &out, &sz) == ERROR_SUCCESS;
}
static ULONGLONG WindowsInstallTime() {   // a big Windows update counts as an install too
    DWORD t = 0;
    return RegDword(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", t) && t ? (t + 11644473600ULL) * 10000000ULL : 0;
}

// ---------- Defender's own status, over WMI
typedef std::map<std::wstring, std::wstring> Props;
static std::vector<Props> Wmi(const wchar_t* space, const wchar_t* query) {
    std::vector<Props> out;
    IWbemLocator* loc = nullptr; IWbemServices* svc = nullptr; IEnumWbemClassObject* e = nullptr;
    BSTR ns = SysAllocString(space), lang = SysAllocString(L"WQL"), q = SysAllocString(query);
    if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc)) &&
        SUCCEEDED(loc->ConnectServer(ns, nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &svc)) &&
        SUCCEEDED(CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE)) &&
        SUCCEEDED(svc->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &e))) {
        CoSetProxyBlanket(e, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        IWbemClassObject* o = nullptr; ULONG n = 0;
        while (e->Next(15000, 1, &o, &n) == WBEM_S_NO_ERROR && n) {
            Props p; BSTR name = nullptr; VARIANT v; VariantInit(&v);
            o->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY);
            while (o->Next(0, &name, &v, nullptr, nullptr) == WBEM_S_NO_ERROR) {
                if (v.vt == VT_BOOL) p[name] = v.boolVal ? L"1" : L"0"; else if (v.vt == VT_BSTR) p[name] = v.bstrVal ? v.bstrVal : L""; else if (v.vt == VT_I4) p[name] = std::to_wstring(v.lVal);
                SysFreeString(name); VariantClear(&v);
            }
            out.push_back(p); o->Release();
        }
    }
    if (e) e->Release();
    if (svc) svc->Release();
    if (loc) loc->Release();
    SysFreeString(ns); SysFreeString(lang); SysFreeString(q);
    return out;
}
static std::vector<Check> StatusChecks() {
    Check rt, tp; rt.name = L"Real-time protection"; tp.name = L"Tamper protection";
    auto v = Wmi(L"ROOT\\Microsoft\\Windows\\Defender", L"SELECT * FROM MSFT_MpComputerStatus");
    std::wstring others;
    for (auto& a : Wmi(L"ROOT\\SecurityCenter2", L"SELECT * FROM AntiVirusProduct")) if (Lower(a[L"displayName"]).find(L"defender") == std::wstring::npos) others += L"    " + a[L"displayName"] + L"\n";
    if (v.empty()) {
        rt.status = tp.status = 2; rt.result = tp.result = L"Could not check";
        rt.detail = tp.detail = L"Defender did not answer. This is normal while its service is off.";
    } else {
        Props& p = v[0]; std::wstring mode = p[L"AMRunningMode"];
        bool on = p[L"RealTimeProtectionEnabled"] == L"1", passive = !mode.empty() && mode != L"Normal";
        rt.status = on && !passive ? 0 : others.empty() ? 1 : 2;
        rt.result = on ? (passive ? L"On, but mode is " + mode : L"On") : L"Off";
        for (auto& x : { std::make_pair(L"AntivirusEnabled", L"Antivirus"), std::make_pair(L"RealTimeProtectionEnabled", L"Real-time protection"), std::make_pair(L"BehaviorMonitorEnabled", L"Behavior monitoring"),
                 std::make_pair(L"IoavProtectionEnabled", L"Scan of downloads"), std::make_pair(L"OnAccessProtectionEnabled", L"Scan on access"), std::make_pair(L"NISEnabled", L"Network inspection") }) {
            bool yes = p[x.first] == L"1"; rt.detail += std::wstring(x.second) + (yes ? L": on\n" : L": OFF\n");
            if (!yes && !rt.status) { rt.status = 2; rt.result = L"On, but a part is off"; }
        }
        rt.detail += L"Mode: " + (mode.empty() ? L"unknown" : mode) + L"\nSignatures: " + p[L"AntivirusSignatureVersion"];
        bool tamper = p[L"IsTamperProtected"] == L"1";
        tp.status = tamper ? 0 : 2; tp.result = tamper ? L"On" : L"Off";
        tp.detail = tamper ? L"Programs cannot change Defender's settings." : L"Any program with administrator rights can turn Defender off." + std::wstring(TWEAK_NOTE);
    }
    if (!others.empty()) rt.detail += L"\n\nOther antivirus on this PC. Defender steps back while one is active:\n" + others;
    return { rt, tp };
}

// ---------- change journal of the Windows drive
struct Journal { bool ok = false; DWORD error = 0; ULONGLONG first = 0; int mplog = 0, logs = 0; std::wstring mplogList, logList; };
static Journal ReadJournal() {
    Journal j;
    wchar_t win[MAX_PATH] = L"C:\\Windows"; GetWindowsDirectoryW(win, MAX_PATH);
    HANDLE hv = CreateFileW((L"\\\\.\\" + std::wstring(win, 2)).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    USN_JOURNAL_DATA jd{}; DWORD br = 0;
    if (hv == INVALID_HANDLE_VALUE || !DeviceIoControl(hv, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr)) {
        j.error = GetLastError();
        if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
        return j;
    }
    READ_USN_JOURNAL_DATA rd{}; rd.StartUsn = jd.FirstUsn; rd.ReasonMask = 0xFFFFFFFF; rd.UsnJournalID = jd.UsnJournalID;
    std::vector<BYTE> buf(1 << 20);
    std::set<std::pair<ULONGLONG, int>> seen;      // (file id, what happened): one change is written more than once
    auto note = [&](std::wstring& list, int& n, const USN_RECORD* r, const std::wstring& name, int what, const wchar_t* text) {
        if (!seen.insert({ r->FileReferenceNumber, what }).second) return;
        if (++n <= 200) list += L"    " + FmtTime((ULONGLONG)r->TimeStamp.QuadPart) + L"  " + name + text + L"\n";
    };
    while (DeviceIoControl(hv, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &br, nullptr) && br > sizeof(USN)) {
        USN next = *(USN*)buf.data();
        for (DWORD off = sizeof(USN); off + sizeof(USN_RECORD) <= br;) {
            auto* r = (USN_RECORD*)(buf.data() + off);
            if (r->RecordLength == 0 || off + r->RecordLength > br) break;
            if (r->MajorVersion == 2) {
                if (!j.first) j.first = (ULONGLONG)r->TimeStamp.QuadPart;
                std::wstring name((const wchar_t*)((const BYTE*)r + r->FileNameOffset), r->FileNameLength / 2), n = Lower(name);
                bool gone = r->Reason & USN_REASON_FILE_DELETE, moved = r->Reason & USN_REASON_RENAME_OLD_NAME;
                bool log = n == L"microsoft-windows-windows defender%4operational.evtx", mp = n.compare(0, 6, L"mplog-") == 0 && n.size() > 4 && n.compare(n.size() - 4, 4, L".log") == 0;
                if ((log || mp) && (gone || moved)) note(log ? j.logList : j.mplogList, log ? j.logs : j.mplog, r, name, moved, moved ? L" was renamed or moved away" : L" was deleted");
            }
            off += r->RecordLength;
        }
        if (next == rd.StartUsn) break;
        rd.StartUsn = next;
    }
    CloseHandle(hv);
    j.ok = true;
    return j;
}
static bool NoJournal(const Journal& j, Check& c) {
    if (j.ok) return false;
    bool off = j.error == ERROR_JOURNAL_NOT_ACTIVE;
    c.status = 2; c.result = off ? L"Journal is off" : L"Could not check";
    c.detail = off ? L"The change journal of the Windows drive is turned off, so deletions cannot be seen." : Fmt(L"The change journal could not be read (error %lu).", j.error);
    return true;
}
static std::wstring Reach(const Journal& j) { return j.first ? L"\nThe change journal goes back to " + FmtTime(j.first) + L". Older changes are not visible." : L""; }

static Check LogDeletedCheck(const Journal& j) {
    Check c; c.name = L"Event log file deleted";
    if (NoJournal(j, c)) return c;
    c.status = j.logs ? 1 : 0; c.result = j.logs ? Fmt(L"%d found", j.logs) : L"No";
    c.detail = (j.logs ? j.logList : L"No deleted Defender event log file in the change journal.\n") + Reach(j);
    return c;
}

// ---------- event log
static Check ClearedCheck() {
    Check c; c.name = L"Event log cleared";
    int ours = 0, others = 0; std::wstring list, rest;
    auto add = [&](const dv::Event& e) {
        std::wstring name = e.id == 1102 ? L"Security" : widen(e.get("Channel")), by = widen(e.get("SubjectUserName"));
        bool mine = Lower(name).find(L"windows defender") != std::wstring::npos;
        std::wstring line = L"    " + FmtTime(e.time) + L"  " + name + (by.empty() ? L"" : L", by " + by) + L"\n";
        if (mine) { ours++; list += line; } else if (++others <= 100) rest += line;
    };
    EventQuery a = readEvents(L"System", false, L"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104]]", 500, add);
    EventQuery b = readEvents(L"Security", false, L"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=1102]]", 500, add);
    c.status = ours ? 1 : others || !a.ok ? 2 : 0;
    c.result = ours ? Fmt(L"Defender log cleared %d time(s)", ours) : others ? Fmt(L"%d other log(s) cleared", others) : a.ok ? L"No" : L"Could not check";
    if (ours) c.detail = L"Defender logs:\n" + list;
    if (others) c.detail += L"Other logs:\n" + rest;
    if (!a.ok) c.detail += Fmt(L"The System log could not be read (error %lu).\n", a.error);
    if (!b.ok) c.detail += Fmt(L"The Security log could not be read (error %lu).\n", b.error);
    if (c.detail.empty()) c.detail = L"The System and Security logs have no record of a cleared log.\n";
    c.detail += L"\nClearing the System log also removes older records of this kind.";
    return c;
}
struct LogState { bool ok = false, enabled = false, known = false; ULONGLONG size = 0, max = 0, oldest = 0; DWORD error = 0; bool full() const { return max && size >= max / 10 * 9; } };
static LogState StateOf(const wchar_t* log) {
    LogState s; EVT_VARIANT v[4]; DWORD used = 0;
    EVT_HANDLE h = EvtOpenChannelConfig(nullptr, log, 0);
    if (!h) { s.error = GetLastError(); return s; }
    s.ok = true;
    if (EvtGetChannelConfigProperty(h, EvtChannelConfigEnabled, 0, sizeof(v), v, &used)) { s.enabled = v[0].BooleanVal; s.known = true; }
    if (EvtGetChannelConfigProperty(h, EvtChannelLoggingConfigMaxSize, 0, sizeof(v), v, &used)) s.max = v[0].UInt64Val;
    EvtClose(h);
    if ((h = EvtOpenLog(nullptr, log, EvtOpenChannelPath))) {
        if (EvtGetLogInfo(h, EvtLogFileSize, sizeof(v), v, &used)) s.size = v[0].UInt64Val;
        EvtClose(h);
    }
    if ((h = EvtQuery(nullptr, log, L"*", EvtQueryChannelPath | EvtQueryForwardDirection))) {
        EVT_HANDLE e; DWORD got = 0;
        if (EvtNext(h, 1, &e, 5000, 0, &got) && got) {
            std::vector<wchar_t> b(262144); DWORD n = 0;
            if (EvtRender(nullptr, e, EvtRenderEventXml, DWORD(b.size() * 2), b.data(), &used, &n)) s.oldest = dv::parseEvent(narrow(b.data())).time;
            EvtClose(e);
        }
        EvtClose(h);
    }
    return s;
}
static Check LogOffCheck(const LogState& s) {
    Check c; c.name = L"Event log turned off";
    if (!s.ok) { c.status = 1; c.result = L"Log is missing"; c.detail = Fmt(L"The Defender event log could not be opened (error %lu).", s.error); return c; }
    if (!s.known) { c.status = 2; c.result = L"Could not check"; c.detail = L"The settings of the log could not be read."; return c; }
    bool tiny = s.max && s.max < 1048576;                // 1 MB is the smallest a user can set, 16 MB the default
    c.status = !s.enabled ? 1 : tiny ? 2 : 0; c.result = !s.enabled ? L"Turned off" : tiny ? L"Very small log" : L"No";
    c.detail = std::wstring(DEFENDER_LOG) + L"\n    " + (s.enabled ? L"on" : L"OFF") + Fmt(L", %llu KB used of %llu KB", s.size / 1024, s.max / 1024);
    return c;
}
static Check LogStartCheck(const LogState& s, ULONGLONG installed) {
    Check c; c.name = L"Event log starts late"; c.result = L"No";
    c.detail = L"Oldest event: " + FmtTime(s.oldest) + (s.full() ? L" (the log is full, older events were overwritten)" : L"") + L"\nWindows installed: " + (installed ? FmtTime(installed) : L"unknown");
    if (!s.ok || s.full() || !installed || (s.oldest && s.oldest <= installed + 7 * DAY)) return c;
    c.status = 2; c.result = s.oldest ? L"Yes" : L"Log is empty";
    c.detail += L"\n\nThe log still has room, but its first event is much newer than Windows.\nIt was cleared, or Defender was off before.";
    return c;
}
static Check MpLogCheck(const Journal& j, ULONGLONG installed) {
    Check c; c.name = L"MPLog missing or deleted";
    std::wstring dir = defenderFolder() + L"\\Support"; WIN32_FIND_DATAW fd; int n = 0; ULONGLONG first = 0; DWORD e = 0;
    HANDLE h = FindFirstFileW((dir + L"\\MPLog-*.log").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) e = GetLastError();
    else { do { n++; ULONGLONG t = FtToU(fd.ftCreationTime); if (!first || t < first) first = t; c.detail += std::wstring(L"    ") + fd.cFileName + Fmt(L", %lu KB, last written ", fd.nFileSizeLow / 1024) + FmtTime(FtToU(fd.ftLastWriteTime)) + L"\n"; } while (FindNextFileW(h, &fd)); FindClose(h); }
    bool denied = e && e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND;
    c.status = denied ? 2 : !n ? 1 : j.mplog ? 2 : 0;
    c.result = denied ? L"Could not check" : !n ? L"No MPLog file" : j.mplog ? Fmt(L"%d deleted", j.mplog) : L"No";
    c.detail = dir + L"\n" + (denied ? Fmt(L"    could not be read (error %lu)\n", e) : c.detail);
    if (n && installed && first > installed + 7 * DAY) c.detail += L"\nThe oldest file was made " + FmtTime(first) + L", Windows was installed " + FmtTime(installed) + L".\n";
    if (j.mplog) c.detail += L"\nIn the change journal:\n" + j.mplogList + L"\nDefender also deletes old MPLog files itself.\n";
    c.detail += Reach(j);
    return c;
}

static Check ServiceCheck() {
    Check c; c.name = L"Defender service"; c.status = 2; c.result = L"Could not check";
    DWORD start = 0, state = 0;
    bool known = RegDword(L"SYSTEM\\CurrentControlSet\\Services\\WinDefend", L"Start", start);
    if (SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE s = OpenServiceW(m, L"WinDefend", SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS st{}; if (QueryServiceStatus(s, &st)) state = st.dwCurrentState;
            CloseServiceHandle(s);
        }
        CloseServiceHandle(m);
    }
    bool off = start == SERVICE_DISABLED, running = state == SERVICE_RUNNING;
    if (!known) { c.status = 1; c.result = L"Missing"; c.detail = L"Defender is not installed on this PC any more." + std::wstring(TWEAK_NOTE); return c; }
    if (off || state) { c.status = running && !off ? 0 : 1; c.result = off ? L"Disabled" : running ? L"Running" : L"Not running"; }
    c.detail = std::wstring(L"Microsoft Defender Antivirus service: ") + (off ? L"disabled" : L"enabled") + (running ? L", running" : L", not running");
    if (c.status == 1) c.detail += L"\n\nWithout this service nothing is scanned. It is also off while another antivirus is active.";
    return c;
}
static Check PolicyCheck() {
    Check c; c.name = L"Turned off by policy";
    const std::wstring p = L"SOFTWARE\\Policies\\Microsoft\\Windows Defender";
    for (auto& k : { std::make_pair(L"", L"DisableAntiSpyware"), std::make_pair(L"", L"DisableAntiVirus"), std::make_pair(L"\\Real-Time Protection", L"DisableRealtimeMonitoring"), std::make_pair(L"\\Real-Time Protection", L"DisableBehaviorMonitoring"),
             std::make_pair(L"\\Real-Time Protection", L"DisableOnAccessProtection"), std::make_pair(L"\\Real-Time Protection", L"DisableScanOnRealtimeEnable"), std::make_pair(L"\\Real-Time Protection", L"DisableIOAVProtection"), std::make_pair(L"\\Real-Time Protection", L"DisableScriptScanning") }) {
        DWORD v; if (!RegDword(p + k.first, k.second, v)) continue;
        c.detail += L"HKLM\\" + p + k.first + L"\n    " + k.second + Fmt(L" = %lu\n", v);
        if (v) c.status = 1;
    }
    c.result = c.status ? L"Yes" : L"No";
    if (c.status) c.detail += std::wstring(L"\nNewer versions of Windows ignore some of these values.") + TWEAK_NOTE;
    else if (c.detail.empty()) c.detail = L"No policy turns Defender off.";
    return c;
}

// ---------- from the loaded list
template <class F> static Check ItemCheck(const wchar_t* name, const std::vector<dv::Item>& items, const wchar_t* none, const wchar_t* note, F want) {
    Check c; c.name = name; int n = 0;
    for (auto& i : items) if (want(i)) {
        c.status = c.status == 1 || i.level() == 3 ? 1 : 2;
        if (++n <= 200) c.detail += (i.time ? FmtTime(i.time) : L"no time            ") + L"  " + widen(i.name) + L" (" + Lower(widen(dv::statusName(i.status))) + L")\n    " + widen(i.path) + L"\n";
    }
    c.result = n ? Fmt(L"%d found", n) : L"No";
    if (n) c.detail += note; else c.detail = none;
    return c;
}
static Check TurnedOffCheck(const std::vector<dv::Item>& items) {
    Check c; c.name = L"Protection was turned off"; c.result = L"No"; int n = 0; ULONGLONG last = 0, group = 0; std::wstring line;
    std::set<std::string> names;
    for (auto& i : items) {
        if (i.kind != dv::Kind::Protection || i.status != dv::Status::Off) continue;
        if (i.name == "Controlled folder access" || i.name == "Network protection" || i.name == "Unwanted app protection") continue;     // extras that are off on most PCs
        if (!last) last = i.time;
        if (!group || group - i.time > 600000000ULL) {             // what was turned off within a minute is one time
            if (n) c.detail += line + L"\n";
            n++; group = i.time; names.clear(); line = FmtTime(i.time) + L"  ";
        }
        if (names.insert(i.name).second) line += (names.size() > 1 ? L", " : L"") + widen(i.name);
    }
    if (!n) { c.detail = L"The event log has no record of protection being turned off."; return c; }
    FILETIME now; GetSystemTimeAsFileTime(&now);
    c.status = last + 7 * DAY > FtToU(now) ? 1 : 2;
    c.result = Fmt(L"%d time(s), last ", n) + FmtTime(last);
    c.detail += line + L"\n\nFAIL: in the last 7 days. WARN: longer ago. It can be on again now, see the first check.\nInstalling another antivirus also turns Defender off.";
    return c;
}
static Check ExclusionCheck(const std::vector<dv::Item>& items) {
    Check c = ItemCheck(L"Exclusions set now", items, L"No exclusion is set.", L"\nDefender does not look at these. Games and tools sometimes ask for an exclusion too.",
                        [](const dv::Item& i) { return i.kind == dv::Kind::Exclusion && i.status == dv::Status::Active && i.name != "Allowed threat"; });
    HKEY k; LONG e = openKey(L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", &k);
    if (e == ERROR_SUCCESS) RegCloseKey(k);
    else if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND && !c.status) { c.status = 2; c.result = L"Could not check"; c.detail = Fmt(L"The list of exclusions could not be read (error %ld).", e); }
    return c;
}
static Check HistoryCheck(const std::vector<dv::Item>& items) {
    Check c; c.name = L"Protection history deleted"; int by = 0, lost = 0; std::wstring list, missing;
    FILETIME ft; GetSystemTimeAsFileTime(&ft); ULONGLONG recent = FtToU(ft) - 14 * DAY;      // Defender deletes entries itself after some weeks
    // Defender deletes old entries itself all the time, as SYSTEM: only deletions by somebody else count.
    readEvents(DEFENDER_LOG, false, L"*[System[(EventID=1013)]]", 5000, [&](const dv::Event& e) {
        std::string user = e.get("User");
        if (e.get("SID") == "S-1-5-18" || dv::lower(user) == "system") return;
        if (++by <= 100) list += L"    " + FmtTime(e.time) + L"  " + widen(user) + L"\n";
    });
    std::set<std::string> kept;                        // the files are named after the detection
    for (auto& i : items) for (auto& f : i.fields) if (f.first == "Read from") kept.insert(dv::lower(dv::leaf(f.second)));
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((defenderFolder() + L"\\Scans\\History\\Service\\*").c_str(), &fd);
    bool denied = h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED;
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    for (auto& i : items) {
        if (denied || i.kind != dv::Kind::Detection || i.time < recent || i.get("Detection ID").empty()) continue;
        bool history = false; for (auto& f : i.fields) history = history || (f.first == "Detection ID" && kept.count(dv::lower(f.second)));
        if (!history && ++lost <= 100) missing += L"    " + FmtTime(i.time) + L"  " + widen(i.name) + L"\n    " + widen(i.path) + L"\n";
    }
    c.status = lost || by || denied ? 2 : 0;
    c.result = lost ? Fmt(L"%d detection(s) missing", lost) : by ? Fmt(L"Deleted by a user %d time(s)", by) : denied ? L"Could not check" : L"No";
    if (lost) c.detail = L"In the event log from the last 14 days, but not in the protection history:\n" + missing + L"\n";
    if (by) c.detail += L"Entries were deleted by:\n" + list;
    if (c.detail.empty()) c.detail = denied ? L"The protection history could not be read." : L"No sign of deleted entries.";
    return c;
}

static std::vector<Check> RunChecks(std::vector<dv::Item> items) {
    using dv::Kind; using dv::Status;
    std::stable_sort(items.begin(), items.end(), [](const dv::Item& a, const dv::Item& b) { return a.time > b.time; });       // newest first
    ULONGLONG installed = WindowsInstallTime();
    Journal j = ReadJournal(); LogState log = StateOf(DEFENDER_LOG);
    std::vector<Check> v = StatusChecks();
    for (auto& c : { ServiceCheck(), PolicyCheck(),
        TurnedOffCheck(items),
        ExclusionCheck(items),
        ItemCheck(L"Exclusions removed", items, L"The event log has no record of a removed exclusion.", L"\nThese were set before and are gone now.", [](const dv::Item& i) { return i.kind == Kind::Exclusion && i.status == Status::Taken && i.name != "Allowed threat"; }),
        ItemCheck(L"Threats allowed or restored", items, L"No threat was allowed or restored.", L"\nThe user chose to keep these. Removed: it was allowed before, but not any more.", [](const dv::Item& i) { return (i.kind == Kind::Exclusion && (i.status == Status::Active || i.status == Status::Taken) && i.name == "Allowed threat") || (i.kind == Kind::Detection && (i.status == Status::Allowed || i.status == Status::Restored)); }),
        HistoryCheck(items), MpLogCheck(j, installed), ClearedCheck(), LogDeletedCheck(j), LogOffCheck(log), LogStartCheck(log, installed) }) v.push_back(c);
    return v;
}
