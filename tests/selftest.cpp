// Checks for src/core. All names and paths in here are made up.
#include "../src/core/defender.hpp"
#include <cstdio>
#include <random>
using namespace dv;
static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static std::string wide(const std::string& s) { std::string o; for (char c : s) { o += c; o += '\0'; } return o; }
static void p32(std::string& o, uint32_t v) { for (int i = 0; i < 4; i++) o += char(v >> (8 * i)); }
static void p64(std::string& o, uint64_t v) { p32(o, (uint32_t)v); p32(o, uint32_t(v >> 32)); }
static const Item* find(const std::vector<Item>& v, Kind k, const std::string& path) { for (auto& i : v) if (i.kind == k && (i.path == path || i.name == path)) return &i; return nullptr; }
static std::vector<Item> log(const std::string& t, bool live = false) { return merge(parseLog(t, "MPLog-test.log", {}, 0, 0), live); }
static std::vector<Item> event(int id, const Fields& data, bool live = false) {
    std::string x = "<Event><System><EventID>" + std::to_string(id) + "</EventID><TimeCreated SystemTime='2026-12-30T01:02:03.5000000Z'/><Channel>X</Channel></System><EventData>";
    for (auto& d : data) x += "<Data Name='" + d.first + "'>" + d.second + "</Data>";
    std::vector<Fact> f; eventFacts(parseEvent(x + "</EventData></Event>"), f); return merge(f, live);
}

static void text() {
    size_t n = 0; bool z = false;
    uint64_t t = isoTime("2026-12-30T05:25:01.500+03:00 x", &n, &z);
    CHECK(t == fileTime(2026, 12, 30, 2, 25, 1, 5000000) && n == 29 && z);
    CHECK(isoTime("2026-12-30T05:25:01.500 x", &n, &z) && n == 23 && !z);
    CHECK(!isoTime("not a time at all....", nullptr, nullptr));
    CHECK(fileTime(1601, 1, 1, 0, 0, 0) == 0 && fileTime(1970, 1, 1, 0, 0, 0) == 116444736000000000ULL);
    Drives d = { { "\\device\\harddiskvolume3", "C:" } };
    CHECK(cleanPath("\\Device\\HarddiskVolume3\\a\\b.exe", d) == "C:\\a\\b.exe");
    CHECK(cleanPath("\\Device\\HarddiskVolume33\\a", d) == "\\Device\\HarddiskVolume33\\a");
    CHECK(cleanPath("\\\\?\\c:\\a", d) == "C:\\a" && cleanPath("\\Device\\Mup\\pc\\x", d) == "\\\\pc\\x");
    CHECK(cleanPath("\\\\localhost\\c$\\a.exe", d) == "C:\\a.exe" && cleanPath("\\\\localhost\\share\\a", d) == "\\\\localhost\\share\\a" && cleanPath("\\\\localhost\\c$", d) == "\\\\localhost\\c$");
    CHECK(toUtf8("\xFF\xFE" + wide("ab")) == "ab");
}
static void mplog() {
    auto v = log("2026-12-29T10:00:00.000Z [ProcessExclusion] C:\\Windows\\a.exe -> \\Device\\HarddiskVolume3\\Windows\\a.exe\r\n"
        "2026-12-29T10:00:01.000Z ProcessImageName: loader, v2.exe, Pid: 77, TotalTime: 60, Count: 24, MaxTime: 8, MaxTimeFile: \\Device\\HarddiskVolume3\\Users\\nors\\pack.zip->in, side.dll, EstimatedImpact: 100%\r\n"
        "2026-12-29T10:00:02.000Z ProcessImageName: old.exe, TotalTime: 30, Count: 1, MaxTime: 15, MaxTimeFile: \\Device\\HarddiskVolume3\\x.lnk->, EstimatedImpact: 9%\r\n"
        "2026-12-29T10:00:03.000Z Engine:EMS scan for process: old pid: 9, sigseq: 0x0, sendMemoryScanReport: 0, source: 1\r\n"
        "2026-12-29T10:00:04.000Z SDN:Issuing SDN query for \\Device\\HarddiskVolume3\\a (1)\\b.exe (\\Device\\HarddiskVolume3\\a (1)\\b.exe) (sha1=11, sha2=22)\r\n"
        "2026-12-29T10:00:05.000Z command line reported as threat: C:\\Program Files (x86)\\t.exe(t.exe -x (1))\r\n"
        "2026-12-29T10:00:06.000Z [Mini-filter] Blocked file: \\Device\\HarddiskVolume3\\bad.exe. Process: \\Device\\HarddiskVolume3\\Windows\\explorer.exe, Status: 0x0, State: 16\r\n"
        "2026-12-29T10:00:07.000Z [RTP] [Exclusion] C:\\hide\\ -> \\Device\\HarddiskVolume3\\hide\\\r\n");
    CHECK(v.size() == 3);        // files and programs Defender only looked at are left out
    const Item* cmd = find(v, Kind::Detection, "C:\\Program Files (x86)\\t.exe"); CHECK(cmd && cmd->level() == 3 && cmd->get("Command line") == "t.exe -x (1)");
    const Item* bad = find(v, Kind::Detection, "C:\\bad.exe"); CHECK(bad && bad->name == "Blocked file" && bad->status == Status::Blocked && bad->get("Opened by") == "C:\\Windows\\explorer.exe");
    v = log("2026-12-29T10:00:00.000Z [Mini-filter] Blocked file: C:\\bad.exe. Process: (unknown), Status: 0x0\n2026-12-29T10:00:01.000Z DETECTIONEVENT MPSOURCE_REALTIME A:B/C file:C:\\bad.exe;\n2026-12-29T10:00:07.000Z [Exclusion] C:\\hide\\ -> C:\\hide\\\n");
    CHECK(v.size() == 2 && find(v, Kind::Detection, "C:\\bad.exe")->name == "A:B/C");
    CHECK(find(v, Kind::Exclusion, "C:\\hide\\"));
    CHECK(find(log("2026-12-29T10:00:07.000Z [Exclusion] C:\\hide\\ -> C:\\hide\\", true), Kind::Exclusion, "C:\\hide\\")->status == Status::Unset);

    v = log("2026-12-29T10:00:00.000Z DETECTIONEVENT MPSOURCE_REALTIME HackTool:Win32/Made.A file:C:\\d\\a;b.exe;file:C:\\d\\c.exe;\n"
        "2026-12-29T10:00:00.100Z DETECTION_ADD#1 HackTool:Win32/Made.A file:C:\\d\\c.exe PropBag [length: 0, data: (null)]\n"
        "Beginning threat actions\nThreat Name:HackTool:Win32/Made.A\nThreat ID:42\nAction:quarantine\nSchema:file\nPath:\\\\?\\C:\\d\\c.exe\nFile to act on SHA1:AB\nThreat result:0\nFinished threat actions\n"
        "2026-12-29T10:00:09.000Z DETECTION_CLEANEVENT MPSOURCE_REALTIME MP_THREAT_ACTION_QUARANTINE 0x0 HackTool:Win32/Made.A file:C:\\d\\c.exe;\n"
        "2026-12-29T10:00:20.000Z DETECTIONEVENT MPSOURCE_REALTIME HackTool:Win32/Made.A file:C:\\d\\c.exe;\n");
    CHECK(find(v, Kind::Detection, "C:\\d\\a;b.exe") && find(v, Kind::Detection, "C:\\d\\a;b.exe")->status == Status::Detected);
    const Item* q = find(v, Kind::Detection, "C:\\d\\c.exe"); CHECK(q && q->status == Status::Quarantined && q->get("SHA1") == "ab" && q->level() == 2);
    v = log("2026-12-29T10:00:00.000Z DETECTION_CLEANEVENT MPSOURCE_SYSTEM MP_THREAT_ACTION_QUARANTINE 0x80508033 X:Y/Z file:C:\\q.exe;\n2026-12-29T12:00:00.000Z DETECTION_ADD X:Y/W process:pid:5,ProcessStart:1\n");
    CHECK(find(v, Kind::Detection, "C:\\q.exe")->status == Status::Failed && find(v, Kind::Detection, "process:pid:5,ProcessStart:1"));

    v = log("BEGIN BM telemetry\nTelemetryName:Behavior:Win32/Made.B\nProcessID:5\nProcessCreationTime:132914036645296064\nImagePath:C:\\w\\c.exe\nImagePathHash:AA\nEND BM telemetry\n"
        "****RTP Perf Log****\nProcess Exclusions:\nPath Exclusions:\n  C:\\hide\\*\nExt Exclusions:\n  .dll\nWorker Threads:4\n  AM:3\n****END RTP Perf Log****\n");
    CHECK(v.size() == 2 && v[0].kind == Kind::Exclusion && v[1].kind == Kind::Exclusion);

    v = log("****RTP Perf Log****\nPath Exclusions:\n  C:\\hide\n2026-12-29T10:00:01.000Z DETECTION_ADD A:B/C file:C:\\mid.exe\n****END RTP Perf Log****\n");
    CHECK(v.size() == 2 && find(v, Kind::Detection, "C:\\mid.exe"));        // a detection in the middle of another block

    // without a time zone: the file was written at 10:00 UTC, the PC is at UTC+3
    const int64_t off = 3 * 36000000000LL; const uint64_t w = fileTime(2026, 12, 29, 10, 0, 0);
    for (const char* h : { "13", "10" }) {
        auto f = parseLog("2026-12-29T" + std::string(h) + ":00:00.000 DETECTION_ADD A:B/C file:C:\\a.exe", "", {}, w, off);
        CHECK(f.size() == 1 && f[0].time == w);
    }
}
static std::string value(uint32_t type, std::string d) { std::string o; p32(o, (uint32_t)d.size()); p32(o, type); o += d; while (o.size() % 8) o += '\0'; return o; }
static std::string historyFile(uint32_t status) {
    auto str = [](const std::string& s) { return value(0x15, wide(s) + std::string(2, '\0')); };
    auto num = [](uint32_t n) { std::string d; p32(d, n); return value(6, d); };
    auto when = [](uint64_t t) { std::string d; p64(d, t); return value(10, d); };
    std::string id; p64(id, 42);
    std::string o = value(8, id) + value(0x1E, std::string(16, '\x11')) + str("Magic.Version:1.2") + str("HackTool:Win32/Made.A") + num(0) + num(5) + num(8) + num(0) + num(0) + num(status) + num(0);
    std::string track; p32(track, 1); p32(track, 20); for (int i = 0; i < 4; i++) p32(track, 0);
    std::string key = wide("ThreatTrackingSha256") + std::string(2, '\0'), sha = wide("abcd") + std::string(2, '\0');
    p32(track, (uint32_t)key.size()); track += key; p32(track, 6); p32(track, (uint32_t)sha.size()); track += sha;
    o += str("Magic.Version:1.2") + str("file") + str("C:\\d\\c.exe") + num(0) + num(0) + value(0x28, track) + when(2000000000) + num(0) + num(0) + num(0) + num(0) + num(0) + str("PC\\nors") + num(0) + str("C:\\w\\e.exe") + num(0) + num(0) + num(0) + when(1000000000) + num(0) + when(2000000000);
    return o;
}
static std::string quarantineFile() {
    std::string s1(32, '\1'); p64(s1, 777); p64(s1, 42); p32(s1, 1); s1 += "HackTool:Win32/Made.A"; s1 += '\0';
    std::string res = wide("\\\\?\\C:\\d\\c.exe") + std::string(2, '\0'); res += '\1'; res += '\0'; res += "file"; res += '\0';
    std::string s2; p32(s2, 1); p32(s2, 8); s2 += res; while (s2.size() % 4) s2 += '\0';
    s2 += char(20); s2 += '\0'; s2 += '\2'; s2 += '\x40'; s2 += std::string(20, '\xAB');
    std::string h = "\xDB\xE8\xC5\x01" + std::string(36, '\0'); p32(h, (uint32_t)s1.size()); p32(h, (uint32_t)s2.size()); p32(h, 0); p32(h, 0); h += "\x0B\xAD\0"; h.resize(60);
    return rc4(h) + rc4(s1) + rc4(s2);
}
static void files() {
    std::vector<Fact> f;
    CHECK(parseHistory(historyFile(5), "a", f)); auto v = merge(f, false);
    CHECK(v.size() == 1 && v[0].status == Status::Allowed && v[0].level() == 3 && v[0].get("SHA256") == "abcd" && v[0].get("User") == "PC\\nors" && v[0].first == 1000000000 && v[0].time == 2000000000);
    f.clear(); CHECK(parseQuarantine(quarantineFile(), "b", f)); v = merge(f, false);
    CHECK(v.size() == 1 && v[0].path == "C:\\d\\c.exe" && v[0].time == 777 && v[0].get("SHA1").substr(0, 4) == "abab" && v[0].get("Threat ID") == "42");
    CHECK(!parseHistory("hello", "", f) && !parseQuarantine(std::string(100, 'x'), "", f));
}
static void events() {
    const std::string K = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\";
    auto v = event(1117, { { "Threat Name", "A:B/C" }, { "Threat ID", "42" }, { "Action ID", "6" }, { "Error Code", "0x00000000" }, { "Path", "containerfile:_C:\\a.zip; file:_C:\\a.zip-&gt;b &amp; c.exe; webfile:_C:\\a.zip|https://x.test/a|pid:1" } });
    CHECK(v.size() == 1 && v[0].path == "C:\\a.zip" && v[0].status == Status::Allowed && v[0].get("Inside the file") == "b & c.exe" && v[0].get("Downloaded from") == "https://x.test/a");
    v = event(5007, { { "Old Value", "" }, { "New Value", K + "Exclusions\\Paths\\C:\\hide = 0x0" } }); CHECK(v.size() == 1 && v[0].status == Status::Active && v[0].path == "C:\\hide");
    v = event(5007, { { "Old Value", K + "Exclusions\\Paths\\C:\\hide = 0x0" }, { "New Value", "" } }, true); CHECK(v.size() == 1 && v[0].status == Status::Taken);
    v = event(5007, { { "Old Value", "" }, { "New Value", K + "Threats\\ThreatIDDefaultAction\\42 = 0x6" } }); CHECK(v.size() == 1 && v[0].level() == 3);
    v = event(5007, { { "Old Value", K + "Threats\\ThreatIDDefaultAction\\42 = 0x6" }, { "New Value", "" } }); CHECK(v.size() == 1 && v[0].status == Status::Taken && v[0].level() == 2);      // allowed before, not any more
    v = event(5007, { { "Old Value", K + "Real-Time Protection\\DisableRealtimeMonitoring = 0x0" }, { "New Value", K + "Real-Time Protection\\DisableRealtimeMonitoring = 0x1" } }); CHECK(v.size() == 1 && v[0].status == Status::Off);
    v = event(5007, { { "Old Value", K + "Real-Time Protection\\DisableRealtimeMonitoring = 0x1" }, { "New Value", "" } }); CHECK(v.size() == 1 && v[0].status == Status::On);
    v = event(5007, { { "Old Value", "" }, { "New Value", K + "Real-Time Protection\\DisableRealtimeMonitoring = 0x0" } }); CHECK(v.empty());      // was on before too
    v = event(5007, { { "Old Value", "" }, { "New Value", K + "Signature Updates\\Last = 0x1" } }); CHECK(v.empty());
    v = event(5008, {}); CHECK(v.size() == 1 && v[0].status == Status::Stopped && v[0].level() == 3 && std::string(statusName(v[0].status)) == "Stopped");
    CHECK(event(1013, { { "User", "SYSTEM" } }).empty());       // Defender cleans up after itself
    CHECK(event(5013, { { "Value", K + "REAL-TIME PROTECTION\\DisableRealtimeMonitoring = 0 -&gt; 0" } }).empty());
    v = event(5013, { { "Value", K + "REAL-TIME PROTECTION\\DisableRealtimeMonitoring = 1 -&gt; 0" } }); CHECK(v.size() == 1 && v[0].path == "Blocked a change: DisableRealtimeMonitoring = 1 -> 0");
    v = event(5013, { { "Value", "" } }); CHECK(v.size() == 1);
    // the registry decides what is set now, whatever the log says
    std::vector<Fact> f(2); f[0].kind = f[1].kind = Kind::Exclusion; f[0].name = f[1].name = "Path exclusion"; f[0].path = "C:\\Hide\\*"; f[1].path = "C:\\hide"; f[0].status = Status::Taken; f[0].time = 5; f[1].source = "Registry"; f[1].status = Status::Active;
    v = merge(f, true); CHECK(v.size() == 1 && v[0].status == Status::Active);
}
static void limits() {
    std::vector<Fact> f;
    for (int i = 0; i < 60; i++) { Fact x; x.name = "A:B/C"; x.path = "C:\\a"; x.time = 10000000ULL * (i + 1); x.what = "Detected"; x.fields = { { "Detection ID", std::to_string(i) } }; f.push_back(x); x.time += 5; f.push_back(x); }
    auto v = merge(f, false); CHECK(v.size() == 1 && v[0].steps.size() == 60 && v[0].fields.size() == 40 && v[0].fields.back().second == "59");
    f.clear(); addDetection(Fact(), "file:C:\\a;;file:C:\\b", {}, f); CHECK(f.size() == 2 && f[1].path == "C:\\b");
}
static void damaged() {
    std::mt19937 r(7); std::vector<Fact> f;
    std::string seeds[] = { historyFile(3), quarantineFile(), "2026-12-29T10:00:00.000Z DETECTIONEVENT MPSOURCE_REALTIME A:B file:C:\\d\\a;b.exe;webfile:C:\\a|b|c;\nBegin Resource Scan\nThreat Name:x\nResource Schema:file\nResource Path:C:\\a->b\nEnd Scan\n[Mini-filter] Blocked file: a. Process: b, Status: 1\n2026-12-29T10:00:00.000Z Issuing SDN query for a (a) (sha1=1, sha2=2)\ncommand line reported as lowfi: C:\\a.exe(b)\nOpenWithoutRead notification (1, 2, \\Device\\HarddiskVolume3\\a) sent\n" };
    for (int i = 0; i < 60000; i++) {
        std::string s = seeds[i % 3];
        for (int k = r() % 6 + 1; k-- && !s.empty();) switch (r() % 3) { case 0: s[r() % s.size()] = (char)r(); break; case 1: s.erase(r() % s.size(), r() % 9); break; default: s.resize(r() % s.size() + 1); }
        if (s.empty()) continue;
        if (i % 3 == 1) { size_t c = r() % s.size(); if (s.size() > 60) { std::string h = rc4(s.substr(0, 60)); h[40 + r() % 8] = (char)r(); s = rc4(h) + s.substr(60); } s[c] ^= 1; }
        parseHistory(s, "", f); parseQuarantine(s, "", f); parseLog(s, "", {}, 1, 1);
        if (f.size() > 5000) { merge(f, true); f.clear(); }
    }
}
int main() { text(); mplog(); files(); events(); limits(); damaged(); printf(fails ? "%d checks failed\n" : "All checks passed\n", fails); return fails != 0; }
