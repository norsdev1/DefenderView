#include "defender.hpp"
#include <cstdlib>
#include <cstring>

namespace dv {

static bool starts(const std::string& s, const char* x) { return s.compare(0, strlen(x), x) == 0; }
// text between a and b; b == nullptr: up to the end
static std::string between(const std::string& s, const char* a, const char* b) {
    size_t p = s.find(a);
    if (p == std::string::npos) return "";
    p += strlen(a);
    size_t e = !b ? s.size() : s.find(b, p);
    return e == std::string::npos || e < p ? "" : trim(s.substr(p, e - p));
}
static std::string pick(const Fields& f, const char* k) { for (auto& x : f) if (x.first == k) return x.second; return ""; }

bool isLog(const std::string& b) {
    std::string t = toUtf8(b.substr(0, 16384));
    return t.find("77BDAF73-B396-481F-9042-AD358843EC24") != std::string::npos || t.find("ProcessImageName: ") != std::string::npos || t.find(" DETECTION_ADD") != std::string::npos;
}

struct Parser {
    std::vector<Fact> out; Drives drives; std::string file; uint64_t now = 0;

    Fact fact(Kind k, const std::string& what) { Fact f; f.kind = k; f.time = now; f.what = what; f.source = "MPLog"; f.fields = { { "Read from", file } }; return f; }
    void exclusion(const char* type, std::string v, const char* what) {
        if (v.empty()) return;
        Fact f = fact(Kind::Exclusion, what); f.name = type; f.path = cleanPath(v, drives); out.push_back(std::move(f));
    }
    void detection(const std::string& name, const std::string& resources, Status st, const std::string& what, Fields more = {}) {
        if (name.empty()) return;
        Fact f = fact(Kind::Detection, what); f.name = name; f.status = st;
        f.fields.insert(f.fields.begin(), more.begin(), more.end());
        addDetection(f, resources, drives, out);
    }

    void line(std::string s) {
        for (const char* p : { "[RTP] ", "Engine:", "SDN:", "[Mini-filter] ", "[MpRtp] " }) if (starts(s, p)) s = s.substr(strlen(p));
        // Lines about files and programs Defender only looked at (ProcessImageName, SDN, BM telemetry ...) are left out.
        if (starts(s, "EMS detection: ")) detection(between(s, "detection: ", ","), "process:pid:" + trim(s.substr(s.rfind("pid=") == std::string::npos ? s.size() : s.rfind("pid=") + 4)), Status::Detected, "Found in the memory of a process");
        else if (starts(s, "command line reported as threat")) {
            std::string all = between(s, ": ", nullptr); size_t open = all.find('(');       // C:\x (86)\a.exe(command line)
            size_t exe = lower(all).find(".exe(");
            if (exe != std::string::npos) open = exe + 4;
            if (open != std::string::npos && all.back() == ')')
                detection("Threat command line", "file:" + all.substr(0, open), Status::Detected, "Started with a command line that is a threat", { { "Command line", all.substr(open + 1, all.size() - open - 2) } });
        }
        else if (starts(s, "DETECTION")) {
            std::string res = s.substr(0, s.find(" PropBag [")), tag = res.substr(0, res.find(' ')), src; Status st = Status::Detected; std::string what = "Detected"; Fields more;
            res = trim(res.substr(tag.size()));
            auto word = [&] { size_t e = res.find(' '); std::string w = res.substr(0, e); res = e == std::string::npos ? "" : trim(res.substr(e)); return w; };
            if (starts(res, "MPSOURCE_")) { src = word().substr(9); more.push_back({ "Found by", src == "REALTIME" ? "Real-time protection" : src == "USER" ? "Scan by the user" : src == "SYSTEM" ? "System scan" : lower(src) }); }
            if (starts(res, "MP_THREAT_ACTION_")) {
                std::string a = word().substr(17), hr = word();
                st = a == "QUARANTINE" ? Status::Quarantined : a == "REMOVE" ? Status::Removed : a == "CLEAN" ? Status::Cleaned : a == "ALLOW" ? Status::Allowed : a == "BLOCK" ? Status::Blocked : Status::Detected;
                what = std::string(statusName(st));
                if (hr != "0x0" && strtoul(hr.c_str(), nullptr, 16)) {
                    st = lower(hr) == "0x80508023" ? Status::Gone : Status::Failed;            // 23: the file was no longer there
                    what = "Action " + lower(a) + (st == Status::Gone ? ": the file was already gone (" : " failed (") + hr + ")";
                }
            }
            std::string name = word();
            detection(name, res, st, what, more);
        }
        else if (starts(s, "Blocked file")) {
            std::string p = between(s, ": ", " Process: "), by = cleanPath(between(s, " Process: ", ", Status: "), drives);
            if (!p.empty() && p.back() == '.') p.pop_back();
            if (by == "(unknown)") by.clear();
            if (!p.empty()) detection("Blocked file", "file:" + p, Status::Blocked, "Blocked", { { "Opened by", by } });
        }
        else if (starts(s, "Engine VFZ block")) {
            std::string p = between(s, ": ", ". status=");
            if (!p.empty()) detection("Blocked file", "file:" + p, Status::Blocked, "Blocked while it was opened");
        }
        else if (starts(s, "[Exclusion] ")) {
            size_t a = s.find(" -> "), b = s.find(" is discarded");
            size_t e = std::min(a, b);
            if (e != std::string::npos) exclusion("Path exclusion", s.substr(12, e - 12), a < b ? "Loaded by real-time protection" : "Set, but the path did not exist");
        }
    }

    void block(const std::string& kind, const Fields& kv) {
        if (kind == "SCAN") {                        // the resources of a threat follow its name
            std::string name, list; Fields more;
            auto flush = [&] { if (!name.empty()) detection(name, list, Status::Detected, "Found by a scan", more); name.clear(); list.clear(); more.clear(); };
            std::string scheme;
            for (auto& x : kv) {
                if (x.first == "Threat Name") { flush(); name = x.second; }
                else if (x.first == "ID" && !name.empty()) more.push_back({ "Threat ID", x.second });
                else if (x.first == "Resource Schema") scheme = x.second;
                else if (x.first == "Resource Path" && !name.empty()) list += scheme + ":" + x.second + ";";
            }
            flush();
        } else if (kind == "ACT") {                         // one block can hold several threats
            std::string name, list, scheme, action, bad; Fields more;
            auto flush = [&] {
                Status st = action == "quarantine" ? Status::Quarantined : action == "remove" ? Status::Removed : action == "allow" ? Status::Allowed : action == "clean" ? Status::Cleaned : Status::Detected;
                if (!bad.empty() && bad != "0" && st != Status::Detected) st = strtoul(bad.c_str(), nullptr, 0) == 0x80508023u ? Status::Gone : Status::Failed;
                if (!list.empty()) detection(name, list, st, action.empty() ? "Action" : "Action: " + action, more);
                name.clear(); more.clear(); list.clear(); scheme.clear(); action.clear(); bad.clear();
            };
            for (auto& x : kv) {
                if (x.first == "Threat Name") { flush(); name = x.second; }
                else if (x.first == "Threat ID" && pick(more, "Threat ID").empty()) more.push_back(x);
                else if (x.first == "Action") action = lower(x.second);
                else if (x.first == "Schema") scheme = x.second;
                else if (x.first == "Path") list += (scheme.empty() ? "file" : scheme) + ":" + x.second + ";";
                else if (x.first == "File to act on SHA1") more.push_back({ "SHA1", lower(x.second) });
                else if (x.first == "File owner") more.push_back({ "Owner", x.second });
                else if (x.first == "Threat result") bad = x.second;
            }
            flush();
        }
    }
};

static void mapping(const std::string& s, Drives& d, bool replace) {     // C:\x\y -> \Device\HarddiskVolume3\x\y
    size_t a = s.find(" -> \\Device\\HarddiskVolume");
    if (a == std::string::npos) return;
    size_t e = s.find('\\', a + 12), c = s.rfind(":\\", a);
    if (e == std::string::npos || c == std::string::npos || c == 0 || (c > 1 && s[c - 2] != ' ')) return;
    if (lower(s.substr(c + 1, a - c - 1)) != lower(s.substr(e, a - c - 1))) return;      // a mounted folder, not a drive
    std::string vol = lower(s.substr(a + 4, e - a - 4));
    if (replace) d[vol] = s.substr(c - 1, 2); else d.insert({ vol, s.substr(c - 1, 2) });
}

std::vector<Fact> parseLog(const std::string& bytes, const std::string& file, Drives drives, uint64_t written, int64_t offset) {
    Parser p; p.file = file; p.drives = std::move(drives);
    std::string t = toUtf8(bytes);
    auto each = [&](auto&& f) { for (size_t a = 0; a < t.size();) { size_t e = std::min(t.find('\n', a), t.size()); std::string l = t.substr(a, e - a); if (!l.empty() && l.back() == '\r') l.pop_back(); a = e + 1; f(l); } };
    uint64_t lastBare = 0;
    each([&](const std::string& l) { mapping(l, p.drives, false); bool z = true; if (uint64_t v = isoTime(l, nullptr, &z)) if (!z) lastBare = v; });
    // Newer versions leave the time zone out. The last line tells which one it is: it was written together with the file.
    auto gap = [&](uint64_t a) { return a > written ? a - written : written - a; };
    int64_t shift = lastBare && written && gap(lastBare - offset) < gap(lastBare) ? offset : 0;

    std::string mode; Fields kv; int left = 0;
    each([&](std::string l) {
        size_t used = 0; bool z = true;
        uint64_t v = isoTime(l, &used, &z);
        if (v) { p.now = z ? v : v - shift; l = trim(l.substr(used)); }
        mapping(l, p.drives, true);
        if (l.find("RTP Perf Log***") != std::string::npos) { mode = l.find("END RTP") == std::string::npos ? "PERF" : ""; kv.clear(); left = 400; return; }
        if (mode.empty()) {
            if (l == "Begin Resource Scan") mode = "SCAN"; else if (l == "Beginning threat actions") mode = "ACT";
            else { p.line(l); return; }
            kv.clear(); left = 5000; return;
        }
        if (--left < 0) { mode.clear(); p.line(l); return; }
        if (v && (starts(l, "[") || starts(l, "DETECTION") || starts(l, "Engine:"))) { p.line(l); return; }    // another thread wrote in between
        if (mode == "PERF") {
            static const std::pair<const char*, const char*> lists[] = { { "Process Exclusions:", "Process exclusion" }, { "Path Exclusions:", "Path exclusion" }, { "Ext Exclusions:", "Extension exclusion" } };
            for (auto& x : lists) if (l == x.first) { kv = { { x.second, "" } }; return; }
            if (!kv.empty() && starts(l, "  ") && !v) p.exclusion(kv[0].first.c_str(), trim(l), "In Defender's exclusion list"); else kv.clear();
            return;
        }
        if (l == "End Scan" || l == "Finished threat actions") { std::string m = mode; mode.clear(); p.block(m, kv); return; }
        size_t c = l.find(':');
        if (c != std::string::npos) kv.push_back({ trim(l.substr(0, c)), trim(l.substr(c + 1)) });
    });
    return std::move(p.out);
}

}
