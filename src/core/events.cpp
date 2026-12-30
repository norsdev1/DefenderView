#include "defender.hpp"
#include <algorithm>
#include <cstdlib>

namespace dv {

static std::string unxml(const std::string& s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        size_t e;
        if (s[i] != '&' || (e = s.find(';', i)) == std::string::npos || e - i > 9) { o += s[i]; continue; }
        std::string n = s.substr(i + 1, e - i - 1);
        if (n == "lt") o += '<'; else if (n == "gt") o += '>'; else if (n == "amp") o += '&'; else if (n == "quot") o += '"'; else if (n == "apos") o += '\'';
        else if (n.size() > 1 && n[0] == '#') { long c = n[1] == 'x' ? strtol(n.c_str() + 2, nullptr, 16) : atol(n.c_str() + 1); o += c < 0x80 ? (char)c : '?'; }   // Windows writes other letters as they are
        else { o += s[i]; continue; }
        i = e;
    }
    return o;
}
static std::string attr(const std::string& tag, const char* name) {
    std::string k = std::string(" ") + name + "=";
    size_t p = tag.find(k);
    if (p == std::string::npos || p + k.size() >= tag.size()) return "";
    p += k.size(); size_t e = tag.find(tag[p], p + 1);
    return e == std::string::npos ? "" : unxml(tag.substr(p + 1, e - p - 1));
}
Event parseEvent(const std::string& x) {
    Event v;
    for (size_t p = 0; (p = x.find('<', p)) != std::string::npos;) {
        size_t e = x.find('>', p);
        if (e == std::string::npos) break;
        std::string tag = x.substr(p + 1, e - p - 1), name = tag.substr(0, tag.find_first_of(" /", 1));
        size_t next = !tag.empty() && tag.back() == '/' ? std::string::npos : x.find('<', e);
        std::string body = next == std::string::npos ? "" : unxml(x.substr(e + 1, next - e - 1));
        if (name == "EventID") v.id = atoi(body.c_str());
        else if (name == "Channel") { if (v.channel.empty()) v.channel = body; else v.data.push_back({ name, body }); }   // 104: the cleared log
        else if (name == "TimeCreated") v.time = isoTime(attr(tag, "SystemTime"), nullptr, nullptr);
        else if (name == "Data") v.data.push_back({ attr(tag, "Name"), body });
        else if (name == "SubjectUserName") v.data.push_back({ name, body });
        p = next == std::string::npos ? e + 1 : next;
    }
    return v;
}

// ------------------------------------------------------------ settings
struct Setting { const char *key, *name; std::vector<uint32_t> off; };
static const Setting SETTINGS[] = {
    { "disableantispyware", "Defender", { 1 } }, { "disableantivirus", "Defender", { 1 } }, { "disablerealtimemonitoring", "Real-time protection", { 1 } }, { "disablebehaviormonitoring", "Behavior monitoring", { 1 } },
    { "disableonaccessprotection", "Scan on access", { 1 } }, { "disablescanonrealtimeenable", "Process scan", { 1 } }, { "disableioavprotection", "Scan of downloads", { 1 } }, { "disablescriptscanning", "Script scan", { 1 } },
    { "disableblockatfirstseen", "Block at first sight", { 1 } }, { "disablearchivescanning", "Archive scan", { 1 } }, { "disableroutinelytakingaction", "Automatic actions", { 1 } },
    { "spynetreporting", "Cloud protection", { 0 } }, { "submitsamplesconsent", "Sample submission", { 2 } }, { "tamperprotection", "Tamper protection", { 0, 4 } }, { "puaprotection", "Unwanted app protection", { 0 } },
    { "enablecontrolledfolderaccess", "Controlled folder access", { 0 } }, { "enablenetworkprotection", "Network protection", { 0 } }, { "passivemode", "Active mode", { 1 } } };

bool settingFact(const std::string& key, uint32_t data, bool on, Fact& f) {
    std::string l = lower(key);
    static const std::pair<const char*, const char*> kinds[] = { { "\\exclusions\\paths\\", "Path exclusion" }, { "\\exclusions\\processes\\", "Process exclusion" }, { "\\exclusions\\extensions\\", "Extension exclusion" },
        { "\\exclusions\\ipaddresses\\", "IP address exclusion" }, { "\\exclusions\\temporarypaths\\", "Temporary path exclusion" }, { "\\exclusions\\asronlyexclusions\\", "Attack surface rule exclusion" },
        { "\\asr\\asronlyexclusions\\", "Attack surface rule exclusion" }, { "\\controlled folder access\\allowedapplications\\", "Allowed in controlled folders" } };
    for (auto& k : kinds) {
        size_t p = l.find(k.first);
        if (p == std::string::npos) continue;
        f.kind = Kind::Exclusion; f.name = k.second; f.path = cleanPath(key.substr(p + std::char_traits<char>::length(k.first)), {}); f.status = on ? Status::Active : Status::Taken;
        return !f.path.empty();
    }
    std::string name = lower(leaf(key));
    size_t t = l.find("\\threatiddefaultaction\\"), s = l.find("\\threatseveritydefaultaction\\");
    if (t != std::string::npos || s != std::string::npos) {
        if (on && data != 6 && data != 9) return false;         // 6 allow, 9 no action: the threat is left alone
        f.kind = Kind::Exclusion; f.status = on ? Status::Active : Status::Taken;
        f.name = t != std::string::npos ? "Allowed threat" : "Ignored severity";
        f.path = (t != std::string::npos ? "Threat ID " : "Severity ") + name;
        return true;
    }
    for (auto& x : SETTINGS) if (name == x.key) {
        bool off = on ? std::find(x.off.begin(), x.off.end(), data) != x.off.end() : x.off[0] == 0;
        f.kind = Kind::Protection; f.name = x.name; f.status = off ? Status::Off : Status::On;
        f.path = leaf(key) + (on ? " = " + std::to_string(data) : " deleted");
        return true;
    }
    return false;
}

// "HKLM\...\Exclusions\Paths\C:\x = 0x0"
static bool setting(const std::string& v, std::string& key, uint32_t& data) {
    size_t e = v.rfind(" = ");
    if (e == std::string::npos || v.compare(0, 2, "HK") != 0) return false;
    key = trim(v.substr(0, e)); data = (uint32_t)strtoul(v.c_str() + e + 3, nullptr, 0);
    return true;
}

void eventFacts(const Event& e, std::vector<Fact>& out) {
    Fact f; f.time = e.time; f.source = "Event log"; f.fields = { { "Event", std::to_string(e.id) } };
    std::string user = e.get("Detection User");
    if (user.empty() && !e.get("User").empty()) user = (e.get("Domain").empty() ? "" : e.get("Domain") + "\\") + e.get("User");
    auto note = [&](const char* k, const std::string& v) { if (!v.empty() && v != "Unknown" && v != "N/A") f.fields.push_back({ k, v }); };
    auto protection = [&](const char* name, Status s, const std::string& path) { f.kind = Kind::Protection; f.name = name; f.status = s; f.path = f.what = path; note("User", user); out.push_back(f); };
    switch (e.id) {
    case 1006: case 1007: case 1008: case 1009: case 1010: case 1011: case 1012: case 1015: case 1116: case 1117: case 1118: case 1119: {
        f.kind = Kind::Detection; f.name = e.get("Threat Name");
        std::string path = e.get("Path"); if (path.empty()) path = e.get("Path Found");
        if (f.name.empty()) return;
        f.status = Status::Detected;
        unsigned long err = strtoul(e.get("Error Code").c_str(), nullptr, 0);
        if (e.id == 1009) f.status = Status::Restored;
        else if (e.id == 1011) f.status = Status::Purged;
        else if (e.id == 1010 || e.id == 1012 || e.id == 1008 || e.id == 1118 || e.id == 1119) f.status = Status::Failed;
        else if (e.id == 1007 || e.id == 1117) f.status = actionStatus(atoi((e.get("Action ID").empty() ? e.get("Action") : e.get("Action ID")).c_str()));
        if (f.status == Status::Failed && err == 0x80508023u) f.status = Status::Gone;
        f.what = e.id == 1010 ? "Restore from quarantine failed" : e.id == 1012 ? "Delete from quarantine failed" : statusName(f.status);
        if (err && err != 0x80508023u) note("Error", e.get("Error Code") + " " + trim(e.get("Error Description")));
        note("User", user); note("Process", e.get("Process Name")); note("Threat ID", e.get("Threat ID")); note("Detection ID", e.get("Detection ID").substr(e.get("Detection ID").compare(0, 1, "{") == 0 ? 1 : 0, 36));
        note("Action by", e.get("Remediation User"));
        addDetection(f, path, {}, out);
        break;
    }
    case 5007: {
        std::string a, b; uint32_t x = 0, y = 0;
        bool was = setting(e.get("Old Value"), a, x), is = setting(e.get("New Value"), b, y);
        if (!was && !is) return;
        if (was && is && lower(a) != lower(b)) was = false;
        std::string key = is ? b : a;
        if (!settingFact(key, is ? y : x, is, f)) {
            // an allowed threat that got a normal action again
            if (!(was && is) || !settingFact(a, x, false, f)) return;
        }
        if (was && is && x == y) return;
        Fact before;                       // Defender also writes settings that stay as they were, or get the value they have anyway
        if (f.kind == Kind::Protection && settingFact(key, x, was, before) && before.status == f.status) return;
        f.what = f.kind == Kind::Exclusion ? (f.status == Status::Active ? "Added" : "Removed") : (was ? std::to_string(x) : "not set") + std::string(" -> ") + (is ? std::to_string(y) : "not set");
        note("Setting", key);
        out.push_back(f);
        break;
    }
    case 5000: protection("Real-time protection", Status::On, "Real-time protection was turned on"); break;
    case 5001: protection("Real-time protection", Status::Off, "Real-time protection was turned off"); break;
    case 5009: protection("Spyware scan", Status::On, "Scanning for malware was turned on"); break;
    case 5010: protection("Spyware scan", Status::Off, "Scanning for malware was turned off"); break;
    case 5011: protection("Virus scan", Status::On, "Scanning for viruses was turned on"); break;
    case 5012: protection("Virus scan", Status::Off, "Scanning for viruses was turned off"); break;
    case 5008: protection("Defender", Status::Stopped, "The scan engine stopped working"); break;
    case 3002: protection("Real-time protection", Status::Stopped, "A part of real-time protection failed: " + e.get("Feature Name")); break;
    case 5013: {                           // "HKLM\\...\\DisableRealtimeMonitoring = 0 -> 0": written each time protection is turned on, nothing was changed
        std::string v = e.get("Value"); size_t eq = v.rfind(" = "), to = v.rfind(" -> ");
        if (eq != std::string::npos && to != std::string::npos && to > eq && trim(v.substr(eq + 3, to - eq - 3)) == trim(v.substr(to + 4))) return;
        note("Setting", v);
        protection("Tamper protection", Status::Blocked, "Blocked a change: " + (eq == std::string::npos ? v : leaf(v.substr(0, eq)) + v.substr(eq)));
        break;
    }
    case 1121: case 1122: case 1123: case 1124: {
        bool folder = e.id >= 1123;
        f.kind = Kind::Detection; f.name = folder ? "Controlled folder access" : "Attack surface rule"; f.status = e.id & 1 ? Status::Blocked : Status::Detected;
        f.path = cleanPath(e.get("Path"), {}); f.what = f.status == Status::Blocked ? "Blocked" : "Would have been blocked (audit)";
        note("Process", e.get("Process Name")); note("User", user); note("Rule", e.get("ID")); out.push_back(f); break;
    }
    }
}

}
