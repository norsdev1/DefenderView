#include "defender.hpp"
#include <algorithm>
#include <cstdlib>

namespace dv {

std::string lower(std::string s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; }
std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
std::string leaf(const std::string& p) { return p.substr(p.find_last_of("\\/") + 1); }

static void put(std::string& o, uint32_t c) {
    if (c < 0x80) o += (char)c;
    else if (c < 0x800) { o += char(0xC0 | c >> 6); o += char(0x80 | (c & 63)); }
    else if (c < 0x10000) { o += char(0xE0 | c >> 12); o += char(0x80 | (c >> 6 & 63)); o += char(0x80 | (c & 63)); }
    else { o += char(0xF0 | c >> 18); o += char(0x80 | (c >> 12 & 63)); o += char(0x80 | (c >> 6 & 63)); o += char(0x80 | (c & 63)); }
}
static std::string from16(const char* s, size_t n, bool big, bool stop) {
    std::string o; o.reserve(n / 2);
    auto at = [&](size_t i) { return uint32_t((uint8_t)s[i + (big ? 1 : 0)] | (uint8_t)s[i + (big ? 0 : 1)] << 8); };
    for (size_t i = 0; i + 2 <= n; i += 2) {
        uint32_t c = at(i);
        if (!c) { if (stop) break; continue; }
        if (c >= 0xD800 && c < 0xDC00 && i + 4 <= n && at(i + 2) >= 0xDC00 && at(i + 2) < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (at(i + 2) - 0xDC00); i += 2; }
        else if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
        put(o, c);
    }
    return o;
}
std::string utf8(const char* s, size_t n) { return from16(s, n, false, true); }
std::string toUtf8(const std::string& b) {
    if (b.compare(0, 2, "\xFF\xFE") == 0) return from16(b.data() + 2, b.size() - 2, false, false);
    if (b.compare(0, 2, "\xFE\xFF") == 0) return from16(b.data() + 2, b.size() - 2, true, false);
    if (b.compare(0, 3, "\xEF\xBB\xBF") == 0) return b.substr(3);
    if (b.size() > 3 && b[0] && !b[1] && b[2] && !b[3]) return from16(b.data(), b.size(), false, false);
    return b;
}

uint64_t fileTime(int y, int m, int d, int h, int mi, int s, uint64_t frac) {
    if (y < 1601 || m < 1 || m > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return 0;
    int64_t yy = y - (m <= 2), era = yy / 400, yoe = yy - era * 400, doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468 + 134774;    // since 1601
    return uint64_t(days * 86400 + h * 3600 + mi * 60 + s) * 10000000ULL + frac;
}
uint64_t isoTime(const std::string& t, size_t* used, bool* zoned) {
    static const char* shape = "dddd-dd-ddTdd:dd:dd";
    if (t.size() < 19) return 0;
    for (int i = 0; i < 19; i++) if (shape[i] == 'd' ? !(t[i] >= '0' && t[i] <= '9') : t[i] != shape[i] && !(i == 10 && t[i] == ' ')) return 0;
    auto n = [&](size_t a, int l) { return atoi(t.substr(a, l).c_str()); };
    size_t p = 19; uint64_t frac = 0;
    if (p < t.size() && t[p] == '.') { uint64_t unit = 1000000; for (p++; p < t.size() && t[p] >= '0' && t[p] <= '9'; p++, unit /= 10) frac += (t[p] - '0') * unit; }
    uint64_t v = fileTime(n(0, 4), n(5, 2), n(8, 2), n(11, 2), n(14, 2), n(17, 2), frac);
    bool z = p < t.size() && t[p] == 'Z';
    if (z) p++;
    else if (p + 6 <= t.size() && (t[p] == '+' || t[p] == '-') && t[p + 3] == ':') {
        int64_t off = (n(p + 1, 2) * 60 + n(p + 4, 2)) * 600000000LL;
        v = t[p] == '+' ? v - off : v + off; p += 6; z = true;
    }
    if (used) *used = p;
    if (zoned) *zoned = z;
    return v;
}

std::string cleanPath(std::string p, const Drives& d) {
    p = trim(p);
    if (p.size() > 1 && p.front() == '"' && p.back() == '"') p = p.substr(1, p.size() - 2);
    if (p.compare(0, 8, "\\\\?\\UNC\\") == 0) return "\\\\" + p.substr(8);
    if (p.compare(0, 4, "\\\\?\\") == 0 || p.compare(0, 4, "\\??\\") == 0) p = p.substr(4);
    std::string l = lower(p.substr(0, 64));
    if (l.compare(0, 12, "\\device\\mup\\") == 0) return "\\\\" + p.substr(12);
    if (l.compare(0, 8, "\\device\\") == 0) {
        size_t e = std::min(p.find('\\', 8), p.size());
        auto it = d.find(lower(p.substr(0, e)));
        if (it != d.end()) p = it->second + p.substr(e);
    }
    if (l.compare(0, 12, "\\\\localhost\\") == 0 && p.size() > 14 && p[13] == '$' && p[14] == '\\') p = p.substr(12, 1) + ":" + p.substr(14);      // \\localhost\C$\x is this PC
    if (p.size() > 1 && p[1] == ':' && p[0] >= 'a' && p[0] <= 'z') p[0] -= 32;
    return p;
}
bool isPath(const std::string& p) {
    if (p.size() > 3 && p[1] == ':' && p[2] == '\\' && ((p[0] | 32) >= 'a' && (p[0] | 32) <= 'z')) return true;
    return (p.size() > 4 && p.compare(0, 2, "\\\\") == 0) || lower(p.substr(0, 22)) == "\\device\\harddiskvolume";
}

const char* statusName(Status s) {
    static const char* n[] = { "", "Detected", "Cleaned", "Quarantined", "Removed", "Allowed", "Blocked", "Action failed", "Already gone", "Restored", "Deleted from quarantine",
                               "Active", "Removed", "Not set now", "Turned off", "Turned on", "Stopped" };
    return n[(int)s];
}
Status actionStatus(int id) {
    switch (id) { case 1: return Status::Cleaned; case 2: return Status::Quarantined; case 3: return Status::Removed; case 6: return Status::Allowed; case 10: return Status::Blocked; }
    return Status::Detected;      // 8 user decides, 9 no action
}

// ------------------------------------------------------------ resources of a detection
struct Res { std::string scheme, value; };
static std::vector<Res> split(const std::string& s) {
    static const char* names[] = { "file", "containerfile", "webfile", "process", "cmdline", "internalcmdline", "behavior", "internalbehavior", "regkey", "regkeyvalue", "runkey", "runonce", "service",
        "taskscheduler", "folder", "driver", "startup", "amsi", "uninstall", "clsid", "bho", "typelib", "interface", "rootcert", "samfile", "winlogon", "shellopencmd", "firewallpolicy", "ems", "hostfile", "wmi", "queryfilertsig" };
    std::vector<Res> out;
    std::string l = lower(s);
    for (size_t p = 0; p < s.size();) {
        while (p < s.size() && (s[p] == ' ' || s[p] == ';' || s[p] == '\n' || s[p] == '\r' || s[p] == '\t')) p++;
        auto known = [&](size_t at) { size_t c = l.find(':', at); if (c == std::string::npos || c - at > 20) return false; std::string k = l.substr(at, c - at); return std::find(std::begin(names), std::end(names), k) != std::end(names); };
        if (p >= s.size()) break;
        size_t e = p;                             // a ; only ends the value if another known word follows
        while ((e = s.find(';', e)) != std::string::npos) { size_t q = l.find_first_not_of(" \t\r\n", e + 1); if (q == std::string::npos || known(q)) break; e++; }
        std::string part = s.substr(p, e == std::string::npos ? e : e - p);
        Res r;
        if (known(p)) { size_t c = part.find(':'); r.scheme = lower(part.substr(0, c)); r.value = part.substr(c + 1); if (!r.value.empty() && r.value[0] == '_') r.value.erase(0, 1); }
        else r.value = part;
        r.value = trim(r.value);
        if (!r.value.empty()) out.push_back(r);
        if (e == std::string::npos) break;
        p = e + 1;
    }
    return out;
}
void addDetection(const Fact& base, const std::string& resources, const Drives& d, std::vector<Fact>& out) {
    std::vector<Res> rest; std::vector<Fact> files; Fields extra;
    for (auto& r : split(resources)) {
        std::string v = cleanPath(r.value, d);
        if (r.scheme == "webfile") {              // path|address|pid:..
            size_t a = v.find('|'), b = a == std::string::npos ? a : v.find('|', a + 1);
            if (a != std::string::npos) extra.push_back({ "Downloaded from", v.substr(a + 1, b == std::string::npos ? b : b - a - 1) });
            v = v.substr(0, a);
        }
        size_t in = v.find("->");
        bool file = r.scheme == "file" || r.scheme == "containerfile" || r.scheme == "webfile" || (r.scheme.empty() && isPath(v));
        if (!file) { rest.push_back(r); continue; }
        Fact f = base; f.path = v.substr(0, in);
        if (in != std::string::npos && in + 2 < v.size()) f.fields.push_back({ "Inside the file", v.substr(in + 2) });
        bool again = false;
        for (auto& x : files) if (lower(x.path) == lower(f.path)) { again = true; for (size_t i = base.fields.size(); i < f.fields.size(); i++) x.fields.push_back(f.fields[i]); }
        if (!again) files.push_back(f);
    }
    auto shown = [](const Res& r) { return r.scheme.compare(0, 8, "internal") != 0 && r.scheme != "queryfilertsig"; };
    if (files.empty()) {
        const Res* best = nullptr;
        for (auto& r : rest) if (r.scheme == "cmdline") best = &r;
        for (auto& r : rest) if (!best && shown(r) && r.scheme != "behavior" && r.scheme != "process") best = &r;
        for (auto& r : rest) if (!best && r.scheme == "process") best = &r;
        for (auto& r : rest) if (!best && shown(r)) best = &r;
        if (!best && !rest.empty()) return;       // only Defender's own notes: the readable line stands next to it
        Fact f = base;
        if (best) f.path = best->scheme == "process" || best->scheme == "behavior" ? best->scheme + ":" + best->value : cleanPath(best->value, d);
        files.push_back(f);
        if (best && best->scheme != "cmdline") rest.erase(rest.begin() + (best - rest.data()));     // it is the path already
    }
    for (auto& r : rest) if (shown(r)) extra.push_back({ r.scheme == "cmdline" ? "Command line" : r.scheme == "process" ? "Running process" : r.scheme.compare(0, 6, "regkey") == 0 ? "Registry" : r.scheme.empty() ? "Also" : r.scheme, r.value });
    for (auto& f : files) { f.fields.insert(f.fields.end(), extra.begin(), extra.end()); out.push_back(std::move(f)); }
}

}
