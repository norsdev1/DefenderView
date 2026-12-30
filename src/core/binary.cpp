#include "defender.hpp"
#include <algorithm>
#include <cstring>

namespace dv {

static uint32_t u32(const std::string& s, size_t p) { uint32_t v = 0; if (p + 4 <= s.size()) memcpy(&v, &s[p], 4); return v; }
static uint64_t u64(const std::string& s, size_t p) { uint64_t v = 0; if (p + 8 <= s.size()) memcpy(&v, &s[p], 8); return v; }
static std::string guid(const std::string& s, size_t p) {
    if (p + 16 > s.size()) return "";
    static const int order[] = { 3, 2, 1, 0, -1, 5, 4, -1, 7, 6, -1, 8, 9, -1, 10, 11, 12, 13, 14, 15 };
    std::string o; for (int i : order) if (i < 0) o += '-'; else { o += "0123456789ABCDEF"[(uint8_t)s[p + i] >> 4]; o += "0123456789ABCDEF"[s[p + i] & 15]; }
    return o;
}
static std::string hex(const std::string& s, size_t p, size_t n) { std::string o; for (size_t i = p; i < p + n && i < s.size(); i++) { o += "0123456789abcdef"[(uint8_t)s[i] >> 4]; o += "0123456789abcdef"[s[i] & 15]; } return o; }

// ------------------------------------------------------------ detection history
// The file is a row of values: size, type, data, padded to 8 bytes. "Magic.Version:1.2" starts the
// general part and then every resource; the values after the last resource have fixed places.
struct Value { uint32_t type = 0; std::string data; };

// Named values: hashes, size and more
static void tracking(const std::string& b, Fields& f) {
    size_t p = u32(b, 0) == 1 ? (size_t)u32(b, 4) + 4 : 4;
    while (p + 4 <= b.size()) {
        size_t n = u32(b, p); p += 4;
        if (!n || n > b.size() - p) return;
        std::string key = utf8(&b[p], n), val; p += n;
        if (b.size() - p < 4) return;
        uint32_t type = u32(b, p); p += 4;
        size_t size = type == 3 ? 4 : type == 4 ? 8 : type == 5 ? 1 : type == 7 ? 5 : 0;
        if (type == 6) { size = u32(b, p); p += 4; }
        if (p > b.size() || size > b.size() - p || (!size && type != 6)) return;
        if (type == 6) val = utf8(b.data() + p, size); else if (type == 4) val = std::to_string(u64(b, p)); else if (type == 3) val = std::to_string(u32(b, p));
        p += size;
        static const std::pair<const char*, const char*> keep[] = { { "ThreatTrackingSha256", "SHA256" }, { "ThreatTrackingSha1", "SHA1" }, { "ThreatTrackingMD5", "MD5" }, { "ThreatTrackingSize", "Size (bytes)" } };
        for (auto& k : keep) if (key == k.first && !val.empty()) f.push_back({ k.second, val });
    }
}
bool parseHistory(const std::string& b, const std::string& file, std::vector<Fact>& out) {
    std::vector<Value> v;
    for (size_t p = 0; p + 8 <= b.size() && v.size() < 5000;) {
        size_t n = u32(b, p);
        if (n > b.size() - p - 8) break;
        v.push_back({ u32(b, p + 4), b.substr(p + 8, n) });
        p += 8 + ((n + 7) & ~size_t(7));
    }
    std::vector<size_t> marks;
    auto text = [&](size_t i) { return i < v.size() && v[i].type == 0x15 ? utf8(v[i].data.data(), v[i].data.size()) : std::string(); };
    auto num = [&](size_t i) { return i < v.size() ? u32(v[i].data, 0) : 0; };
    auto when = [&](size_t i) { return i < v.size() && v[i].type == 0x0A ? u64(v[i].data, 0) : 0; };
    for (size_t i = 0; i < v.size(); i++) if (text(i).compare(0, 14, "Magic.Version:") == 0) marks.push_back(i);
    if (marks.size() < 1 || marks[0] < 2) return false;
    size_t g = marks[0], e = marks.back();
    Fact f; f.kind = Kind::Detection; f.source = "Protection history"; f.name = text(g + 1);
    if (f.name.empty()) return false;
    f.fields.push_back({ "Threat ID", std::to_string(u64(v[0].data, 0)) });
    f.fields.push_back({ "Detection ID", guid(v[1].data, 0) });
    std::string list;
    for (size_t i = 1; i < marks.size(); i++) {
        list += text(marks[i] + 1) + ":" + text(marks[i] + 2) + ";";
        if (marks[i] + 5 < v.size() && v[marks[i] + 5].type == 0x28) tracking(v[marks[i] + 5].data, f.fields);
    }
    uint64_t found = 0;
    if (marks.size() > 1) {
        for (auto& x : { std::make_pair("User", text(e + 12)), std::make_pair("Process", text(e + 14)), std::make_pair("Action by", text(e + 24)) })
            if (!x.second.empty() && x.second != "Unknown") f.fields.push_back(x);
        found = when(e + 18);
    }
    f.fields.push_back({ "Read from", file });
    switch (num(g + 7)) {
        case 2: f.status = Status::Cleaned; break;
        case 3: f.status = Status::Quarantined; break;
        case 4: f.status = Status::Removed; break;
        case 5: f.status = Status::Allowed; break;
        case 6: f.status = Status::Blocked; break;
        case 102: case 103: case 104: case 105: case 107: f.status = Status::Failed; break;
        default: f.status = Status::Detected;
    }
    f.time = when(e + 6);
    if (!f.time) f.time = found;
    if (found && found < f.time) {
        Fact d = f; d.status = Status::Detected; d.time = found; d.what = "Detected";
        addDetection(d, list, {}, out);
    }
    f.what = statusName(f.status);
    addDetection(f, list, {}, out);
    return true;
}

// ------------------------------------------------------------ quarantine
// Defender only scrambles these files: RC4 with one key that is the same on every PC.
std::string rc4(std::string d) {
    static const uint8_t key[256] = {
        0x1E, 0x87, 0x78, 0x1B, 0x8D, 0xBA, 0xA8, 0x44, 0xCE, 0x69, 0x70, 0x2C, 0x0C, 0x78, 0xB7, 0x86, 0xA3, 0xF6, 0x23, 0xB7, 0x38,
        0xF5, 0xED, 0xF9, 0xAF, 0x83, 0x53, 0x0F, 0xB3, 0xFC, 0x54, 0xFA, 0xA2, 0x1E, 0xB9, 0xCF, 0x13, 0x31, 0xFD, 0x0F, 0x0D, 0xA9,
        0x54, 0xF6, 0x87, 0xCB, 0x9E, 0x18, 0x27, 0x96, 0x97, 0x90, 0x0E, 0x53, 0xFB, 0x31, 0x7C, 0x9C, 0xBC, 0xE4, 0x8E, 0x23, 0xD0,
        0x53, 0x71, 0xEC, 0xC1, 0x59, 0x51, 0xB8, 0xF3, 0x64, 0x9D, 0x7C, 0xA3, 0x3E, 0xD6, 0x8D, 0xC9, 0x04, 0x7E, 0x82, 0xC9, 0xBA,
        0xAD, 0x97, 0x99, 0xD0, 0xD4, 0x58, 0xCB, 0x84, 0x7C, 0xA9, 0xFF, 0xBE, 0x3C, 0x8A, 0x77, 0x52, 0x33, 0x55, 0x7D, 0xDE, 0x13,
        0xA8, 0xB1, 0x40, 0x87, 0xCC, 0x1B, 0xC8, 0xF1, 0x0F, 0x6E, 0xCD, 0xD0, 0x83, 0xA9, 0x59, 0xCF, 0xF8, 0x4A, 0x9D, 0x1D, 0x50,
        0x75, 0x5E, 0x3E, 0x19, 0x18, 0x18, 0xAF, 0x23, 0xE2, 0x29, 0x35, 0x58, 0x76, 0x6D, 0x2C, 0x07, 0xE2, 0x57, 0x12, 0xB2, 0xCA,
        0x0B, 0x53, 0x5E, 0xD8, 0xF6, 0xC5, 0x6C, 0xE7, 0x3D, 0x24, 0xBD, 0xD0, 0x29, 0x17, 0x71, 0x86, 0x1A, 0x54, 0xB4, 0xC2, 0x85,
        0xA9, 0xA3, 0xDB, 0x7A, 0xCA, 0x6D, 0x22, 0x4A, 0xEA, 0xCD, 0x62, 0x1D, 0xB9, 0xF2, 0xA2, 0x2E, 0xD1, 0xE9, 0xE1, 0x1D, 0x75,
        0xBE, 0xD7, 0xDC, 0x0E, 0xCB, 0x0A, 0x8E, 0x68, 0xA2, 0xFF, 0x12, 0x63, 0x40, 0x8D, 0xC8, 0x08, 0xDF, 0xFD, 0x16, 0x4B, 0x11,
        0x67, 0x74, 0xCD, 0x0B, 0x9B, 0x8D, 0x05, 0x41, 0x1E, 0xD6, 0x26, 0x2E, 0x42, 0x9B, 0xA4, 0x95, 0x67, 0x6B, 0x83, 0x98, 0xDB,
        0x2F, 0x35, 0xD3, 0xC1, 0xB9, 0xCE, 0xD5, 0x26, 0x36, 0xF2, 0x76, 0x5E, 0x1A, 0x95, 0xCB, 0x7C, 0xA4, 0xC3, 0xDD, 0xAB, 0xDD,
        0xBF, 0xF3, 0x82, 0x53 };
    uint8_t s[256], j = 0;
    for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
    for (int i = 0; i < 256; i++) { j = uint8_t(j + s[i] + key[i]); std::swap(s[i], s[j]); }
    uint8_t a = 0, b = 0;
    for (char& c : d) { a++; b = uint8_t(b + s[a]); std::swap(s[a], s[b]); c = char(c ^ s[uint8_t(s[a] + s[b])]); }
    return d;
}
bool parseQuarantine(const std::string& b, const std::string& file, std::vector<Fact>& out) {
    if (b.size() < 60) return false;
    std::string h = rc4(b.substr(0, 60));
    if (memcmp(h.data(), "\xDB\xE8\xC5\x01", 4) != 0) return false;
    size_t n1 = u32(h, 40), n2 = u32(h, 44);
    if (n1 < 53 || n1 > b.size() - 60 || n2 > b.size() - 60 - n1) return false;
    std::string s1 = rc4(b.substr(60, n1)), s2 = rc4(b.substr(60 + n1, n2));
    Fact f; f.kind = Kind::Detection; f.status = Status::Quarantined; f.source = "Quarantine"; f.what = "Put in quarantine";
    f.time = u64(s1, 32); f.name = std::string(s1.c_str() + 52);
    f.fields = { { "Threat ID", std::to_string(u64(s1, 40)) }, { "Read from", file } };
    uint32_t count = u32(s2, 0);
    for (uint32_t i = 0; i < count && 8 + (size_t)i * 4 <= s2.size(); i++) {
        size_t p = u32(s2, 4 + i * 4), e = p;
        while (e + 2 <= s2.size() && (s2[e] || s2[e + 1])) e += 2;
        if (e + 4 > s2.size()) continue;
        std::string path = utf8(&s2[p], e - p), type;
        uint32_t fields = u32(s2, e + 2) & 0xFFFF;
        type = s2.c_str() + std::min(e + 4, s2.size()); p = e + 5 + type.size();
        Fact r = f;
        for (uint32_t k = 0; k < fields; k++) {
            p = (p + 3) & ~size_t(3);
            if (p + 4 > s2.size()) break;
            size_t size = u32(s2, p) & 0xFFFF; uint32_t id = (u32(s2, p) >> 16) & 0xFFF; p += 4;
            if (size > s2.size() - p) break;
            if (id == 0x02 && size == 20) r.fields.push_back({ "SHA1", hex(s2, p, 20) });
            if ((id == 0x0F || id == 0x11) && size >= 8) r.fields.push_back({ id == 0x0F ? "@File created" : "@File last changed", std::to_string(u64(s2, p)) });
            p += size;
        }
        addDetection(r, type + ":" + path, {}, out);
    }
    if (!count) addDetection(f, "", {}, out);
    return true;
}

}
