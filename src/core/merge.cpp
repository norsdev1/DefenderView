#include "defender.hpp"
#include <algorithm>
#include <unordered_map>

namespace dv {

static const int MAX_STEPS = 300, MAX_FIELD = 40;

static std::string exclusionKey(std::string p) {               // C:\x, C:\x\ and C:\x\* are the same folder
    p = lower(p);
    if (p.size() > 2 && p.compare(p.size() - 2, 2, "\\*") == 0) p.pop_back();
    while (p.size() > 1 && p.back() == '\\') p.pop_back();
    if (p.size() > 1 && p[0] == '.') p.erase(0, 1);            // extensions: .exe and exe
    return p;
}
static std::string keyOf(const Fact& f) {
    std::string k = std::to_string((int)f.kind) + "|";
    switch (f.kind) {
        case Kind::Detection: return k + lower(f.name) + "|" + lower(f.path);
        case Kind::Exclusion: return k + lower(f.name) + "|" + exclusionKey(f.path);
        case Kind::Protection: return k + lower(f.name) + "|" + lower(f.path) + "|" + std::to_string(f.time);
    }
    return k;
}

std::vector<Item> merge(std::vector<Fact> facts, bool live) {
    std::map<std::string, std::string> threats;                // id -> name
    for (auto& f : facts) if (f.kind == Kind::Detection) for (auto& x : f.fields) if (x.first == "Threat ID") threats[x.second] = f.name;
    for (auto& f : facts) if (f.name == "Allowed threat" && f.path.compare(0, 10, "Threat ID ") == 0) {
        auto it = threats.find(f.path.substr(10));
        if (it != threats.end()) { f.fields.push_back({ "Threat ID", it->first }); f.path = it->second; }
    }
    std::map<std::string, std::string> caught;                 // a blocked file belongs to its threat, if there is one
    for (auto& f : facts) if (f.kind == Kind::Detection && f.name != "Blocked file" && !f.path.empty()) caught[lower(f.path)] = f.name;
    for (auto& f : facts) if (f.name == "Blocked file") { auto it = caught.find(lower(f.path)); if (it != caught.end()) f.name = it->second; }
    std::stable_sort(facts.begin(), facts.end(), [](const Fact& a, const Fact& b) { return a.time < b.time; });
    std::vector<Item> out; std::unordered_map<std::string, size_t> at;
    std::vector<bool> set;                                     // exclusions: in the registry now
    for (auto& f : facts) {
        auto r = at.insert({ keyOf(f), out.size() });
        if (r.second) { Item i; i.kind = f.kind; i.name = f.name; i.path = f.path; i.first = f.time; out.push_back(std::move(i)); set.push_back(false); }
        Item& i = out[r.first->second];
        if (f.source == "Registry") set[r.first->second] = true;
        if (f.time) { if (!i.first) i.first = f.time; i.time = f.time; }
        // Sources write the same detection a moment apart: "Detected" does not undo an action from the last minute.
        bool late = false;
        if (f.kind == Kind::Detection && f.status == Status::Detected)
            for (auto s = i.steps.rbegin(); s != i.steps.rend(); ++s) {
                if (s->what.compare(0, 8, "Detected") == 0 || s->what.compare(0, 5, "Found") == 0) continue;
                late = f.time <= s->time + 600000000ULL;
                break;
            }
        if (f.status != Status::None && !late) i.status = f.status;
        i.count++;
        if (f.time && !f.what.empty() && (i.steps.empty() || i.steps.back().time / 10000000 != f.time / 10000000 || i.steps.back().what != f.what)) i.steps.push_back({ f.time, f.what, f.source });
        if ((int)i.steps.size() > MAX_STEPS) i.steps.erase(i.steps.begin());
        f.fields.push_back({ "Source", f.source });
        for (auto& x : f.fields) {
            if (x.second.empty()) continue;
            int same = 0; bool have = false;
            for (auto& y : i.fields) if (y.first == x.first) { same++; have = have || y.second == x.second; }
            if (have) continue;
            if (same >= MAX_FIELD) i.fields.erase(std::find_if(i.fields.begin(), i.fields.end(), [&](auto& y) { return y.first == x.first; }));      // the newest ones stay
            i.fields.push_back(std::move(x));
        }
    }
    for (size_t n = 0; n < out.size(); n++) {
        Item& i = out[n];
        std::reverse(i.steps.begin(), i.steps.end());
        if (i.kind == Kind::Exclusion) {
            if (set[n]) i.status = Status::Active;
            else if (live && i.status != Status::Taken) i.status = Status::Unset;
        }
    }
    return out;
}

int Item::level() const {
    switch (kind) {
        case Kind::Detection: return status == Status::Allowed || status == Status::Restored || status == Status::Failed || status == Status::Detected ? 3 : 2;
        case Kind::Exclusion: if (status == Status::Unset) return 1;
            if (status == Status::Taken) return 2;
            return name == "Allowed threat" || name == "Ignored severity" || (path.size() <= 4 && path.size() > 1 && path[1] == ':') ? 3 : 2;
        case Kind::Protection: return status == Status::Off || status == Status::Stopped ? 3 : status == Status::Blocked ? 2 : 1;
    }
    return 1;
}

}
