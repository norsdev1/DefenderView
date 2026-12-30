// Reads what Defender leaves behind (MPLog, detection history, quarantine, event log) into facts, and joins them into one list.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace dv {

enum class Kind { Detection, Exclusion, Protection };
enum class Status { None, Detected, Cleaned, Quarantined, Removed, Allowed, Blocked, Failed, Gone, Restored, Purged, Active, Taken, Unset, Off, On, Stopped };
const char* statusName(Status s);
typedef std::vector<std::pair<std::string, std::string>> Fields;

// One thing one source says. Times are FILETIME, UTC; 0 = the source keeps no time.
struct Fact {
    Kind kind = Kind::Detection; Status status = Status::None;
    uint64_t time = 0;
    std::string name, path, what, source;        // what: the line for the timeline
    Fields fields;
};
struct Step { uint64_t time; std::string what, source; };
struct Item {
    Kind kind = Kind::Detection; Status status = Status::None;
    uint64_t time = 0, first = 0;                // newest and oldest time
    std::string name, path;
    std::vector<Step> steps; int count = 0;      // newest first; count can be higher than the kept steps
    Fields fields;                               // every different value once
    int level() const;                           // 1 normal, 2 look closer, 3 important
    std::string get(const char* key) const { for (auto& f : fields) if (f.first == key) return f.second; return ""; }
};
std::vector<Item> merge(std::vector<Fact> facts, bool live);   // live: exclusions that are not in the registry are no longer set

// ---------- text
std::string lower(std::string s);                              // ASCII only
std::string trim(const std::string& s);
std::string leaf(const std::string& path);
std::string toUtf8(const std::string& bytes);                  // UTF-16 with or without BOM, or UTF-8
std::string utf8(const char* utf16, size_t bytes);             // stops at the first zero
uint64_t fileTime(int y, int m, int d, int h, int mi, int s, uint64_t frac = 0);
uint64_t isoTime(const std::string& t, size_t* used, bool* zoned);   // 2026-12-30T05:25:01.123Z, +03:00 or without a zone

typedef std::map<std::string, std::string> Drives;             // "\device\harddiskvolume3" -> "C:"
std::string cleanPath(std::string p, const Drives& d);         // \Device\HarddiskVolume3\x and \\?\C:\x -> C:\x
bool isPath(const std::string& p);

// ---------- sources
// written: when the file was last changed; offset: local time - UTC. Both are only used for logs that write no time zone.
std::vector<Fact> parseLog(const std::string& bytes, const std::string& file, Drives drives, uint64_t written, int64_t offset);
bool isLog(const std::string& bytes);

bool parseHistory(const std::string& bytes, const std::string& file, std::vector<Fact>& out);      // DetectionHistory\<n>\<GUID>
bool parseQuarantine(const std::string& bytes, const std::string& file, std::vector<Fact>& out);   // Quarantine\Entries\<GUID>
std::string rc4(std::string data);

struct Event {
    int id = 0; uint64_t time = 0;
    std::string channel;
    Fields data;
    std::string get(const char* name) const { for (auto& d : data) if (d.first == name) return d.second; return ""; }
};
Event parseEvent(const std::string& xml);
void eventFacts(const Event& e, std::vector<Fact>& out);

// A Defender setting as key\value and number. False if it is not worth showing. on: the value is set, not deleted.
bool settingFact(const std::string& key, uint32_t data, bool on, Fact& out);

// "file:C:\a;process:pid:4,..." -> one fact for every file, or one for the best of the rest
void addDetection(const Fact& base, const std::string& resources, const Drives& d, std::vector<Fact>& out);
Status actionStatus(int id);                                   // Defender's action numbers

}
