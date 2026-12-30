// Windows side: reading this PC's Defender records, or copied files.
#pragma once
#ifndef UNICODE
#define UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <string>
#include <vector>
#include "../core/defender.hpp"

std::wstring widen(const std::string& s);
std::string narrow(const std::wstring& s);

struct Loaded {
    std::vector<dv::Item> items;
    std::vector<std::wstring> notes;         // things that could not be read
    std::wstring error;
};
std::wstring defenderFolder();               // C:\ProgramData\Microsoft\Windows Defender
extern const wchar_t* DEFENDER_LOG;
LONG openKey(const std::wstring& key, HKEY* k);   // under HKLM, also if only a backup program may read it

Loaded loadPC();
Loaded loadPath(const std::wstring& path);   // MPLog, detection history, quarantine entry, .evtx or a folder with them
