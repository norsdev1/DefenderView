# DefenderView

**English** · [Türkçe](README.tr.md)

DefenderView shows in one list what Microsoft Defender caught or blocked, what it was told to leave alone, and when its protection was turned off or on. It only reads: it changes no setting and restores no file. It is made for manual PC checks in FiveM and other games.

made by Nors

## Use
Run `build\DefenderView.exe`. Windows asks for administrator rights, because Defender's files are protected. It needs Windows 10 or 11, 64-bit, and nothing else.

## What it reads
| Source | What it gives |
|---|---|
| Event log | Detections and what was done about them, exclusions that were added or removed, protection turned off or on |
| Protection history | Detections with hashes, user, process and download address |
| Quarantine | Name, path, time and SHA1 of quarantined files. The files themselves are not opened |
| Registry | Exclusions and allowed threats that are set now |
| MPLog | Older detections, blocked files, command lines that are a threat, older exclusions |

The same detection or exclusion is one row. The details show every record with its time and source.

## Good to know
- Files and programs Defender only looked at are not shown. For programs that ran, use a BAM or Prefetch viewer.
- Exclusion status: **Active** is set now, **Removed** was deleted according to the event log, **Not set now** is only known from MPLog.
- A red or yellow row is a reason to look closer, **not proof**. Games and tweak tools also ask for exclusions.

## Defender Bypass
This button looks for signs that Defender was turned off or its records were deleted: real-time and tamper protection, the service, policies, exclusions, allowed threats, deleted protection history, missing MPLog, and a cleared, deleted or turned off event log. FAIL is a clear sign, WARN means look closer.

## Controls
- Double-click a row for its details, X or Esc closes them. Right-click to copy, open the folder or search the hash on VirusTotal.
- To read copied files, drop an MPLog, a protection history or quarantine file, an `.evtx` or a folder on the window. `DefenderView.exe <path>` does the same. **Back to this PC** goes back.
- Keys: F5 refresh · Ctrl+F search · Ctrl+C copy the row · Enter details · arrows, PgUp, PgDn, Home, End move · Esc close.

If the program closes unexpectedly it writes `DefenderView-error.txt` next to the exe.

## Build
No outside libraries, only parts of Windows. With MinGW-w64: `build.bat` (Windows) or `./build_mingw.sh` (Linux).

- `src/core`: reading and joining the records. `tests/run_tests.sh` tests it.
- `src/win`: event log, registry, files, bypass checks and the window.
