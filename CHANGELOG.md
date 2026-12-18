# Changelog

All notable changes to gowild are documented here.

## [3.3.1] - 2026-12-19

### Fixed
- Storage benchmark (`-StorageTest` / `-Benchmark`) now initializes the built-in native helper before reading, so unbuffered `FILE_FLAG_NO_BUFFERING` read mode is actually used instead of silently falling back to page-cached buffered reads.
- `-Elevate` no longer treats `-TestDrive` as a path parameter (drive letters such as `D` stay drive letters instead of becoming `<cwd>\D`).
- `ReadSequentialNoBuffering` in both helpers now throws on mid-file read errors instead of silently returning partial data.
- Stage 4 sequential throughput uses decimal MB/s (1e6) consistently with the storage benchmark instead of binary MiB/s labelled MB/s.
- `Write-EventSection` detects no-matching-event results via `FullyQualifiedErrorId` (`NoMatchingEventsFound*`) instead of the wrong HRESULT/English-only text.
- Native command quoting now handles empty arguments, quotes and trailing backslashes correctly; ADB/process handles are disposed.
- Storage probe free-space guard runs before the 64 MiB probe; probe failures return 0 MB/s so the fallback size rule is used.
- GPU `AdapterRAM` 32-bit cap check uses the actual uint32 maximum; `net.exe` localgroup fallback uses the localized Administrators group name; `SetupType=0` falls back to `InstallationType`; software uninstall `SystemComponent` parsing is exception-safe.
- `-PassThru` errors and all exported data are redacted under `-Redact`; dynamic redaction terms reject generic/report-reserved words, and CSV exports neutralize spreadsheet formula prefixes.
- Clarified README/PARAMETER docs for benchmark switches and NAND Maker; corrected read-only/passive wording and installer README examples.

### Security / installers
- Remote installers require HTTPS (plaintext `http://` base URLs are rejected) and verify downloaded `gowild.ps1` against `SHA256SUMS`; TLS 1.2 is added via bitwise OR so newer TLS versions are not overwritten.
- `install.ps1 -Uninstall` only removes known gowild files when install markers exist, refuses unsafe paths, leaves unexpected files untouched, and returns instead of calling `exit` when run in-memory.
- README zero-install instructions use direct HTTPS GitHub URLs (removed the `is.gd` short-link redirect path).
- CI now runs PSScriptAnalyzer on `install.ps1` too, validates benchmark logs for buffered fallback and missing scores, and runs a Stage 4 direct-I/O smoke test (`GowildDirectIO`) on both Windows PowerShell 5.1 and PowerShell 7.

## [3.3.0] - 2026-12-18

### Fixed
- Installed `gowild` command now works under Windows PowerShell's default `Restricted` execution policy: the installer places the script as `gowild-core.ps1` (so typing `gowild` resolves to `gowild.cmd`, which launches PowerShell with `-ExecutionPolicy Bypass` instead of selecting `gowild.ps1` directly). Old `gowild.ps1`/`gowild.ps1.cmd` are removed on reinstall; `gowild.ps1.cmd` is no longer recreated.
- One-line installer avoids `iex` (downloads `install.ps1` to a temp file and runs it with `-ExecutionPolicy Bypass`), reducing AMSI/Defender friction.
- `-Uninstall` now removes PATH entries that have a trailing backslash.
- `-Sections Stage1,Stage2,Stage3` works with the installed `gowild` command and `-File` invocation (comma-separated strings are split and validated manually instead of failing `[ValidateSet]` under `-File` parsing).
- Running without Administrator privileges no longer aborts the audit: gowild prints a warning and continues with reduced telemetry, so the documented `gowild` quick start and non-elevated benchmark modes work without UAC. Metadata records the actual elevation state.
- `-Redact`: serials and product keys are fully masked (no first/last character fragments), IP addresses are fully replaced (no `/16` prefix retained), UUID/GUID, MAC and IPv4 fallbacks apply to free text, generic `user`/`admin` terms are skipped, Autopilot tenant domains are masked, and Bluetooth output lists radio adapters rather than paired personal device names.
- Storage probe failures are detected (written byte count and file length verified) and report `0 MB/s` so the fallback size rule is used instead of selecting 5 GiB from a near-zero timer.
- CPU stress helper computes throughput from actual elapsed wall time rather than nominal integer seconds; RAM bandwidth is reported in decimal MB/s with a JIT warm-up copy; `CPU_SCORE_CAP` aligned with macwild at 60 Gops/s.
- Duplicate `Drive Serial` / `Serial Number` row removed from Stage 2 disk output.
- Critical findings now produce exit code `3` in file-based runs (matching macwild/droidwild); fatal errors still exit `1`, clean/warning runs exit `0`.

### Added
- One-line fresh-machine install: `install.ps1` auto-detects when run without local files (e.g. via `iwr .../install.ps1 -UseBasicParsing | iex`) and downloads `gowild.ps1` + `gowild.cmd` from GitHub automatically. gowild needs no other external runtime files (PowerShell built-ins + in-memory C# helpers); README now documents the one-line install.

### Changed
- Storage benchmark size is now automatic by detected storage type: HDD 256 MiB (under 500 MB), eMMC 1024 MiB (1 GiB), UFS 3072 MiB (3 GiB), NVMe 5120 MiB (5 GiB). Other/unknown storage runs a 64 MiB write probe and scales file size by probe speed. `-StorageSize` remains an optional manual override.
- Added drive detail reporting in Stage 2 Storage Drives and Storage Speed Test output: drive type, model, serial, NAND maker (when exposed), controller, vendor and firmware.
- Auto-named reports from `-OutputDir` (or directory-valued path params) are now named `<DEVICE_NAME>_<YYYYMMDD_HHMMSS>.<ext>` instead of `gowild_<DEVICE_NAME>_<YYYYMMDD_HHMMSS>.<ext>`; the device name is still `REDACTED` when `-Redact` is used.
- README/docs modernized: removed draft publishing notes, clarified non-admin behavior and opt-in benchmark modes, documented exit codes; CI validates `install.ps1` parse/ASCII, smoke report JSON and redaction flag, and runs a benchmark smoke test.

## [3.2.0] - 2026-12-16

### Added
- Test-only benchmark modes: `-StorageTest` (2 GiB temp file, WriteThrough write + unbuffered read, default `-StorageSize 2G`), `-RamTest` (RAM stats, .NET copy-bandwidth benchmark, pattern/copy integrity check), `-StressTest` (default 30 s all-core CPU stress, early/late throughput stability, optional thermal-zone temp) and `-Benchmark` (all three tests).
- Built-in C# benchmark helper compiled in memory via Add-Type (no package install needed); RAM/CPU work across Windows PowerShell 5.1 / 7+.
- Shared score scale (Excellent/Very Good/Good/Average/Below Average/Bad), component scores and overall device score; reference anchors MacBook Air M2 = 57 (Good), Samsung Galaxy S20 5G (Android 16) = 42 (Average).
- GPU stress intentionally skipped (marked Skipped in reports); README quick-start benchmark lines, options, score scale and hardware-condition suggestions.

## [3.1.0] - 2026-12-14

### Changed
- Repositioned gowild for checking **new, used and refurbished Windows machines** (script synopsis/description, README overview and a new "Built for new, used and refurbished machines" section, repository description/topics).
- Published as a GitHub Release with the runnable `gowild.ps1` (plus `gowild.cmd` and `install.ps1`) attached as release assets.

## [3.0.9] - 2026-12-14

### Fixed (self-review pass)
- In-memory early returns (non-elevated one-liner, `-ListSections`) no longer leave the caller's PowerShell thread culture switched to invariant; the invariant culture is now applied only after pre-flight checks pass, and restored in `finally`.
- Wi-Fi capabilities no longer list non-standard trailing tokens such as `802.11w`; only known standards (a/b/g/n/ac/ax/be) are mapped and anything else in the `netsh` text is ignored.
- `Write-KV` label width increased from 38 to 44 so long labels (`VBS / Memory Integrity / Credential Guard`, `Defender Signatures / ASR / Exclusions`) stay aligned.
- GPU class-registry root scanning no longer drops a root if resolving its registry name fails; it falls back to the literal path for de-duplication.
- Present-device summary labels devices without a PnP class as `Unknown` instead of producing an empty `=N` group.
- Redaction term sorting is cached and invalidated only when a new term is registered, avoiding a sort per emitted string in `-Redact` runs.
- Removed an unused provider-cache global left over from v3.0.7.

## [3.0.8] - 2026-12-14

### Fixed (second external review)
- 4K random IOPS (`-IopsTest`): the file handle and aligned buffer are now opened/allocated once per run and the 8 s / 10 000 op budget is enforced inside `ReadRandomNoBuffering`, removing per-batch `VirtualAlloc`/`CreateFile` overhead from the measured IOPS.
- `-Redact`: a final pass now re-applies `Protect-Text` to every stored log line and finding in `finally`, so terms registered late (tenant, custom local accounts, printer/share names) are masked retroactively in the log and HTML `<pre>` block as well as in JSON/CSV.
- Sequential read benchmark: a zero-byte read pass is now reported as `Failed (read pass returned 0 bytes)` with `ReadMBs`/`ReadSeconds` left null, instead of substituting the test size and printing a bogus multi-GB/s result.
- `net localgroup administrators` fallback keeps account/group names containing spaces (for example `Domain Admins`) and only drops the trailing status line.
- GPU class-registry root deduplication now compares resolved registry paths (`HKEY_LOCAL_MACHINE\...`) so `CurrentControlSet` and `ControlSet001` are not scanned twice.
- Removed the dead `ToString` property probe for scheduled-task state.

## [3.0.7] - 2026-12-14

### Security / privacy fixes (from external code review)
- `-Redact` now masks far more than serials: hostname, user/domain names, user-profile paths (`C:\Users\<name>`), custom local account names, tenant name, domain, URLs (MDM etc.), SIDs, and discovered printer/share names — applied to console, log, JSON, HTML, CSV and `-PassThru` output via a text-level filter plus a deep scrub of exported structured data.
- README/help now state plainly that without `-Redact` the full OEM Windows key (`OA3xOriginalProductKey`) and all identifiers are printed, and list what redaction does not guarantee (software titles, device models, service/task names, event-log messages).

### Fixed
- Defender false WARNING: when a third-party antivirus is active or Defender runs in `AMRunningMode` Passive/EDR Block/Not supported, the finding is now INFO (and the mode is shown) instead of claiming real-time protection is disabled.
- Organizationally managed devices (Entra/MDM/Autopilot) now produce an INFO finding instead of WARNING, so a healthy corporate PC no longer gets an overall WARNING just for being managed.
- Optional `-IopsTest` 4K random read now uses unbuffered direct I/O (`FILE_FLAG_NO_BUFFERING` + `SetFilePointerEx` + aligned buffer) instead of buffered reads, so it is not inflated by the Windows page cache.
- ATA SMART attribute 194 (temperature) raw value is masked to its low byte instead of printing the packed min/max value.
- Local Administrators audit falls back to parsing `net localgroup administrators` if `Get-LocalGroupMember` fails (for example an orphaned SID), instead of marking every account as non-admin.

### Performance
- Removed the full `Get-WinEvent -ListProvider` enumeration; missing providers are detected lazily only when a per-provider query fails.
- `Win32_PnPEntity` is queried once in `Initialize-Context` and reused for the chipset hint, PCI summary and Device Manager problem list; `Win32_PnPSignedDriver` is collected once and only when the Extra section runs.

### Docs / CI
- Documented temporary files (benchmark file, battery-report XML, Add-Type compiler temp files) and corrected `-Deep` docs (default `All` already includes Extra; `-Quick` skips it); version examples updated.
- CI now enforces that `gowild.ps1` is pure ASCII (byte check), in addition to parsing and PSScriptAnalyzer.

## [3.0.6] - 2026-12-14

### Changed (polish from the second real-machine run)
- BIOS virtualization now shows `In use (hidden by hypervisor)` instead of a misleading `VT=False` when Hyper-V/VBS is active (Windows hides the raw flag in that case).
- GPU VRAM source label only says `(32-bit capped)` when the WMI AdapterRAM value actually hit the 4 GB cap; otherwise it reads `WMI AdapterRAM`.
- Monitor EDID serials that are all zeros are treated as `Not Exposed` instead of printing `0`.
- Audio device line uses `Name [Manufacturer]` formatting (no doubled parentheses).

## [3.0.5] - 2026-12-14

### Fixed (from a real Windows 11 laptop test run)
- Battery health fallback: `powercfg /batteryreport /xml` parsing now reads child elements as well as attributes, so DesignCapacity, FullChargeCapacity, CycleCount, Id and SerialNumber are populated instead of 0/N/A. The stray `Invoke-Native` result table printed under "Battery Health" is gone, and the battery report timeout is reported clearly.
- Sleep states: only the "available" block of `powercfg /a` is parsed, so S0 Modern Standby and S1/S2/S3 are no longer listed at the same time.
- Locale display no longer empty: the original culture/UI culture is captured before the script switches itself to invariant formatting.
- Boot mode is inferred as UEFI when `PEFirmwareType` is missing but Secure Boot reports Enabled/Disabled.
- "Latest Installed Update" now prefers feature/cumulative/security updates over Defender definition updates (KB2267602).
- Install Type falls back to the registry `InstallationType` (for example `Client`) when `SetupType` is absent.
- Battery wear formatting no longer prints `N/A% wear`.

### Added
- Built-in self-timing: every banner and section head is timed, and the scorecard shows the six slowest steps (also exported in JSON under `Summary.Timings`), making slow hardware probes easy to identify without external tools.

## [3.0.4] - 2026-12-14

### Fixed
- Native command execution is now timeout-bounded and kills unresponsive processes. This fixes the long pause after the "Hyper-V VMs" line: `wsl.exe --list --verbose` is capped at 8 s and reported as `Timed out after 8 s (wsl.exe did not respond)` instead of hanging.
- Timeouts added for every other external probe too: `powercfg` (8-10 s, battery report 40 s), `netsh` (10 s), `dsregcmd` (15 s), `fsutil` (10 s).

## [3.0.3] - 2026-12-14

### Fixed
- Event-log categories whose providers are not registered on the machine (for example `BugCheck` or `iaStorA` on a clean install) are skipped silently and reported as `0 events` instead of a provider query note.

## [3.0.2] - 2026-12-14

### Fixed (found by the first real Windows CI run)
- Event-log forensics now queries each provider separately and skips providers that are not registered on the machine, instead of failing the whole category when one provider name (for example `BugCheck` or `iaStorA`) is absent.
- Device Manager findings fall back to the PNP device ID (or "Unknown device") when a device has no `Name` instead of printing `N/A`.
- File-based runs now finish with an explicit `exit 0` (or `exit 1` on a fatal error), so stray native command exit codes can no longer make the script appear to fail after a successful audit.

## [3.0.1] - 2026-12-14

### Fixed
- Zero-install in-memory execution (`iex (irm <raw-url>)` / `[scriptblock]::Create(...)`) no longer calls `exit` when the script is not elevated or is asked for `-ListSections`/`-Elevate`; it now returns cleanly so the user's PowerShell window is never closed. File-based runs keep their exit codes.

### Changed
- Documentation: added the one-line zero-install command; clarified that the default `All` selection already includes the Extra section (`-Quick` skips it, `-Deep` is kept as an explicit request).

## [3.0.0] - 2026-12-14

First public release as **gowild** (renamed from `SystemAuditAndDriveTest.ps1`, originally v2.0.0).

### Added
- `gowild.cmd` launcher shim and `install.ps1` so the tool runs by typing `gowild`.
- New parameters: `-Sections`, `-OutputDir`, `-HtmlPath`, `-CsvPath`, `-IopsTest`, `-Deep`, `-Quick`, `-NoPrompt`, `-EventDays`, `-TopEvents`, `-TopSoftware`, `-UpdateAgeDays`, `-NoColor`, `-ListSections`, `-PassThru`; `-ExportJson` kept as an alias of `-JsonPath`.
- **Extra** deep-detail section (`-Deep`): installed software, startup programs, services, third-party/unsigned drivers, scheduled tasks, listening ports, DNS/routes/SMB shares, printers, Hyper-V/WMI, WSL, security hardening, ATA SMART attributes, live performance snapshot, present-device summary.
- HTML report (self-contained, escaped) and flat CSV export.
- Windows Update history lookup through the Windows Update COM API, with update-age warning.
- System detail in Stage 1: install type, timezone/locale, memory usage, page file, crash-dump mode, RDP state, long-path support, Defender ASR rule count and exclusions, Credential Guard.
- BitLocker warning for any volume that is not fully protected or is suspended.
- Storage latency warning (>10 s max), temperature warning at 60 °C and critical at 70 °C.
- Optional bounded 4K random-read IOPS test in Stage 4 (`-IopsTest`).
- Repository files: README, CHANGELOG, LICENSE (MIT), `.gitignore`, PSScriptAnalyzer settings, GitHub Actions CI workflow.

### Fixed
- `-Elevate` relaunch now passes arguments through an encoded command (arrays such as `-Sections` work), preserves the working directory, resolves output paths to absolute paths, and keeps the elevated window open with `-NoExit`.
- Stage 4 failures (unwritable path, unknown drive, UNC/free-space issues) are caught and reported as skipped instead of aborting the scorecard and JSON summary.
- GPU VRAM registry lookup now uses `CurrentControlSet` (with fallbacks) instead of hardcoded `ControlSet001`; `qwMemorySize` byte arrays shorter than 8 bytes are ignored safely.
- Removed non-existent `ReadBytesTotal`/`WriteBytesTotal` counter lookups; labels clarify what the controller actually exposes.
- `TemperatureMax` labelled as controller-rated maximum, not recorded peak.
- Event-log queries no longer depend on the English "No events were found" message; HResult is used and clean logs report `0 events`.
- Sleep-state (`powercfg /a`) and Wi-Fi standards (`netsh wlan show drivers`) parsing is locale-independent.
- `MSFT_PhysicalDisk.DeviceId` compared as a string (no `[int]` cast failure on virtual/Storage Spaces disks).
- Disk health severity mapping: `Warning` → WARNING, `Unhealthy` → CRITICAL, unknown → INFO (no false CRITICAL on USB bridges).
- `Convert-EdidString` stops at the NUL terminator.
- Form-factor map no longer labels SMBIOS `0` as "Soldered".
- Battery chemistry decoded to a readable name.
- Read benchmark computes MB/s from bytes actually read (direct-I/O helper now returns byte count).
- `Get-Smart`-style ATA SMART parsing added for SATA drives.
- Fixed PowerShell 7.7 regression compatibility: no bare `@($list)` on `List[object]`.
- StrictMode: safe property access helpers everywhere; empty sections print `(none found)`; table formatter truncates long cells and aligns columns consistently; `Write-KV` key width increased to 38.
- Output file names hide the hostname when `-Redact` is used.
- Battery report temporary XML uses a random file name.

### Changed
- Script is Windows-only (explicit guard).
- Invariant-culture formatting for deterministic logs and exports.
- Tables truncate long cells to keep lines readable.

## [2.0.0] - prior
- Original `SystemAuditAndDriveTest.ps1` (four stages + scorecard) as described in the earlier conversation.
