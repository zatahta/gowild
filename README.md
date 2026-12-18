# gowild

**gowild** is a read-only Windows audit, hardware inventory, diagnostics and drive-benchmark tool that runs from a single PowerShell script — **built to check new, used and refurbished Windows machines** before you buy, sell or deploy them.

Type `gowild` (or `.\gowild.ps1`) on any Windows PC and get a complete, cleanly formatted report of the machine: hardware, firmware, health telemetry, security posture, updates, storage endurance, battery wear, event-log forensics and a drive speed test. No installations, no agents, no telemetry sent anywhere.

## Built for new, used and refurbished machines

Whether you are buying a second-hand laptop, reselling a refurbished desktop, or validating a batch of new stock, gowild gives you the evidence a quick "About this PC" screen never shows:

- **Battery honesty** — design vs full-charge capacity, wear percentage and cycle count, so a "like new" laptop with a worn battery is obvious.
- **Storage truth** — NVMe/SATA/SMART wear, power-on hours, temperature, latency, media errors and a real unbuffered read / write-through write speed test (no RAM-cache illusions).
- **Stability history** — last 30 days of Kernel-Power 41 resets, BugCheck/BSOD events, WHEA hardware errors, disk/NVMe/NTFS controller errors and GPU driver resets, plus minidump/MEMORY.DMP presence.
- **Licensing & locks** — Windows activation status, license channel, OEM firmware key (OA3x), TPM version, BitLocker status, and whether the device is Entra ID / MDM / Autopilot managed (a real risk when buying "unlocked" used machines).
- **Security baseline** — Secure Boot, boot mode (UEFI/Legacy), VBS/HVCI/Credential Guard, Defender mode/exclusions, firewall profiles, pending reboot and update age.
- **True hardware specs** — real GPU VRAM via `qwMemorySize`, RAM type/speed/slots from SMBIOS, CPU caches and clocks, NVMe PCIe link speed/width, EDID monitor model/serial/size, battery chemistry.
- **Deep check (`-Deep`, part of `All`)** — installed software, startup entries, services, third-party/unsigned drivers, scheduled tasks, listening ports, SMB shares, printers, Hyper-V/WSL, security hardening, existing hardware details and live load.
- **Shareable proof** — one command writes `.log`, `.json`, `.html` and `.csv`; add `-Redact` to mask serials, hostname, user names, keys and other identifiers before sending a report to a buyer, seller or client.

> Audit mode is a fast, repeatable, read-only "is this machine healthy and what is it really?" check. Stress/benchmark testing is opt-in via the benchmark switches; GPU stress is intentionally omitted.

```
gowild                 # full audit, interactive drive test
gowild -Deep           # full deep audit (non-redacted, real identifiers)
gowild -Deep -Redact   # plus software/services/drivers/SMART, identifiers masked
gowild -OutputDir C:\Reports             # non-redacted reports (.log/.json/.html/.csv)
gowild -Redact -OutputDir C:\Reports     # redacted reports (identifiers masked)
gowild -StorageTest    # auto-sized storage speed test + score
gowild -RamTest        # RAM bandwidth + integrity pattern test + score
gowild -StressTest     # 30s all-core CPU stress test + score
gowild -Benchmark      # storage + RAM + CPU tests + overall device score
```

---

## Highlights

- **Passive audit by default; opt-in benchmarks.** Audit mode only reads system state. Benchmark switches (`-StorageTest`, `-RamTest`, `-StressTest`, `-Benchmark`) opt in to a temporary storage write test, RAM copy/pattern test and CPU stress test (GPU stress is intentionally skipped). The only writes are temporary benchmark/battery-report files (deleted in `finally`) and reports you request.
- **Works on Windows PowerShell 5.1 and PowerShell 7+.** Pure ASCII, fixed-width tables (no truncated columns), UTF-8 logs without ANSI noise.
- **Six sections:** Stage 1 (OS/security), Stage 2 (hardware), Stage 3 (admin diagnostics), Stage 4 (drive benchmark), Extra (deep detail), Summary (scorecard).
- **Deep extras (`-Deep`):** installed software, startup programs, services, third-party/unsigned drivers, scheduled tasks, listening ports, DNS/routes/SMB shares, printers, Hyper-V/WSL, security hardening, ATA SMART attributes, live performance snapshot.
- **Fixes for real-world pitfalls:**
  - GPU VRAM read from `HardwareInformation.qwMemorySize` via `CurrentControlSet` (bypasses the 4 GB `AdapterRAM` cap)
  - RAM type from `SMBIOSMemoryType` and speed from `ConfiguredClockSpeed`
  - Unbuffered `FILE_FLAG_NO_BUFFERING` read pass + `FileOptions.WriteThrough` write pass (no page-cache illusion)
  - Locale-independent parsing for `powercfg` sleep states and Wi-Fi standards
  - Windows Update history via the WU COM API (not just `Get-HotFix`)
  - Non-English Windows friendly event-log handling
  - `-Elevate` relaunch via encoded command, keeping the elevated window open and preserving relative paths
- **Safe sharing:** `-Redact` fully masks serial numbers, product keys, MAC and IP addresses, and masks UUIDs/GUIDs, hostname, user/domain names, profile paths, custom local account names, Autopilot tenant domains, printer/share names, SIDs and URLs in console, log, JSON, HTML and CSV.

---

## Requirements

| | |
|---|---|
| OS | Windows 10 / 11 / Server 2016+ (64-bit or 32-bit) |
| PowerShell | Windows PowerShell 5.1 or PowerShell 7+ |
| Privileges | Administrator recommended for full telemetry (SMART, BitLocker, TPM, event logs). Without elevation gowild warns and continues with reduced telemetry; use `-Elevate` to relaunch via UAC. The installer itself needs no admin rights. |
| Network | **Not required** — gowild never calls the internet |

---

## Benchmark tests & score scale

Benchmark flags run only the requested tests (not the full audit); reports can still be exported with `-OutputDir`. GPU stress is intentionally **not** included (no app/tool install required). Storage tests use a temp file in the system temp folder, deleted after the test; CPU/RAM helpers are built in (C# compiled in memory via .NET, no external package needed).

| Score | Rating |
|---|---|
| 85-100 | Excellent |
| 70-84 | Very Good |
| 55-69 | Good |
| 40-54 | Average |
| 25-39 | Below Average |
| 0-24 | Bad |

**Reference scores:** MacBook Air M2 (8 GB, macOS 27.2.1): **57 (Good)** · Samsung Galaxy S20 5G (Android 16): **42 (Average)**. Scores are a relative performance index calibrated against those reference devices; compare devices using the same flags/tool.

### Automatic storage test size & drive details

`-StorageTest` (and the storage test in `-Benchmark`) detects storage type for the target drive and picks temp-file size automatically: HDD 256 MiB (under 500 MB), eMMC 1024 MiB (1 GiB), UFS 3072 MiB (3 GiB), NVMe 5120 MiB (5 GiB). For any other/unknown type a 64 MiB write probe picks 256/1024/3072/5120 MiB by speed (< 80 / < 250 / < 700 / ≥ 700 MB/s). Temporary test and probe files are deleted after testing; `-StorageSize` remains an optional override.

Drive detail reporting now lists **Drive Type, Drive Model, Drive Serial, NAND Maker (`N/A` — not exposed by Windows), Drive Controller, Vendor and Firmware** in both the Storage Drives inventory (Stage 2) and the Storage Speed Test output. Serial numbers still honor `-Redact`.

Other useful checks: `gowild -Deep` (SMART/wear, RAM slots/speed, battery health, event logs) and run benchmarks while charging to spot thermal throttling.

## Quick start

### Option A — install the `gowild` command (recommended)

Fresh Windows machine with no repo downloaded — one-line install (downloads `gowild.ps1` + `gowild.cmd` from GitHub, adds `gowild` to PATH):

```powershell
powershell -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; $p=Join-Path $env:TEMP 'gowild-install.ps1'; iwr 'https://raw.githubusercontent.com/zatahta/gowild/main/install.ps1' -OutFile $p -UseBasicParsing; & powershell -ExecutionPolicy Bypass -File $p"
```

Or clone first and install locally:

```powershell
git clone https://github.com/zatahta/gowild.git
cd gowild
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Open a **new** terminal window and type:

```
gowild
```

`install.ps1` installs the core script as `gowild-core.ps1` plus the `gowild.cmd` shim (with `-ExecutionPolicy Bypass`) into `%LOCALAPPDATA%\Programs\gowild` and adds that folder to your user `PATH`. Remote installs require HTTPS and verify the downloaded script against `SHA256SUMS` before installing. No admin rights are needed for installation; for full telemetry run `gowild -Elevate` or start from an elevated terminal. `-Uninstall` only removes known gowild files (unexpected files in the folder are left untouched). To remove it later:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

### Option B — run the script directly

From PowerShell (elevated recommended for full telemetry):

```powershell
powershell -ExecutionPolicy Bypass -File .\gowild.ps1
```

From Command Prompt:

```
powershell -ExecutionPolicy Bypass -File .\gowild.ps1 -Deep -Redact
```

If you forget to elevate, gowild prints a warning and continues with reduced telemetry; add `-Elevate` to trigger a UAC prompt automatically (the elevated window stays open when the audit ends). Benchmark switches can be run without elevation.

### Option C — zero install, run straight from the internet

Open an **elevated** PowerShell window on any Windows PC and run the script directly from GitHub over HTTPS (no short-link redirects):

```powershell
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$s = (Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/zatahta/gowild/main/gowild.ps1').Content
& ([scriptblock]::Create($s))
```

For script-block flags such as `-Redact -OutputDir C:\Reports` without `iex`, use the verified installer in Option A or download the script from a pinned release.

That downloads the latest `gowild.ps1` into memory and runs the full audit (Stage1-4 + Extra + Summary). No files are installed, nothing is left on disk except the reports you ask for. It prompts for the drive-test target; press Enter for the default or `S` to skip.

To pass flags (for example `-Redact`, `-OutputDir`, `-NoPrompt`):

```powershell
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/zatahta/gowild/main/gowild.ps1'))) -Redact -OutputDir C:\Reports
```

For full telemetry start from an elevated shell (`-Elevate` needs a script file on disk, so it cannot relaunch an in-memory one-liner). In-memory runs never close your PowerShell window on error.

---

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Sections` | string[] | `All` | Sections to run: `All, Stage1, Stage2, Stage3, Stage4, Extra, Summary` (`All` includes Extra) |
| `-LogPath` | string | — | Plain-text log file (or folder for an auto-named file) |
| `-JsonPath` (alias `-ExportJson`) | string | — | Structured JSON export |
| `-HtmlPath` | string | — | Self-contained HTML report |
| `-CsvPath` | string | — | Flat CSV of every collected value |
| `-OutputDir` | string | — | Generates auto-named `.log`, `.json`, `.html`, `.csv` here |
| `-StorageTest` | switch | off | Test-only mode: auto-sized temp-file storage speed test (write WriteThrough + read unbuffered) with score |
| `-StorageSize` | string | auto | Optional storage test size override (`2G`, `2048M` or `2048`; 64-16384 MiB). Default auto by storage type |
| `-RamTest` | switch | off | Test-only mode: RAM stats + copy bandwidth + pattern integrity check with score |
| `-StressTest` | switch | off | Test-only mode: all-core CPU stress test with stability check and score |
| `-StressSeconds` | int | `30` | CPU stress duration in seconds (5-600) |
| `-Benchmark` | switch | off | Runs storage + RAM + CPU tests and reports overall device score |
| `-TestDrive` | string | — | Benchmark drive letter, e.g. `D` (skips prompt) |
| `-TestPath` | string | — | Benchmark folder (skips prompt) |
| `-TestSizeMB` | int | `1024` | Benchmark file size in MB (16–65536) |
| `-SkipSpeedTest` | switch | off | Skip Stage 4 |
| `-IopsTest` | switch | off | Add a bounded 4K random-read pass (≤ 8 s, 10 000 ops) |
| `-Deep` | switch | off | Explicitly request the Extra section (already included in `All`) |
| `-Quick` | switch | off | Skip the Extra section for a shorter run |
| `-NoPrompt` | switch | off | Never prompt; skip the benchmark unless `-TestDrive`/`-TestPath` is given |
| `-EventDays` | int | `30` | Event-log lookback window |
| `-TopEvents` | int | `5` | Events printed per category |
| `-TopSoftware` | int | `40` | Installed programs listed in Extra |
| `-UpdateAgeDays` | int | `60` | Warn when the newest update is older than this |
| `-Redact` | switch | off | Mask serials, UUIDs/GUIDs, MACs, IPs, product keys, host/user paths, tenant/domain, paired BT names |
| `-Elevate` | switch | off | Relaunch via UAC when not elevated |
| `-NoColor` | switch | off | Plain output (also honors `NO_COLOR`) |
| `-ListSections` | switch | off | Print sections and exit |
| `-PassThru` | switch | off | Emit the audit object to the pipeline |

---

## Sections

| Section | What it reports |
|---|---|
| **Stage1** | Hostname, user, OS edition/build, kernel, uptime, install type, timezone/locale, manufacturer/model/serial/UUID, BIOS, boot mode, partition style, Secure Boot, power plan, battery state, sleep states, fast startup, memory usage, page file, crash-dump mode, domain/Entra/MDM/Autopilot, VBS/HVCI/Credential Guard, Defender status/ASR/exclusions, firewall profiles, latest Windows Update + age, pending reboot, RDP, long paths |
| **Stage2** | CPU (cores, clocks, socket, cache), motherboard, RAM per module (type, form factor, configured/rated speed, serial), storage drives (bus, serial, firmware, health, partition style, volumes, NVMe PCIe link), GPUs (true VRAM, driver, resolution, PCIe link), network adapters (MAC, link speed, IPs), Wi-Fi standards, Bluetooth, EDID monitors, battery basics, audio, cameras/biometrics, USB/PCI summary, ACPI thermal zones |
| **Stage3** | TRIM status, per-disk reliability counters (temperature, rated max, wear/life left, power-on hours, cycles, errors, max latencies), battery design/full capacity, wear, cycles, Device Manager problem codes, event-log forensics (Kernel-Power 41, BugCheck, WHEA, disk/NVMe/NTFS controller errors, GPU TDR 4101), crash dumps, Windows activation/channel/partial key/OA3x key, TPM, BitLocker per volume, local users and administrators |
| **Stage4** | Sequential write (WriteThrough, non-compressible data), sequential read (unbuffered direct I/O with buffered fallback), optional 4K random-read IOPS, guaranteed cleanup of the temp file |
| **Extra** (in `All`, or `-Deep`) | Installed software, startup entries, service summary and non-Microsoft automatic services, third-party and unsigned drivers, non-Microsoft scheduled tasks, listening ports, DNS servers, default gateways, SMB shares, inbound allow rules, printers, Hyper-V VMs, WSL distros, security hardening (SMBv1, LSA RunAsPPL, UAC, PowerShell logging, SmartScreen), ATA SMART attributes, live performance snapshot, present-device summary |
| **Summary** | Overall verdict (`OK` / `WARNING` / `CRITICAL`), counts, and the full findings list |

---

## Outputs

| Output | Controlled by | Notes |
|---|---|---|
| Console | always | Colored on interactive terminals, plain with `-NoColor` |
| Text log | `-LogPath`, `-OutputDir` | UTF-8, no BOM, no ANSI codes |
| JSON | `-JsonPath`, `-ExportJson`, `-OutputDir` | Full structured data for fleet comparison |
| HTML | `-HtmlPath`, `-OutputDir` | Self-contained, no external assets, escaped |
| CSV | `-CsvPath`, `-OutputDir` | Flat `Path,Value` rows |

Example:

```powershell
.\gowild.ps1 -Deep -Redact -OutputDir .\out
```

produces `out\<DEVICE_NAME>_<YYYYMMDD_HHMMSS>.log|.json|.html|.csv` (device name = Windows computer name; `REDACTED` when `-Redact` is used).

---

## Security & privacy

- gowild does not make network requests and does not upload anything.
- It reads the registry, WMI/CIM, event logs, storage reliability counters, TPM and BitLocker state — all **read-only**.
- **Without `-Redact` the report is plain-text full disclosure.** That includes the full OEM Windows product key (`OA3xOriginalProductKey`) when firmware exposes it, serial numbers, UUIDs, MAC addresses, local IPs, hostname, user and account names, and paths. Use `-Redact` before sharing a report with a client or posting it online.
- **With `-Redact`:** serial numbers, product keys, MAC and IP addresses are fully replaced (`[REDACTED-SERIAL]`, `[REDACTED-KEY]`, `[REDACTED-MAC]`, `[REDACTED-IP]`); UUIDs/GUIDs, hostname, user/domain names, profile paths (`C:\Users\<name>`), custom local account names, Autopilot tenant domains, printer/share names, SIDs and URLs are also masked in console, log, JSON, HTML and CSV output. Generic names such as `user`/`admin` are not treated as identifiers, and Bluetooth output lists radio adapters rather than paired device names. Installed-software titles, hardware models, service/task names, and free-text event-log messages are **not guaranteed** to be masked — review a report before making it public.
- **Temporary files:** the drive benchmark writes a temporary file in the target folder (always removed in `finally`); the battery-health fallback writes a randomly named XML to `%TEMP%` (removed in `finally`); and `Add-Type` compiles the small direct-I/O helper in memory (the .NET compiler may use transient temp files that it cleans up itself).
- `gowild.ps1` is plain ASCII (enforced in CI), and the repository ships with a parse/lint CI workflow.

---

## Exit codes

- `0` — audit completed without `CRITICAL` findings (warnings/info may still be present; see Summary). Benchmark modes also exit `0`.
- `3` — at least one `CRITICAL` finding was detected in a file-based audit run.
- `1` — fatal script/pre-flight error or invalid arguments (in-memory one-liners return instead of calling `exit`).

## Releases and development

- Version is `$script:GowildVersion` in `gowild.ps1`; update `CHANGELOG.md` and push a tagged GitHub Release with `gowild.ps1`, `gowild.cmd`, `install.ps1` and `SHA256SUMS` attached for pinned/verified installs.
- Raw URL for the latest main script: `https://raw.githubusercontent.com/zatahta/gowild/main/gowild.ps1` (append `?v=2` to bypass short CDN caching right after a push).
- `raw.githubusercontent.com` is cached for a few minutes; pinned release assets are recommended for client machines.

---

## Local development checks

```powershell
# syntax
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile("$PWD\gowild.ps1", [ref]$null, [ref]$errors) | Out-Null
if ($errors.Count) { $errors | Format-Table; throw "parse errors" }

# lint (uses .psscriptanalyzer.psd1)
Invoke-ScriptAnalyzer -Path .\gowild.ps1 -Settings .\.psscriptanalyzer.psd1
```

The GitHub Actions workflow in `.github/workflows/ci.yml` runs the same checks on Windows, plus a real smoke audit on Windows PowerShell 5.1 and PowerShell 7.

---

## Known limitations

- `Get-StorageReliabilityCounter` does not expose total host bytes read/written on Windows; gowild reports what the controller actually exposes and marks the rest `N/A` / `Not Exposed`.
- `TemperatureMax` is the controller-rated maximum operating temperature, not a recorded peak — labelled as "rated max".
- ATA SMART attribute parsing works on SATA/ATA drives only; NVMe drives report SMART through `Get-StorageReliabilityCounter` instead.
- Battery and thermal values depend on firmware support; missing data is shown as `Not Exposed by Firmware`.
- The drive benchmark writes a temporary file of `-TestSizeMB` (default 1 GB) to the target volume and deletes it afterwards.

---

## License

MIT — see [LICENSE](LICENSE).
