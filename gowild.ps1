<#
.SYNOPSIS
    gowild - read-only Windows audit, hardware inventory, diagnostics and drive benchmark.
    Built to check new, used and refurbished Windows machines before you buy, sell or deploy them.

.DESCRIPTION
    A standalone Windows health and hardware audit tool. Audit mode is passive
    inspection; benchmark switches (-StorageTest, -RamTest, -StressTest, -Benchmark)
    opt in to a temporary storage write test, RAM copy/pattern test and CPU stress
    test (GPU stress is intentionally skipped). The drive benchmark in Stage 4 also
    writes a temporary file that is deleted afterwards.

    Designed for inspecting new, used and refurbished Windows PCs and laptops: verifies
    battery wear, SSD/HDD health and endurance, event-log stability history, Windows
    activation and OEM key, TPM/BitLocker/Secure Boot, MDM/Autopilot enrollment locks,
    true GPU VRAM, drive speed, installed software and drivers, then prints a clear
    verdict with warnings.

    Sections:
      Stage1  Device, OS, firmware, provisioning, update and security posture
      Stage2  Hardware inventory (CPU, board, RAM, storage, GPU, network, displays, thermals)
      Stage3  Admin diagnostics (SMART telemetry, battery, device errors, event logs,
              crash dumps, licensing, TPM, BitLocker, local accounts)
      Stage4  Drive benchmark (sequential write/read, optional 4K random IOPS)
      Extra   Deep detail: software, startup, services, drivers, tasks, network,
              printers, virtualization, security hardening, SMART attributes, live load
      Summary Health and risk scorecard

.PARAMETER Sections
    Which sections to run. Defaults to All. Accepts any of:
    All, Stage1, Stage2, Stage3, Stage4, Extra, Summary.

.PARAMETER LogPath
    Plain-text log output path. If a directory is given, an auto-named file is created.
    Use -OutputDir to generate .log, .json, .html and .csv in one place.

.PARAMETER JsonPath
    Structured JSON export (alias: -ExportJson).

.PARAMETER HtmlPath
    Self-contained HTML report.

.PARAMETER CsvPath
    Flat CSV export of every collected value, suitable for fleet comparison.

.PARAMETER OutputDir
    Directory for auto-named log/json/html/csv outputs.

.PARAMETER TestDrive
    Drive letter for the benchmark, for example D. Avoids the interactive prompt.

.PARAMETER TestPath
    Folder for the benchmark, for example D:\temp. Avoids the interactive prompt.

.PARAMETER TestSizeMB
    Benchmark file size in MB. Default 1024.

.PARAMETER SkipSpeedTest
    Run everything except Stage4.

.PARAMETER IopsTest
    Add a bounded 4K random read pass to Stage4 (10000 operations).

.PARAMETER Deep
    Explicitly request the Extra section (software, services, drivers, tasks, network
    detail, security hardening, SMART attributes, live performance snapshot). The
    default -Sections All already includes Extra, so -Deep is optional and kept for
    readability/compatibility.

.PARAMETER Quick
    Skip the Extra section for a shorter run (even if -Deep was given).

.PARAMETER NoPrompt
    Never prompt. The benchmark uses its default target or is skipped.

.PARAMETER EventDays
    Event log lookback window in days. Default 30.

.PARAMETER TopEvents
    How many matching events to print per category. Default 5.

.PARAMETER TopSoftware
    How many installed programs to list in the Extra section. Default 40.

.PARAMETER UpdateAgeDays
    Warn when the newest installed update is older than this many days. Default 60.

.PARAMETER Redact
    Mask identifying values in console, log, JSON, HTML, CSV and PassThru output:
    serial numbers, UUIDs, MAC addresses, IP addresses, product keys, hostname,
    user/domain names, profile paths, local custom account names, printer/share
    names, SIDs and URLs. Without -Redact the full OEM product key and all hardware
    identifiers are printed in plain text. Installed-software titles, device models,
    service/task names and event-log message text are not guaranteed to be masked.

.PARAMETER Elevate
    Relaunch through UAC when not running as Administrator.

.PARAMETER NoColor
    Disable console colors (also honors the NO_COLOR environment variable).

.PARAMETER ListSections
    Print the available sections and exit.

.PARAMETER PassThru
    Emit the collected audit object to the pipeline.

.PARAMETER StorageTest
    Run only the auto-sized temporary-file storage speed test (write + unbuffered read).

.PARAMETER StorageSize
    Optional storage test size override such as 2G, 2048M or 2048 (64-16384 MiB).

.PARAMETER RamTest
    Run only the RAM capacity, copy-bandwidth and pattern integrity test.

.PARAMETER StressTest
    Run only the all-core CPU stress test.

.PARAMETER StressSeconds
    CPU stress duration in seconds (5-600, default 30).

.PARAMETER Benchmark
    Run storage, RAM and CPU benchmark tests with a combined score.

.EXAMPLE
    .\gowild.ps1

.EXAMPLE
    .\gowild.ps1 -Deep -Redact -OutputDir C:\Reports

.EXAMPLE
    .\gowild.ps1 -Sections Stage1,Stage2 -NoColor -NoPrompt

.EXAMPLE
    .\gowild.ps1 -SkipSpeedTest -JsonPath .\audit.json

.NOTES
    Windows only. Windows PowerShell 5.1 or PowerShell 7+.
    Requires an elevated session for full telemetry.
    Version: see $script:GowildVersion.
    License: MIT.
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [string[]]$Sections = @('All'),

    [string]$LogPath,
    [Alias('ExportJson')]
    [string]$JsonPath,
    [string]$HtmlPath,
    [string]$CsvPath,
    [string]$OutputDir,

    [string]$TestDrive,
    [string]$TestPath,
    [ValidateRange(16, 65536)]
    [int]$TestSizeMB = 1024,
    [switch]$SkipSpeedTest,
    [switch]$IopsTest,

    [switch]$StorageTest,
    [string]$StorageSize = '',
    [switch]$RamTest,
    [switch]$StressTest,
    [ValidateRange(5, 600)]
    [int]$StressSeconds = 30,
    [switch]$Benchmark,

    [switch]$Deep,
    [switch]$Quick,
    [switch]$NoPrompt,

    [ValidateRange(1, 3650)]
    [int]$EventDays = 30,
    [ValidateRange(1, 500)]
    [int]$TopEvents = 5,
    [ValidateRange(1, 500)]
    [int]$TopSoftware = 40,
    [ValidateRange(7, 3650)]
    [int]$UpdateAgeDays = 60,

    [switch]$Redact,
    [switch]$Elevate,
    [switch]$NoColor,
    [switch]$ListSections,
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

# ==============================================================================
# Global state
# ==============================================================================
$script:GowildVersion = '3.3.1'
$script:InMemory = [string]::IsNullOrWhiteSpace($PSCommandPath)
$script:HadFatal = $false
$script:LogLines = New-Object 'System.Collections.Generic.List[string]'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:FindingKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$script:Errors = New-Object 'System.Collections.Generic.List[string]'
$script:Data = [ordered]@{
    Metadata = [ordered]@{}
    Stage1   = [ordered]@{}
    Stage2   = [ordered]@{}
    Stage3   = [ordered]@{}
    Stage4   = [ordered]@{}
    Extra    = [ordered]@{}
    Summary  = [ordered]@{}
    Benchmark = [ordered]@{}
}

$script:UseColor = -not $NoColor
if ($env:NO_COLOR) { $script:UseColor = $false }
if ($env:GOWILD_NO_COLOR) { $script:UseColor = $false }

$script:Interactive = (-not $NoPrompt) -and [Environment]::UserInteractive
try {
    if ($Host.Name -in @('ServerRemoteHost', 'Default Host')) { $script:Interactive = $false }
}
catch { }

$script:BenchMode = ($StorageTest.IsPresent -or $RamTest.IsPresent -or $StressTest.IsPresent -or $Benchmark.IsPresent)
$script:BenchStorageScore = ''
$script:BenchRamScore = ''
$script:BenchCpuScore = ''
$script:BenchOverallScore = ''
$script:BenchStorageMetric = ''
$script:BenchRamMetric = ''
$script:BenchCpuMetric = ''

# Benchmark score scale (shared across gowild / macwild / droidwild)
$script:StorageScoreFloor = 50
$script:StorageScoreCap = 50000
$script:RamScoreFloor = 500
$script:RamScoreCap = 200000
$script:CpuScoreFloor = 50000000
$script:CpuScoreCap = 60000000000
$script:Run = @{}
$allSections = @('Stage1', 'Stage2', 'Stage3', 'Stage4', 'Extra', 'Summary')
# PowerShell -File passes "Stage1,Stage2,Stage3" as one literal string instead of
# an array (unlike -Command), so split comma-separated entries ourselves.
$selectedSections = New-Object 'System.Collections.Generic.List[string]'
foreach ($rawSection in @($Sections)) {
    foreach ($part in ([string]$rawSection -split ',')) {
        $p = $part.Trim()
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if ($p -ne 'All' -and ($allSections -notcontains $p)) {
            Write-Host ("[ERROR] Invalid -Sections value '{0}'. Valid values: All, {1}" -f $p, ($allSections -join ', ')) -ForegroundColor Red
            if ($script:InMemory) { return } else { exit 1 }
        }
        if (-not $selectedSections.Contains($p)) { $selectedSections.Add($p) }
    }
}
if ($selectedSections.Count -eq 0 -or $selectedSections.Contains('All')) {
    $selectedSections = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in $allSections) { $selectedSections.Add($s) }
}
foreach ($s in $allSections) { $script:Run[$s] = ($selectedSections -contains $s) }
if ($Deep -and -not $Quick) { $script:Run['Extra'] = $true }
if ($Quick) { $script:Run['Extra'] = $false }
if ($SkipSpeedTest) { $script:Run['Stage4'] = $false }
if ($script:BenchMode) {
    foreach ($s in $allSections) { $script:Run[$s] = $false }
}

# Invariant formatting keeps logs and exports deterministic across locales.
$script:OriginalCulture = $null
$script:LocaleCulture = ''
$script:LocaleUiCulture = ''
try {
    $script:LocaleCulture = [System.Globalization.CultureInfo]::CurrentCulture.Name
    $script:LocaleUiCulture = [System.Globalization.CultureInfo]::CurrentUICulture.Name
    $script:OriginalCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
}
catch { }

# Lightweight self-timing: every banner/head closes the previous timing mark.
$script:Timings = [ordered]@{}
$script:TimingLabel = $null
$script:TimingSw = $null
function Complete-TimingMark {
    if ($script:TimingLabel -and $script:TimingSw) {
        try {
            $script:TimingSw.Stop()
            $secs = [Math]::Round($script:TimingSw.Elapsed.TotalSeconds, 2)
            if ($script:Timings.Contains($script:TimingLabel)) {
                $script:Timings[$script:TimingLabel] = [Math]::Round(([double]$script:Timings[$script:TimingLabel] + $secs), 2)
            }
            else {
                $script:Timings[$script:TimingLabel] = $secs
            }
        }
        catch { }
    }
    $script:TimingLabel = $null
    $script:TimingSw = $null
}
function Push-TimingMark {
    param([string]$Label)
    Complete-TimingMark
    $script:TimingLabel = $Label
    $script:TimingSw = [System.Diagnostics.Stopwatch]::StartNew()
}

# ==============================================================================
# Output helpers
# ==============================================================================
function Write-Line {
    param(
        [string]$Text = '',
        [ConsoleColor]$Color = [ConsoleColor]::Gray,
        [switch]$SkipIp
    )
    $Text = Protect-Text $Text -SkipIp:$SkipIp
    $script:LogLines.Add($Text)
    if ($script:UseColor) {
        Write-Host $Text -ForegroundColor $Color
    }
    else {
        Write-Host $Text
    }
}

function Write-KV {
    param(
        [string]$Key,
        [object]$Value,
        [int]$KeyWidth = 44,
        [ConsoleColor]$ValueColor = [ConsoleColor]::White
    )
    $valStr = if ($null -eq $Value) { 'N/A' } elseif ([string]::IsNullOrWhiteSpace([string]$Value)) { 'N/A' } else { [string]$Value }
    $skipIp = [bool]($Key -match '(?i)version|firmware|revision|build|kernel|driver|model|bundle|hardware|serial|locale|culture')
    $valStr = Protect-Text $valStr -SkipIp:$skipIp
    $label = ('  {0}' -f $Key).PadRight($KeyWidth)
    $script:LogLines.Add(('{0}: {1}' -f $label, $valStr))
    if ($script:UseColor) {
        Write-Host $label -NoNewline -ForegroundColor Gray
        Write-Host ': ' -NoNewline -ForegroundColor DarkGray
        Write-Host $valStr -ForegroundColor $ValueColor
    }
    else {
        Write-Host ('{0}: {1}' -f $label, $valStr)
    }
}

function Write-Banner {
    param([string]$Title)
    Push-TimingMark -Label ('Section: {0}' -f $Title)
    $line = '=' * 86
    Write-Line ''
    Write-Line $line -Color Cyan
    Write-Line ('  {0}' -f $Title) -Color Cyan
    Write-Line $line -Color Cyan
}

function Write-Head {
    param([string]$Title)
    Push-TimingMark -Label ('Step: {0}' -f $Title)
    $pad = [Math]::Max(4, 80 - $Title.Length)
    Write-Line ''
    Write-Line ('--- {0} {1}' -f $Title, ('-' * $pad)) -Color Yellow
}

function Write-Note {
    param([string]$Text = '')
    Write-Line ('  {0}' -f $Text) -Color DarkGray
}

function Write-Table {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Rows,
        [string[]]$Columns,
        [int]$Indent = 2,
        [int]$MaxCell = 48
    )
    $prefix = ' ' * $Indent
    if ($null -eq $Rows -or $Rows.Count -eq 0) {
        Write-Line ('{0}(none found)' -f $prefix) -Color DarkGray
        return
    }

    $prepared = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $Rows) {
        $cells = @{}
        $hasValue = $false
        foreach ($c in $Columns) {
            $raw = Get-Prop $r $c ''
            $s = ([string]$raw).Trim()
            $skipCellIp = [bool]($c -match '(?i)version|firmware|revision|build|kernel|driver|model|bundle|hardware|serial')
            $s = Protect-Text $s -SkipIp:$skipCellIp
            if ($s -eq 'N/A' -or $s -eq '-') { $s = '' }
            if ($s.Length -gt $MaxCell) { $s = $s.Substring(0, [Math]::Max(1, $MaxCell - 3)) + '...' }
            if ($s.Length -gt 0) { $hasValue = $true }
            $cells[$c] = $s
        }
        if (-not $hasValue) { continue }
        $prepared.Add($cells)
    }

    if ($prepared.Count -eq 0) {
        Write-Line ('{0}(none found)' -f $prefix) -Color DarkGray
        return
    }

    $widths = @{}
    foreach ($c in $Columns) {
        $w = $c.Length
        foreach ($row in $prepared) {
            $len = ([string]$row[$c]).Length
            if ($len -gt $w) { $w = $len }
        }
        $widths[$c] = [Math]::Min($w, $MaxCell)
    }

    $header = New-Object 'System.Collections.Generic.List[string]'
    $sep = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $Columns) {
        $header.Add($c.PadRight($widths[$c]))
        $sep.Add('-' * $widths[$c])
    }
    Write-Line ($prefix + ($header -join '  ')) -Color White
    Write-Line ($prefix + ($sep -join '  ')) -Color DarkGray

    foreach ($row in $prepared) {
        $out = New-Object 'System.Collections.Generic.List[string]'
        foreach ($c in $Columns) {
            $out.Add(([string]$row[$c]).PadRight($widths[$c]))
        }
        Write-Line ($prefix + ($out -join '  ')) -SkipIp
    }
}

# ==============================================================================
# Value helpers
# ==============================================================================
function Get-Prop {
    param(
        $Object,
        [string]$Name,
        $Default = $null
    )
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) {
            $v = $Object[$Name]
            if ($null -eq $v) { return $Default }
            return $v
        }
        return $Default
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $Default }
    if ($null -eq $p.Value) { return $Default }
    return $p.Value
}

function Format-Text {
    param(
        $Value,
        [string]$Fallback = 'N/A'
    )
    if ($null -eq $Value) { return $Fallback }
    $s = ([string]$Value).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $Fallback }
    $placeholders = @(
        'To be filled by O.E.M.', 'To Be Filled By O.E.M.', 'Default string', 'System Serial Number',
        'Not Applicable', 'Not Specified', 'None', 'Unknown', 'OEM', '00000000', '123456789'
    )
    if ($placeholders -contains $s) { return ('{0} (Not Exposed by Firmware)' -f $s) }
    return $s
}

function Format-ByteSize {
    param(
        $Bytes,
        [string]$Fallback = 'N/A'
    )
    if ($null -eq $Bytes) { return $Fallback }
    $n = 0.0
    try { $n = [double]$Bytes } catch { return $Fallback }
    if ($n -le 0) { return $Fallback }
    if ($n -ge 1TB) { return ('{0:N2} TB' -f ($n / 1TB)) }
    if ($n -ge 1GB) { return ('{0:N2} GB' -f ($n / 1GB)) }
    if ($n -ge 1MB) { return ('{0:N2} MB' -f ($n / 1MB)) }
    if ($n -ge 1KB) { return ('{0:N2} KB' -f ($n / 1KB)) }
    return ('{0:N0} B' -f $n)
}

function Format-Date {
    param($Value, [string]$Format = 'yyyy-MM-dd HH:mm:ss', [string]$Fallback = 'N/A')
    if ($null -eq $Value) { return $Fallback }
    try {
        $d = [datetime]$Value
        if ($d.Year -lt 1601) { return $Fallback }
        return $d.ToString($Format)
    }
    catch { return $Fallback }
}

function Convert-EdidString {
    param($Codes)
    if ($null -eq $Codes) { return $null }
    $chars = New-Object 'System.Collections.Generic.List[char]'
    foreach ($code in $Codes) {
        $c = 0
        try { $c = [int]$code } catch { continue }
        if ($c -eq 0) { break }
        if ($c -gt 0 -and $c -lt 65536) { $chars.Add([char]$c) }
    }
    $s = (-join $chars).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    return $s
}

function Protect-Value {
    param(
        [string]$Value,
        [ValidateSet('Serial', 'Key', 'MAC', 'IP')]
        [string]$Kind = 'Serial'
    )
    if (-not $Redact.IsPresent) { return $Value }
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    if ($Value -like 'N/A*' -or $Value -like '*Not Exposed*' -or $Value -like '*Not Detected*') { return $Value }

    switch ($Kind) {
        'Key' { return '[REDACTED-KEY]' }
        'MAC' { return '[REDACTED-MAC]' }
        'IP' { return '[REDACTED-IP]' }
        default { return '[REDACTED-SERIAL]' }
    }
}

# ==============================================================================
# Text-level redaction (hostnames, users, paths, URLs, SIDs, account names)
# ==============================================================================
$script:RedactTerms = New-Object 'System.Collections.Generic.List[object]'
$script:RedactTermKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:RedactSorted = $null

function Add-RedactTerm {
    param([string]$Value, [string]$Placeholder)
    if (-not $Redact.IsPresent) { return }
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $v = $Value.Trim()
    if ($v.Length -lt 2) { return }
    $generic = @('user', 'admin', 'administrator', 'root', 'guest', 'default', 'home', 'public', 'system', 'unknown', 'null', 'n/a', 'na', 'test', 'owner', 'device', 'host', 'local', 'localhost', 'pc', 'computer', 'windows', 'warning', 'critical', 'info', 'ok', 'data', 'summary', 'verdict', 'finding', 'findings', 'metadata', 'error', 'errors', 'benchmark', 'storage', 'stage', 'stage1', 'stage2', 'stage3', 'stage4', 'extra', 'all', 'true', 'false', 'none', 'enabled', 'disabled', 'yes', 'no', 'pass', 'fail', 'passed', 'failed', 'health', 'status', 'detail', 'details', 'json', 'html', 'csv', 'log')
    if ($generic -contains $v.ToLowerInvariant()) { return }
    if ($script:RedactTermKeys.Contains($v)) { return }
    [void]$script:RedactTermKeys.Add($v)
    $script:RedactTerms.Add([PSCustomObject]@{ Term = $v; Placeholder = $Placeholder })
    $script:RedactSorted = $null
}

function Protect-Text {
    param([string]$Text, [switch]$SkipIp)
    if (-not $Redact.IsPresent -or [string]::IsNullOrEmpty($Text)) { return $Text }
    $out = $Text
    if ($null -eq $script:RedactSorted) {
        $script:RedactSorted = @($script:RedactTerms | Sort-Object -Property @{ Expression = { $_.Term.Length } } -Descending)
    }
    foreach ($t in $script:RedactSorted) {
        $escaped = [Regex]::Escape($t.Term)
        $out = [Regex]::Replace($out, ('(?i)(?<![A-Za-z0-9_])' + $escaped + '(?![A-Za-z0-9_])'), $t.Placeholder)
    }
    $out = [Regex]::Replace($out, 'https?://[^\s''"<>]+', '<URL>')
    $out = [Regex]::Replace($out, 'S-1-5-21(?:-\d+){2,}', '<SID>')
    $out = [Regex]::Replace($out, '\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b', '<UUID>')
    $out = [Regex]::Replace($out, '\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b', '<MAC>')
    if (-not $SkipIp) {
        $out = [Regex]::Replace($out, '(?<![0-9A-Za-z._-])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9A-Za-z._-])', '<IP>')
    }
    return $out
}

function Protect-ObjectDeep {
    param($InputObject, [switch]$SkipIp)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [string]) { return (Protect-Text $InputObject -SkipIp:$SkipIp) }
    if ($InputObject -is [System.ValueType]) { return $InputObject }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($k in @($InputObject.Keys)) {
            $childSkipIp = [bool]($SkipIp -or ([string]$k -match '(?i)version|firmware|revision|build|kernel|driver|model|bundle|hardware|serial|locale|culture'))
            $copy[$k] = Protect-ObjectDeep -InputObject $InputObject[$k] -SkipIp:$childSkipIp
        }
        return $copy
    }
    if ($InputObject -is [System.Collections.IEnumerable]) {
        $list = New-Object 'System.Collections.Generic.List[object]'
        foreach ($item in $InputObject) {
            $list.Add((Protect-ObjectDeep -InputObject $item -SkipIp:$SkipIp))
        }
        return ,$list
    }
    $props = [ordered]@{}
    foreach ($p in $InputObject.PSObject.Properties) {
        $childSkipIp = [bool]($SkipIp -or ($p.Name -match '(?i)version|firmware|revision|build|kernel|driver|model|bundle|hardware|serial|locale|culture'))
        $props[$p.Name] = Protect-ObjectDeep -InputObject $p.Value -SkipIp:$childSkipIp
    }
    return [PSCustomObject]$props
}

function Initialize-Redaction {
    if (-not $Redact.IsPresent) { return }
    $user = $env:USERNAME
    $dom = $env:USERDOMAIN
    if ($env:COMPUTERNAME) { Add-RedactTerm -Value $env:COMPUTERNAME -Placeholder '<HOST>' }
    if ($user) { Add-RedactTerm -Value $user -Placeholder '<USER>' }
    if ($dom) {
        if ($dom -ine $env:COMPUTERNAME) { Add-RedactTerm -Value $dom -Placeholder '<DOMAIN>' }
        if ($user) { Add-RedactTerm -Value ('{0}\{1}' -f $dom, $user) -Placeholder '<DOMAIN>\<USER>' }
    }
    if ($env:USERPROFILE) { Add-RedactTerm -Value $env:USERPROFILE -Placeholder '<PROFILE>' }
}

function Add-Finding {
    param(
        [ValidateSet('CRITICAL', 'WARNING', 'INFO')]
        [string]$Severity,
        [string]$Category,
        [string]$Message
    )
    $Message = Protect-Text $Message
    $key = '{0}|{1}' -f $Severity, $Message
    if (-not $script:FindingKeys.Add($key)) { return }
    $script:Findings.Add([PSCustomObject]@{
            Severity = $Severity
            Category = $Category
            Message  = $Message
        })
}

function Add-DataError {
    param([string]$Section, [string]$Message)
    $script:Errors.Add(('{0}: {1}' -f $Section, $Message))
    Add-Finding -Severity 'INFO' -Category 'Collection' -Message ('{0}: {1}' -f $Section, $Message)
}

function Format-WindowsArgument {
    param([string]$Arg)
    if ($null -eq $Arg -or $Arg.Length -eq 0) { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq '\') { $bs++; continue }
        if ($ch -eq '"') {
            if ($bs -gt 0) { [void]$sb.Append('\' * ($bs * 2)); $bs = 0 }
            [void]$sb.Append('\"')
        }
        else {
            if ($bs -gt 0) { [void]$sb.Append('\' * $bs); $bs = 0 }
            [void]$sb.Append($ch)
        }
    }
    if ($bs -gt 0) { [void]$sb.Append('\' * ($bs * 2)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-Native {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutSeconds = 20
    )
    $result = @{ Output = @(); ExitCode = -1; Ok = $false; Error = $null; TimedOut = $false }
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $argParts = New-Object 'System.Collections.Generic.List[string]'
        foreach ($a in $Arguments) {
            $argParts.Add((Format-WindowsArgument ([string]$a)))
        }
        $psi.Arguments = ($argParts -join ' ')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        if (-not $proc.Start()) {
            $result.Error = 'Process failed to start'
            return $result
        }
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $timeoutMs = [Math]::Max(1000, $TimeoutSeconds * 1000)

        if (-not $proc.WaitForExit($timeoutMs)) {
            $result.TimedOut = $true
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(2000) } catch { }
        }
        else {
            try { $proc.WaitForExit() } catch { }
            $result.ExitCode = $proc.ExitCode
        }

        $outText = ''
        $errText = ''
        try { if ($outTask.Wait(3000)) { $outText = [string]$outTask.Result } } catch { }
        try { if ($errTask.Wait(3000)) { $errText = [string]$errTask.Result } } catch { }

        if ($outText) {
            $lines = @($outText -split "\r?\n")
            if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') {
                if ($lines.Count -eq 1) { $lines = @() }
                else { $lines = @($lines[0..($lines.Count - 2)]) }
            }
            $result.Output = @($lines)
        }

        if ($result.TimedOut) {
            $result.Error = ('Timed out after {0} s' -f $TimeoutSeconds)
            $result.Ok = $false
        }
        else {
            $result.Ok = ($result.ExitCode -eq 0)
            if (-not $result.Ok -and $errText) {
                $firstErr = (($errText -split "\r?\n") | Where-Object { $_ -and $_.Trim() } | Select-Object -First 1)
                if ($firstErr) { $result.Error = [string]$firstErr }
            }
        }
    }
    catch {
        $result.Error = $_.Exception.Message
        $result.Ok = $false
        if ($proc) { try { if (-not $proc.HasExited) { $proc.Kill() } } catch { } }
    }
    finally {
        if ($proc) { try { $proc.Dispose() } catch { } }
    }
    return $result
}

function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Get-AbsolutePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    try { return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
    catch {
        try { return [System.IO.Path]::GetFullPath($Path) }
        catch { return $Path }
    }
}

function Resolve-OutputFile {
    param(
        [string]$Path,
        [string]$Extension,
        [string]$Stamp,
        [string]$HostTag
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $abs = Get-AbsolutePath $Path
    try {
        if (Test-Path -LiteralPath $abs -PathType Container) {
            return (Join-Path $abs ('{0}_{1}.{2}' -f $HostTag, $Stamp, $Extension))
        }
    }
    catch { }
    $parent = $null
    try { $parent = Split-Path -Path $abs -Parent } catch { $parent = $null }
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        try { New-Item -Path $parent -ItemType Directory -Force | Out-Null } catch { }
    }
    return $abs
}

function Test-SectionEnabled {
    param([string]$Name)
    if ($script:Run.ContainsKey($Name)) { return [bool]$script:Run[$Name] }
    return $false
}

# ==============================================================================
# Benchmark / test suite (-StorageTest, -RamTest, -StressTest, -Benchmark)
# ==============================================================================
function Get-GowildStorageTypeLabel {
    param([string]$Type)
    switch ($Type) {
        'hdd' { return 'HDD (hard disk drive)' }
        'emmc' { return 'eMMC (embedded flash)' }
        'ufs' { return 'UFS (Universal Flash Storage)' }
        'nvme' { return 'NVMe SSD' }
        default { return "Other/unknown ($(if ($Type) { $Type } else { 'unknown' }))" }
    }
}

function Resolve-GowildStorageType {
    param([string]$BusType, [string]$MediaType, [object]$SpindleSpeed, [string]$Model)
    $bus = ([string]$BusType).ToLowerInvariant()
    $media = ([string]$MediaType).ToLowerInvariant()
    $modelL = ([string]$Model).ToLowerInvariant()
    $sp = 0
    try { if ($null -ne $SpindleSpeed) { $sp = [int]$SpindleSpeed } } catch { $sp = 0 }
    if ($media -match 'hdd' -or $modelL -match 'hdd' -or $sp -gt 0) { return 'hdd' }
    if ($bus -match 'nvme') { return 'nvme' }
    if ($bus -match 'ufs') { return 'ufs' }
    if ($bus -match 'mmc' -or $bus -match 'emmc' -or $media -match 'emmc') { return 'emmc' }
    return 'other'
}

function Get-GowildControllerName {
    param([string]$PnpDeviceId, [string]$BusType)
    $bus = ([string]$BusType).ToLowerInvariant()
    $fallback = 'Storage controller (not exposed)'
    if ($bus -match 'nvme') { $fallback = 'NVMe controller' }
    elseif ($bus -match 'sata') { $fallback = 'SATA/AHCI controller' }
    elseif ($bus -match 'mmc') { $fallback = 'MMC/eMMC controller' }
    elseif ($bus -match 'ufs') { $fallback = 'UFS controller' }
    elseif ($bus -match 'usb') { $fallback = 'USB storage controller' }
    if ($PnpDeviceId) {
        try {
            $p = Get-PnpDeviceProperty -InstanceId $PnpDeviceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop
            $parentId = [string]$p.Data
            if ($parentId) {
                $dev = Get-PnpDevice -InstanceId $parentId -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($dev -and $dev.FriendlyName) { return [string]$dev.FriendlyName }
            }
        }
        catch { }
    }
    return $fallback
}

function Get-GowildDriveDetailsForPath {
    param([string]$Path)
    $res = [ordered]@{
        Type       = 'other'
        Model      = 'N/A'
        Serial     = 'N/A'
        Nand       = 'N/A (not exposed by Windows)'
        Controller = 'N/A'
        Vendor     = 'N/A'
        Firmware   = 'N/A'
        BusType    = 'N/A'
        MediaType  = 'N/A'
    }
    try {
        if (-not $Path) { return [PSCustomObject]$res }
        $root = [System.IO.Path]::GetPathRoot($Path)
        if ([string]::IsNullOrWhiteSpace($root)) { return [PSCustomObject]$res }
        $letter = $root.TrimEnd('\').TrimEnd(':')
        $diskNumber = $null
        try {
            $part = Get-Partition -DriveLetter $letter -ErrorAction Stop | Select-Object -First 1
            if ($part) { $diskNumber = Get-Prop $part 'DiskNumber' $null }
        }
        catch { }
        $pd = $null; $cd = $null; $wd = $null
        if ($null -ne $diskNumber) {
            try { $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { [string](Get-Prop $_ 'DeviceId' '') -eq [string]$diskNumber } | Select-Object -First 1 } catch { }
            try { $cd = Get-Disk -Number $diskNumber -ErrorAction SilentlyContinue } catch { }
            try { $wd = Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue | Where-Object { [string]$_.Index -eq [string]$diskNumber } | Select-Object -First 1 } catch { }
        }
        $busType = ''
        if ($pd) { $busType = [string](Get-Prop $pd 'BusType' '') }
        if (-not $busType -and $cd) { $busType = [string](Get-Prop $cd 'BusType' '') }
        if (-not $busType -and $wd) { $busType = [string](Get-Prop $wd 'InterfaceType' '') }
        $mediaType = ''
        if ($pd) { $mediaType = [string](Get-Prop $pd 'MediaType' '') }
        if (-not $mediaType -and $wd) { $mediaType = [string](Get-Prop $wd 'MediaType' '') }
        $spindle = 0
        if ($pd) { try { $spindle = [int](Get-Prop $pd 'SpindleSpeed' 0) } catch { $spindle = 0 } }
        $model = ''
        if ($pd) { $model = [string](Get-Prop $pd 'Model' '') }
        if (-not $model -and $pd) { $model = [string](Get-Prop $pd 'FriendlyName' '') }
        if (-not $model -and $cd) { $model = [string](Get-Prop $cd 'Model' '') }
        if (-not $model -and $cd) { $model = [string](Get-Prop $cd 'FriendlyName' '') }
        if (-not $model -and $wd) { $model = [string](Get-Prop $wd 'Model' '') }
        $serial = ''
        if ($pd) { $serial = [string](Get-Prop $pd 'SerialNumber' '') }
        if (-not $serial -and $cd) { $serial = [string](Get-Prop $cd 'SerialNumber' '') }
        if (-not $serial -and $wd) { $serial = [string](Get-Prop $wd 'SerialNumber' '') }
        $fw = ''
        if ($pd) { $fw = [string](Get-Prop $pd 'FirmwareVersion' '') }
        if (-not $fw -and $cd) { $fw = [string](Get-Prop $cd 'FirmwareVersion' '') }
        if (-not $fw -and $wd) { $fw = [string](Get-Prop $wd 'FirmwareRevision' '') }
        $vendor = ''
        if ($pd) { $vendor = [string](Get-Prop $pd 'Manufacturer' '') }
        $pnp = ''
        if ($wd) { $pnp = [string](Get-Prop $wd 'PNPDeviceID' '') }
        $type = Resolve-GowildStorageType -BusType $busType -MediaType $mediaType -SpindleSpeed $spindle -Model $model
        $ctrl = Get-GowildControllerName -PnpDeviceId $pnp -BusType $busType
        $res.Type = $type
        $res.BusType = if ($busType) { $busType } else { 'N/A' }
        $res.MediaType = if ($mediaType) { $mediaType } else { 'N/A' }
        $res.Model = if ($model) { Format-Text $model 'N/A' } else { 'N/A' }
        $res.Serial = if ($serial) { Format-Text $serial 'N/A' } else { 'N/A' }
        $res.Firmware = if ($fw) { Format-Text $fw 'N/A' } else { 'N/A' }
        $res.Vendor = if ($vendor) { Format-Text $vendor 'N/A' } else { 'N/A' }
        $res.Controller = $ctrl
    }
    catch { }
    return [PSCustomObject]$res
}

function Invoke-GowildOtherStorageProbe {
    param([string]$Dir)
    $probeFile = Join-Path $Dir ('gowild-size-probe-{0}.bin' -f [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $chunk = New-Object 'byte[]' (4 * 1024 * 1024)
    $written = [int64]0
    $total = [int64]64 * 1MB
    $ok = $false
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $fs = $null
        try {
            $fs = New-Object System.IO.FileStream(
                $probeFile,
                [System.IO.FileMode]::Create,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None,
                $chunk.Length,
                [System.IO.FileOptions]::WriteThrough
            )
            while ($written -lt $total) {
                $toWrite = [int][Math]::Min([int64]$chunk.Length, ($total - $written))
                $fs.Write($chunk, 0, $toWrite)
                $written += $toWrite
            }
            $fs.Flush($true)
        }
        finally {
            if ($fs) { try { $fs.Dispose() } catch { } }
        }
        $sw.Stop()
        if ($written -eq $total) {
            $len = 0
            try { $len = [int64](Get-Item -LiteralPath $probeFile -ErrorAction Stop).Length } catch { $len = 0 }
            if ($len -eq $total) { $ok = $true }
        }
    }
    catch {
        $sw.Stop()
        $ok = $false
    }
    finally {
        if (Test-Path -LiteralPath $probeFile) { try { Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue } catch { } }
    }
    if (-not $ok) {
        return [PSCustomObject]@{ MBs = 0; Seconds = 0.0 }
    }
    $sec = [Math]::Max($sw.Elapsed.TotalSeconds, 0.001)
    $mbs = [Math]::Round((64.0 * 1048576.0 / 1000000.0) / $sec)
    return [PSCustomObject]@{ MBs = $mbs; Seconds = $sec }
}

function Resolve-GowildStorageTestSize {
    param([string]$Type, [string]$Dir, [string]$Override)
    $ov = ([string]$Override).Trim()
    if ($ov -and $ov -ine 'auto') {
        $mb = Convert-GowildStorageSizeToMB $ov
        if ($mb -lt 64 -or $mb -gt 16384) {
            throw "-StorageSize must be between 64 MiB and 16384 MiB"
        }
        return [PSCustomObject]@{ SizeMB = $mb; Rule = "manual override (-StorageSize $mb MiB)"; Probe = '' }
    }
    $norm = if ($Type) { ([string]$Type).ToLowerInvariant() } else { 'other' }
    $defaults = @{ hdd = 256; emmc = 1024; ufs = 3072; nvme = 5120 }
    if ($defaults.ContainsKey($norm)) {
        $dmb = [int]$defaults[$norm]
        return [PSCustomObject]@{ SizeMB = $dmb; Rule = "auto by storage type: $(Get-GowildStorageTypeLabel $norm) -> $dmb MiB"; Probe = '' }
    }
    $probe = Invoke-GowildOtherStorageProbe -Dir $Dir
    $pm = [int]$probe.MBs
    $chosen = 1024
    if ($pm -gt 0) {
        if ($pm -lt 80) { $chosen = 256 }
        elseif ($pm -lt 250) { $chosen = 1024 }
        elseif ($pm -lt 700) { $chosen = 3072 }
        else { $chosen = 5120 }
        return [PSCustomObject]@{
            SizeMB = $chosen
            Rule   = "auto by probe (other storage): write probe $pm MB/s -> $chosen MiB (fast storage gets a larger file)"
            Probe  = "$pm MB/s write probe; probe file deleted"
        }
    }
    return [PSCustomObject]@{ SizeMB = $chosen; Rule = "auto fallback (other storage): probe failed -> $chosen MiB"; Probe = 'probe failed' }
}

function Convert-GowildStorageSizeToMB {
    param([string]$Value)
    $v = ([string]$Value).Trim()
    if ($v -match '^(?i)(\d+)\s*([GM])$') {
        $num = [int]$Matches[1]
        if ($Matches[2] -ieq 'G') { $num = $num * 1024 }
        return $num
    }
    if ($v -match '^\d+$') { return [int]$v }
    throw "Invalid -StorageSize '$Value'. Use 2G, 2048M or 2048."
}

function Get-GowildScoreFromMetric {
    param([double]$Metric, [double]$Floor, [double]$Cap)
    if ($Metric -le 0 -or $Floor -le 0 -or $Cap -le $Floor) { return 0 }
    $v = 100.0 * [Math]::Log($Metric / $Floor) / [Math]::Log($Cap / $Floor)
    if ($v -lt 0) { $v = 0 }
    if ($v -gt 100) { $v = 100 }
    return [int][Math]::Round($v)
}

function Get-GowildScoreLabel {
    param([int]$Score)
    if ($Score -ge 85) { return 'Excellent' }
    if ($Score -ge 70) { return 'Very Good' }
    if ($Score -ge 55) { return 'Good' }
    if ($Score -ge 40) { return 'Average' }
    if ($Score -ge 25) { return 'Below Average' }
    return 'Bad'
}

function Get-GowildScoreText {
    param([int]$Score)
    return ('{0} / 100 ({1})' -f $Score, (Get-GowildScoreLabel $Score))
}

function Initialize-GowildBenchNative {
    if ('GowildBenchNative' -as [type]) { return $true }
    try {
        $code = @'
using System;
using System.IO;
using System.Threading;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class GowildBenchNative {
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_NO_BUFFERING = 0x20000000;
    private const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint MEM_RELEASE = 0x8000;
    private const uint PAGE_READWRITE = 0x04;
    private static long _sink = 0;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(
        SafeFileHandle hFile, IntPtr lpBuffer, uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(
        IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFree(
        IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

    public static long ReadSequentialNoBuffering(string path, int chunkSize) {
        IntPtr alignedBuf = IntPtr.Zero;
        try {
            alignedBuf = VirtualAlloc(IntPtr.Zero, (UIntPtr)(uint)chunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (alignedBuf == IntPtr.Zero) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            using (SafeFileHandle handle = CreateFile(
                path, GENERIC_READ, FILE_SHARE_READ, IntPtr.Zero,
                OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN, IntPtr.Zero)) {
                if (handle.IsInvalid) {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                }
                long totalRead = 0;
                uint bytesRead = 0;
                bool ok = ReadFile(handle, alignedBuf, (uint)chunkSize, out bytesRead, IntPtr.Zero);
                while (ok && bytesRead > 0) {
                    totalRead += bytesRead;
                    ok = ReadFile(handle, alignedBuf, (uint)chunkSize, out bytesRead, IntPtr.Zero);
                }
                if (!ok) {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 0) throw new System.ComponentModel.Win32Exception(err);
                }
                return totalRead;
            }
        }
        finally {
            if (alignedBuf != IntPtr.Zero) {
                VirtualFree(alignedBuf, UIntPtr.Zero, MEM_RELEASE);
            }
        }
    }

    private static double CpuPhase(double seconds, int threads, out long totalOps, out double elapsed) {
        long[] counts = new long[threads];
        Thread[] workers = new Thread[threads];
        for (int i = 0; i < threads; i++) {
            int idx = i;
            workers[i] = new Thread(delegate() {
                ulong x = 0x9e3779b97f4a7c15UL * (ulong)(idx + 1);
                long ops = 0;
                Stopwatch sw = Stopwatch.StartNew();
                while (sw.Elapsed.TotalSeconds < seconds) {
                    for (int j = 0; j < 200000; j++) {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x += 0x9e3779b97f4a7c15UL;
                        ops++;
                    }
                }
                counts[idx] = ops;
                Interlocked.Add(ref _sink, (long)x);
            });
            workers[i].IsBackground = true;
        }
        Stopwatch totalSw = Stopwatch.StartNew();
        for (int i = 0; i < threads; i++) workers[i].Start();
        for (int i = 0; i < threads; i++) workers[i].Join();
        totalSw.Stop();
        long sum = 0;
        for (int i = 0; i < threads; i++) sum += counts[i];
        totalOps = sum;
        elapsed = Math.Max(totalSw.Elapsed.TotalSeconds, 0.000001);
        return (double)sum / elapsed;
    }

    public static double[] CpuBench(int totalSeconds) {
        int threads = Environment.ProcessorCount;
        if (threads < 1) threads = 1;
        int half1 = totalSeconds / 2;
        int half2 = totalSeconds - half1;
        if (half1 < 1) half1 = 1;
        if (half2 < 1) half2 = 1;
        long ops1 = 0;
        long ops2 = 0;
        double elapsed1 = 0;
        double elapsed2 = 0;
        double rate1 = CpuPhase((double)half1, threads, out ops1, out elapsed1);
        double rate2 = CpuPhase((double)half2, threads, out ops2, out elapsed2);
        double total = (double)(ops1 + ops2);
        double actual = Math.Max(elapsed1 + elapsed2, 0.000001);
        double rateTotal = total / actual;
        double throttle = rate1 > 0 ? (rate2 / rate1 * 100.0) : 0.0;
        return new double[] { (double)threads, rateTotal, rate1, rate2, throttle, total };
    }

    public static double[] RamBench(int mb) {
        if (mb < 16) mb = 16;
        if (mb > 512) mb = 512;
        int n = mb * 1024 * 1024;
        byte[] a = new byte[n];
        byte[] b = new byte[n];
        long errors = 0;
        for (int p = 0; p < 2; p++) {
            byte pat = p == 0 ? (byte)0xAA : (byte)0x55;
            for (int i = 0; i < n; i++) a[i] = pat;
            for (int i = 0; i < n; i++) if (a[i] != pat) errors++;
        }
        for (int i = 0; i < n; i++) a[i] = (byte)((i * 31 + 7) & 255);
        for (int i = 0; i < n; i++) if (a[i] != (byte)((i * 31 + 7) & 255)) errors++;
        for (int i = 0; i < n; i++) a[i] = (byte)((i * 13 + 17) & 255);
        Buffer.BlockCopy(a, 0, b, 0, n);
        int iters = 12;
        // Warm up once so JIT compilation is not charged to the timed copy.
        Buffer.BlockCopy(a, 0, b, 0, n);
        Stopwatch sw = Stopwatch.StartNew();
        for (int k = 0; k < iters; k++) {
            Buffer.BlockCopy(a, 0, b, 0, n);
            int idx = (k * 131071) % n;
            if (b[idx] != a[idx]) errors++;
        }
        sw.Stop();
        int copyOk = 1;
        for (int i = 0; i < n; i++) if (a[i] != b[i]) { copyOk = 0; break; }
        double sec = Math.Max(sw.Elapsed.TotalSeconds, 0.000001);
        double mbps = ((double)n * (double)iters / 1000000.0) / sec;
        return new double[] { mbps, (double)errors, (double)copyOk };
    }
}
'@
        Add-Type -TypeDefinition $code -ErrorAction Stop
        return $true
    }
    catch {
        return $false
    }
}

function Invoke-GowildStorageTest {
    Write-Banner 'STORAGE SPEED TEST (auto-sized temp file)'
    $dir = [System.IO.Path]::GetTempPath()
    if ([string]::IsNullOrWhiteSpace($dir)) { $dir = $env:TEMP }
    $targetRoot = [System.IO.Path]::GetPathRoot($dir)
    if ([string]::IsNullOrWhiteSpace($targetRoot)) {
        Write-KV 'Status' 'Skipped: could not resolve target drive'
        return
    }
    $drive = Get-GowildDriveDetailsForPath -Path $dir
    $freeBytes = 0
    try {
        $di = New-Object System.IO.DriveInfo($targetRoot)
        if ($di.IsReady) { $freeBytes = [double]$di.AvailableFreeSpace }
    }
    catch { $freeBytes = 0 }
    $knownTypes = @('hdd', 'emmc', 'ufs', 'nvme')
    $driveTypeNorm = if ($drive.Type) { ([string]$drive.Type).ToLowerInvariant() } else { 'other' }
    $overrideProvided = (-not [string]::IsNullOrWhiteSpace($StorageSize)) -and ($StorageSize.Trim() -ine 'auto')
    $willProbe = ((-not ($knownTypes -contains $driveTypeNorm)) -and (-not $overrideProvided))
    $probeGuardBytes = [double]128 * 1MB
    $skipProbe = ($willProbe -and $freeBytes -lt $probeGuardBytes)
    $sizeRes = $null
    if (-not $skipProbe) {
        $sizeRes = Resolve-GowildStorageTestSize -Type $drive.Type -Dir $dir -Override $StorageSize
    }
    Write-KV 'Storage Type' (Get-GowildStorageTypeLabel $drive.Type)
    Write-KV 'Drive Model' $drive.Model
    Write-KV 'Drive Serial' (Protect-Value -Value $drive.Serial -Kind 'Serial')
    Write-KV 'NAND Maker' $drive.Nand
    Write-KV 'Drive Controller' $drive.Controller
    if ($drive.Vendor -and $drive.Vendor -ne 'N/A') { Write-KV 'Drive Vendor' $drive.Vendor }
    if ($drive.Firmware -and $drive.Firmware -ne 'N/A') { Write-KV 'Drive Firmware' $drive.Firmware }
    Write-KV 'Target Folder' $dir
    if ($skipProbe) {
        Write-KV 'Status' ('Skipped: not enough free space for the 64 MiB size probe (need at least 128 MiB, have {0:N0} MiB)' -f [Math]::Floor($freeBytes / 1MB))
        $script:BenchStorageScore = ''
        $script:BenchStorageMetric = ''
        return
    }
    $sizeMB = [int]$sizeRes.SizeMB
    Write-KV 'Test Size' ('{0} MiB ({1:N1} GiB)' -f $sizeMB, ($sizeMB / 1024.0))
    Write-KV 'Size Rule' $sizeRes.Rule
    if ($sizeRes.Probe) { Write-KV 'Size Probe' $sizeRes.Probe }
    $needBytes = [double]($sizeMB + 512) * 1MB
    if ($freeBytes -lt $needBytes) {
        Write-KV 'Status' ('Skipped: not enough free space (need {0} MiB, have {1:N0} MiB)' -f ($sizeMB + 512), [Math]::Floor($freeBytes / 1MB))
        $script:BenchStorageScore = ''
        $script:BenchStorageMetric = ''
        return
    }

    $tempFile = Join-Path $dir ('gowild-bench-{0}.bin' -f [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $chunkBytes = 4 * 1024 * 1024
    $totalBytes = [int64]$sizeMB * 1MB
    $buffer = New-Object 'byte[]' $chunkBytes
    $rng = New-Object System.Random(42)
    $rng.NextBytes($buffer)
    $writeMBs = $null
    $readMBs = $null
    try {
        $swWrite = [System.Diagnostics.Stopwatch]::StartNew()
        $fs = $null
        try {
            $fs = New-Object System.IO.FileStream(
                $tempFile,
                [System.IO.FileMode]::Create,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None,
                $chunkBytes,
                [System.IO.FileOptions]::WriteThrough
            )
            [int64]$written = 0
            while ($written -lt $totalBytes) {
                $toWrite = [int][Math]::Min([int64]$chunkBytes, ($totalBytes - $written))
                $fs.Write($buffer, 0, $toWrite)
                $written += $toWrite
            }
            $fs.Flush($true)
        }
        finally {
            if ($fs) { try { $fs.Dispose() } catch { } }
        }
        $swWrite.Stop()
        $writeSec = [Math]::Max($swWrite.Elapsed.TotalSeconds, 0.0001)
        $writeMBs = ($sizeMB * 1048576.0 / 1000000.0) / $writeSec
        Write-KV 'Write Speed (Sequential)' ('{0:N0} MB/s  ({1:N2} s, WriteThrough)' -f $writeMBs, $writeSec) -ValueColor 'Green'

        $readBytes = [int64]0
        $readMode = ''
        $swRead = [System.Diagnostics.Stopwatch]::StartNew()
        $directOk = $false
        $nativeReady = Initialize-GowildBenchNative
        try {
            if ($nativeReady -and ('GowildBenchNative' -as [type])) {
                $readBytes = [int64][GowildBenchNative]::ReadSequentialNoBuffering($tempFile, $chunkBytes)
                if ($readBytes -gt 0) { $directOk = $true; $readMode = 'unbuffered FILE_FLAG_NO_BUFFERING' }
            }
        }
        catch { $directOk = $false }
        if (-not $directOk) {
            $readBytes = 0
            $fsRead = $null
            try {
                $fsRead = New-Object System.IO.FileStream(
                    $tempFile,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    [System.IO.FileShare]::Read,
                    $chunkBytes,
                    [System.IO.FileOptions]::SequentialScan
                )
                $r = $fsRead.Read($buffer, 0, $chunkBytes)
                while ($r -gt 0) {
                    $readBytes += $r
                    $r = $fsRead.Read($buffer, 0, $chunkBytes)
                }
            }
            finally {
                if ($fsRead) { try { $fsRead.Dispose() } catch { } }
            }
            $readMode = 'buffered fallback'
        }
        $swRead.Stop()
        $readSec = [Math]::Max($swRead.Elapsed.TotalSeconds, 0.0001)
        if ($readBytes -gt 0) {
            $readMBs = ($readBytes / 1000000.0) / $readSec
            Write-KV 'Read Speed (Sequential)' ('{0:N0} MB/s  ({1:N2} s, {2})' -f $readMBs, $readSec, $readMode) -ValueColor 'Green'
        }
        else {
            Write-KV 'Read Speed (Sequential)' 'Failed (read returned 0 bytes)' -ValueColor 'Yellow'
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempFile) { try { Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue } catch { } }
    }

    if ($null -ne $writeMBs -and $null -ne $readMBs -and $writeMBs -gt 0 -and $readMBs -gt 0) {
        $metric = [Math]::Sqrt($writeMBs * $readMBs)
        $score = Get-GowildScoreFromMetric $metric $script:StorageScoreFloor $script:StorageScoreCap
        $script:BenchStorageMetric = [string][Math]::Round($metric, 0)
        $script:BenchStorageScore = [string]$score
        Write-KV 'Storage Metric' ('{0:N0} MB/s (geometric mean of read/write)' -f $metric)
        Write-KV 'Storage Score' (Get-GowildScoreText $score) -ValueColor 'Green'
    }
    else {
        Write-KV 'Storage Score' 'N/A (write or read pass failed)' -ValueColor 'Yellow'
        $script:BenchStorageScore = ''
        $script:BenchStorageMetric = ''
    }
    Write-Note "Temporary file was created in the system temp folder and deleted after the test."
    Write-Note "SSD SLC/cache bursts can make short writes look faster; use -Deep for SMART/wear details."
}

function Invoke-GowildRamTest {
    Write-Banner 'RAM TEST'
    $memTotal = 'N/A'
    $memAvail = 'N/A'
    $swapText = 'N/A'
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os) {
            $totalKB = [double]$os.TotalVisibleMemorySize
            $freeKB = [double]$os.FreePhysicalMemory
            $memTotal = '{0:N1} GB ({1:N0} bytes)' -f ($totalKB / 1048576.0), ($totalKB * 1024)
            $memAvail = '{0:N1} GB ({1:N0}%)' -f ($freeKB / 1048576.0), ($freeKB / $totalKB * 100)
        }
    }
    catch { }
    try {
        $pf = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop)
        if ($pf.Count -gt 0) {
            $pfParts = @($pf | ForEach-Object { '{0}: {1:N0} MB used / {2:N0} MB allocated' -f $_.Name, [double]$_.CurrentUsage, [double]$_.AllocatedBaseSize })
            $swapText = $pfParts -join '; '
        }
        else { $swapText = 'No page file reported' }
    }
    catch { $swapText = 'N/A' }

    Write-KV 'Total RAM' $memTotal
    Write-KV 'Memory Available' $memAvail
    Write-KV 'Page File / Swap' $swapText

    $nativeOk = Initialize-GowildBenchNative
    if ($nativeOk) {
        try {
            $res = [GowildBenchNative]::RamBench(128)
            $ramMbps = [double]$res[0]
            $ramErrors = [int]$res[1]
            $copyOk = [int]$res[2]
            $score = Get-GowildScoreFromMetric $ramMbps $script:RamScoreFloor $script:RamScoreCap
            $script:BenchRamMetric = [string][Math]::Round($ramMbps, 0)
            $script:BenchRamScore = [string]$score
            Write-KV 'Memory Copy Bandwidth' ('{0:N0} MB/s (128 MiB buffer, 12 passes)' -f $ramMbps)
            if ($ramErrors -eq 0 -and $copyOk -eq 1) {
                Write-KV 'Integrity Pattern Check' 'PASS (0 pattern/copy errors in 128 MiB buffer)' -ValueColor 'Green'
            }
            else {
                Write-KV 'Integrity Pattern Check' ('FAIL (pattern errors: {0}, copy verify: {1})' -f $ramErrors, $copyOk) -ValueColor 'Red'
            }
            Write-KV 'RAM Metric' ('{0:N0} MB/s (copy bandwidth)' -f $ramMbps)
            Write-KV 'RAM Score' (Get-GowildScoreText $score) -ValueColor 'Green'
        }
        catch {
            Write-KV 'Memory Copy Bandwidth' ('Failed: {0}' -f $_.Exception.Message)
            $script:BenchRamScore = ''
            $script:BenchRamMetric = ''
        }
    }
    else {
        Write-KV 'Memory Copy Bandwidth' 'Skipped (built-in benchmark helper could not be initialized)'
        $script:BenchRamScore = ''
        $script:BenchRamMetric = ''
    }
    Write-Note "This is a bandwidth and light pattern test, not an overnight memtest; use MemTest86 for exhaustive RAM fault testing."
}

function Invoke-GowildCpuStressTest {
    Write-Banner 'CPU STRESS TEST'
    if (-not (Initialize-GowildBenchNative)) {
        Write-KV 'Status' 'Skipped (built-in benchmark helper could not be initialized)'
        $script:BenchCpuScore = ''
        $script:BenchCpuMetric = ''
        return
    }
    $p = 0
    $tempBefore = 'N/A'
    try {
        $prev = @(Get-CimInstance -Namespace 'root/wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue)
        if ($prev.Count -gt 0) {
            $p = ($prev | ForEach-Object { [double]$_.CurrentTemperature } | Measure-Object -Maximum).Maximum
            $tempBefore = ('{0:N1} C' -f (($p / 10.0) - 273.15))
        }
    }
    catch { $tempBefore = 'N/A' }

    $res = [GowildBenchNative]::CpuBench($StressSeconds)
    $cores = [int]$res[0]
    $rateTotal = [double]$res[1]
    $rate1 = [double]$res[2]
    $rate2 = [double]$res[3]
    $throttle = [double]$res[4]
    $totalOps = [double]$res[5]

    $tempAfter = 'N/A'
    try {
        $post = @(Get-CimInstance -Namespace 'root/wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue)
        if ($post.Count -gt 0) {
            $p2 = ($post | ForEach-Object { [double]$_.CurrentTemperature } | Measure-Object -Maximum).Maximum
            $tempAfter = ('{0:N1} C' -f (($p2 / 10.0) - 273.15))
        }
    }
    catch { $tempAfter = 'N/A' }

    Write-KV 'CPU Cores Used' ([string]$cores)
    Write-KV 'Stress Duration' ('{0} s (two equal phases)' -f $StressSeconds)
    Write-KV 'Workload' '64-bit integer mix loop on all available cores'
    if ($rateTotal -gt 0) {
        Write-KV 'Throughput' ('{0:N2} billion ops/s ({1:N0} ops/s)' -f ($rateTotal / 1000000000.0), $rateTotal)
        Write-KV 'Phase 1 / Phase 2' ('{0:N2} / {1:N2} billion ops/s' -f ($rate1 / 1000000000.0), ($rate2 / 1000000000.0))
        $stable = 'Stable'
        if ($throttle -lt 80) { $stable = ('Throttled (late/early throughput {0:N1}%)' -f $throttle) }
        elseif ($throttle -lt 90) { $stable = ('Slight drop (late/early throughput {0:N1}%)' -f $throttle) }
        else { $stable = ('Stable (late/early throughput {0:N1}%)' -f $throttle) }
        Write-KV 'Thermal Stability' $stable
        Write-KV 'Total Work' ('{0:N0} iterations' -f $totalOps)
        if ($tempBefore -ne 'N/A' -or $tempAfter -ne 'N/A') {
            Write-KV 'Thermal Zone Temp Before/After' ('{0} -> {1}' -f $tempBefore, $tempAfter)
        }
        $score = Get-GowildScoreFromMetric $rateTotal $script:CpuScoreFloor $script:CpuScoreCap
        $script:BenchCpuMetric = [string][Math]::Round($rateTotal, 0)
        $script:BenchCpuScore = [string]$score
        Write-KV 'CPU Metric' ('{0:N0} ops/s (all-core)' -f $rateTotal)
        Write-KV 'CPU Score' (Get-GowildScoreText $score) -ValueColor 'Green'
    }
    else {
        Write-KV 'CPU Score' 'N/A (benchmark failed)' -ValueColor 'Yellow'
        $script:BenchCpuScore = ''
        $script:BenchCpuMetric = ''
    }
    Write-KV 'GPU Stress Test' 'Skipped (not included; no app/tool install required)'
    Write-Note ('CPU stress runs all cores for {0} s and compares late vs early throughput to detect throttling.' -f $StressSeconds)
}

function Invoke-GowildBenchmarkSuite {
    $doStorage = $Benchmark.IsPresent -or $StorageTest.IsPresent
    $doRam = $Benchmark.IsPresent -or $RamTest.IsPresent
    $doCpu = $Benchmark.IsPresent -or $StressTest.IsPresent
    if ($doStorage) { Invoke-GowildStorageTest }
    if ($doRam) { Invoke-GowildRamTest }
    if ($doCpu) { Invoke-GowildCpuStressTest }

    Write-Banner 'BENCHMARK SCORECARD'
    $allOk = ($script:BenchStorageScore -ne '' -and $script:BenchRamScore -ne '' -and $script:BenchCpuScore -ne '')
    if ($script:BenchStorageScore -ne '') { Write-KV 'Storage Score' (Get-GowildScoreText ([int]$script:BenchStorageScore)) }
    else { Write-KV 'Storage Score' 'Not run' }
    if ($script:BenchRamScore -ne '') { Write-KV 'RAM Score' (Get-GowildScoreText ([int]$script:BenchRamScore)) }
    else { Write-KV 'RAM Score' 'Not run' }
    if ($script:BenchCpuScore -ne '') { Write-KV 'CPU Score' (Get-GowildScoreText ([int]$script:BenchCpuScore)) }
    else { Write-KV 'CPU Score' 'Not run' }

    if ($allOk) {
        $overall = [int][Math]::Round(0.40 * [double]$script:BenchStorageScore + 0.25 * [double]$script:BenchRamScore + 0.35 * [double]$script:BenchCpuScore)
        if ($overall -lt 0) { $overall = 0 }
        if ($overall -gt 100) { $overall = 100 }
        $script:BenchOverallScore = [string]$overall
        $verdict = '{0} ({1}/100)' -f (Get-GowildScoreLabel $overall), $overall
        Write-KV 'Overall Device Score' (Get-GowildScoreText $overall) -ValueColor 'Green'
    }
    else {
        $single = ''
        if ($script:BenchStorageScore -ne '') { $single = $script:BenchStorageScore }
        elseif ($script:BenchRamScore -ne '') { $single = $script:BenchRamScore }
        elseif ($script:BenchCpuScore -ne '') { $single = $script:BenchCpuScore }
        if ($single -ne '') { $verdict = '{0} ({1}/100 test score)' -f (Get-GowildScoreLabel ([int]$single)), $single }
        else { $verdict = 'Tests Skipped' }
        Write-KV 'Overall Device Score' 'Not calculated (run -Benchmark to run all three tests)'
    }
    Write-KV 'GPU Stress Test' 'Skipped (not included; no app/tool install required)'
    Write-KV 'Score Scale' '85-100 Excellent | 70-84 Very Good | 55-69 Good | 40-54 Average | 25-39 Below Average | 0-24 Bad'
    Write-KV 'Reference Scores' 'MacBook Air M2 (8 GB): 57 (Good) | Samsung Galaxy S20 5G (Android 16): 42 (Average)'
    Write-Note 'The score is a relative index calibrated against the reference devices; compare devices using the same flags/tool.'
    Write-Note 'Additional checks that help: gowild -Deep for SMART, RAM slots/speed, battery and event logs; benchmark while charging to spot throttling.'

    $script:Data.Benchmark = [ordered]@{
        StorageScore  = $script:BenchStorageScore
        StorageMetric = $script:BenchStorageMetric
        RamScore      = $script:BenchRamScore
        RamMetric     = $script:BenchRamMetric
        CpuScore      = $script:BenchCpuScore
        CpuMetric     = $script:BenchCpuMetric
        OverallScore  = $script:BenchOverallScore
        ScoreScale    = '85-100 Excellent | 70-84 Very Good | 55-69 Good | 40-54 Average | 25-39 Below Average | 0-24 Bad'
        ReferenceScores = 'MacBook Air M2 (8 GB): 57 (Good) | Samsung Galaxy S20 5G (Android 16): 42 (Average)'
    }
    $script:Data.Summary = [ordered]@{
        Verdict       = $verdict
        CriticalCount = 0
        WarningCount  = 0
        InfoCount     = 0
        Findings      = @()
    }
}

# ==============================================================================
# Pre-flight: OS, elevation, outputs
# ==============================================================================
if ($ListSections) {
    Write-Host 'gowild sections:'
    Write-Host '  Stage1   Device, OS, firmware, provisioning, updates, security posture'
    Write-Host '  Stage2   Hardware inventory (CPU, board, RAM, disks, GPU, network, displays)'
    Write-Host '  Stage3   Admin diagnostics (SMART, battery, errors, events, licensing, BitLocker)'
    Write-Host '  Stage4   Drive benchmark (sequential write/read, optional 4K read IOPS)'
    Write-Host '  Extra    Deep detail (software, services, drivers, tasks, security, live load)'
    Write-Host '  Summary  Health and risk scorecard'
    if ($script:InMemory) { return } else { exit 0 }
}

$isCore = $false
try { $isCore = ($PSVersionTable.PSEdition -eq 'Core') } catch { }
if ($isCore) {
    $onWindows = $true
    try { $onWindows = [bool]$IsWindows } catch { $onWindows = $true }
    if (-not $onWindows) {
        Write-Host '[ERROR] gowild is Windows only.' -ForegroundColor Red
        if ($script:InMemory) { return } else { exit 1 }
    }
}

$elevated = Test-Admin
if (-not $elevated) {
    if ($Elevate) {
        if ([string]::IsNullOrWhiteSpace($PSCommandPath)) {
            Write-Host '[ERROR] -Elevate needs a script file on disk (it cannot relaunch an in-memory script).' -ForegroundColor Red
            Write-Host '        Start an elevated PowerShell/Command Prompt first (the one-liner must be run from an elevated window).' -ForegroundColor Yellow
            if ($script:InMemory) { return } else { exit 1 }
        }
        try {
            $exePath = (Get-Process -Id $PID).Path
            if ([string]::IsNullOrWhiteSpace($exePath)) { $exePath = 'powershell.exe' }
            $workDir = (Get-Location).Path

            $pathParams = @('LogPath', 'JsonPath', 'ExportJson', 'HtmlPath', 'CsvPath', 'OutputDir', 'TestPath')
            $parts = New-Object 'System.Collections.Generic.List[string]'
            $parts.Add(('Set-Location -LiteralPath ''{0}'';' -f ($workDir -replace "'", "''")))
            $parts.Add(('& ''{0}''' -f ($PSCommandPath -replace "'", "''")))
            foreach ($kvp in $PSBoundParameters.GetEnumerator()) {
                if ($kvp.Key -eq 'Elevate') { continue }
                $value = $kvp.Value
                if ($value -is [switch]) {
                    if ($value.IsPresent) { $parts.Add(('-{0}' -f $kvp.Key)) }
                    continue
                }
                if ($value -is [array]) {
                    $items = @($value | ForEach-Object { "'{0}'" -f ([string]$_ -replace "'", "''") })
                    $parts.Add(('-{0}' -f $kvp.Key))
                    $parts.Add(('@({0})' -f ($items -join ',')))
                    continue
                }
                $strVal = [string]$value
                if ($pathParams -contains $kvp.Key) {
                    $absVal = Get-AbsolutePath $strVal
                    if (-not [string]::IsNullOrWhiteSpace($absVal)) { $strVal = $absVal }
                }
                $parts.Add(('-{0}' -f $kvp.Key))
                $parts.Add(('''{0}''' -f ($strVal -replace "'", "''")))
            }
            $commandText = $parts -join ' '
            $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($commandText))
            $argString = '-NoProfile -NoExit -ExecutionPolicy Bypass -EncodedCommand ' + $encoded

            Write-Host 'Requesting Administrator elevation via UAC...' -ForegroundColor Yellow
            Write-Host 'The elevated window stays open when the audit finishes.' -ForegroundColor DarkGray
            Start-Process -FilePath $exePath -Verb RunAs -WorkingDirectory $workDir -ArgumentList $argString | Out-Null
            if ($script:InMemory) { return } else { exit 0 }
        }
        catch {
            Write-Host ('[ERROR] Failed to elevate: {0}' -f $_.Exception.Message) -ForegroundColor Red
            if ($script:InMemory) { return } else { exit 1 }
        }
    }
    else {
        Write-Host '==========================================================================' -ForegroundColor Yellow
        Write-Host '[WARN] Running without Administrator privileges.' -ForegroundColor Yellow
        Write-Host '       Some telemetry (SMART, BitLocker, TPM, event logs) may be unavailable.' -ForegroundColor Yellow
        Write-Host '       For a complete audit, rerun from an elevated PowerShell or add -Elevate.' -ForegroundColor Yellow
        Write-Host '==========================================================================' -ForegroundColor Yellow
        Write-Host 'Continuing in non-elevated mode...' -ForegroundColor DarkGray
    }
}

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$hostTag = 'REDACTED'
if (-not $Redact.IsPresent) {
    $hostTag = ($env:COMPUTERNAME -replace '[^A-Za-z0-9\-_]', '_')
    if ([string]::IsNullOrWhiteSpace($hostTag)) { $hostTag = 'host' }
}
$startedAt = Get-Date

if (-not [string]::IsNullOrWhiteSpace($OutputDir)) {
    $outAbs = Get-AbsolutePath $OutputDir
    try {
        if (-not (Test-Path -LiteralPath $outAbs)) { New-Item -Path $outAbs -ItemType Directory -Force | Out-Null }
        if ([string]::IsNullOrWhiteSpace($LogPath)) { $LogPath = Join-Path $outAbs ('{0}_{1}.log' -f $hostTag, $stamp) }
        if ([string]::IsNullOrWhiteSpace($JsonPath)) { $JsonPath = Join-Path $outAbs ('{0}_{1}.json' -f $hostTag, $stamp) }
        if ([string]::IsNullOrWhiteSpace($HtmlPath)) { $HtmlPath = Join-Path $outAbs ('{0}_{1}.html' -f $hostTag, $stamp) }
        if ([string]::IsNullOrWhiteSpace($CsvPath)) { $CsvPath = Join-Path $outAbs ('{0}_{1}.csv' -f $hostTag, $stamp) }
    }
    catch {
        Write-Host ('[WARN] Could not create output directory "{0}": {1}' -f $outAbs, $_.Exception.Message) -ForegroundColor Yellow
    }
}

$logFile = Resolve-OutputFile -Path $LogPath -Extension 'log' -Stamp $stamp -HostTag $hostTag
$jsonFile = Resolve-OutputFile -Path $JsonPath -Extension 'json' -Stamp $stamp -HostTag $hostTag
$htmlFile = Resolve-OutputFile -Path $HtmlPath -Extension 'html' -Stamp $stamp -HostTag $hostTag
$csvFile = Resolve-OutputFile -Path $CsvPath -Extension 'csv' -Stamp $stamp -HostTag $hostTag

# ==============================================================================
# Shared inventory context (always collected, cheap, used by later sections)
# ==============================================================================
$script:Ctx = @{
    ComputerSystem = $null
    OS             = $null
    BIOS           = $null
    CSProduct      = $null
    CPUs           = @()
    PhysDisks      = @()
    CimDisks       = @()
    WmiDisks       = @()
    Batteries      = @()
    GPUs           = @()
    PnPEntities    = @()
    SignedDrivers  = @()
}

function Initialize-Context {
    $script:Ctx.ComputerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $script:Ctx.OS = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $script:Ctx.BIOS = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $script:Ctx.CSProduct = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
    $script:Ctx.CPUs = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue)
    $script:Ctx.PhysDisks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue)
    $script:Ctx.CimDisks = @(Get-Disk -ErrorAction SilentlyContinue)
    $script:Ctx.WmiDisks = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue)
    $script:Ctx.Batteries = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue)
    $script:Ctx.GPUs = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue)
    $script:Ctx.PnPEntities = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction SilentlyContinue)
    if ($script:Run.ContainsKey('Extra') -and $script:Run['Extra']) {
        $script:Ctx.SignedDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue)
    }
}

try { Initialize-Context }
catch { Add-DataError -Section 'Inventory context' -Message $_.Exception.Message }
try { Initialize-Redaction } catch { }

$script:Data.Metadata = [ordered]@{
    Tool            = 'gowild'
    ScriptVersion   = $script:GowildVersion
    GeneratedAt     = $startedAt.ToString('o')
    Redacted        = [bool]$Redact.IsPresent
    PSVersion       = $PSVersionTable.PSVersion.ToString()
    Elevated        = [bool]$elevated
    Sections        = [string[]]($selectedSections.ToArray())
    DurationSeconds = $null
}
$script:StageTimer = [System.Diagnostics.Stopwatch]::StartNew()
try {
    # Switch only for the report itself so early returns (non-elevated in-memory, -ListSections) never alter the caller's culture.
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
}
catch { }

try {

if ($script:BenchMode) {
    Invoke-GowildBenchmarkSuite
}

# ==============================================================================
# STAGE 1: Device, OS, firmware, provisioning, updates and security posture
# ==============================================================================
if (Test-SectionEnabled 'Stage1') {
    Write-Banner 'STAGE 1: DEVICE, OS & SECURITY CONFIGURATION OVERVIEW'
    try {
        $cs = $script:Ctx.ComputerSystem
        $os = $script:Ctx.OS
        $bios = $script:Ctx.BIOS
        $csp = $script:Ctx.CSProduct

        $ntVer = $null
        try { $ntVer = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop } catch { }

        $hostname = $env:COMPUTERNAME
        $currentUser = 'N/A'
        try { $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { }

        $displayVersion = Get-Prop $ntVer 'DisplayVersion'
        if (-not $displayVersion) { $displayVersion = Get-Prop $ntVer 'ReleaseId' }
        $ubr = Get-Prop $ntVer 'UBR'
        $build = Get-Prop $os 'BuildNumber'
        $buildStr = [string]$build
        if ($null -ne $ubr) { $buildStr = '{0}.{1}' -f $build, $ubr }
        $osCap = Format-Text (Get-Prop $os 'Caption')
        $osEdition = if ($os) { '{0} ({1}, Build {2})' -f $osCap, (Format-Text $displayVersion), $buildStr } else { 'N/A' }

        $kernelVer = 'N/A'
        try {
            $ntos = Join-Path $env:SystemRoot 'System32\ntoskrnl.exe'
            if (Test-Path -LiteralPath $ntos) {
                $kernelVer = (Get-Item -LiteralPath $ntos).VersionInfo.ProductVersion
            }
            if ([string]::IsNullOrWhiteSpace($kernelVer)) { $kernelVer = [System.Environment]::OSVersion.Version.ToString() }
        }
        catch { $kernelVer = [System.Environment]::OSVersion.Version.ToString() }

        $arch = Get-Prop $os 'OSArchitecture'
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }

        $installDate = Get-Prop $os 'InstallDate'
        $installDateStr = Format-Date $installDate

        $uptimeStr = 'N/A'
        $lastBoot = Get-Prop $os 'LastBootUpTime'
        if ($lastBoot) {
            $span = (Get-Date) - ([datetime]$lastBoot)
            if ($span.TotalSeconds -ge 0) {
                $uptimeStr = '{0}d {1}h {2}m (booted {3})' -f [int]$span.TotalDays, $span.Hours, $span.Minutes, (Format-Date $lastBoot 'yyyy-MM-dd HH:mm')
            }
        }

        # Power plan and battery state
        $powerPlan = 'N/A'
        $powerPlanGuid = 'N/A'
        $pcfg = Invoke-Native -FilePath 'powercfg' -Arguments @('/getactivescheme') -TimeoutSeconds 8
        if ($pcfg.Ok -and $pcfg.Output.Count -gt 0) {
            $rawScheme = ($pcfg.Output -join ' ').Trim()
            if ($rawScheme -match '([0-9a-fA-F\-]{36})') { $powerPlanGuid = $Matches[1] }
            if ($rawScheme -match '\(([^()]+)\)\s*$') { $powerPlan = $Matches[1].Trim() }
            if ($powerPlan -eq 'N/A') { $powerPlan = $rawScheme }
        }

        $batteries = $script:Ctx.Batteries
        $powerStateStr = 'AC Power (desktop / no battery detected)'
        if ($batteries.Count -gt 0) {
            $b = $batteries[0]
            $statusMap = @{
                1 = 'Discharging (on battery)'; 2 = 'AC online'; 3 = 'Fully charged'; 4 = 'Low'; 5 = 'Critical';
                6 = 'Charging'; 7 = 'Charging (high)'; 8 = 'Charging (low)'; 9 = 'Charging (critical)'; 11 = 'Partially charged'
            }
            $stCode = 0
            try { $stCode = [int](Get-Prop $b 'BatteryStatus' 0) } catch { $stCode = 0 }
            $st = if ($statusMap.ContainsKey($stCode)) { $statusMap[$stCode] } else { 'Status {0}' -f $stCode }
            $pct = Get-Prop $b 'EstimatedChargeRemaining' 'N/A'
            $powerStateStr = '{0} ({1}% remaining)' -f $st, $pct
        }

        $fastStartup = 'N/A'
        try {
            $hiber = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -ErrorAction Stop
            $h = Get-Prop $hiber 'HiberbootEnabled' $null
            if ($null -ne $h) { $fastStartup = if ([int]$h -eq 1) { 'Enabled' } else { 'Disabled' } }
        }
        catch { }

        # Sleep states: parse only the "available" block of powercfg /a (structure-based, locale tolerant)
        $sleepStr = 'Not Exposed'
        $pcSleep = Invoke-Native -FilePath 'powercfg' -Arguments @('/a') -TimeoutSeconds 10
        if ($pcSleep.Ok -and $pcSleep.Output.Count -gt 0) {
            $sleepLines = New-Object 'System.Collections.Generic.List[string]'
            $sawState = $false
            foreach ($line in $pcSleep.Output) {
                $rawLine = [string]$line
                $trimmedLine = $rawLine.Trim()
                if (-not $sawState) {
                    if ($trimmedLine -eq '') { continue }
                    if ($rawLine -match '^\s{4}\S' -and $rawLine -notmatch '^\s{8}') {
                        $sawState = $true
                        $sleepLines.Add($trimmedLine)
                    }
                }
                else {
                    if ($trimmedLine -eq '') { break }
                    if ($rawLine -match '^\s{8}') { continue }
                    if ($rawLine -match '^\s{4}\S') { $sleepLines.Add($trimmedLine) }
                }
            }
            $found = New-Object 'System.Collections.Generic.List[string]'
            foreach ($sl in $sleepLines) {
                $label = $null
                if ($sl -match '\bS0\b') { $label = 'S0 Modern Standby' }
                elseif ($sl -match '\bS1\b') { $label = 'S1' }
                elseif ($sl -match '\bS2\b') { $label = 'S2' }
                elseif ($sl -match '\bS3\b') { $label = 'S3' }
                elseif ($sl -match '\bS4\b') { $label = 'Hibernate (S4)' }
                elseif ($sl -match 'Hybrid') { $label = 'Hybrid Sleep' }
                if ($label -and -not ($found -contains $label)) { $found.Add($label) }
            }
            if ($found.Count -gt 0) { $sleepStr = ($found -join ', ') }
            elseif ($sleepLines.Count -gt 0) { $sleepStr = 'Reported available: {0}' -f ($sleepLines -join ', ') }
        }

        # Boot mode, partition style, secure boot
        $bootMode = 'Unknown'
        try {
            $pe = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name 'PEFirmwareType' -ErrorAction Stop
            $peVal = Get-Prop $pe 'PEFirmwareType' $null
            if ($null -ne $peVal) {
                if ([int]$peVal -eq 2) { $bootMode = 'UEFI' }
                elseif ([int]$peVal -eq 1) { $bootMode = 'Legacy BIOS' }
            }
        }
        catch { }

        $secureBoot = 'Not Supported / Unavailable'
        try {
            if (Confirm-SecureBootUEFI -ErrorAction Stop) { $secureBoot = 'Enabled' } else { $secureBoot = 'Disabled' }
        }
        catch {
            if ($bootMode -eq 'Legacy BIOS') { $secureBoot = 'Not Supported (Legacy BIOS)' }
        }
        if ($bootMode -eq 'Unknown' -and ($secureBoot -eq 'Enabled' -or $secureBoot -eq 'Disabled')) { $bootMode = 'UEFI' }

        $osPartStyle = 'N/A'
        try {
            $sysLetter = $env:SystemDrive.TrimEnd(':')
            $sysPart = Get-Partition -DriveLetter $sysLetter -ErrorAction Stop | Select-Object -First 1
            if ($sysPart) {
                $sysDisk = Get-Disk -Number $sysPart.DiskNumber -ErrorAction Stop
                $osPartStyle = [string](Get-Prop $sysDisk 'PartitionStyle' 'N/A')
            }
        }
        catch { }

        $sysMfg = Format-Text (Get-Prop $cs 'Manufacturer')
        $sysModel = Format-Text (Get-Prop $cs 'Model')
        $sysSerial = Protect-Value -Value (Format-Text (Get-Prop $bios 'SerialNumber') 'Not Exposed by Firmware') -Kind 'Serial'
        $sysUuid = Protect-Value -Value (Format-Text (Get-Prop $csp 'UUID') 'Not Exposed by Firmware') -Kind 'Serial'
        $biosVer = Format-Text (Get-Prop $bios 'SMBIOSBIOSVersion')
        $biosDate = Format-Date (Get-Prop $bios 'ReleaseDate') 'yyyy-MM-dd'

        # Provisioning
        $domainWorkgroup = 'N/A'
        if ($cs) {
            if (Get-Prop $cs 'PartOfDomain' $false) { $domainWorkgroup = 'Domain: {0}' -f (Get-Prop $cs 'Domain' 'N/A') }
            else { $domainWorkgroup = 'Workgroup: {0}' -f (Get-Prop $cs 'Domain' 'N/A') }
        }

        $entraJoined = 'Unknown'
        $tenantName = 'N/A'
        $mdmUrl = 'None'
        $dsreg = Invoke-Native -FilePath 'dsregcmd' -Arguments @('/status') -TimeoutSeconds 15
        if ($dsreg.Ok) {
            foreach ($line in $dsreg.Output) {
                if ($line -match '^\s*AzureAdJoined\s*:\s*(.+)$') { $entraJoined = $Matches[1].Trim() }
                elseif ($line -match '^\s*TenantName\s*:\s*(.+)$') { $tenantName = $Matches[1].Trim() }
                elseif ($line -match '^\s*MdmUrl\s*:\s*(.+)$') { $mdmUrl = $Matches[1].Trim() }
            }
        }

        $autopilotEnrolled = 'No'
        $apTenantDomain = ''
        try {
            $ap = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot' -ErrorAction Stop
            $apTenant = Get-Prop $ap 'CloudAssignedTenantId' $null
            if ($apTenant) {
                $apTenantDomain = [string](Get-Prop $ap 'CloudAssignedTenantDomain' 'Unknown')
                $autopilotEnrolled = 'Yes (Tenant: {0})' -f $apTenantDomain
            }
        }
        catch { }

        if ($Redact.IsPresent) {
            if ($tenantName -and $tenantName -ne 'N/A') { Add-RedactTerm -Value $tenantName -Placeholder '<TENANT>' }
            if ($apTenantDomain -and $apTenantDomain -ne 'Unknown') { Add-RedactTerm -Value $apTenantDomain -Placeholder '<TENANT>' }
            if ($cs -and (Get-Prop $cs 'PartOfDomain' $false)) {
                $domVal = [string](Get-Prop $cs 'Domain' '')
                if ($domVal) { Add-RedactTerm -Value $domVal -Placeholder '<DOMAIN>' }
            }
        }
        $orgManaged = ($entraJoined -eq 'YES') -or ($mdmUrl -ne 'None' -and -not [string]::IsNullOrWhiteSpace($mdmUrl)) -or ($autopilotEnrolled -like 'Yes*')
        if ($orgManaged) {
            Add-Finding -Severity 'INFO' -Category 'Provisioning' -Message ("Device is organizationally managed (EntraJoined=$entraJoined, MDM=$mdmUrl, Autopilot=$autopilotEnrolled).")
        }

        # Virtualization and hardening
        $hypervisorPresent = [bool](Get-Prop $cs 'HypervisorPresent' $false)
        $cpuFirst = $null
        if ($script:Ctx.CPUs.Count -gt 0) { $cpuFirst = $script:Ctx.CPUs[0] }
        $virtFw = Get-Prop $cpuFirst 'VirtualizationFirmwareEnabled' $null
        $biosVirt = if ($null -ne $virtFw) { [string]$virtFw } else { 'N/A' }
        if ($hypervisorPresent -and ($biosVirt -eq 'False' -or $biosVirt -eq 'N/A')) { $biosVirt = 'In use (hidden by hypervisor)' }
        $hyperV = 'Not Installed'
        $vmms = Get-Service -Name 'vmms' -ErrorAction SilentlyContinue
        if ($vmms) { $hyperV = 'Installed ({0})' -f $vmms.Status }

        $vbs = 'Not Exposed'
        $hvci = 'Not Exposed'
        try {
            $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
            $vbsMap = @{ 0 = 'Not enabled'; 1 = 'Enabled (not running)'; 2 = 'Enabled and running' }
            $vbsRaw = Get-Prop $dg 'VirtualizationBasedSecurityStatus' $null
            if ($null -ne $vbsRaw) {
                $vbsInt = [int]$vbsRaw
                $vbs = if ($vbsMap.ContainsKey($vbsInt)) { $vbsMap[$vbsInt] } else { 'Status {0}' -f $vbsInt }
            }
            $secRun = @(Get-Prop $dg 'SecurityServicesRunning' @())
            $secCfg = @(Get-Prop $dg 'SecurityServicesConfigured' @())
            if ($secRun -contains 2) { $hvci = 'Enabled and running' }
            elseif ($secCfg -contains 2) { $hvci = 'Configured (not running)' }
            else { $hvci = 'Disabled' }
            if ($secRun -contains 1) { $credGuard = 'Running' } elseif ($secCfg -contains 1) { $credGuard = 'Configured' } else { $credGuard = 'Disabled' }
        }
        catch { $credGuard = 'Not Exposed' }

        # Defender and firewall (third-party AV / passive mode is not a failure)
        $defRealTime = 'N/A'
        $defTamper = 'N/A'
        $defSig = 'N/A'
        $defAsrCount = 'N/A'
        $defExclusions = 0
        $defMode = 'N/A'
        $thirdPartyAv = @()
        try {
            $thirdPartyAv = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Where-Object {
                    $dn = [string](Get-Prop $_ 'displayName' '')
                    $dn -and ($dn -notmatch 'Windows Defender|Microsoft Defender')
                })
        }
        catch { }
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $defRealTime = [string](Get-Prop $mp 'RealTimeProtectionEnabled' 'N/A')
            $defTamper = [string](Get-Prop $mp 'IsTamperProtected' 'N/A')
            $defMode = [string](Get-Prop $mp 'AMRunningMode' 'N/A')
            $sigAge = Get-Prop $mp 'AntivirusSignatureAge' 'N/A'
            $sigDate = Format-Date (Get-Prop $mp 'AntivirusSignatureLastUpdated' $null) 'yyyy-MM-dd' 'Unknown'
            $defSig = '{0} day(s) (updated {1})' -f $sigAge, $sigDate
            if ($defRealTime -eq 'False') {
                $passive = ($defMode -match 'Passive|EDR Block|Not supported|Disabled') -or ($thirdPartyAv.Count -gt 0)
                if ($passive) {
                    $who = 'AMRunningMode=' + $defMode
                    if ($thirdPartyAv.Count -gt 0) {
                        $who = (@($thirdPartyAv | ForEach-Object { [string](Get-Prop $_ 'displayName' 'third-party AV') }) -join ', ')
                    }
                    Add-Finding -Severity 'INFO' -Category 'Security' -Message ("Windows Defender real-time protection is passive (AMRunningMode={0}; {1})." -f $defMode, $who)
                }
                else {
                    Add-Finding -Severity 'WARNING' -Category 'Security' -Message 'Windows Defender real-time protection is disabled.'
                }
            }
            if ($defTamper -eq 'False') {
                Add-Finding -Severity 'INFO' -Category 'Security' -Message 'Windows Defender tamper protection is disabled.'
            }
            try {
                $pref = Get-MpPreference -ErrorAction Stop
                $asr = @(Get-Prop $pref 'AttackSurfaceReductionRules_Ids' @())
                $defAsrCount = [string]$asr.Count
                $exPaths = @(Get-Prop $pref 'ExclusionPath' @())
                $exProc = @(Get-Prop $pref 'ExclusionProcess' @())
                $exExt = @(Get-Prop $pref 'ExclusionExtension' @())
                $defExclusions = $exPaths.Count + $exProc.Count + $exExt.Count
                if ($defExclusions -gt 0) {
                    Add-Finding -Severity 'INFO' -Category 'Security' -Message ("Defender has {0} exclusion(s) configured." -f $defExclusions)
                }
            }
            catch { }
        }
        catch {
            if ($thirdPartyAv.Count -gt 0) {
                $names = @($thirdPartyAv | ForEach-Object { [string](Get-Prop $_ 'displayName' 'unknown') })
                $defRealTime = 'Third party: {0}' -f ($names -join ', ')
            }
        }

        $fwProfiles = 'N/A'
        try {
            $fw = @(Get-NetFirewallProfile -ErrorAction Stop)
            $off = @($fw | Where-Object { -not (Get-Prop $_ 'Enabled' $true) })
            if ($off.Count -gt 0) {
                $offNames = @($off | ForEach-Object { Get-Prop $_ 'Name' 'unknown' })
                Add-Finding -Severity 'WARNING' -Category 'Firewall' -Message ('Firewall disabled on: {0}' -f ($offNames -join ', '))
            }
            $fwProfiles = (@($fw | ForEach-Object { '{0}={1}' -f (Get-Prop $_ 'Name' '?'), $(if (Get-Prop $_ 'Enabled' $false) { 'ON' } else { 'OFF' }) }) -join ' | ')
        }
        catch { }

        # Latest update: Windows Update history first, Get-HotFix as fallback
        $updateTitle = 'N/A'
        $updateDate = $null
        $updateSource = 'N/A'
        try {
            $session = New-Object -ComObject 'Microsoft.Update.Session'
            $searcher = $session.CreateUpdateSearcher()
            $total = [int]$searcher.GetTotalHistoryCount()
            if ($total -gt 0) {
                $history = @($searcher.QueryHistory(0, [Math]::Min($total, 30)))
                $picked = $null
                $firstKb = $null
                foreach ($h in $history) {
                    $t = [string](Get-Prop $h 'Title' '')
                    if ($t -match 'KB\d{6,8}') {
                        if (-not $firstKb) { $firstKb = $h }
                        if ($t -notmatch 'Security Intelligence Update|Defender Antivirus|Definition Update|Malicious Software Removal') { $picked = $h; break }
                    }
                }
                if (-not $picked) { $picked = $firstKb }
                if (-not $picked -and $history.Count -gt 0) { $picked = $history[0] }
                if ($picked) {
                    $updateTitle = [string](Get-Prop $picked 'Title' 'N/A')
                    $d = Get-Prop $picked 'Date' $null
                    if ($d) { $updateDate = [datetime]$d }
                    $updateSource = 'Windows Update history'
                }
            }
        }
        catch { }
        if ($updateTitle -eq 'N/A') {
            try {
                $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn -is [datetime] } | Sort-Object InstalledOn -Descending | Select-Object -First 1
                if ($hf) {
                    $updateTitle = '{0} ({1})' -f $hf.HotFixID, $hf.Description
                    $updateDate = $hf.InstalledOn
                    $updateSource = 'Get-HotFix'
                }
            }
            catch { }
        }
        $updateStr = if ($updateDate) { '{0} [{1}]' -f $updateTitle, (Format-Date $updateDate 'yyyy-MM-dd') } elseif ($updateTitle -ne 'N/A') { $updateTitle } else { 'N/A' }
        if ($updateDate) {
            $ageDays = ((Get-Date) - $updateDate).TotalDays
            if ($ageDays -gt $UpdateAgeDays) {
                Add-Finding -Severity 'WARNING' -Category 'Updates' -Message ("Newest installed update is {0:N0} days old ({1})." -f $ageDays, (Format-Date $updateDate 'yyyy-MM-dd'))
            }
        }
        else {
            Add-Finding -Severity 'INFO' -Category 'Updates' -Message 'Could not determine the newest installed update.'
        }

        # Pending reboot
        $rebootReasons = New-Object 'System.Collections.Generic.List[string]'
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $rebootReasons.Add('CBS') }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Update\Auto Update\RebootRequired') { $rebootReasons.Add('Windows Update') }
        try {
            $pfro = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop
            $pfroVal = Get-Prop $pfro 'PendingFileRenameOperations' $null
            if ($null -ne $pfroVal) { $rebootReasons.Add('PendingFileRename') }
        }
        catch { }
        try {
            $uv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Updates' -Name 'UpdateExeVolatile' -ErrorAction Stop
            $uvVal = Get-Prop $uv 'UpdateExeVolatile' 0
            if ($uvVal -and [int]$uvVal -ne 0) { $rebootReasons.Add('UpdateExeVolatile') }
        }
        catch { }
        $pendingReboot = 'No'
        if ($rebootReasons.Count -gt 0) {
            $pendingReboot = 'YES ({0})' -f ($rebootReasons -join ', ')
            Add-Finding -Severity 'WARNING' -Category 'OS State' -Message ('Pending system reboot ({0}).' -f ($rebootReasons -join ', '))
        }

        if ($secureBoot -eq 'Disabled') {
            Add-Finding -Severity 'WARNING' -Category 'Boot Security' -Message 'Secure Boot is disabled.'
        }

        # System detail
        $tzName = 'N/A'
        try { $tzName = '{0} ({1})' -f (Get-TimeZone).DisplayName, [TimeZoneInfo]::Local.Id } catch { try { $tzName = [TimeZoneInfo]::Local.Id } catch { } }
        $culture = 'N/A'
        try {
            $locC = $script:LocaleCulture
            $locU = $script:LocaleUiCulture
            if ([string]::IsNullOrWhiteSpace($locC)) { $locC = 'Invariant' }
            if ([string]::IsNullOrWhiteSpace($locU)) { $locU = 'Invariant' }
            $culture = '{0} / UI {1}' -f $locC, $locU
        }
        catch { }

        $pageFileStr = 'N/A'
        try {
            $pf = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop)
            if ($pf.Count -gt 0) {
                $pfParts = @($pf | ForEach-Object { '{0} {1} MB (peak {2} MB)' -f (Get-Prop $_ 'Name' '?'), (Get-Prop $_ 'AllocatedBaseSize' 0), (Get-Prop $_ 'PeakUsage' 0) })
                $pageFileStr = $pfParts -join '; '
            }
            elseif (Get-Prop $cs 'AutomaticManagedPagefile' $false) { $pageFileStr = 'System managed (no dedicated page file reported)' }
        }
        catch { }

        $dumpType = 'N/A'
        try {
            $cc = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction Stop
            $dumpMap = @{ 0 = 'None'; 1 = 'Complete memory dump'; 2 = 'Kernel memory dump'; 3 = 'Small memory dump (minidump)'; 7 = 'Automatic memory dump' }
            $dVal = Get-Prop $cc 'CrashDumpEnabled' $null
            if ($null -ne $dVal) {
                $dInt = [int]$dVal
                $dumpType = if ($dumpMap.ContainsKey($dInt)) { $dumpMap[$dInt] } else { 'Mode {0}' -f $dInt }
            }
        }
        catch { }

        $longPaths = 'N/A'
        try {
            $lp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -ErrorAction Stop
            $lpVal = Get-Prop $lp 'LongPathsEnabled' 0
            $longPaths = if ([int]$lpVal -eq 1) { 'Enabled' } else { 'Disabled' }
        }
        catch { }

        $memTotalKB = Get-Prop $os 'TotalVisibleMemorySize' 0
        $memFreeKB = Get-Prop $os 'FreePhysicalMemory' 0
        $memStr = 'N/A'
        if ($memTotalKB -and [double]$memTotalKB -gt 0) {
            $usedPct = (([double]$memTotalKB - [double]$memFreeKB) / [double]$memTotalKB) * 100
            $memStr = '{0:N1} GB free / {1:N1} GB usable ({2:N0}% in use)' -f ([double]$memFreeKB / 1MB), ([double]$memTotalKB / 1MB), $usedPct
            if ($usedPct -gt 90) {
                Add-Finding -Severity 'WARNING' -Category 'Memory' -Message ('Physical memory usage is {0:N0}%.' -f $usedPct)
            }
        }

        $rdpEnabled = 'N/A'
        try {
            $ts = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction Stop
            $tsVal = Get-Prop $ts 'fDenyTSConnections' 1
            $rdpEnabled = if ([int]$tsVal -eq 0) { 'Enabled' } else { 'Disabled' }
        }
        catch { }

        $installType = 'N/A'
        try {
            $setupType = Get-Prop $ntVer 'SetupType' $null
            $setupMap = @{ 1 = 'Upgrade'; 2 = 'Client'; 3 = 'Server'; 4 = 'Server Core' }
            if ($null -ne $setupType -and $setupMap.ContainsKey([int]$setupType)) { $installType = $setupMap[[int]$setupType] }
            elseif ($null -ne $setupType -and [int]$setupType -ne 0) { $installType = 'Type {0}' -f $setupType }
            if ($installType -eq 'N/A') {
                $instTypeVal = Get-Prop $ntVer 'InstallationType' $null
                if ($instTypeVal) { $installType = Format-Text $instTypeVal }
            }
        }
        catch { }

        $editionId = Format-Text (Get-Prop $ntVer 'EditionID' 'N/A')

        # ---------------- output ----------------
        Write-Head 'System & OS Identity'
        Write-KV 'Hostname' $hostname
        Write-KV 'Current User' $currentUser
        Write-KV 'Windows Edition / Build' $osEdition
        Write-KV 'Edition ID' $editionId
        Write-KV 'Kernel Version' $kernelVer
        Write-KV 'System Architecture' $arch
        Write-KV 'OS Install Date' $installDateStr
        Write-KV 'System Uptime' $uptimeStr
        Write-KV 'Install Type' $installType
        Write-KV 'Time Zone / Locale' ('{0} | {1}' -f $tzName, $culture)

        Write-Head 'Platform & Firmware'
        Write-KV 'Manufacturer' $sysMfg
        Write-KV 'Model' $sysModel
        Write-KV 'System Serial Number' $sysSerial
        Write-KV 'System UUID' $sysUuid
        Write-KV 'BIOS / UEFI Version' $biosVer
        Write-KV 'BIOS Release Date' $biosDate
        Write-KV 'Boot Mode' $bootMode
        Write-KV 'OS Disk Partition Style' $osPartStyle
        Write-KV 'Secure Boot Status' $secureBoot -ValueColor $(if ($secureBoot -eq 'Enabled') { 'Green' } elseif ($secureBoot -eq 'Disabled') { 'Yellow' } else { 'Gray' })

        Write-Head 'Power & Memory'
        Write-KV 'Power / Battery State' $powerStateStr
        Write-KV 'Active Power Plan' ('{0} ({1})' -f $powerPlan, $powerPlanGuid)
        Write-KV 'Fast Startup' $fastStartup
        Write-KV 'Available Sleep States' $sleepStr
        Write-KV 'Physical Memory Usage' $memStr
        Write-KV 'Page File' $pageFileStr
        Write-KV 'Crash Dump Mode' $dumpType

        Write-Head 'Provisioning, Updates & Security Baseline'
        Write-KV 'Domain / Workgroup' $domainWorkgroup
        Write-KV 'Entra ID (Azure AD) Joined' $(if ($entraJoined -eq 'YES') { 'YES (Tenant: {0})' -f $tenantName } else { $entraJoined })
        Write-KV 'MDM Enrollment URL' $mdmUrl
        Write-KV 'Windows Autopilot Cache' $autopilotEnrolled
        Write-KV 'BIOS Virtualization / Hypervisor' ('VT={0} | HypervisorActive={1} | HyperV={2}' -f $biosVirt, $hypervisorPresent, $hyperV)
        Write-KV 'VBS / Memory Integrity / Credential Guard' ('VBS={0} | HVCI={1} | CredGuard={2}' -f $vbs, $hvci, $credGuard)
        Write-KV 'Defender Real-Time / Mode / Tamper' ('RealTime={0} | Mode={1} | Tamper={2}' -f $defRealTime, $defMode, $defTamper)
        Write-KV 'Defender Signatures / ASR / Exclusions' ('{0} | ASR rules={1} | exclusions={2}' -f $defSig, $defAsrCount, $defExclusions)
        Write-KV 'Windows Firewall Profiles' $fwProfiles
        Write-KV 'Latest Installed Update' $updateStr
        Write-KV 'Update Source' $updateSource
        Write-KV 'Pending Reboot Detected' $pendingReboot -ValueColor $(if ($rebootReasons.Count -gt 0) { 'Yellow' } else { 'Green' })
        Write-KV 'RDP (Remote Desktop)' $rdpEnabled
        Write-KV 'Long Path Support' $longPaths

        $script:Data.Stage1 = [ordered]@{
            Hostname         = $hostname
            CurrentUser      = $currentUser
            OSEdition        = $osEdition
            EditionID        = $editionId
            KernelVersion    = $kernelVer
            Architecture     = $arch
            InstallDate      = $installDateStr
            Uptime           = $uptimeStr
            InstallType      = $installType
            TimeZone         = $tzName
            Locale           = $culture
            Manufacturer     = $sysMfg
            Model            = $sysModel
            SerialNumber     = $sysSerial
            UUID             = $sysUuid
            BIOSVersion      = $biosVer
            BIOSReleaseDate  = $biosDate
            BootMode         = $bootMode
            PartitionStyle   = $osPartStyle
            SecureBoot       = $secureBoot
            PowerState       = $powerStateStr
            PowerPlan        = $powerPlan
            PowerPlanGuid    = $powerPlanGuid
            FastStartup      = $fastStartup
            SleepStates      = $sleepStr
            MemoryUsage      = $memStr
            PageFile         = $pageFileStr
            CrashDumpMode    = $dumpType
            DomainWorkgroup  = $domainWorkgroup
            EntraJoined      = $entraJoined
            TenantName       = $tenantName
            MDMUrl           = $mdmUrl
            Autopilot        = $autopilotEnrolled
            Virtualization   = ('VT={0}; Hypervisor={1}; HyperV={2}' -f $biosVirt, $hypervisorPresent, $hyperV)
            VBS              = $vbs
            HVCI             = $hvci
            CredentialGuard  = $credGuard
            DefenderRealTime = $defRealTime
            DefenderTamper   = $defTamper
            DefenderMode     = $defMode
            DefenderSigAge   = $defSig
            DefenderASR      = $defAsrCount
            DefenderExcl     = $defExclusions
            Firewall         = $fwProfiles
            LatestUpdate     = $updateStr
            LatestUpdateDate = (Format-Date $updateDate 'yyyy-MM-dd' 'N/A')
            PendingReboot    = $pendingReboot
            RDP              = $rdpEnabled
            LongPaths        = $longPaths
        }
    }
    catch {
        Write-Line ('  [!] Stage 1 failed: {0}' -f $_.Exception.Message) -Color Red
        Add-DataError -Section 'Stage 1' -Message $_.Exception.Message
    }
}

# ==============================================================================
# STAGE 2 helpers
# ==============================================================================
function Get-PcieLinkInfo {
    param([string]$PnpDeviceId)
    $result = [ordered]@{
        Summary = 'Not Exposed by Driver'
        Speed   = $null
        Width   = $null
    }
    if ([string]::IsNullOrWhiteSpace($PnpDeviceId)) { return $result }
    try {
        $props = @(Get-PnpDeviceProperty -InstanceId $PnpDeviceId -ErrorAction SilentlyContinue)
        if ($props.Count -eq 0) { return $result }
        $curSpeedObj = $props | Where-Object { [string](Get-Prop $_ 'KeyName' '') -like '*PciDevice_CurrentLinkSpeed*' } | Select-Object -First 1
        $curWidthObj = $props | Where-Object { [string](Get-Prop $_ 'KeyName' '') -like '*PciDevice_CurrentLinkWidth*' } | Select-Object -First 1
        $maxSpeedObj = $props | Where-Object { [string](Get-Prop $_ 'KeyName' '') -like '*PciDevice_MaxLinkSpeed*' } | Select-Object -First 1
        $maxWidthObj = $props | Where-Object { [string](Get-Prop $_ 'KeyName' '') -like '*PciDevice_MaxLinkWidth*' } | Select-Object -First 1

        $curSpeed = Get-Prop $curSpeedObj 'Data' $null
        $curWidth = Get-Prop $curWidthObj 'Data' $null
        $maxSpeed = Get-Prop $maxSpeedObj 'Data' $null
        $maxWidth = Get-Prop $maxWidthObj 'Data' $null

        $genMap = @{ 1 = 'Gen1'; 2 = 'Gen2'; 3 = 'Gen3'; 4 = 'Gen4'; 5 = 'Gen5'; 6 = 'Gen6' }
        if ($null -ne $curSpeed -or $null -ne $curWidth) {
            $curGen = '?'
            if ($null -ne $curSpeed) {
                $csInt = 0
                try { $csInt = [int]$curSpeed } catch { $csInt = 0 }
                $curGen = if ($genMap.ContainsKey($csInt)) { $genMap[$csInt] } else { 'Gen{0}' -f $csInt }
            }
            $curWid = if ($curWidth) { 'x{0}' -f $curWidth } else { 'x?' }
            $summary = 'PCIe {0} {1}' -f $curWid, $curGen
            if ($null -ne $maxSpeed -or $null -ne $maxWidth) {
                $maxGen = '?'
                if ($null -ne $maxSpeed) {
                    $msInt = 0
                    try { $msInt = [int]$maxSpeed } catch { $msInt = 0 }
                    $maxGen = if ($genMap.ContainsKey($msInt)) { $genMap[$msInt] } else { 'Gen{0}' -f $msInt }
                }
                $maxWid = if ($maxWidth) { 'x{0}' -f $maxWidth } else { 'x?' }
                $summary = '{0} (max {1} {2})' -f $summary, $maxWid, $maxGen
            }
            $result.Summary = $summary
            $result.Speed = $curSpeed
            $result.Width = $curWidth
        }
    }
    catch { }
    return $result
}

# ==============================================================================
# STAGE 2: Detailed hardware inventory
# ==============================================================================
if (Test-SectionEnabled 'Stage2') {
    Write-Banner 'STAGE 2: DETAILED HARDWARE INVENTORY'
    try {
        $cs = $script:Ctx.ComputerSystem
        $cpus = @($script:Ctx.CPUs)

        # --- CPU ---
        Write-Head 'CPU (Processor)'
        $cpuArchMap = @{ 0 = 'x86'; 5 = 'ARM'; 9 = 'x64 (AMD64)'; 12 = 'ARM64' }
        $cpuList = New-Object 'System.Collections.Generic.List[object]'
        if ($cpus.Count -eq 0) {
            Write-Line '  (none found)' -Color DarkGray
        }
        $cpuIdx = 0
        foreach ($c in $cpus) {
            $cpuIdx++
            $archCode = Get-Prop $c 'Architecture' 0
            $archInt = 0
            try { $archInt = [int]$archCode } catch { $archInt = 0 }
            $archLabel = if ($cpuArchMap.ContainsKey($archInt)) { $cpuArchMap[$archInt] } else { 'Arch {0}' -f $archInt }
            $l2 = Get-Prop $c 'L2CacheSize' 0
            $l3 = Get-Prop $c 'L3CacheSize' 0
            $l2Str = if ($l2 -and [double]$l2 -gt 0) { '{0:N1} MB ({1} KB)' -f ([double]$l2 / 1024), $l2 } else { 'N/A' }
            $l3Str = if ($l3 -and [double]$l3 -gt 0) { '{0:N1} MB ({1} KB)' -f ([double]$l3 / 1024), $l3 } else { 'N/A' }
            $cpuName = Format-Text (Get-Prop $c 'Name')
            if ($cpus.Count -gt 1) { Write-Line ('  [Socket #{0}]' -f $cpuIdx) -Color Cyan }
            Write-KV 'Name' $cpuName
            Write-KV 'Manufacturer' (Format-Text (Get-Prop $c 'Manufacturer'))
            Write-KV 'Cores / Logical Processors' ('{0} Cores / {1} Threads' -f (Get-Prop $c 'NumberOfCores' 'N/A'), (Get-Prop $c 'NumberOfLogicalProcessors' 'N/A'))
            Write-KV 'Clock Speed (Current / Max)' ('{0} MHz / {1} MHz' -f (Get-Prop $c 'CurrentClockSpeed' 'N/A'), (Get-Prop $c 'MaxClockSpeed' 'N/A'))
            Write-KV 'Socket / Architecture' ('{0} / {1}' -f (Format-Text (Get-Prop $c 'SocketDesignation')), $archLabel)
            Write-KV 'L2 / L3 Cache' ('L2: {0} | L3: {1}' -f $l2Str, $l3Str)
            $cpuList.Add([ordered]@{
                    Name              = $cpuName
                    Manufacturer      = Format-Text (Get-Prop $c 'Manufacturer')
                    Cores             = Get-Prop $c 'NumberOfCores' 0
                    LogicalProcessors = Get-Prop $c 'NumberOfLogicalProcessors' 0
                    MaxClockMHz       = Get-Prop $c 'MaxClockSpeed' 0
                    Socket            = Get-Prop $c 'SocketDesignation' 'N/A'
                    Architecture      = $archLabel
                    L2CacheKB         = $l2
                    L3CacheKB         = $l3
                })
        }

        # --- Motherboard ---
        Write-Head 'Motherboard'
        $board = $null
        try { $board = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop | Select-Object -First 1 } catch { }
        $chipsetHint = @()
        try {
            $chipsetHint = @($script:Ctx.PnPEntities |
                    Where-Object { ([string](Get-Prop $_ 'Name' '')) -match 'SMBus|LPC|Host Bridge' } |
                    Select-Object -First 3 | ForEach-Object { [string](Get-Prop $_ 'Name' '') } | Where-Object { $_ })
        }
        catch { }
        $mbMfg = Format-Text (Get-Prop $board 'Manufacturer')
        $mbProd = Format-Text (Get-Prop $board 'Product')
        $mbVer = Format-Text (Get-Prop $board 'Version')
        $mbSer = Protect-Value -Value (Format-Text (Get-Prop $board 'SerialNumber') 'Not Exposed by Firmware') -Kind 'Serial'
        $mbChipset = if ($chipsetHint.Count -gt 0) { $chipsetHint -join '; ' } else { 'Not Exposed by Firmware' }
        Write-KV 'Manufacturer' $mbMfg
        Write-KV 'Product / Model' $mbProd
        Write-KV 'Version' $mbVer
        Write-KV 'Serial Number' $mbSer
        Write-KV 'Chipset / Controller Hint' $mbChipset

        # --- RAM ---
        Write-Head 'Memory (RAM)'
        $dimms = @()
        try { $dimms = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop) } catch { }
        $memArray = $null
        try { $memArray = Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction Stop | Select-Object -First 1 } catch { }
        $smbiosMemMap = @{
            20 = 'DDR'; 21 = 'DDR2'; 22 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'; 27 = 'LPDDR';
            28 = 'LPDDR2'; 29 = 'LPDDR3'; 30 = 'LPDDR4'; 34 = 'DDR5'; 35 = 'LPDDR5'
        }
        $formFactorMap = @{ 0 = 'Unknown'; 8 = 'DIMM'; 12 = 'SODIMM'; 13 = 'SRIMM' }

        $ramRows = New-Object 'System.Collections.Generic.List[object]'
        $totalRamBytes = 0.0
        foreach ($d in $dimms) {
            $capVal = 0.0
            try { $capVal = [double](Get-Prop $d 'Capacity' 0) } catch { $capVal = 0.0 }
            $totalRamBytes += $capVal
            $capStr = if ($capVal -gt 0) { '{0:N0} GB' -f ($capVal / 1GB) } else { 'N/A' }

            $smType = 0
            try { $smType = [int](Get-Prop $d 'SMBIOSMemoryType' 0) } catch { $smType = 0 }
            $legacyType = 0
            try { $legacyType = [int](Get-Prop $d 'MemoryType' 0) } catch { $legacyType = 0 }
            $memType = if ($smbiosMemMap.ContainsKey($smType)) { $smbiosMemMap[$smType] } elseif ($legacyType -gt 0) { 'Legacy type {0}' -f $legacyType } else { 'Unknown' }

            $ffCode = 0
            try { $ffCode = [int](Get-Prop $d 'FormFactor' 0) } catch { $ffCode = 0 }
            $ff = if ($formFactorMap.ContainsKey($ffCode)) { $formFactorMap[$ffCode] } else { 'FF {0}' -f $ffCode }

            $cfgSpd = Get-Prop $d 'ConfiguredClockSpeed' $null
            $rawSpd = Get-Prop $d 'Speed' $null
            $spd = 'N/A'
            if ($cfgSpd -and $rawSpd) { $spd = '{0} MT/s (rated {1})' -f $cfgSpd, $rawSpd }
            elseif ($cfgSpd) { $spd = '{0} MT/s' -f $cfgSpd }
            elseif ($rawSpd) { $spd = '{0} MT/s' -f $rawSpd }

            $ramRows.Add([PSCustomObject]@{
                    Slot         = Format-Text (Get-Prop $d 'DeviceLocator')
                    Capacity     = $capStr
                    Type         = $memType
                    FormFactor   = $ff
                    Speed        = $spd
                    Manufacturer = Format-Text (Get-Prop $d 'Manufacturer')
                    PartNumber   = Format-Text (Get-Prop $d 'PartNumber')
                    Serial       = Protect-Value -Value (Format-Text (Get-Prop $d 'SerialNumber') 'Not Exposed') -Kind 'Serial'
                })
        }

        $totalSlots = Get-Prop $memArray 'MemoryDevices' $null
        $slotsStr = if ($totalSlots -and [int]$totalSlots -gt 0) { [string]$totalSlots } else { 'N/A' }
        $usableStr = 'N/A'
        $totalPhys = Get-Prop $cs 'TotalPhysicalMemory' $null
        if ($totalPhys -and [double]$totalPhys -gt 0) { $usableStr = '{0:N2} GB' -f ([double]$totalPhys / 1GB) }
        Write-KV 'Total Installed / Usable' ('{0:N2} GB Installed  |  {1} OS Usable' -f ($totalRamBytes / 1GB), $usableStr)
        Write-KV 'Populated Slots' ('{0} of {1}' -f $dimms.Count, $slotsStr)
        Write-Line ''
        Write-Table -Rows $ramRows -Columns @('Slot', 'Capacity', 'Type', 'FormFactor', 'Speed', 'Manufacturer', 'PartNumber', 'Serial') -MaxCell 40

        # --- Storage drives ---
        Write-Head 'Storage Drives (Internal & External/USB)'
        $physDisks = @($script:Ctx.PhysDisks)
        $cimDisks = @($script:Ctx.CimDisks)
        $wmiDisks = @($script:Ctx.WmiDisks)
        $nvmePnp = @()
        try { $nvmePnp = @(Get-PnpDevice -Class 'SCSIAdapter', 'DiskDrive' -Status 'OK' -ErrorAction Stop) } catch { }

        $diskListOut = New-Object 'System.Collections.Generic.List[object]'

        if ($physDisks.Count -eq 0) {
            # Fallback when the Storage module is unavailable
            if ($wmiDisks.Count -eq 0) {
                Write-Line '  (none found)' -Color DarkGray
            }
            foreach ($wd in $wmiDisks) {
                $ser = Protect-Value -Value (Format-Text (Get-Prop $wd 'SerialNumber') 'Not Exposed by Controller') -Kind 'Serial'
                Write-Line ('  [Disk #{0}] {1}' -f (Get-Prop $wd 'Index' '?'), (Format-Text (Get-Prop $wd 'Model'))) -Color Cyan
                Write-KV 'Interface / Media' ('{0} | {1}' -f (Get-Prop $wd 'InterfaceType' 'N/A'), (Get-Prop $wd 'MediaType' 'N/A'))
                $wdType = Resolve-GowildStorageType -BusType (Get-Prop $wd 'InterfaceType' '') -MediaType (Get-Prop $wd 'MediaType' '') -SpindleSpeed 0 -Model (Get-Prop $wd 'Model' '')
                $wdCtrl = Get-GowildControllerName -PnpDeviceId (Get-Prop $wd 'PNPDeviceID' '') -BusType (Get-Prop $wd 'InterfaceType' '')
                Write-KV 'Drive Type' (Get-GowildStorageTypeLabel $wdType)
                Write-KV 'Drive Model' (Format-Text (Get-Prop $wd 'Model'))
                Write-KV 'Drive Serial' $ser
                Write-KV 'NAND Maker' 'N/A (not exposed by Windows)'
                Write-KV 'Drive Controller' $wdCtrl
                Write-KV 'Firmware Version' (Format-Text (Get-Prop $wd 'FirmwareRevision'))
                Write-KV 'Total Capacity' (Format-ByteSize (Get-Prop $wd 'Size' 0))
                Write-KV 'Health / Operational Status' ('{0} / {1}' -f (Get-Prop $wd 'Status' 'N/A'), 'not reported (Storage module unavailable)')
                Write-Line ''
                $diskListOut.Add([ordered]@{
                        DeviceId     = [string](Get-Prop $wd 'Index' '')
                        FriendlyName = Format-Text (Get-Prop $wd 'Model')
                        BusType      = [string](Get-Prop $wd 'InterfaceType' 'N/A')
                        MediaType    = [string](Get-Prop $wd 'MediaType' 'N/A')
                        SerialNumber = $ser
                        Firmware     = Format-Text (Get-Prop $wd 'FirmwareRevision')
                        SizeBytes    = Get-Prop $wd 'Size' 0
                        HealthStatus = [string](Get-Prop $wd 'Status' 'N/A')
                        Volumes      = 'N/A'
                    })
            }
        }

        foreach ($pd in $physDisks) {
            $devId = [string](Get-Prop $pd 'DeviceId' '')
            $diskObj = $null
            foreach ($cd in $cimDisks) {
                if ([string](Get-Prop $cd 'Number' '') -eq $devId) { $diskObj = $cd; break }
            }
            $wmiObj = $null
            foreach ($wd in $wmiDisks) {
                if ([string](Get-Prop $wd 'Index' '') -eq $devId) { $wmiObj = $wd; break }
            }

            $busType = [string](Get-Prop $pd 'BusType' 'N/A')
            $pcieInfo = 'N/A (non-NVMe or not exposed)'
            if ($busType -eq 'NVMe') {
                $pnpId = [string](Get-Prop $wmiObj 'PNPDeviceID' '')
                $link = Get-PcieLinkInfo -PnpDeviceId $pnpId
                if ($link.Summary -eq 'Not Exposed by Driver') {
                    $nvmeCtrl = $nvmePnp | Where-Object {
                        [string](Get-Prop $_ 'Class' '') -eq 'SCSIAdapter' -and ([string](Get-Prop $_ 'FriendlyName' '') -match 'NVMe|NVM Express')
                    } | Select-Object -First 1
                    if ($nvmeCtrl) { $link = Get-PcieLinkInfo -PnpDeviceId ([string](Get-Prop $nvmeCtrl 'InstanceId' '')) }
                }
                $pcieInfo = $link.Summary
            }

            $volSummary = New-Object 'System.Collections.Generic.List[string]'
            if ($diskObj) {
                $diskNumber = Get-Prop $diskObj 'Number' $null
                $parts = @()
                try { $parts = @(Get-Partition -DiskNumber $diskNumber -ErrorAction SilentlyContinue) } catch { }
                foreach ($p in $parts) {
                    $vol = $null
                    try { $vol = Get-Volume -Partition $p -ErrorAction SilentlyContinue } catch { }
                    if ($vol) {
                        $volSize = Get-Prop $vol 'Size' 0
                        if ($volSize -and [double]$volSize -gt 0) {
                            $dl = Get-Prop $vol 'DriveLetter' $null
                            $dlStr = if ($dl) { '{0}:' -f $dl } else { '[NoLetter]' }
                            $lbl = Get-Prop $vol 'FileSystemLabel' $null
                            $lblStr = if ($lbl) { ' ({0})' -f $lbl } else { '' }
                            $fs = Get-Prop $vol 'FileSystem' $null
                            $fsStr = if ($fs) { [string]$fs } else { 'RAW' }
                            $volSummary.Add(('{0}{1} [{2}, {3} free / {4}]' -f $dlStr, $lblStr, $fsStr, (Format-ByteSize (Get-Prop $vol 'SizeRemaining' $null)), (Format-ByteSize $volSize)))
                        }
                    }
                }
            }
            $volText = if ($volSummary.Count -gt 0) { $volSummary -join '; ' } else { 'No mounted volumes / unallocated' }

            $health = [string](Get-Prop $pd 'HealthStatus' 'Unknown')
            $opStatus = @(Get-Prop $pd 'OperationalStatus' @())
            $opText = ($opStatus -join ',')
            $diskName = Format-Text (Get-Prop $pd 'FriendlyName')
            $healthColor = 'Gray'
            if ($health -eq 'Healthy') { $healthColor = 'Green' }
            elseif ($health -eq 'Warning') {
                $healthColor = 'Yellow'
                Add-Finding -Severity 'WARNING' -Category 'Storage' -Message ("Disk '{0}' reports HealthStatus=Warning (OperationalStatus={1})." -f $diskName, $opText)
            }
            elseif ($health -eq 'Unhealthy') {
                $healthColor = 'Red'
                Add-Finding -Severity 'CRITICAL' -Category 'Storage' -Message ("Disk '{0}' reports HealthStatus=Unhealthy (OperationalStatus={1})." -f $diskName, $opText)
            }
            else {
                Add-Finding -Severity 'INFO' -Category 'Storage' -Message ("Disk '{0}' health status is '{1}' (not reported by controller)." -f $diskName, $health)
            }

            $partStyle = 'N/A'
            if ($diskObj) { $partStyle = [string](Get-Prop $diskObj 'PartitionStyle' 'N/A') }

            $pdMedia = [string](Get-Prop $pd 'MediaType' '')
            $pdSpindle = 0
            try { $pdSpindle = [int](Get-Prop $pd 'SpindleSpeed' 0) } catch { $pdSpindle = 0 }
            $pdModel = [string](Get-Prop $pd 'Model' '')
            if (-not $pdModel) { $pdModel = $diskName }
            $pdType = Resolve-GowildStorageType -BusType $busType -MediaType $pdMedia -SpindleSpeed $pdSpindle -Model $pdModel
            $pdCtrl = Get-GowildControllerName -PnpDeviceId (Get-Prop $wmiObj 'PNPDeviceID' '') -BusType $busType
            $pdSer = Protect-Value -Value (Format-Text (Get-Prop $pd 'SerialNumber') 'Not Exposed by Controller') -Kind 'Serial'
            Write-Line ('  [Disk #{0}] {1}' -f (Get-Prop $pd 'DeviceId' '?'), $diskName) -Color Cyan
            Write-KV 'Manufacturer / Bus / Media' ('{0} | {1} | {2}' -f (Format-Text (Get-Prop $pd 'Manufacturer')), $busType, (Get-Prop $pd 'MediaType' 'N/A'))
            Write-KV 'Drive Type' (Get-GowildStorageTypeLabel $pdType)
            Write-KV 'Drive Model' (Format-Text $pdModel)
            Write-KV 'Drive Serial' $pdSer
            Write-KV 'NAND Maker' 'N/A (not exposed by Windows)'
            Write-KV 'Drive Controller' $pdCtrl
            Write-KV 'Firmware Version' (Format-Text (Get-Prop $pd 'FirmwareVersion'))
            Write-KV 'Total Capacity / Partition Style' ('{0} | {1}' -f (Format-ByteSize (Get-Prop $pd 'Size' $null)), $partStyle)
            Write-KV 'Health / Operational Status' ('{0} / {1}' -f $health, $opText) -ValueColor $healthColor
            if ($busType -eq 'NVMe') { Write-KV 'NVMe PCIe Link' $pcieInfo }
            Write-KV 'Partitions & Volumes' $volText
            Write-Line ''

            $diskListOut.Add([ordered]@{
                    DeviceId     = $devId
                    FriendlyName = $diskName
                    Manufacturer = Format-Text (Get-Prop $pd 'Manufacturer')
                    BusType      = $busType
                    MediaType    = [string](Get-Prop $pd 'MediaType' 'N/A')
                    DriveType    = $pdType
                    DriveModel   = Format-Text $pdModel
                    NandMaker    = 'N/A (not exposed by Windows)'
                    Controller   = $pdCtrl
                    SerialNumber = $pdSer
                    Firmware     = Format-Text (Get-Prop $pd 'FirmwareVersion')
                    SizeBytes    = Get-Prop $pd 'Size' 0
                    HealthStatus = $health
                    PartitionStyle = $partStyle
                    PCIeLink     = if ($busType -eq 'NVMe') { $pcieInfo } else { 'N/A' }
                    Volumes      = $volText
                })
        }

        # --- GPU ---
        Write-Head 'Graphics Adapters (GPU)'
        $gpus = @($script:Ctx.GPUs)
        $gpuClassGuid = '{4d36e968-e325-11ce-bfc1-08002be10318}'
        $gpuRegRoots = New-Object 'System.Collections.Generic.List[string]'
        $seenGpuRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($base in @('CurrentControlSet', 'ControlSet001', 'ControlSet002', 'ControlSet003')) {
            $regPath = 'HKLM:\SYSTEM\{0}\Control\Class\{1}' -f $base, $gpuClassGuid
            try {
                if (-not (Test-Path -LiteralPath $regPath)) { continue }
                $resolvedName = $regPath
                try {
                    $resolvedObj = Get-Item -LiteralPath $regPath -ErrorAction Stop
                    if ($resolvedObj -and $resolvedObj.Name) { $resolvedName = [string]$resolvedObj.Name }
                }
                catch { }
                if ($seenGpuRoots.Add($resolvedName)) { $gpuRegRoots.Add($regPath) }
            }
            catch { }
        }
        $gpuRegEntries = New-Object 'System.Collections.Generic.List[object]'
        foreach ($root in $gpuRegRoots) {
            $subs = @()
            try { $subs = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Where-Object { $_.PSChildName -match '^\d{4}$' }) } catch { }
            foreach ($sk in $subs) {
                $props = $null
                try { $props = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction Stop } catch { }
                if ($props) { $gpuRegEntries.Add($props) }
            }
        }

        $gpuListOut = New-Object 'System.Collections.Generic.List[object]'
        if ($gpus.Count -eq 0) {
            Write-Line '  (none found)' -Color DarkGray
        }
        foreach ($g in $gpus) {
            $gpuName = Format-Text (Get-Prop $g 'Name')
            $pnpId = [string](Get-Prop $g 'PNPDeviceID' '')
            $vramBytes = $null
            $vramSource = 'WMI (capped at 4 GB)'
            if ($pnpId) {
                foreach ($props in $gpuRegEntries) {
                    $matchDevId = [string](Get-Prop $props 'MatchingDeviceId' '')
                    $drvDesc = [string](Get-Prop $props 'DriverDesc' '')
                    $isMatch = $false
                    if ($matchDevId -and ($pnpId -like ('*{0}*' -f $matchDevId))) { $isMatch = $true }
                    elseif ($drvDesc -and $drvDesc -eq $gpuName) { $isMatch = $true }
                    if (-not $isMatch) { continue }
                    $qw = Get-Prop $props 'HardwareInformation.qwMemorySize' $null
                    if ($null -eq $qw) { continue }
                    if ($qw -is [byte[]]) {
                        if ($qw.Length -ge 8) {
                            $vramBytes = [BitConverter]::ToUInt64($qw, 0)
                            $vramSource = 'Registry qwMemorySize'
                            break
                        }
                    }
                    else {
                        try {
                            $vramBytes = [uint64]$qw
                            $vramSource = 'Registry qwMemorySize'
                            break
                        }
                        catch { }
                    }
                }
            }
            if ($null -eq $vramBytes) {
                $adapterRam = Get-Prop $g 'AdapterRAM' $null
                if ($adapterRam) {
                    try { $vramBytes = [uint64]$adapterRam } catch { $vramBytes = $null }
                    if ($null -ne $vramBytes -and $vramBytes -ge 4294967295) { $vramSource = 'WMI AdapterRAM (32-bit capped)' }
                    else { $vramSource = 'WMI AdapterRAM' }
                }
            }

            $pcieGpu = Get-PcieLinkInfo -PnpDeviceId $pnpId
            $hRes = Get-Prop $g 'CurrentHorizontalResolution' $null
            $vRes = Get-Prop $g 'CurrentVerticalResolution' $null
            $refresh = Get-Prop $g 'CurrentRefreshRate' $null
            $resStr = if ($hRes -and $vRes) { '{0}x{1} @ {2} Hz' -f $hRes, $vRes, $refresh } else { 'Headless / inactive output' }
            $drvDate = Format-Date (Get-Prop $g 'DriverDate' $null) 'yyyy-MM-dd'
            $drvVer = Format-Text (Get-Prop $g 'DriverVersion')

            Write-Line ('  [GPU] {0}' -f $gpuName) -Color Cyan
            Write-KV 'Manufacturer / Processor' ('{0} | {1}' -f (Format-Text (Get-Prop $g 'AdapterCompatibility')), (Format-Text (Get-Prop $g 'VideoProcessor')))
            Write-KV 'Driver Version / Date' ('{0} ({1})' -f $drvVer, $drvDate)
            Write-KV 'VRAM Size' ('{0} ({1})' -f (Format-ByteSize $vramBytes), $vramSource)
            Write-KV 'Resolution / Refresh' $resStr
            Write-KV 'PCIe Link' $pcieGpu.Summary
            Write-Line ''

            $gpuListOut.Add([ordered]@{
                    Name          = $gpuName
                    Manufacturer  = Format-Text (Get-Prop $g 'AdapterCompatibility')
                    DriverVersion = $drvVer
                    DriverDate    = $drvDate
                    VRAMBytes     = $vramBytes
                    VRAMSource    = $vramSource
                    Resolution    = $resStr
                    PCIeLink      = $pcieGpu.Summary
                })
        }

        # --- Network ---
        Write-Head 'Network Adapters, Wi-Fi & Bluetooth'
        $netAdapters = @()
        try { $netAdapters = @(Get-NetAdapter -ErrorAction Stop | Sort-Object -Property HardwareInterface, Status -Descending) } catch { }
        $netRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($na in $netAdapters) {
            $hw = [bool](Get-Prop $na 'HardwareInterface' $false)
            $status = [string](Get-Prop $na 'Status' 'Unknown')
            if (-not $hw -and $status -ne 'Up') { continue }
            $ifIndex = Get-Prop $na 'ifIndex' $null
            $ips = @()
            if ($null -ne $ifIndex) {
                try {
                    $ips = @(Get-NetIPAddress -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue | Where-Object {
                            $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -ne '127.0.0.1'
                        })
                }
                catch { }
            }
            $ipList = if ($ips.Count -gt 0) {
                (@($ips | ForEach-Object { Protect-Value -Value ([string](Get-Prop $_ 'IPAddress' '')) -Kind 'IP' }) -join ', ')
            }
            else { 'Not connected' }

            $netRows.Add([PSCustomObject]@{
                    Name         = [string](Get-Prop $na 'Name' '?')
                    Type         = if ($hw) { 'Physical' } else { 'Virtual' }
                    Status       = $status
                    LinkSpeed    = [string](Get-Prop $na 'LinkSpeed' 'N/A')
                    MAC          = Protect-Value -Value (Format-Text (Get-Prop $na 'MacAddress') 'N/A') -Kind 'MAC'
                    Manufacturer = Format-Text (Get-Prop $na 'DriverProvider' 'N/A')
                    IPAddresses  = $ipList
                })
        }
        Write-Table -Rows $netRows -Columns @('Name', 'Type', 'Status', 'LinkSpeed', 'MAC', 'Manufacturer', 'IPAddresses') -MaxCell 40

        # Wi-Fi standards: token scan is locale independent
        $wifiStandards = 'No WLAN adapter / wlan service unavailable'
        $wlan = Invoke-Native -FilePath 'netsh' -Arguments @('wlan', 'show', 'drivers') -TimeoutSeconds 10
        if ($wlan.Ok) {
            $wlanText = ($wlan.Output -join "`n")
            $found = New-Object 'System.Collections.Generic.List[string]'
            $tokenMap = @{
                '802.11a' = '802.11a'; '802.11b' = '802.11b'; '802.11g' = '802.11g'
                '802.11n' = 'Wi-Fi 4 (802.11n)'; '802.11ac' = 'Wi-Fi 5 (802.11ac)'
                '802.11ax' = 'Wi-Fi 6/6E (802.11ax)'; '802.11be' = 'Wi-Fi 7 (802.11be)'
            }
            foreach ($m in [regex]::Matches($wlanText, '802\.11[a-zA-Z]+')) {
                $tok = $m.Value.ToLowerInvariant()
                if (-not $tokenMap.ContainsKey($tok)) { continue }
                $label = $tokenMap[$tok]
                if (-not ($found -contains $label)) { $found.Add($label) }
            }
            if ($found.Count -gt 0) {
                $wifiStandards = 'Supported: {0}' -f ($found -join ', ')
            }
            elseif ($wlanText -match 'wireless') {
                $wifiStandards = 'WLAN adapter present; supported standards not reported'
            }
        }
        elseif ($netAdapters.Count -gt 0) {
            $wifiAdapters = @($netAdapters | Where-Object { [string](Get-Prop $_ 'NdisPhysicalMedium' '') -like '*802.11*' })
            if ($wifiAdapters.Count -gt 0) { $wifiStandards = 'WLAN adapter present ({0}); standards not reported' -f (Get-Prop $wifiAdapters[0] 'Name' '?') }
        }
        Write-Line ''
        Write-KV 'Wi-Fi Capabilities' $wifiStandards

        $btDevices = @()
        try {
            $btDevices = @(Get-PnpDevice -Class 'Bluetooth' -ErrorAction SilentlyContinue | Where-Object {
                    $fn = [string](Get-Prop $_ 'FriendlyName' '')
                    $id = [string](Get-Prop $_ 'InstanceId' '')
                    $isRadio = $id -match '^(USB|PCI|ACPI|SDIO|UART|USBSTOR)\\' -or $fn -match '(Bluetooth (Adapter|Radio|Module|USB|Host)|Wireless Bluetooth)'
                    $fn -and $isRadio -and ($fn -notmatch 'Enumerator|Transport|Rfcomm|Protocol')
                })
        }
        catch { }
        $btSummary = if ($btDevices.Count -gt 0) {
            (@($btDevices | Where-Object { $_.Present } | ForEach-Object { '{0} [{1}]' -f (Get-Prop $_ 'FriendlyName' '?'), (Get-Prop $_ 'Status' '?') }) -join '; ')
        }
        else { 'No Bluetooth radio detected' }
        if ([string]::IsNullOrWhiteSpace($btSummary)) { $btSummary = 'No Bluetooth radio detected' }
        Write-KV 'Bluetooth Radios' $btSummary

        # --- Monitors, audio, cameras, controllers ---
        Write-Head 'Monitors, Audio, Cameras/Biometrics & Controllers'
        $monIds = @()
        $monBasic = @()
        try { $monIds = @(Get-CimInstance -Namespace 'root\wmi' -ClassName WmiMonitorID -ErrorAction Stop) } catch { }
        try { $monBasic = @(Get-CimInstance -Namespace 'root\wmi' -ClassName WmiMonitorBasicDisplayParams -ErrorAction Stop) } catch { }
        $monRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($m in $monIds) {
            $inst = [string](Get-Prop $m 'InstanceName' '')
            $basic = $monBasic | Where-Object { [string](Get-Prop $_ 'InstanceName' '') -eq $inst } | Select-Object -First 1
            $diagStr = 'N/A'
            if ($basic) {
                $w = Get-Prop $basic 'MaxHorizontalImageSize' 0
                $h = Get-Prop $basic 'MaxVerticalImageSize' 0
                if ([double]$w -gt 0 -and [double]$h -gt 0) {
                    $diagCm = [Math]::Sqrt([Math]::Pow([double]$w, 2) + [Math]::Pow([double]$h, 2))
                    $diagStr = '{0:N1}"' -f ($diagCm / 2.54)
                }
            }
            $yr = Get-Prop $m 'YearOfManufacture' 0
            $wk = Get-Prop $m 'WeekOfManufacture' 0
            $mfgDate = 'Not Exposed'
            if ($yr -and [int]$yr -gt 0) {
                $mfgDate = '{0}-W{1:D2}' -f $yr, [int]$wk
            }
            $monSerial = Convert-EdidString (Get-Prop $m 'SerialNumberID' $null)
            if ($monSerial -and $monSerial -match '^[0\s]+$') { $monSerial = $null }
            $monRows.Add([PSCustomObject]@{
                    Manufacturer = Format-Text (Convert-EdidString (Get-Prop $m 'ManufacturerName' $null))
                    Model        = Format-Text (Convert-EdidString (Get-Prop $m 'UserFriendlyName' $null)) 'Generic/Internal Panel'
                    Serial       = Protect-Value -Value (Format-Text $monSerial 'Not Exposed') -Kind 'Serial'
                    Manufactured = $mfgDate
                    Size         = $diagStr
                })
        }
        if ($monRows.Count -gt 0) {
            Write-Line '  Connected displays (EDID):' -Color White
            Write-Table -Rows $monRows -Columns @('Manufacturer', 'Model', 'Serial', 'Manufactured', 'Size') -Indent 4 -MaxCell 40
        }
        else {
            Write-KV 'Connected Displays' 'None detected (headless / RDP / EDID not exposed)'
        }

        $batteries = @($script:Ctx.Batteries)
        $chemMap = @{ 1 = 'Other'; 2 = 'Unknown'; 3 = 'Lead Acid'; 4 = 'NiCd'; 5 = 'NiMH'; 6 = 'Li-ion'; 7 = 'Zinc-air'; 8 = 'Li-Polymer' }
        if ($batteries.Count -gt 0) {
            foreach ($b in $batteries) {
                $chemCode = 0
                try { $chemCode = [int](Get-Prop $b 'Chemistry' 0) } catch { $chemCode = 0 }
                $chem = if ($chemMap.ContainsKey($chemCode)) { $chemMap[$chemCode] } else { 'Unknown ({0})' -f $chemCode }
                Write-KV 'Battery (Basic)' ('{0} | Chemistry: {1} | Charge: {2}%' -f (Format-Text (Get-Prop $b 'Name')), $chem, (Get-Prop $b 'EstimatedChargeRemaining' 'N/A'))
            }
        }

        $audioDevs = @()
        try {
            $audioDevs = @(Get-CimInstance -ClassName Win32_SoundDevice -ErrorAction Stop | ForEach-Object {
                    '{0} [{1}]' -f (Format-Text (Get-Prop $_ 'Name')), (Format-Text (Get-Prop $_ 'Manufacturer'))
                })
        }
        catch { }
        Write-KV 'Audio Devices' $(if ($audioDevs.Count -gt 0) { $audioDevs -join '; ' } else { 'None' })

        $camBio = @()
        try {
            $camBio = @(Get-PnpDevice -Class 'Camera', 'Image', 'Biometric' -ErrorAction SilentlyContinue | Where-Object { [bool](Get-Prop $_ 'Present' $false) } | ForEach-Object {
                    '{0} [{1}]' -f (Get-Prop $_ 'FriendlyName' '?'), (Get-Prop $_ 'Class' '?')
                })
        }
        catch { }
        Write-KV 'Cameras & Biometrics' $(if ($camBio.Count -gt 0) { $camBio -join '; ' } else { 'None detected' })

        $usbCtrls = @()
        try { $usbCtrls = @(Get-CimInstance -ClassName Win32_USBController -ErrorAction Stop | ForEach-Object { Format-Text (Get-Prop $_ 'Name') }) } catch { }
        Write-KV 'USB Controllers' $(if ($usbCtrls.Count -gt 0) { $usbCtrls -join '; ' } else { 'None' })

        $pciSummary = 'N/A'
        try {
            $allPnp = @($script:Ctx.PnPEntities)
            $pciDevs = @($allPnp | Where-Object { ([string](Get-Prop $_ 'PNPDeviceID' '')) -like 'PCI\*' })
            if ($pciDevs.Count -gt 0) {
                $groups = @($pciDevs | Group-Object -Property { [string](Get-Prop $_ 'PNPClass' 'Unknown') } | Sort-Object -Property Count -Descending | Select-Object -First 8)
                $pciSummary = '{0} PCI devices: {1}' -f $pciDevs.Count, ((@($groups | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count })) -join ', ')
            }
        }
        catch { }
        Write-KV 'PCI Device Summary' $pciSummary

        # --- Thermal ---
        Write-Head 'Passive Thermal Sensors (Read-Only)'
        $thermalRows = New-Object 'System.Collections.Generic.List[object]'
        $thermals = @()
        try { $thermals = @(Get-CimInstance -Namespace 'root\wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop) } catch { }
        if ($thermals.Count -gt 0) {
            foreach ($t in $thermals) {
                $raw = Get-Prop $t 'CurrentTemperature' $null
                if ($null -eq $raw) { continue }
                $celsius = ([double]$raw / 10.0) - 273.15
                if ($celsius -lt -50 -or $celsius -gt 200) { continue }
                $zoneName = [string](Get-Prop $t 'InstanceName' 'Thermal zone')
                Write-KV ('Thermal Zone ({0})' -f $zoneName) ('{0:N1} C' -f $celsius)
                $thermalRows.Add([ordered]@{ Zone = $zoneName; Celsius = [Math]::Round($celsius, 1) })
                if ($celsius -ge 90) {
                    Add-Finding -Severity 'WARNING' -Category 'Thermal' -Message ('Thermal zone {0} reports {1:N1} C.' -f $zoneName, $celsius)
                }
            }
            if ($thermalRows.Count -eq 0) { Write-KV 'ACPI Thermal Zones' 'Not Exposed by Firmware (normal on many modern boards)' }
        }
        else {
            Write-KV 'ACPI Thermal Zones' 'Not Exposed by Firmware (normal on many modern boards)'
        }

        $script:Data.Stage2 = [ordered]@{
            CPUs        = $cpuList
            Motherboard = [ordered]@{ Manufacturer = $mbMfg; Product = $mbProd; Version = $mbVer; Serial = $mbSer; ChipsetHint = $mbChipset }
            RAM         = $ramRows
            Storage     = $diskListOut
            GPUs        = $gpuListOut
            Network     = $netRows
            WiFi        = $wifiStandards
            Bluetooth   = $btSummary
            Monitors    = $monRows
            Audio       = $audioDevs
            Cameras     = $camBio
            USB         = $usbCtrls
            PCI         = $pciSummary
            Thermal     = $thermalRows
        }
    }
    catch {
        Write-Line ('  [!] Stage 2 failed: {0}' -f $_.Exception.Message) -Color Red
        Add-DataError -Section 'Stage 2' -Message $_.Exception.Message
    }
}

# ==============================================================================
# STAGE 3 helpers
# ==============================================================================
function Get-XmlValue {
    param($Node, [string]$Name)
    if ($null -eq $Node) { return $null }
    try {
        $attrs = $Node.Attributes
        if ($attrs) {
            foreach ($a in $attrs) {
                if ($a.Name -eq $Name -or $a.LocalName -eq $Name) {
                    $av = [string]$a.Value
                    if (-not [string]::IsNullOrWhiteSpace($av)) { return $av }
                }
            }
        }
    }
    catch { }
    try {
        $child = $Node.SelectSingleNode("./*[local-name()='{0}']" -f $Name)
        if ($child) {
            $cv = [string]$child.InnerText
            if (-not [string]::IsNullOrWhiteSpace($cv)) { return $cv }
        }
    }
    catch { }
    try {
        $p = $Node.PSObject.Properties[$Name]
        if ($p -and $null -ne $p.Value) { return [string]$p.Value }
    }
    catch { }
    return $null
}

function Write-EventSection {
    param(
        [string]$Label,
        [string]$LogName = 'System',
        [string[]]$Providers = @(),
        [int[]]$Ids = @(),
        $Since = $null,
        [string]$Severity = 'WARNING'
    )
    $events = New-Object 'System.Collections.Generic.List[object]'
    $queryIssues = New-Object 'System.Collections.Generic.List[string]'

    foreach ($prov in $Providers) {
        $filter = @{ LogName = $LogName; ProviderName = $prov }
        if ($null -ne $Since) { $filter['StartTime'] = $Since }
        if ($Ids.Count -gt 0) { $filter['Id'] = $Ids }
        try {
            $found = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
            foreach ($e in $found) { $events.Add($e) }
        }
        catch {
            $fqid = ''
            try { $fqid = [string]$_.FullyQualifiedErrorId } catch { $fqid = '' }
            $msg = [string]$_.Exception.Message
            $noEvents = ($fqid -like 'NoMatchingEventsFound*') -or ($msg -match 'No events were found') -or ($msg -match 'No events found')
            if (-not $noEvents) {
                $providerMissing = $false
                try { $null = Get-WinEvent -ListProvider -Name $prov -ErrorAction Stop } catch { $providerMissing = $true }
                if (-not $providerMissing) { $queryIssues.Add(('{0}: {1}' -f $prov, $msg)) }
            }
        }
    }

    if ($events.Count -eq 0) {
        if ($queryIssues.Count -gt 0) {
            Write-KV $Label ('0 events ({0} provider query issue(s))' -f $queryIssues.Count) -ValueColor 'Yellow'
            Write-Note ('  first issue: {0}' -f $queryIssues[0])
        }
        else {
            Write-KV $Label '0 events' -ValueColor 'Green'
        }
        return 0
    }

    $sorted = @($events | Sort-Object -Property TimeCreated -Descending)
    $latest = Format-Date (Get-Prop $sorted[0] 'TimeCreated' $null) 'yyyy-MM-dd HH:mm'
    Add-Finding -Severity $Severity -Category 'Event Logs' -Message ("{0}: {1} event(s) in the last {2} days (latest {3})." -f $Label, $sorted.Count, $EventDays, $latest)
    Write-KV $Label ('{0} event(s) found' -f $sorted.Count) -ValueColor 'Red'
    $shown = 0
    foreach ($ev in $sorted) {
        if ($shown -ge $TopEvents) { break }
        $shown++
        $ts = Format-Date (Get-Prop $ev 'TimeCreated' $null) 'yyyy-MM-dd HH:mm'
        $id = Get-Prop $ev 'Id' '?'
        $provName = [string](Get-Prop $ev 'ProviderName' '?')
        $rawMsg = ''
        try { $rawMsg = [string]$ev.Message } catch { $rawMsg = '' }
        if ([string]::IsNullOrWhiteSpace($rawMsg)) { $rawMsg = '(no event message text)' }
        $snippet = ($rawMsg -replace '\r?\n', ' ').Trim()
        if ($snippet.Length -gt 110) { $snippet = $snippet.Substring(0, 107) + '...' }
        Write-Line ('      [{0}] ID {1} ({2}): {3}' -f $ts, $id, $provName, $snippet) -Color DarkYellow
    }
    return $sorted.Count
}

# ==============================================================================
# STAGE 3: Extra admin-level device diagnostics
# ==============================================================================
if (Test-SectionEnabled 'Stage3') {
    Write-Banner 'STAGE 3: EXTRA ADMIN-LEVEL DEVICE DIAGNOSTICS'
    try {
        $physDisks = @($script:Ctx.PhysDisks)
        $batteries = @($script:Ctx.Batteries)

        # --- Storage reliability ---
        Write-Head 'Storage Endurance, Temperature, Latency & TRIM'
        $trimStatus = 'N/A'
        $fsutil = Invoke-Native -FilePath 'fsutil' -Arguments @('behavior', 'query', 'DisableDeleteNotify') -TimeoutSeconds 10
        if ($fsutil.Ok -and $fsutil.Output.Count -gt 0) {
            $trimStatus = (($fsutil.Output | ForEach-Object { ([string]$_).Trim() }) | Where-Object { $_ }) -join ' | '
        }
        Write-KV 'System TRIM Status' $trimStatus
        Write-Line ''

        $relRows = New-Object 'System.Collections.Generic.List[object]'
        $relData = New-Object 'System.Collections.Generic.List[object]'
        foreach ($pd in $physDisks) {
            $diskName = Format-Text (Get-Prop $pd 'FriendlyName')
            $bus = [string](Get-Prop $pd 'BusType' 'N/A')
            $rc = $null
            try { $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop } catch { $rc = $null }

            if (-not $rc) {
                $relRows.Add([PSCustomObject]@{
                        Disk       = $diskName
                        Bus        = $bus
                        Temp       = 'Not Exposed'
                        Wear       = 'Not Exposed'
                        POH        = 'Not Exposed'
                        Cycles     = 'Not Exposed'
                        Errors     = 'Not Exposed'
                        MaxLatency = 'Not Exposed'
                    })
                $relData.Add([ordered]@{ Disk = $diskName; Bus = $bus; Supported = $false })
                continue
            }

            $tempVal = Get-Prop $rc 'Temperature' $null
            $maxTempVal = Get-Prop $rc 'TemperatureMax' $null
            $wearVal = Get-Prop $rc 'Wear' $null
            $pohVal = Get-Prop $rc 'PowerOnHours' $null
            $cycVal = Get-Prop $rc 'StartStopCycleCount' $null
            $readErrVal = Get-Prop $rc 'ReadErrorsTotal' $null
            $writeErrVal = Get-Prop $rc 'WriteErrorsTotal' $null
            $readUncVal = Get-Prop $rc 'ReadErrorsUncorrected' $null
            $writeUncVal = Get-Prop $rc 'WriteErrorsUncorrected' $null
            $readLatVal = Get-Prop $rc 'ReadLatencyMax' $null
            $writeLatVal = Get-Prop $rc 'WriteLatencyMax' $null
            $flushLatVal = Get-Prop $rc 'FlushLatencyMax' $null
            $mfgDateVal = Get-Prop $rc 'ManufactureDate' $null

            $tempStr = if ($null -ne $tempVal) { '{0} C' -f $tempVal } else { 'N/A' }
            $maxTempStr = if ($null -ne $maxTempVal) { '{0} C' -f $maxTempVal } else { 'N/A' }
            $wearStr = 'N/A'
            $remaining = $null
            if ($null -ne $wearVal) {
                $remaining = 100 - [int]$wearVal
                $wearStr = '{0}% wear ({1}% life left)' -f $wearVal, $remaining
            }
            $pohStr = if ($null -ne $pohVal) { [string]$pohVal } else { 'N/A' }
            $cycStr = if ($null -ne $cycVal) { [string]$cycVal } else { 'N/A' }
            $errStr = 'N/A'
            if ($null -ne $readErrVal -or $null -ne $writeErrVal) {
                $errStr = 'R:{0} W:{1} (uncorr R:{2} W:{3})' -f $(if ($null -ne $readErrVal) { $readErrVal } else { '-' }), $(if ($null -ne $writeErrVal) { $writeErrVal } else { '-' }), $(if ($null -ne $readUncVal) { $readUncVal } else { '-' }), $(if ($null -ne $writeUncVal) { $writeUncVal } else { '-' })
            }
            $latStr = 'R:{0} / W:{1} / F:{2} ms' -f $(if ($null -ne $readLatVal) { $readLatVal } else { '-' }), $(if ($null -ne $writeLatVal) { $writeLatVal } else { '-' }), $(if ($null -ne $flushLatVal) { $flushLatVal } else { '-' })

            if ($null -ne $tempVal) {
                $tInt = 0
                try { $tInt = [int]$tempVal } catch { $tInt = 0 }
                if ($tInt -ge 70) {
                    Add-Finding -Severity 'CRITICAL' -Category 'Storage Thermal' -Message ("Disk '{0}' temperature is {1} C." -f $diskName, $tInt)
                }
                elseif ($tInt -ge 60) {
                    Add-Finding -Severity 'WARNING' -Category 'Storage Thermal' -Message ("Disk '{0}' temperature is {1} C." -f $diskName, $tInt)
                }
            }
            if ($null -ne $wearVal -and [int]$wearVal -ge 80) {
                Add-Finding -Severity 'WARNING' -Category 'Storage Wear' -Message ("Disk '{0}' wear is {1}% ({2}% life left)." -f $diskName, $wearVal, $remaining)
            }
            $errTotal = 0
            foreach ($ev in @($readErrVal, $writeErrVal)) { if ($null -ne $ev) { try { $errTotal += [int]$ev } catch { } } }
            if ($errTotal -gt 0) {
                Add-Finding -Severity 'CRITICAL' -Category 'Storage Errors' -Message ("Disk '{0}' reports media errors (Read={1}, Write={2})." -f $diskName, $(if ($null -ne $readErrVal) { $readErrVal } else { 0 }), $(if ($null -ne $writeErrVal) { $writeErrVal } else { 0 }))
            }
            foreach ($lat in @($readLatVal, $writeLatVal, $flushLatVal)) {
                if ($null -ne $lat -and [double]$lat -gt 10000) {
                    Add-Finding -Severity 'WARNING' -Category 'Storage Latency' -Message ("Disk '{0}' reports a maximum latency above 10 seconds ({1} ms)." -f $diskName, $lat)
                    break
                }
            }

            $relRows.Add([PSCustomObject]@{
                    Disk       = $diskName
                    Bus        = $bus
                    Temp       = ('{0} (rated max {1})' -f $tempStr, $maxTempStr)
                    Wear       = $wearStr
                    POH        = $pohStr
                    Cycles     = $cycStr
                    Errors     = $errStr
                    MaxLatency = $latStr
                })
            $relData.Add([ordered]@{
                    Disk          = $diskName
                    Bus           = $bus
                    Supported     = $true
                    TemperatureC  = $tempVal
                    RatedMaxC     = $maxTempVal
                    WearPct       = $wearVal
                    LifeLeftPct   = $remaining
                    PowerOnHours  = $pohVal
                    StartStopCyc  = $cycVal
                    ReadErrors    = $readErrVal
                    WriteErrors   = $writeErrVal
                    ReadLatencyMs = $readLatVal
                    WriteLatencyMs = $writeLatVal
                    FlushLatencyMs = $flushLatVal
                    Manufactured  = $mfgDateVal
                })
        }
        Write-Table -Rows $relRows -Columns @('Disk', 'Bus', 'Temp', 'Wear', 'POH', 'Cycles', 'Errors', 'MaxLatency') -MaxCell 28
        Write-Note 'Note: max latencies are lifetime maximums reported by the controller; >10 s may indicate a disk or HBA problem.'
        Write-Note 'Host bytes-read/written are not exposed by Get-StorageReliabilityCounter on Windows.'

        # --- Battery health ---
        Write-Head 'Battery Health'
        $batteryHealthList = New-Object 'System.Collections.Generic.List[object]'
        if ($batteries.Count -gt 0) {
            $staticData = @()
            $fullData = @()
            $cycleData = @()
            try { $staticData = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryStaticData -ErrorAction Stop) } catch { }
            try { $fullData = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryFullChargedCapacity -ErrorAction Stop) } catch { }
            try { $cycleData = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryCycleCount -ErrorAction Stop) } catch { }

            if ($staticData.Count -gt 0 -and $fullData.Count -gt 0) {
                foreach ($sd in $staticData) {
                    $inst = [string](Get-Prop $sd 'InstanceName' '')
                    $fc = $fullData | Where-Object { [string](Get-Prop $_ 'InstanceName' '') -eq $inst } | Select-Object -First 1
                    $cc = $cycleData | Where-Object { [string](Get-Prop $_ 'InstanceName' '') -eq $inst } | Select-Object -First 1
                    $design = 0.0
                    try { $design = [double](Get-Prop $sd 'DesignedCapacity' 0) } catch { $design = 0.0 }
                    $full = 0.0
                    if ($fc) { try { $full = [double](Get-Prop $fc 'FullChargedCapacity' 0) } catch { $full = 0.0 } }
                    $cycles = 'Not Exposed'
                    if ($cc) {
                        $ccVal = Get-Prop $cc 'CycleCount' 0
                        if ($ccVal -and [int]$ccVal -gt 0) { $cycles = [string]$ccVal }
                    }
                    $wearPct = $null
                    if ($design -gt 0 -and $full -gt 0) {
                        $wearPct = [Math]::Max(0, [Math]::Round((($design - $full) / $design) * 100, 1))
                    }
                    if ($null -ne $wearPct -and $wearPct -gt 30) {
                        Add-Finding -Severity 'WARNING' -Category 'Battery' -Message ("Battery wear is {0}% (full {1:N0} mWh vs design {2:N0} mWh)." -f $wearPct, $full, $design)
                    }
                    Write-KV 'Battery Serial / ID' (Protect-Value -Value (Format-Text (Get-Prop $sd 'SerialNumber') 'Not Exposed') -Kind 'Serial')
                    Write-KV 'Design Capacity' ('{0:N0} mWh' -f $design)
                    Write-KV 'Full Charge Capacity' $(if ($full -gt 0) { '{0:N0} mWh' -f $full } else { 'N/A' })
                    Write-KV 'Battery Wear / Health' $(if ($null -ne $wearPct) { '{0:N1}% wear ({1:N1}% health remaining)' -f $wearPct, (100 - $wearPct) } else { 'N/A' })
                    Write-KV 'Cycle Count' $cycles
                    $batteryHealthList.Add([ordered]@{ DesignMWh = $design; FullMWh = $full; WearPct = $wearPct; CycleCount = $cycles })
                }
            }
            else {
                $tempBat = Join-Path $env:TEMP ('gowild_batt_{0}.xml' -f [Guid]::NewGuid().ToString('N').Substring(0, 8))
                try {
                    $batInv = Invoke-Native -FilePath 'powercfg' -Arguments @('/batteryreport', '/xml', '/output', $tempBat) -TimeoutSeconds 40
                    if ($batInv.TimedOut) {
                        Write-KV 'Battery Health' 'Battery report generation timed out after 40 s'
                    }
                    elseif (Test-Path -LiteralPath $tempBat) {
                        [xml]$batXml = Get-Content -LiteralPath $tempBat -Raw -ErrorAction Stop
                        $batNodes = @($batXml.SelectNodes("//*[local-name()='Batteries']/*[local-name()='Battery']"))
                        if ($batNodes.Count -eq 0) { Write-KV 'Battery Health' 'No battery entries in report' }
                        foreach ($xb in $batNodes) {
                            $design = 0.0
                            $full = 0.0
                            $dStr = Get-XmlValue $xb 'DesignCapacity'
                            $fStr = Get-XmlValue $xb 'FullChargeCapacity'
                            if ($dStr) { try { $design = [double]$dStr } catch { $design = 0.0 } }
                            if ($fStr) { try { $full = [double]$fStr } catch { $full = 0.0 } }
                            $cycRaw = Get-XmlValue $xb 'CycleCount'
                            $cycles = if ($cycRaw -and $cycRaw -ne '0') { $cycRaw } else { 'Not Exposed' }
                            $wearPct = $null
                            if ($design -gt 0 -and $full -gt 0) {
                                $wearPct = [Math]::Max(0, [Math]::Round((($design - $full) / $design) * 100, 1))
                            }
                            if ($null -ne $wearPct -and $wearPct -gt 30) {
                                Add-Finding -Severity 'WARNING' -Category 'Battery' -Message ("Battery wear is {0}%." -f $wearPct)
                            }
                            $battId = Get-XmlValue $xb 'Id'
                            $battMfg = Get-XmlValue $xb 'Manufacturer'
                            $battChem = Get-XmlValue $xb 'Chemistry'
                            $battSn = Protect-Value -Value (Format-Text (Get-XmlValue $xb 'SerialNumber') 'Not Exposed') -Kind 'Serial'
                            Write-KV 'Battery Name / Serial' ('{0} (SN: {1})' -f (Format-Text $battId), $battSn)
                            if ($battMfg -or $battChem) {
                                Write-KV 'Battery Manufacturer / Chemistry' ('{0} | {1}' -f (Format-Text $battMfg), (Format-Text $battChem))
                            }
                            Write-KV 'Design / Full Capacity' ('{0:N0} mWh / {1:N0} mWh' -f $design, $full)
                            if ($null -ne $wearPct) {
                                Write-KV 'Battery Wear / Cycles' ('{0}% wear ({1:N1}% health) | Cycles: {2}' -f $wearPct, (100 - $wearPct), $cycles)
                            }
                            else {
                                Write-KV 'Battery Wear / Cycles' ('N/A | Cycles: {0}' -f $cycles)
                            }
                            if ($design -le 0 -and $full -le 0) {
                                Write-KV 'Battery Note' 'Design/full capacity not exposed by this battery firmware'
                            }
                            $batteryHealthList.Add([ordered]@{ DesignMWh = $design; FullMWh = $full; WearPct = $wearPct; CycleCount = $cycles; Manufacturer = $battMfg; Chemistry = $battChem })
                        }
                    }
                    else {
                        Write-KV 'Battery Health' 'Unable to retrieve extended battery telemetry'
                    }
                }
                catch {
                    Write-KV 'Battery Health' 'Unable to retrieve extended battery telemetry'
                }
                finally {
                    if (Test-Path -LiteralPath $tempBat) { Remove-Item -LiteralPath $tempBat -Force -ErrorAction SilentlyContinue }
                }
            }
        }
        else {
            Write-KV 'Battery Health' 'No battery detected on this system.'
        }

        # --- Device Manager problems ---
        Write-Head 'Device Manager Problem Devices'
        $errCodesMap = @{
            1 = 'Not configured correctly'; 3 = 'Driver corrupted or low resources'; 10 = 'Cannot start';
            12 = 'Not enough free resources'; 14 = 'Restart required'; 16 = 'Resources not identified';
            18 = 'Reinstall drivers'; 19 = 'VxD loader failure'; 22 = 'Disabled'; 24 = 'Not present or not working';
            28 = 'Drivers not installed'; 31 = 'Not working properly'; 43 = 'Reported problems (Code 43)';
            45 = 'Not connected'; 52 = 'Driver signature invalid'
        }
        $problemDevs = @()
        try {
            $problemDevs = @($script:Ctx.PnPEntities | Where-Object { $codeVal = 0; try { $codeVal = [int](Get-Prop $_ 'ConfigManagerErrorCode' 0) } catch { $codeVal = 0 }; $codeVal -ne 0 })
        }
        catch { }
        $probRows = New-Object 'System.Collections.Generic.List[object]'
        if ($problemDevs.Count -gt 0) {
            foreach ($pdv in $problemDevs) {
                $code = 0
                try { $code = [int](Get-Prop $pdv 'ConfigManagerErrorCode' 0) } catch { $code = 0 }
                $desc = if ($errCodesMap.ContainsKey($code)) { $errCodesMap[$code] } else { 'Hardware/driver error' }
                $devPnp = [string](Get-Prop $pdv 'PNPDeviceID' '')
                $devRawName = Get-Prop $pdv 'Name' $null
                $devName = 'Unknown device'
                if ($devRawName -and -not [string]::IsNullOrWhiteSpace([string]$devRawName)) { $devName = Format-Text $devRawName }
                elseif ($devPnp) { $devName = Format-Text $devPnp }
                if ($code -ne 22) {
                    Add-Finding -Severity 'WARNING' -Category 'Device Manager' -Message ("Device '{0}' has error code {1} ({2})." -f $devName, $code, $desc)
                }
                $probRows.Add([PSCustomObject]@{
                        Device  = $devName
                        Code    = $code
                        Meaning = $desc
                        PNPId   = $devPnp
                    })
            }
            Write-Table -Rows $probRows -Columns @('Device', 'Code', 'Meaning', 'PNPId') -MaxCell 44
        }
        else {
            Write-Line '  No Device Manager problem codes found (all devices Code 0).' -Color Green
        }

        # --- Event logs & crash dumps ---
        Write-Head ('Stability, Hardware Event Logs (Last {0} Days) & Crash Dumps' -f $EventDays)
        $since = (Get-Date).AddDays(-1 * $EventDays)

        $kp41 = Write-EventSection -Label 'Unexpected Shutdowns (Kernel-Power 41)' -Providers @('Microsoft-Windows-Kernel-Power') -Ids @(41) -Since $since -Severity 'WARNING'
        $bsod = Write-EventSection -Label 'Blue Screen / BugCheck Events' -Providers @('Microsoft-Windows-WER-SystemErrorReporting', 'BugCheck') -Ids @(1001) -Since $since -Severity 'CRITICAL'
        $whea = Write-EventSection -Label 'WHEA Hardware Errors' -Providers @('Microsoft-Windows-WHEA-Logger') -Since $since -Severity 'CRITICAL'
        $diskEv = Write-EventSection -Label 'Disk/NVMe/NTFS Controller Errors' -Providers @('disk', 'stornvme', 'storahci', 'iaStorA', 'iaStorAC', 'iaStorV', 'iaStorVD', 'Ntfs', 'Microsoft-Windows-Ntfs', 'volmgr') -Ids @(7, 11, 15, 51, 55, 129, 153) -Since $since -Severity 'CRITICAL'
        $tdrEv = Write-EventSection -Label 'GPU Driver Resets (Display TDR 4101)' -Providers @('Display') -Ids @(4101) -Since $since -Severity 'WARNING'

        $minidumpDir = Join-Path $env:SystemRoot 'Minidump'
        $minidumps = @()
        try {
            if (Test-Path -LiteralPath $minidumpDir) {
                $minidumps = @(Get-ChildItem -LiteralPath $minidumpDir -Filter '*.dmp' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
            }
        }
        catch { }
        $memDumpPath = Join-Path $env:SystemRoot 'MEMORY.DMP'
        $memDump = $null
        try { if (Test-Path -LiteralPath $memDumpPath) { $memDump = Get-Item -LiteralPath $memDumpPath -ErrorAction SilentlyContinue } } catch { }

        $minidumpStr = '0 files'
        if ($minidumps.Count -gt 0) {
            $latestDump = Format-Date $minidumps[0].LastWriteTime 'yyyy-MM-dd HH:mm:ss'
            Add-Finding -Severity 'WARNING' -Category 'Crash Dumps' -Message ("{0} minidump file(s) found in {1} (latest {2})." -f $minidumps.Count, $minidumpDir, $latestDump)
            $minidumpStr = '{0} file(s) (latest {1})' -f $minidumps.Count, $latestDump
        }
        $memDumpStr = 'None'
        if ($memDump) {
            Add-Finding -Severity 'WARNING' -Category 'Crash Dumps' -Message ("Full MEMORY.DMP present ({0}, {1})." -f (Format-ByteSize $memDump.Length), (Format-Date $memDump.LastWriteTime 'yyyy-MM-dd HH:mm'))
            $memDumpStr = 'Present ({0}, {1})' -f (Format-ByteSize $memDump.Length), (Format-Date $memDump.LastWriteTime 'yyyy-MM-dd HH:mm:ss')
        }
        Write-KV 'Windows Minidumps' $minidumpStr -ValueColor $(if ($minidumps.Count -gt 0) { 'Yellow' } else { 'Green' })
        Write-KV 'Full MEMORY.DMP' $memDumpStr -ValueColor $(if ($memDump) { 'Yellow' } else { 'Green' })

        # --- Licensing, TPM, BitLocker, accounts ---
        Write-Head 'Licensing, TPM, BitLocker & Local Accounts'
        $licMap = @{ 0 = 'Unlicensed'; 1 = 'Licensed (activated)'; 2 = 'OOB grace'; 3 = 'OOT grace'; 4 = 'Non-genuine grace'; 5 = 'Notification'; 6 = 'Extended grace' }
        $slp = $null
        $sls = $null
        try {
            $slp = Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop | Select-Object -First 1
        }
        catch { }
        try { $sls = Get-CimInstance -ClassName SoftwareLicensingService -ErrorAction Stop | Select-Object -First 1 } catch { }

        $licStatusText = 'N/A'
        $licChannel = 'N/A'
        $licPartial = 'N/A'
        if ($slp) {
            $lsCode = 0
            try { $lsCode = [int](Get-Prop $slp 'LicenseStatus' 0) } catch { $lsCode = 0 }
            $licStatusText = if ($licMap.ContainsKey($lsCode)) { $licMap[$lsCode] } else { 'Code {0}' -f $lsCode }
            if ($lsCode -ne 1) {
                Add-Finding -Severity 'WARNING' -Category 'Licensing' -Message ("Windows activation status is '{0}'." -f $licStatusText)
            }
            $licName = [string](Get-Prop $slp 'Name' '')
            if ($licName -match 'RETAIL') { $licChannel = 'Retail' }
            elseif ($licName -match 'OEM') { $licChannel = 'OEM' }
            elseif ($licName -match 'VOLUME_MAK') { $licChannel = 'Volume (MAK)' }
            elseif ($licName -match 'VOLUME_KMSCLIENT') { $licChannel = 'Volume (KMS client)' }
            elseif ($licName -match 'VOLUME') { $licChannel = 'Volume' }
            else { $licChannel = Format-Text (Get-Prop $slp 'Description' 'Unknown') }
            $licPartial = Protect-Value -Value ([string](Get-Prop $slp 'PartialProductKey' '')) -Kind 'Key'
            Write-KV 'Windows Activation Status' $licStatusText -ValueColor $(if ($lsCode -eq 1) { 'Green' } else { 'Yellow' })
            Write-KV 'License Channel' $licChannel
            Write-KV 'Partial Product Key' $licPartial
        }
        else {
            Add-Finding -Severity 'WARNING' -Category 'Licensing' -Message 'No active Windows license entry found.'
            Write-KV 'Windows Activation Status' 'Unlicensed / no active key found' -ValueColor 'Yellow'
        }

        $oa3 = Get-Prop $sls 'OA3xOriginalProductKey' $null
        $oa3Str = if ($oa3) { Protect-Value -Value ([string]$oa3) -Kind 'Key' } else { 'Not Exposed / Retail / Volume' }
        Write-KV 'OEM Embedded Key (OA3x)' $oa3Str

        $tpmPresent = $null
        $tpmReady = $null
        $tpmEnabled = $null
        try {
            $tpm = Get-Tpm -ErrorAction Stop
            $tpmPresent = [bool](Get-Prop $tpm 'TpmPresent' $false)
            $tpmReady = [bool](Get-Prop $tpm 'TpmReady' $false)
            $tpmEnabled = [bool](Get-Prop $tpm 'TpmEnabled' $false)
            $tpmSpec = 'N/A'
            try {
                $wmiTpm = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue
                $sv = [string](Get-Prop $wmiTpm 'SpecVersion' '')
                if ($sv) { $tpmSpec = ($sv -split ',')[0].Trim() }
            }
            catch { }
            Write-KV 'TPM Status & Version' ('Present={0} | Ready={1} | Enabled={2} | Spec={3}' -f $tpmPresent, $tpmReady, $tpmEnabled, $tpmSpec) -ValueColor $(if ($tpmReady) { 'Green' } else { 'Yellow' })
            if (-not $tpmPresent -or -not $tpmReady) {
                Add-Finding -Severity 'WARNING' -Category 'TPM' -Message ("TPM not ready or not present (Present={0}, Ready={1})." -f $tpmPresent, $tpmReady)
            }
        }
        catch {
            Write-KV 'TPM Status' 'Not detected / unavailable' -ValueColor 'Yellow'
        }

        try {
            $blVols = @(Get-BitLockerVolume -ErrorAction Stop)
            if ($blVols.Count -gt 0) {
                $blRows = New-Object 'System.Collections.Generic.List[object]'
                foreach ($bv in $blVols) {
                    $kpList = @(Get-Prop $bv 'KeyProtector' @())
                    $kps = if ($kpList.Count -gt 0) { (@($kpList | ForEach-Object { Get-Prop $_ 'KeyProtectorType' 'Unknown' }) -join ', ') } else { 'None' }
                    $mount = [string](Get-Prop $bv 'MountPoint' '?')
                    $protStatus = [string](Get-Prop $bv 'ProtectionStatus' 'Unknown')
                    $volStatus = [string](Get-Prop $bv 'VolumeStatus' 'Unknown')
                    $pct = Get-Prop $bv 'EncryptionPercentage' 'N/A'
                    $method = [string](Get-Prop $bv 'EncryptionMethod' 'Unknown')
                    if ($protStatus -ne 'On' -or $volStatus -eq 'Suspended' -or $volStatus -eq 'FullyDecrypted') {
                        Add-Finding -Severity 'WARNING' -Category 'BitLocker' -Message ("Volume {0} is not fully protected (protection={1}, status={2}, encrypted={3}%)." -f $mount, $protStatus, $volStatus, $pct)
                    }
                    $blRows.Add([PSCustomObject]@{
                            Volume     = $mount
                            Status     = $volStatus
                            Protection = $protStatus
                            Percent    = '{0}%' -f $pct
                            Method     = $method
                            Protectors = $kps
                        })
                }
                Write-Line ''
                Write-Line '  BitLocker volume status:' -Color White
                Write-Table -Rows $blRows -Columns @('Volume', 'Status', 'Protection', 'Percent', 'Method', 'Protectors') -Indent 4 -MaxCell 34
            }
        }
        catch {
            Write-KV 'BitLocker Status' 'Unavailable (edition without BitLocker cmdlets, or service disabled)'
        }

        Write-Line ''
        Write-Line '  Local user accounts & administrators:' -Color White
        $localUserData = New-Object 'System.Collections.Generic.List[object]'
        try {
            $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
            $adminMembers = New-Object 'System.Collections.Generic.List[string]'
            $memberQueryOk = $false
            try {
                $membersRaw = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop)
                foreach ($m in $membersRaw) {
                    $mn = [string](Get-Prop $m 'Name' '')
                    if ($mn) { $adminMembers.Add($mn) }
                }
                $memberQueryOk = $true
            }
            catch { $memberQueryOk = $false }
            if (-not $memberQueryOk -or $adminMembers.Count -eq 0) {
                # Fallback when Get-LocalGroupMember fails (for example an orphaned SID in the group)
                $adminGroupName = [string](Get-Prop $adminGroup 'Name' 'Administrators')
                $ng = Invoke-Native -FilePath 'net.exe' -Arguments @('localgroup', $adminGroupName) -TimeoutSeconds 10
                if ($ng.Ok -and $ng.Output.Count -gt 0) {
                    $afterDash = $false
                    $nameLines = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($ln in $ng.Output) {
                        $t = ([string]$ln).Trim()
                        if ($t -match '^-{3,}$') { $afterDash = $true; continue }
                        if (-not $afterDash) { continue }
                        if ($t -eq '') { continue }
                        $nameLines.Add($t)
                    }
                    # net.exe always ends with a status line ("The command completed successfully." or localized)
                    if ($nameLines.Count -gt 0) { $nameLines.RemoveAt($nameLines.Count - 1) }
                    foreach ($t in $nameLines) {
                        if (-not ($adminMembers -contains $t)) { $adminMembers.Add($t) }
                    }
                }
            }
            $localUsers = @(Get-LocalUser -ErrorAction Stop)
            if ($Redact.IsPresent) {
                $builtinAccounts = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount', 'systemprofile')
                foreach ($luTmp in $localUsers) {
                    $nmTmp = [string](Get-Prop $luTmp 'Name' '')
                    if ($nmTmp -and ($builtinAccounts -notcontains $nmTmp)) { Add-RedactTerm -Value $nmTmp -Placeholder '<ACCOUNT>' }
                }
            }
            $userRows = New-Object 'System.Collections.Generic.List[object]'
            $enabledAdmins = New-Object 'System.Collections.Generic.List[string]'
            foreach ($lu in $localUsers) {
                $uname = [string](Get-Prop $lu 'Name' '?')
                $isAdmin = ($adminMembers -contains ('{0}\{1}' -f $env:COMPUTERNAME, $uname)) -or ($adminMembers -contains $uname)
                $enabled = [bool](Get-Prop $lu 'Enabled' $false)
                if ($isAdmin -and $enabled) { $enabledAdmins.Add($uname) }
                $lastLogon = Get-Prop $lu 'LastLogon' $null
                $userRows.Add([PSCustomObject]@{
                        Account     = $uname
                        Enabled     = if ($enabled) { 'Yes' } else { 'No' }
                        IsAdmin     = if ($isAdmin) { 'YES' } else { 'No' }
                        PwdNeverExp = if ([bool](Get-Prop $lu 'PasswordNeverExpires' $false)) { 'Yes' } else { 'No' }
                        LastLogon   = if ($lastLogon) { Format-Date $lastLogon 'yyyy-MM-dd HH:mm' } else { 'Never' }
                    })
                $localUserData.Add([ordered]@{ Account = $uname; Enabled = $enabled; IsAdmin = $isAdmin; PasswordNeverExpires = [bool](Get-Prop $lu 'PasswordNeverExpires' $false); LastLogon = (Format-Date $lastLogon 'yyyy-MM-dd HH:mm' 'Never') })
            }
            Write-Table -Rows $userRows -Columns @('Account', 'Enabled', 'IsAdmin', 'PwdNeverExp', 'LastLogon') -Indent 4 -MaxCell 30
            if ($adminMembers.Count -gt 0) {
                Write-KV 'Local Admins Group Members' ($adminMembers -join '; ')
            }
            if ($enabledAdmins.Count -gt 1) {
                Add-Finding -Severity 'INFO' -Category 'Accounts' -Message ('Multiple enabled local administrators: {0}.' -f ($enabledAdmins -join ', '))
            }
        }
        catch {
            Write-KV 'Local Users Audit' 'Unable to query local user accounts'
        }

        $script:Data.Stage3 = [ordered]@{
            TRIMStatus       = $trimStatus
            StorageTelemetry = $relData
            BatteryHealth    = $batteryHealthList
            ProblemDevices   = $problemDevs.Count
            ProblemDeviceList = [object[]]$probRows
            Events           = [ordered]@{
                WindowDays    = $EventDays
                KernelPower41 = $kp41
                BugCheck      = $bsod
                WHEA          = $whea
                DiskOrNtfs    = $diskEv
                DisplayTDR    = $tdrEv
            }
            MinidumpCount    = $minidumps.Count
            MemoryDumpExists = [bool]$memDump
            Activation       = [ordered]@{ Status = $licStatusText; Channel = $licChannel; PartialKey = $licPartial; OEMKey = $oa3Str }
            LocalUsers       = $localUserData
        }
    }
    catch {
        Write-Line ('  [!] Stage 3 failed: {0}' -f $_.Exception.Message) -Color Red
        Add-DataError -Section 'Stage 3' -Message $_.Exception.Message
    }
}

# ==============================================================================
# Report helpers (HTML / CSV)
# ==============================================================================
function Add-FlatRow {
    param($Node, [string]$Path, $List)
    if ($null -eq $Node) { return }
    if ($Node -is [string] -or $Node -is [bool] -or $Node -is [datetime]) {
        $List.Add([PSCustomObject]@{ Path = $Path; Value = [string]$Node })
        return
    }
    if ($Node -is [System.ValueType]) {
        $List.Add([PSCustomObject]@{ Path = $Path; Value = [string]$Node })
        return
    }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($k in @($Node.Keys)) {
            $childPath = if ([string]::IsNullOrWhiteSpace($Path)) { [string]$k } else { '{0}.{1}' -f $Path, $k }
            Add-FlatRow -Node $Node[$k] -Path $childPath -List $List
        }
        return
    }
    if ($Node -is [System.Collections.IEnumerable]) {
        $i = 0
        foreach ($item in $Node) {
            $i++
            Add-FlatRow -Node $item -Path ('{0}[{1}]' -f $Path, $i) -List $List
        }
        return
    }
    foreach ($p in $Node.PSObject.Properties) {
        $childPath = if ([string]::IsNullOrWhiteSpace($Path)) { $p.Name } else { '{0}.{1}' -f $Path, $p.Name }
        Add-FlatRow -Node $p.Value -Path $childPath -List $List
    }
}

function ConvertTo-GowildHtml {
    param(
        [object]$Data,
        [object[]]$Findings,
        [string[]]$Lines
    )
    $enc = {
        param($s)
        return [System.Net.WebUtility]::HtmlEncode([string]$s)
    }
    $title = 'gowild report - {0}' -f (Get-Prop (Get-Prop $Data 'Stage1' $null) 'Hostname' 'unknown')
    $meta = Get-Prop $Data 'Metadata' $null
    $summary = Get-Prop $Data 'Summary' $null
    $verdict = [string](Get-Prop $summary 'Verdict' 'UNKNOWN')
    $crit = Get-Prop $summary 'CriticalCount' 0
    $warn = Get-Prop $summary 'WarningCount' 0
    $info = Get-Prop $summary 'InfoCount' 0
    $verdictClass = 'ok'
    if ($verdict -eq 'CRITICAL') { $verdictClass = 'crit' }
    elseif ($verdict -eq 'WARNING') { $verdictClass = 'warn' }

    $sb = New-Object 'System.Text.StringBuilder'
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="en"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$sb.AppendLine(('<title>{0}</title>' -f (& $enc $title)))
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine('body{font-family:Segoe UI,Helvetica,Arial,sans-serif;margin:0;background:#f5f6f8;color:#1b1f24;line-height:1.45}')
    [void]$sb.AppendLine('header{background:#101820;color:#f2f4f7;padding:20px 28px}')
    [void]$sb.AppendLine('header h1{margin:0 0 4px 0;font-size:22px;letter-spacing:.5px}')
    [void]$sb.AppendLine('header p{margin:0;color:#b8c2cc;font-size:13px}')
    [void]$sb.AppendLine('main{padding:20px 28px 40px 28px;max-width:1200px}')
    [void]$sb.AppendLine('.cards{display:flex;flex-wrap:wrap;gap:12px;margin:0 0 18px 0}')
    [void]$sb.AppendLine('.card{background:#fff;border:1px solid #dde2e8;border-radius:8px;padding:12px 16px;min-width:130px}')
    [void]$sb.AppendLine('.card .n{font-size:22px;font-weight:600}')
    [void]$sb.AppendLine('.card .l{font-size:12px;color:#5b6773;text-transform:uppercase;letter-spacing:.4px}')
    [void]$sb.AppendLine('.card.crit .n{color:#b42318}.card.warn .n{color:#b54708}.card.info .n{color:#175cd3}.card.ok .n{color:#067647}')
    [void]$sb.AppendLine('h2{font-size:16px;margin:22px 0 8px 0}')
    [void]$sb.AppendLine('table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #dde2e8;font-size:13px}')
    [void]$sb.AppendLine('th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e7ebef;vertical-align:top;word-break:break-word}')
    [void]$sb.AppendLine('th{background:#eef1f4;font-weight:600}')
    [void]$sb.AppendLine('tr.crit td:first-child{color:#b42318;font-weight:600}tr.warn td:first-child{color:#b54708;font-weight:600}tr.info td:first-child{color:#175cd3;font-weight:600}')
    [void]$sb.AppendLine('pre{background:#0f1419;color:#d7dde3;padding:16px;border-radius:8px;overflow:auto;font-size:12px;line-height:1.35;white-space:pre}')
    [void]$sb.AppendLine('footer{color:#6b7785;font-size:12px;margin-top:20px}')
    [void]$sb.AppendLine('</style></head><body>')
    [void]$sb.AppendLine('<header>')
    [void]$sb.AppendLine(('<h1>gowild <span style="font-weight:400;color:#9fb0c0">v{0}</span></h1>' -f (& $enc (Get-Prop $meta 'ScriptVersion' ''))))
    [void]$sb.AppendLine(('<p>{0} &middot; generated {1} &middot; PowerShell {2}</p>' -f (& $enc $title), (& $enc (Get-Prop $meta 'GeneratedAt' '')), (& $enc (Get-Prop $meta 'PSVersion' ''))))
    [void]$sb.AppendLine('</header><main>')

    [void]$sb.AppendLine('<div class="cards">')
    [void]$sb.AppendLine(('<div class="card {0}"><div class="n">{1}</div><div class="l">Verdict</div></div>' -f $verdictClass, (& $enc $verdict)))
    [void]$sb.AppendLine(('<div class="card crit"><div class="n">{0}</div><div class="l">Critical</div></div>' -f (& $enc $crit)))
    [void]$sb.AppendLine(('<div class="card warn"><div class="n">{0}</div><div class="l">Warning</div></div>' -f (& $enc $warn)))
    [void]$sb.AppendLine(('<div class="card info"><div class="n">{0}</div><div class="l">Info</div></div>' -f (& $enc $info)))
    [void]$sb.AppendLine('</div>')

    [void]$sb.AppendLine('<h2>Findings</h2>')
    if ($Findings.Count -eq 0) {
        [void]$sb.AppendLine('<p>No findings. No critical issues, hardware errors or risk flags detected.</p>')
    }
    else {
        [void]$sb.AppendLine('<table><thead><tr><th>Severity</th><th>Category</th><th>Message</th></tr></thead><tbody>')
        foreach ($f in $Findings) {
            $sev = [string](Get-Prop $f 'Severity' 'INFO')
            $cls = 'info'
            if ($sev -eq 'CRITICAL') { $cls = 'crit' }
            elseif ($sev -eq 'WARNING') { $cls = 'warn' }
            [void]$sb.AppendLine(('<tr class="{0}"><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f $cls, (& $enc $sev), (& $enc (Get-Prop $f 'Category' '')), (& $enc (Get-Prop $f 'Message' ''))))
        }
        [void]$sb.AppendLine('</tbody></table>')
    }

    [void]$sb.AppendLine('<h2>Full Report</h2>')
    [void]$sb.AppendLine(('<pre>{0}</pre>' -f (& $enc (($Lines -join "`n")))))
    [void]$sb.AppendLine(('<footer>Generated by gowild v{0} &middot; passive audit (opt-in benchmark temp files deleted) &middot; no secrets are transmitted.</footer>' -f (& $enc (Get-Prop $meta 'ScriptVersion' ''))))
    [void]$sb.AppendLine('</main></body></html>')
    return $sb.ToString()
}

# ==============================================================================
# STAGE 4: Drive speed test
# ==============================================================================
if (Test-SectionEnabled 'Stage4') {
    Write-Banner ('STAGE 4: {0} MB ({1:N2} GB) DRIVE SPEED TEST' -f $TestSizeMB, ($TestSizeMB / 1024))
    try {
        $defaultRoot = $null
        try { $defaultRoot = [System.IO.Path]::GetPathRoot((Get-Location).Path) } catch { $defaultRoot = $null }
        if ([string]::IsNullOrWhiteSpace($defaultRoot)) { $defaultRoot = ($env:SystemDrive + '\') }
        $defaultDir = Join-Path $defaultRoot '_gowild_speedtest'
        $chosenDir = $null

        if (-not [string]::IsNullOrWhiteSpace($TestPath)) {
            $chosenDir = $TestPath
        }
        elseif (-not [string]::IsNullOrWhiteSpace($TestDrive)) {
            $drvClean = $TestDrive.Trim().TrimEnd(':', '\', '/')
            if ($drvClean.Length -eq 1) {
                $chosenDir = Join-Path ($drvClean + ':\') '_gowild_speedtest'
            }
            else {
                $chosenDir = $TestDrive
            }
        }
        elseif ($script:Interactive) {
            Write-Host ('  A temporary {0} MB ({1:N2} GB) file will be written, read back, and deleted.' -f $TestSizeMB, ($TestSizeMB / 1024)) -ForegroundColor Yellow
            Write-Host ('  Default target folder: {0}' -f $defaultDir) -ForegroundColor White
            $resp = Read-Host '  Press [Enter] for default, type a drive letter (e.g. D), a folder path, or [S] to skip'
            if ($null -eq $resp) { $resp = '' }
            $resp = $resp.Trim()
            if ($resp -match '^[sS]$') {
                Write-Line '  Drive speed test skipped by user.' -Color Yellow
                $chosenDir = $null
            }
            elseif ([string]::IsNullOrWhiteSpace($resp)) {
                $chosenDir = $defaultDir
            }
            elseif ($resp -match '^[A-Za-z]:?$') {
                $chosenDir = Join-Path ($resp.TrimEnd(':') + ':\') '_gowild_speedtest'
            }
            else {
                $chosenDir = $resp
            }
        }
        else {
            Write-Line '  Drive speed test skipped (non-interactive and no -TestDrive/-TestPath given).' -Color Yellow
            $chosenDir = $null
        }

        if ($chosenDir) {
            $createdDir = $false
            $tempFile = $null
            try {
                if (-not (Test-Path -LiteralPath $chosenDir)) {
                    New-Item -Path $chosenDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
                    $createdDir = $true
                }
                $resolved = (Resolve-Path -LiteralPath $chosenDir -ErrorAction Stop).Path
                $targetRoot = [System.IO.Path]::GetPathRoot($resolved)

                $freeBytes = $null
                $volLabel = $targetRoot
                try {
                    $driveInfo = New-Object System.IO.DriveInfo($targetRoot)
                    if ($driveInfo.IsReady) {
                        $freeBytes = [double]$driveInfo.AvailableFreeSpace
                        $volLabel = '{0} ({1})' -f $driveInfo.Name, $driveInfo.DriveFormat
                    }
                }
                catch { $freeBytes = $null }
                if ($null -eq $freeBytes) {
                    try {
                        $driveLetter = $targetRoot.TrimEnd('\').TrimEnd(':')
                        $psDrive = Get-PSDrive -Name $driveLetter -ErrorAction Stop
                        $freeBytes = [double]$psDrive.Free
                        $volLabel = '{0}:' -f $psDrive.Name
                    }
                    catch { $freeBytes = $null }
                }

                $freeMB = if ($null -ne $freeBytes) { [Math]::Floor($freeBytes / 1MB) } else { $null }
                $requiredMB = [Math]::Max(2048, $TestSizeMB * 2)

                Write-KV 'Target Test Directory' $resolved
                if ($null -ne $freeMB) {
                    Write-KV 'Target Volume' ('{0} ({1:N0} MB free)' -f $volLabel, $freeMB)
                }
                else {
                    Write-KV 'Target Volume' ('{0} (free space unknown)' -f $volLabel)
                }

                if ($null -eq $freeMB -or $freeMB -lt $requiredMB) {
                    Write-Line ('  [SKIPPED] Insufficient free space or unknown free space (need at least {0:N0} MB).' -f $requiredMB) -Color Yellow
                    Add-Finding -Severity 'INFO' -Category 'Speed Test' -Message ('Drive speed test skipped: not enough free space on {0}.' -f $volLabel)
                }
                else {
                    $tempFile = Join-Path $resolved ('_gowild_{0}.bin' -f [Guid]::NewGuid().ToString('N').Substring(0, 8))
                    $chunkBytes = 4 * 1024 * 1024
                    $totalBytes = [int64]$TestSizeMB * 1MB
                    $buffer = New-Object 'byte[]' $chunkBytes
                    $rng = New-Object System.Random(42)
                    $rng.NextBytes($buffer)
                    $writeMBs = $null
                    $writeSec = $null
                    $readMBs = $null
                    $readSec = $null
                    $readMode = 'none'
                    $actualReadBytes = 0

                    # --- WRITE PASS ---
                    Write-Line ('  Running sequential write pass ({0} MB, WriteThrough, non-compressible data)...' -f $TestSizeMB) -Color Cyan
                    $swWrite = [System.Diagnostics.Stopwatch]::StartNew()
                    $fsWrite = $null
                    try {
                        $fsWrite = New-Object System.IO.FileStream(
                            $tempFile,
                            [System.IO.FileMode]::Create,
                            [System.IO.FileAccess]::Write,
                            [System.IO.FileShare]::None,
                            $chunkBytes,
                            [System.IO.FileOptions]::WriteThrough
                        )
                        $swWrite.Restart()
                        $written = [int64]0
                        while ($written -lt $totalBytes) {
                            $toWrite = [int][Math]::Min([int64]$chunkBytes, ($totalBytes - $written))
                            $fsWrite.Write($buffer, 0, $toWrite)
                            $written += $toWrite
                            $pct = [int](($written * 100) / $totalBytes)
                            Write-Progress -Activity 'gowild drive test - write' -Status ('{0} / {1} MB' -f [int]($written / 1MB), $TestSizeMB) -PercentComplete $pct
                        }
                        $fsWrite.Flush($true)
                        $swWrite.Stop()
                    }
                    finally {
                        if ($fsWrite) { try { $fsWrite.Dispose() } catch { } }
                        Write-Progress -Activity 'gowild drive test - write' -Completed
                    }
                    if ($swWrite.IsRunning) { $swWrite.Stop() }
                    $writeSec = [Math]::Max($swWrite.Elapsed.TotalSeconds, 0.0001)
                    $writeMBs = ($totalBytes / 1000000.0) / $writeSec

                    # --- READ PASS ---
                    $readMode = 'Buffered fallback (page cache may apply)'
                    $actualReadBytes = 0
                    $swRead = [System.Diagnostics.Stopwatch]::StartNew()
                    $directOk = $false
                    $isClm = $false
                    try { $isClm = ($ExecutionContext.SessionState.LanguageMode -eq 'ConstrainedLanguage') } catch { $isClm = $false }

                    if (-not $isClm) {
                        try {
                            if (-not ('GowildDirectIO' -as [type])) {
                                $csharp = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class GowildDirectIO {
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_NO_BUFFERING = 0x20000000;
    private const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint MEM_RELEASE = 0x8000;
    private const uint PAGE_READWRITE = 0x04;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(
        SafeFileHandle hFile, IntPtr lpBuffer, uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(
        IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFree(
        IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFilePointerEx(
        SafeFileHandle hFile, long liDistanceToMove, out long lpNewFilePointer, uint dwMoveMethod);

    public static long ReadSequentialNoBuffering(string path, int chunkSize) {
        IntPtr alignedBuf = IntPtr.Zero;
        try {
            alignedBuf = VirtualAlloc(IntPtr.Zero, (UIntPtr)(uint)chunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (alignedBuf == IntPtr.Zero) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            using (SafeFileHandle handle = CreateFile(
                path, GENERIC_READ, FILE_SHARE_READ, IntPtr.Zero,
                OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN, IntPtr.Zero))
            {
                if (handle.IsInvalid) {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                }
                long totalRead = 0;
                uint bytesRead = 0;
                bool ok = ReadFile(handle, alignedBuf, (uint)chunkSize, out bytesRead, IntPtr.Zero);
                while (ok && bytesRead > 0) {
                    totalRead += bytesRead;
                    ok = ReadFile(handle, alignedBuf, (uint)chunkSize, out bytesRead, IntPtr.Zero);
                }
                if (!ok) {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 0) throw new System.ComponentModel.Win32Exception(err);
                }
                return totalRead;
            }
        }
        finally {
            if (alignedBuf != IntPtr.Zero) {
                VirtualFree(alignedBuf, UIntPtr.Zero, MEM_RELEASE);
            }
        }
    }

    public static long ReadRandomNoBuffering(string path, long fileLength, int blockSize, int operations, int maxMilliseconds, int seed) {
        IntPtr alignedBuf = IntPtr.Zero;
        try {
            alignedBuf = VirtualAlloc(IntPtr.Zero, (UIntPtr)(uint)blockSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (alignedBuf == IntPtr.Zero) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            using (SafeFileHandle handle = CreateFile(
                path, GENERIC_READ, FILE_SHARE_READ, IntPtr.Zero,
                OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, IntPtr.Zero))
            {
                if (handle.IsInvalid) {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                }
                long blocks = fileLength / blockSize;
                if (blocks < 1) return 0;
                uint state = (uint)seed;
                if (state == 0) state = 1;
                long totalRead = 0;
                long newPos = 0;
                uint bytesRead = 0;
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                for (int i = 0; i < operations; i++) {
                    if (maxMilliseconds > 0 && sw.ElapsedMilliseconds >= maxMilliseconds) { break; }
                    state = (uint)((1664525u * state + 1013904223u) & 0xFFFFFFFFu);
                    long blockIndex = (long)state % blocks;
                    long offset = blockIndex * (long)blockSize;
                    if (!SetFilePointerEx(handle, offset, out newPos, 0)) {
                        break;
                    }
                    if (!ReadFile(handle, alignedBuf, (uint)blockSize, out bytesRead, IntPtr.Zero)) {
                        break;
                    }
                    if (bytesRead != (uint)blockSize) {
                        break;
                    }
                    totalRead += bytesRead;
                }
                return totalRead;
            }
        }
        finally {
            if (alignedBuf != IntPtr.Zero) {
                VirtualFree(alignedBuf, UIntPtr.Zero, MEM_RELEASE);
            }
        }
    }
}
'@
                                Add-Type -TypeDefinition $csharp -ErrorAction Stop
                            }
                            Write-Line ('  Running sequential read pass ({0} MB, unbuffered FILE_FLAG_NO_BUFFERING)...' -f $TestSizeMB) -Color Cyan
                            $swRead.Restart()
                            $actualReadBytes = [int64][GowildDirectIO]::ReadSequentialNoBuffering($tempFile, $chunkBytes)
                            $swRead.Stop()
                            if ($actualReadBytes -gt 0) {
                                $directOk = $true
                                $readMode = 'Unbuffered direct I/O (FILE_FLAG_NO_BUFFERING)'
                            }
                        }
                        catch {
                            $directOk = $false
                        }
                    }

                    if (-not $directOk) {
                        Write-Line ('  Running sequential read pass ({0} MB, buffered fallback)...' -f $TestSizeMB) -Color Cyan
                        $swRead.Restart()
                        $fsRead = $null
                        try {
                            $fsRead = New-Object System.IO.FileStream(
                                $tempFile,
                                [System.IO.FileMode]::Open,
                                [System.IO.FileAccess]::Read,
                                [System.IO.FileShare]::Read,
                                $chunkBytes,
                                [System.IO.FileOptions]::SequentialScan
                            )
                            $actualReadBytes = [int64]0
                            $r = $fsRead.Read($buffer, 0, $chunkBytes)
                            while ($r -gt 0) {
                                $actualReadBytes += $r
                                $pct = [int](($actualReadBytes * 100) / $totalBytes)
                                Write-Progress -Activity 'gowild drive test - read' -Status ('{0} / {1} MB' -f [int]($actualReadBytes / 1MB), $TestSizeMB) -PercentComplete ([Math]::Min(100, $pct))
                                $r = $fsRead.Read($buffer, 0, $chunkBytes)
                            }
                        }
                        finally {
                            if ($fsRead) { try { $fsRead.Dispose() } catch { } }
                            Write-Progress -Activity 'gowild drive test - read' -Completed
                        }
                        $swRead.Stop()
                        $readMode = 'Buffered fallback (page cache may apply)'
                    }
                    if ($swRead.IsRunning) { $swRead.Stop() }
                    $readSec = $null
                    $readMBs = $null
                    if ($actualReadBytes -gt 0) {
                        $readSec = [Math]::Max($swRead.Elapsed.TotalSeconds, 0.0001)
                        $readMBs = ($actualReadBytes / 1000000.0) / $readSec
                    }
                    else {
                        $readMode = 'Failed (read pass returned 0 bytes)'
                    }

                    # --- Optional 4K random read (unbuffered direct I/O, no page-cache inflation) ---
                    $iopsValue = $null
                    $iopsOps = 0
                    if ($IopsTest) {
                        $totalBlocks = [int64][Math]::Floor($totalBytes / 4096)
                        if ($totalBlocks -gt 0 -and $totalBlocks -lt 2147483647 -and (-not $isClm) -and ('GowildDirectIO' -as [type])) {
                            try {
                                Write-Line '  Running 4K random read pass (bounded to 8 s / 10000 ops, unbuffered, single handle)...' -Color Cyan
                                $swIops = [System.Diagnostics.Stopwatch]::StartNew()
                                $iopsBytes = [int64][GowildDirectIO]::ReadRandomNoBuffering($tempFile, $totalBytes, 4096, 10000, 8000, 12345)
                                $swIops.Stop()
                                $iopsOps = [int]($iopsBytes / 4096)
                                if ($swIops.Elapsed.TotalSeconds -gt 0 -and $iopsOps -gt 0) {
                                    $iopsValue = [Math]::Round($iopsOps / $swIops.Elapsed.TotalSeconds, 0)
                                }
                            }
                            catch { $iopsValue = $null }
                        }
                        if ($null -eq $iopsValue) {
                            Write-Note 'Random 4K read could not be measured with unbuffered direct I/O on this target.'
                        }
                    }

                    Write-Line ''
                    Write-KV 'Write Speed (Sequential)' ('{0:N2} MB/s  ({1:N2} s, WriteThrough)' -f $writeMBs, $writeSec) -ValueColor 'Green'
                    if ($null -ne $readMBs) {
                        Write-KV 'Read Speed (Sequential)' ('{0:N2} MB/s  ({1:N2} s, {2})' -f $readMBs, $readSec, $readMode) -ValueColor 'Green'
                    }
                    else {
                        Write-KV 'Read Speed (Sequential)' 'Failed (read pass returned 0 bytes)' -ValueColor 'Yellow'
                        Add-Finding -Severity 'INFO' -Category 'Speed Test' -Message 'Sequential read pass returned 0 bytes; read speed was not reported.'
                    }
                    if ($null -ne $iopsValue) {
                        Write-KV 'Random 4K Read (Unbuffered)' ('{0:N0} IOPS ({1} ops, direct I/O)' -f $iopsValue, $iopsOps) -ValueColor 'Green'
                    }
                    Write-Note 'Note: the write pass uses FileOptions.WriteThrough with non-compressible pseudo-random data,'
                    Write-Note 'so the OS write-back cache does not inflate the number (SSD SLC cache can still boost short bursts).'
                    Write-Note ('Read pass mode: {0}.' -f $readMode)

                    $script:Data.Stage4 = [ordered]@{
                        TargetDirectory = $resolved
                        TestSizeMB      = $TestSizeMB
                        WriteMBs        = [Math]::Round($writeMBs, 2)
                        WriteSeconds    = [Math]::Round($writeSec, 2)
                        ReadMBs         = $(if ($null -ne $readMBs) { [Math]::Round($readMBs, 2) } else { $null })
                        ReadSeconds     = $(if ($null -ne $readSec) { [Math]::Round($readSec, 2) } else { $null })
                        ReadMode        = $readMode
                        ReadBytes       = $actualReadBytes
                        RandomReadIOPS  = $iopsValue
                        RandomReadOps   = $iopsOps
                    }
                }
            }
            catch {
                Write-Line ('  [SKIPPED] Drive speed test could not run: {0}' -f $_.Exception.Message) -Color Yellow
                Add-Finding -Severity 'INFO' -Category 'Speed Test' -Message ('Drive speed test aborted: {0}' -f $_.Exception.Message)
            }
            finally {
                if ($tempFile -and (Test-Path -LiteralPath $tempFile)) {
                    try {
                        Remove-Item -LiteralPath $tempFile -Force -ErrorAction Stop
                        Write-Line ('  Cleanup: removed temporary test file "{0}".' -f $tempFile) -Color DarkGray
                    }
                    catch {
                        Write-Line ('  [WARN] Could not remove temporary test file "{0}": {1}' -f $tempFile, $_.Exception.Message) -Color Yellow
                    }
                }
                if ($createdDir -and $chosenDir) {
                    try {
                        $resolvedDir = (Resolve-Path -LiteralPath $chosenDir -ErrorAction Stop).Path
                        $remaining = @(Get-ChildItem -LiteralPath $resolvedDir -Force -ErrorAction SilentlyContinue)
                        if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $resolvedDir -Force -ErrorAction SilentlyContinue }
                    }
                    catch { }
                }
            }
        }
    }
    catch {
        Write-Line ('  [!] Stage 4 failed: {0}' -f $_.Exception.Message) -Color Red
        Add-DataError -Section 'Stage 4' -Message $_.Exception.Message
    }
}

# ==============================================================================
# EXTRA: Deep system detail (software, services, drivers, tasks, security)
# ==============================================================================
if (Test-SectionEnabled 'Extra') {
    Write-Banner 'EXTRA: DEEP SYSTEM DETAIL (SOFTWARE, SERVICES, DRIVERS, NETWORK, SECURITY)'
    $extraData = [ordered]@{}

    # --- Installed software ---
    Write-Head 'Installed Software (Registry Uninstall Entries)'
    try {
        $uninstallPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        $swSeen = @{}
        $swList = New-Object 'System.Collections.Generic.List[object]'
        foreach ($up in $uninstallPaths) {
            $entries = @()
            try { $entries = @(Get-ItemProperty -Path $up -ErrorAction SilentlyContinue) } catch { }
            foreach ($e in $entries) {
                $dn = [string](Get-Prop $e 'DisplayName' '')
                if ([string]::IsNullOrWhiteSpace($dn)) { continue }
                $scVal = 0
                if ([int]::TryParse([string](Get-Prop $e 'SystemComponent' 0), [ref]$scVal) -and $scVal -eq 1) { continue }
                if (Get-Prop $e 'ParentKeyName' $null) { continue }
                $ver = [string](Get-Prop $e 'DisplayVersion' '')
                $key = ($dn + '|' + $ver).ToLowerInvariant()
                if ($swSeen.ContainsKey($key)) { continue }
                $swSeen[$key] = $true
                $swList.Add([PSCustomObject]@{
                        Name      = $dn
                        Version   = $ver
                        Publisher = Format-Text (Get-Prop $e 'Publisher' '')
                        Installed = [string](Get-Prop $e 'InstallDate' '')
                    })
            }
        }
        $swSorted = @($swList | Sort-Object -Property Name)
        Write-KV 'Installed Programs (unique)' ([string]$swSorted.Count)
        $swTop = @($swSorted | Select-Object -First $TopSoftware)
        Write-Table -Rows $swTop -Columns @('Name', 'Version', 'Publisher', 'Installed') -MaxCell 44
        if ($swSorted.Count -gt $TopSoftware) { Write-Note ('Showing first {0} of {1}. Use -TopSoftware to change the limit.' -f $TopSoftware, $swSorted.Count) }
        $extraData.SoftwareCount = $swSorted.Count
        $extraData.Software = $swSorted
    }
    catch { Write-Line ('  [!] Software inventory failed: {0}' -f $_.Exception.Message) -Color Red; Add-DataError -Section 'Extra/Software' -Message $_.Exception.Message }

    # --- Startup programs ---
    Write-Head 'Startup Programs'
    try {
        $startup = @(Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction Stop)
        if ($startup.Count -eq 0) {
            Write-KV 'Startup Entries' 'None'
            $extraData.Startup = @()
        }
        else {
            $startupRows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($s in $startup) {
                $startupRows.Add([PSCustomObject]@{
                        Name     = Format-Text (Get-Prop $s 'Name' '?')
                        Command  = [string](Get-Prop $s 'Command' '')
                        Location = [string](Get-Prop $s 'Location' '')
                        User     = [string](Get-Prop $s 'User' '')
                    })
            }
            Write-KV 'Startup Entries' ([string]$startup.Count)
            Write-Table -Rows $startupRows -Columns @('Name', 'Command', 'Location', 'User') -MaxCell 46
            $extraData.Startup = $startupRows
        }
    }
    catch { Write-Line ('  [!] Startup inventory failed: {0}' -f $_.Exception.Message) -Color Red; Add-DataError -Section 'Extra/Startup' -Message $_.Exception.Message }

    # --- Services ---
    Write-Head 'Services (Summary & Non-Microsoft Automatic)'
    try {
        $svc = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        $autoSvcs = @($svc | Where-Object { [string](Get-Prop $_ 'StartMode' '') -eq 'Auto' })
        $runningSvcs = @($svc | Where-Object { [string](Get-Prop $_ 'State' '') -eq 'Running' })
        $thirdPartyAuto = @($autoSvcs | Where-Object {
                $p = [string](Get-Prop $_ 'PathName' '')
                $p -and ($p -notmatch '(?i)^"?[a-z]:\\windows\\')
            })
        $stoppedAuto = @($autoSvcs | Where-Object { [string](Get-Prop $_ 'State' '') -ne 'Running' })
        Write-KV 'Service Counts' ('total={0} | running={1} | automatic={2} | non-Microsoft auto={3} | auto not running={4}' -f $svc.Count, $runningSvcs.Count, $autoSvcs.Count, $thirdPartyAuto.Count, $stoppedAuto.Count)
        if ($thirdPartyAuto.Count -gt 0) {
            $svcRows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($s in ($thirdPartyAuto | Sort-Object -Property Name)) {
                $svcRows.Add([PSCustomObject]@{
                        Name    = [string](Get-Prop $s 'Name' '?')
                        State   = [string](Get-Prop $s 'State' '?')
                        Account = [string](Get-Prop $s 'StartName' '')
                        Path    = [string](Get-Prop $s 'PathName' '')
                    })
            }
            Write-Table -Rows $svcRows -Columns @('Name', 'State', 'Account', 'Path') -MaxCell 44
        }
        if ($stoppedAuto.Count -gt 0) {
            $stoppedNames = @($stoppedAuto | ForEach-Object { [string](Get-Prop $_ 'Name' '?') })
            Write-Note ('Automatic services not running: {0}' -f ($stoppedNames -join ', '))
            if ($stoppedNames.Count -gt 6) {
                Add-Finding -Severity 'INFO' -Category 'Services' -Message ('{0} automatic services are not running ({1}).' -f $stoppedNames.Count, ($stoppedNames -join ', '))
            }
        }
        $extraData.Services = [ordered]@{ Total = $svc.Count; Running = $runningSvcs.Count; Automatic = $autoSvcs.Count; NonMicrosoftAuto = $thirdPartyAuto.Count; StoppedAuto = @($stoppedAuto | ForEach-Object { [string](Get-Prop $_ 'Name' '') }) }
    }
    catch { Write-Line ('  [!] Services inventory failed: {0}' -f $_.Exception.Message) -Color Red; Add-DataError -Section 'Extra/Services' -Message $_.Exception.Message }

    # --- Third-party drivers ---
    Write-Head 'Drivers (Third-Party Signed Drivers)'
    try {
        $drv = @($script:Ctx.SignedDrivers)
        $thirdPartyDrv = @($drv | Where-Object {
                $prov = [string](Get-Prop $_ 'DriverProviderName' '')
                $prov -and ($prov -notmatch '^Microsoft')
            })
        $unsigned = @($drv | Where-Object { (Get-Prop $_ 'IsSigned' $true) -eq $false })
        Write-KV 'Driver Counts' ('total={0} | third-party={1} | unsigned={2}' -f $drv.Count, $thirdPartyDrv.Count, $unsigned.Count)
        if ($unsigned.Count -gt 0) {
            Add-Finding -Severity 'WARNING' -Category 'Drivers' -Message ('{0} unsigned driver package(s) reported by WMI.' -f $unsigned.Count)
        }
        $drvRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($d in ($thirdPartyDrv | Sort-Object -Property DriverProviderName, DeviceName | Select-Object -First 30)) {
            $drvRows.Add([PSCustomObject]@{
                    Device   = Format-Text (Get-Prop $d 'DeviceName' '?')
                    Provider = [string](Get-Prop $d 'DriverProviderName' '')
                    Version  = [string](Get-Prop $d 'DriverVersion' '')
                    Date     = Format-Date (Get-Prop $d 'DriverDate' $null) 'yyyy-MM-dd'
                    Signed   = if ((Get-Prop $d 'IsSigned' $true) -eq $false) { 'NO' } else { 'Yes' }
                })
        }
        Write-Table -Rows $drvRows -Columns @('Device', 'Provider', 'Version', 'Date', 'Signed') -MaxCell 44
        $extraData.DriverCount = $drv.Count
        $extraData.ThirdPartyDriverCount = $thirdPartyDrv.Count
        $extraData.UnsignedDriverCount = $unsigned.Count
    }
    catch { Write-Line ('  [!] Driver inventory failed: {0}' -f $_.Exception.Message) -Color Red; Add-DataError -Section 'Extra/Drivers' -Message $_.Exception.Message }

    # --- Scheduled tasks ---
    Write-Head 'Scheduled Tasks (Non-Microsoft)'
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
                $tp = [string](Get-Prop $_ 'TaskPath' '\')
                $tp -and ($tp -notlike '\Microsoft\*')
            })
        Write-KV 'Non-Microsoft Tasks' ([string]$tasks.Count)
        $taskRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($t in ($tasks | Sort-Object -Property TaskPath, TaskName | Select-Object -First 40)) {
            $st = [string](Get-Prop $t 'State' '?')
            if ([string]::IsNullOrWhiteSpace($st)) { $st = 'Unknown' }
            $taskRows.Add([PSCustomObject]@{
                    Task  = [string](Get-Prop $t 'TaskName' '?')
                    State = $st
                    Path  = [string](Get-Prop $t 'TaskPath' '\')
                })
        }
        Write-Table -Rows $taskRows -Columns @('Task', 'State', 'Path') -MaxCell 44
        $extraData.ScheduledTaskCount = $tasks.Count
    }
    catch { Write-Line '  Scheduled task query unavailable on this system.' -Color DarkGray }

    # --- Network detail ---
    Write-Head 'Network Detail (Listening Ports, DNS, Routes, Shares)'
    try {
        $listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $estab = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)
        Write-KV 'TCP Connections' ('listening={0} | established={1}' -f $listen.Count, $estab.Count)
        $portGroups = @($listen | Group-Object -Property LocalPort | Sort-Object -Property Count -Descending | Select-Object -First 15)
        $portRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($g in $portGroups) {
            $firstConn = $g.Group | Select-Object -First 1
            $procId = Get-Prop $firstConn 'OwningProcess' 0
            $procName = '?'
            try { $procName = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch { }
            $portRows.Add([PSCustomObject]@{ Port = [string]$g.Name; Count = $g.Count; Process = $procName })
        }
        if ($portRows.Count -gt 0) { Write-Table -Rows $portRows -Columns @('Port', 'Count', 'Process') -MaxCell 30 }

        $dnsRows = @()
        try {
            $dnsRows = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 })
        }
        catch { }
        $dnsParts = @($dnsRows | ForEach-Object {
                $servers = @($_.ServerAddresses | ForEach-Object { Protect-Value -Value ([string]$_) -Kind 'IP' })
                '{0}: {1}' -f (Get-Prop $_ 'InterfaceAlias' '?'), ($servers -join ', ')
            })
        Write-KV 'DNS Servers (IPv4)' $(if ($dnsParts.Count -gt 0) { $dnsParts -join ' | ' } else { 'N/A' })

        $routes = @()
        try { $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop) } catch { }
        $routeParts = @($routes | ForEach-Object {
                'if={0} via={1} metric={2}' -f (Get-Prop $_ 'InterfaceAlias' '?'), (Protect-Value ([string](Get-Prop $_ 'NextHop' '?')) 'IP'), (Get-Prop $_ 'RouteMetric' '?')
            })
        Write-KV 'Default Gateways' $(if ($routeParts.Count -gt 0) { $routeParts -join ' | ' } else { 'N/A' })

        $shares = @()
        try { $shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { [string](Get-Prop $_ 'Name' '') -notlike '*$' }) } catch { }
        if ($Redact.IsPresent) {
            foreach ($shTmp in $shares) {
                $snTmp = [string](Get-Prop $shTmp 'Name' '')
                if ($snTmp) { Add-RedactTerm -Value $snTmp -Placeholder '<SHARE>' }
            }
        }
        Write-KV 'SMB Shares' $(if ($shares.Count -gt 0) { (@($shares | ForEach-Object { '{0} ({1})' -f (Get-Prop $_ 'Name' '?'), (Get-Prop $_ 'Path' '') }) -join '; ') } else { 'None' })

        $enabledRules = 'N/A'
        try {
            $rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)
            $enabledRules = [string]$rules.Count
        }
        catch { }
        Write-KV 'Inbound Allow Firewall Rules' $enabledRules

        $extraData.NetworkDetail = [ordered]@{ Listening = $listen.Count; Established = $estab.Count; DNS = ($dnsParts -join ' | '); Gateways = ($routeParts -join ' | '); Shares = $shares.Count; InboundAllowRules = $enabledRules }
    }
    catch { Write-Line ('  [!] Network detail failed: {0}' -f $_.Exception.Message) -Color Red; Add-DataError -Section 'Extra/Network' -Message $_.Exception.Message }

    # --- Printers ---
    Write-Head 'Printers'
    try {
        $printers = @(Get-Printer -ErrorAction Stop)
        if ($Redact.IsPresent) {
            foreach ($prTmp in $printers) {
                $pnTmp = [string](Get-Prop $prTmp 'Name' '')
                if ($pnTmp -and ($pnTmp -notmatch '^(Microsoft Print to PDF|Microsoft XPS Document Writer|OneNote \(Desktop\)|Fax)$')) { Add-RedactTerm -Value $pnTmp -Placeholder '<PRINTER>' }
            }
        }
        if ($printers.Count -eq 0) { Write-KV 'Printers' 'None' }
        else {
            $prRows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($pr in $printers) {
                $prRows.Add([PSCustomObject]@{
                        Name   = [string](Get-Prop $pr 'Name' '?')
                        Driver = [string](Get-Prop $pr 'DriverName' '')
                        Port   = [string](Get-Prop $pr 'PortName' '')
                    })
            }
            Write-Table -Rows $prRows -Columns @('Name', 'Driver', 'Port') -MaxCell 44
            $extraData.Printers = $prRows
        }
    }
    catch { Write-KV 'Printers' 'Query unavailable' }

    # --- Virtualization / WSL ---
    Write-Head 'Virtualization (Hyper-V VMs, WSL)'
    try {
        $vmList = @()
        try { $vmList = @(Get-VM -ErrorAction Stop) } catch { $vmList = @() }
        Write-KV 'Hyper-V VMs' $(if ($vmList.Count -gt 0) { (@($vmList | ForEach-Object { '{0} [{1}]' -f (Get-Prop $_ 'Name' '?'), (Get-Prop $_ 'State' '?') }) -join '; ') } else { 'None / Hyper-V not installed' })
        $wsl = Invoke-Native -FilePath 'wsl.exe' -Arguments @('--list', '--verbose') -TimeoutSeconds 8
        $wslStr = 'Not installed'
        if ($wsl.TimedOut) {
            $wslStr = 'Timed out after 8 s (wsl.exe did not respond)'
        }
        elseif ($wsl.Ok -or $wsl.Output.Count -gt 0) {
            $clean = @($wsl.Output | ForEach-Object { ([string]$_ -replace "`0", '').Trim() } | Where-Object { $_ })
            if ($clean.Count -gt 0) { $wslStr = ($clean -join ' | ') } else { $wslStr = 'No WSL distributions installed' }
        }
        elseif ($wsl.Error -and ($wsl.Error -notmatch 'cannot find the file|not recognized|The system cannot find')) {
            $wslStr = 'Not available ({0})' -f $wsl.Error
        }
        Write-KV 'WSL Distros' $wslStr
        $extraData.HyperV = @($vmList | ForEach-Object { [string](Get-Prop $_ 'Name' '') })
        $extraData.WSL = $wslStr
    }
    catch { Write-Line '  Virtualization query unavailable.' -Color DarkGray }

    # --- Security hardening ---
    Write-Head 'Security Hardening Detail'
    $smb1 = 'N/A'
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
        $smb1Val = [bool](Get-Prop $smbCfg 'EnableSMB1Protocol' $false)
        $smb1 = if ($smb1Val) { 'Enabled (legacy, insecure)' } else { 'Disabled' }
        if ($smb1Val) { Add-Finding -Severity 'WARNING' -Category 'Security' -Message 'SMBv1 protocol is enabled.' }
    }
    catch { }
    Write-KV 'SMBv1 Protocol' $smb1

    $lsaPpl = 'N/A'
    try {
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop
        $pplVal = Get-Prop $lsa 'RunAsPPL' 0
        $lsaPpl = if ([int]$pplVal -ge 1) { 'Enabled (RunAsPPL={0})' -f $pplVal } else { 'Disabled' }
    }
    catch { }
    Write-KV 'LSA Protection (RunAsPPL)' $lsaPpl

    $uacStr = 'N/A'
    try {
        $pol = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
        $lua = Get-Prop $pol 'EnableLUA' $null
        $consent = Get-Prop $pol 'ConsentPromptBehaviorAdmin' $null
        $consentMap = @{ 0 = 'Elevate without prompting'; 1 = 'Prompt for credentials on secure desktop'; 2 = 'Prompt for consent on secure desktop'; 3 = 'Prompt for credentials'; 4 = 'Prompt for consent'; 5 = 'Prompt for consent for non-Windows binaries' }
        $consentStr = if ($null -ne $consent -and $consentMap.ContainsKey([int]$consent)) { $consentMap[[int]$consent] } else { 'Value {0}' -f $consent }
        if ($null -eq $lua -or [int]$lua -ne 1) {
            $uacStr = 'Disabled'
            Add-Finding -Severity 'WARNING' -Category 'Security' -Message 'User Account Control (UAC) is disabled.'
        }
        else { $uacStr = 'Enabled | {0}' -f $consentStr }
    }
    catch { }
    Write-KV 'User Account Control' $uacStr

    $sbl = 'Not configured'
    try {
        $psLog = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction Stop
        $sblVal = Get-Prop $psLog 'EnableScriptBlockLogging' 0
        if ([int]$sblVal -eq 1) { $sbl = 'Enabled' }
    }
    catch { }
    Write-KV 'PowerShell ScriptBlock Logging' $sbl

    $smartScreen = 'N/A'
    try {
        $ss = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'SmartScreenEnabled' -ErrorAction Stop
        $smartScreen = Format-Text (Get-Prop $ss 'SmartScreenEnabled' 'N/A')
    }
    catch { }
    Write-KV 'SmartScreen' $smartScreen

    $extraData.Hardening = [ordered]@{ SMB1 = $smb1; LSAPPL = $lsaPpl; UAC = $uacStr; ScriptBlockLogging = $sbl; SmartScreen = $smartScreen }

    # --- ATA SMART attributes ---
    Write-Head 'ATA SMART Attributes (Deep)'
    try {
        $smartData = @(Get-CimInstance -Namespace 'root\wmi' -ClassName MSStorageDriver_FailurePredictData -ErrorAction SilentlyContinue)
        $smartStatus = @(Get-CimInstance -Namespace 'root\wmi' -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue)
        $smartAttrNames = @{
            5 = 'Reallocated sectors'; 9 = 'Power-on hours'; 12 = 'Power cycles'; 187 = 'Reported uncorrectable';
            194 = 'Temperature'; 197 = 'Pending sectors'; 198 = 'Offline uncorrectable'; 199 = 'CRC errors'
        }
        if ($smartStatus.Count -gt 0) {
            $predParts = @($smartStatus | ForEach-Object { '{0}={1}' -f (Format-Text (Get-Prop $_ 'InstanceName' '?')), (Get-Prop $_ 'PredictFailure' '?') })
            Write-KV 'SMART Failure Prediction' ($predParts -join ' | ')
            foreach ($st in $smartStatus) {
                if ([bool](Get-Prop $st 'PredictFailure' $false)) {
                    Add-Finding -Severity 'CRITICAL' -Category 'Storage SMART' -Message ('Drive predicts imminent failure: {0} (reason={1}).' -f (Format-Text (Get-Prop $st 'InstanceName' '?')), (Get-Prop $st 'Reason' '?'))
                }
            }
        }
        if ($smartData.Count -eq 0) {
            Write-KV 'ATA SMART Attributes' 'Not exposed (NVMe/RAID/USB bridge, or controller does not provide SMART)'
        }
        else {
            $smartRows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($sd in $smartData) {
                $inst = Format-Text (Get-Prop $sd 'InstanceName' '?')
                $vendor = Get-Prop $sd 'VendorSpecific' $null
                $bytes = $null
                if ($vendor -is [byte[]]) { $bytes = $vendor }
                elseif ($vendor -is [System.Collections.IEnumerable]) {
                    $tmp = New-Object 'System.Collections.Generic.List[byte]'
                    foreach ($b in $vendor) { try { $tmp.Add([byte]$b) } catch { } }
                    $bytes = $tmp.ToArray()
                }
                if ($null -eq $bytes -or $bytes.Length -lt 362) { continue }
                for ($i = 0; $i -lt 30; $i++) {
                    $off = 2 + ($i * 12)
                    if (($off + 11) -ge $bytes.Length) { break }
                    $attrId = [int]$bytes[$off]
                    if ($attrId -eq 0) { continue }
                    if (-not $smartAttrNames.ContainsKey($attrId)) { continue }
                    $raw = [int64]0
                    for ($b = 0; $b -lt 6; $b++) { $raw = $raw -bor ([int64]$bytes[$off + 5 + $b] -shl (8 * $b)) }
                    if ($attrId -eq 194) { $raw = $raw -band 0xFF }
                    $smartRows.Add([PSCustomObject]@{
                            Disk     = $inst
                            Attr     = ('{0} {1}' -f $attrId, $smartAttrNames[$attrId])
                            Normalized = [int]$bytes[$off + 3]
                            Worst    = [int]$bytes[$off + 4]
                            Raw      = $raw
                        })
                }
            }
            if ($smartRows.Count -gt 0) {
                Write-Table -Rows $smartRows -Columns @('Disk', 'Attr', 'Normalized', 'Worst', 'Raw') -MaxCell 38
                $extraData.SmartAttributes = $smartRows
            }
            else {
                Write-KV 'ATA SMART Attributes' 'No standard attributes parsed from controller data'
            }
        }
    }
    catch { Write-KV 'ATA SMART Attributes' 'Query failed or unsupported' }

    # --- Live performance snapshot ---
    Write-Head 'Live Performance Snapshot (Single Sample, Read-Only)'
    try {
        $loadVals = @()
        foreach ($c in @($script:Ctx.CPUs)) {
            $lp = Get-Prop $c 'LoadPercentage' $null
            if ($null -ne $lp) { $loadVals += [double]$lp }
        }
        $cpuLoadStr = 'N/A'
        if ($loadVals.Count -gt 0) {
            $avgLoad = ($loadVals | Measure-Object -Average).Average
            $cpuLoadStr = '{0:N1}%' -f $avgLoad
        }
        $os = $script:Ctx.OS
        $commitStr = 'N/A'
        try {
            $tv = [double](Get-Prop $os 'TotalVirtualMemorySize' 0)
            $fv = [double](Get-Prop $os 'FreeVirtualMemory' 0)
            if ($tv -gt 0) { $commitStr = '{0:N2} GB used of {1:N2} GB commit limit' -f (($tv - $fv) / 1MB), ($tv / 1MB) }
        }
        catch { }
        Write-KV 'CPU Load (snapshot)' $cpuLoadStr
        Write-KV 'Commit Charge' $commitStr

        $topMem = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First 5)
        $memRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($p in $topMem) {
            $memRows.Add([PSCustomObject]@{
                    Process = [string](Get-Prop $p 'ProcessName' '?')
                    PID     = [string](Get-Prop $p 'Id' '?')
                    MemMB   = '{0:N1} MB' -f ([double](Get-Prop $p 'WorkingSet64' 0) / 1MB)
                    CPUSec  = '{0:N1} s' -f [double](Get-Prop $p 'CPU' 0)
                })
        }
        Write-Line ''
        Write-Line '  Top processes by memory:' -Color White
        Write-Table -Rows $memRows -Columns @('Process', 'PID', 'MemMB', 'CPUSec') -Indent 4 -MaxCell 30
        $extraData.Performance = [ordered]@{ CpuLoadPct = $cpuLoadStr; CommitCharge = $commitStr; TopProcessesByMemory = $memRows }
    }
    catch { Write-Line ('  [!] Performance snapshot failed: {0}' -f $_.Exception.Message) -Color Red; Add-DataError -Section 'Extra/Performance' -Message $_.Exception.Message }

    # --- Device class summary ---
    Write-Head 'Present Device Summary (by PnP Class)'
    try {
        $present = @()
        try { $present = @(Get-PnpDevice -PresentOnly -ErrorAction Stop) } catch { $present = @() }
        if ($present.Count -gt 0) {
            $clsGroups = @($present | Group-Object -Property {
                    $cName = [string](Get-Prop $_ 'Class' '')
                    if ([string]::IsNullOrWhiteSpace($cName)) { 'Unknown' } else { $cName }
                } | Sort-Object -Property Count -Descending | Select-Object -First 12)
            $clsParts = @($clsGroups | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count })
            Write-KV 'Present Devices' ('{0} total: {1}' -f $present.Count, ($clsParts -join ', '))
            $extraData.PresentDeviceCount = $present.Count
        }
        else {
            Write-KV 'Present Devices' 'N/A'
        }
    }
    catch { Write-KV 'Present Devices' 'N/A' }

    $script:Data.Extra = $extraData
}

# ==============================================================================
# FINAL: Health and risk summary scorecard
# ==============================================================================
if (Test-SectionEnabled 'Summary') {
    Write-Banner 'FINAL HEALTH & RISK SUMMARY SCORECARD'
    Complete-TimingMark

    $critList = @($script:Findings | Where-Object { $_.Severity -eq 'CRITICAL' })
    $warnList = @($script:Findings | Where-Object { $_.Severity -eq 'WARNING' })
    $infoList = @($script:Findings | Where-Object { $_.Severity -eq 'INFO' })

    $verdict = 'OK'
    if ($critList.Count -gt 0) { $verdict = 'CRITICAL' }
    elseif ($warnList.Count -gt 0) { $verdict = 'WARNING' }

    Write-KV 'Overall Verdict' $verdict -ValueColor $(if ($verdict -eq 'CRITICAL') { 'Red' } elseif ($verdict -eq 'WARNING') { 'Yellow' } else { 'Green' })
    Write-KV 'Findings Totals' ('CRITICAL: {0}  |  WARNING: {1}  |  INFO: {2}' -f $critList.Count, $warnList.Count, $infoList.Count)
    $timingParts = @($script:Timings.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 6 | ForEach-Object { '{0} ({1}s)' -f $_.Key, $_.Value })
    if ($timingParts.Count -gt 0) { Write-KV 'Slowest Steps' ($timingParts -join ' | ') }

    if ($script:Findings.Count -eq 0) {
        Write-Line '  [OK] No critical issues, hardware errors or risk flags detected.' -Color Green
    }
    else {
        Write-Line ''
        foreach ($f in $script:Findings) {
            $col = 'Cyan'
            if ($f.Severity -eq 'CRITICAL') { $col = 'Red' }
            elseif ($f.Severity -eq 'WARNING') { $col = 'Yellow' }
            Write-Line ('  [{0}] ({1}) {2}' -f $f.Severity, $f.Category, $f.Message) -Color $col
        }
    }

    $script:Data.Summary = [ordered]@{
        Verdict       = $verdict
        CriticalCount = $critList.Count
        WarningCount  = $warnList.Count
        InfoCount     = $infoList.Count
        Findings      = [object[]]$script:Findings
        Timings       = $script:Timings
    }
}

Complete-TimingMark
$script:StageTimer.Stop()
$script:Data.Metadata.DurationSeconds = [Math]::Round($script:StageTimer.Elapsed.TotalSeconds, 2)
Write-Line ''
Write-Line ('gowild completed in {0:N2} seconds.' -f $script:StageTimer.Elapsed.TotalSeconds) -Color Gray

}
catch {
    $script:HadFatal = $true
    Write-Host ('[FATAL] gowild stopped unexpectedly: {0}' -f $_.Exception.Message) -ForegroundColor Red
    try { $script:LogLines.Add(('[FATAL] {0}' -f $_.Exception.Message)) } catch { }
    try { $script:Errors.Add($_.Exception.Message) } catch { }
}
finally {
    try {
        if ($script:OriginalCulture) {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = $script:OriginalCulture
        }
    }
    catch { }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $exportMessages = New-Object 'System.Collections.Generic.List[string]'
    if ($Redact.IsPresent) {
        try {
            for ($li = 0; $li -lt $script:LogLines.Count; $li++) {
                $script:LogLines[$li] = Protect-Text $script:LogLines[$li] -SkipIp
            }
            foreach ($fItem in $script:Findings) {
                if ($fItem.Message) { $fItem.Message = Protect-Text ([string]$fItem.Message) }
            }
            for ($ei = 0; $ei -lt $script:Errors.Count; $ei++) {
                $script:Errors[$ei] = Protect-Text ([string]$script:Errors[$ei]) -SkipIp
            }
            $script:Data = Protect-ObjectDeep -InputObject $script:Data
        }
        catch { }
    }

    if ($logFile) {
        try {
            [System.IO.File]::WriteAllLines($logFile, $script:LogLines, $utf8NoBom)
            $exportMessages.Add(('Log exported to:  {0}' -f $logFile))
        }
        catch {
            $exportMessages.Add(('[ERROR] Failed to write log "{0}": {1}' -f $logFile, $_.Exception.Message))
        }
    }

    if ($jsonFile) {
        try {
            $jsonParent = Split-Path -Path $jsonFile -Parent
            if (-not [string]::IsNullOrWhiteSpace($jsonParent) -and -not (Test-Path -LiteralPath $jsonParent)) {
                New-Item -Path $jsonParent -ItemType Directory -Force | Out-Null
            }
            $jsonText = $script:Data | ConvertTo-Json -Depth 10
            [System.IO.File]::WriteAllText($jsonFile, $jsonText, $utf8NoBom)
            $exportMessages.Add(('JSON exported to: {0}' -f $jsonFile))
        }
        catch {
            $exportMessages.Add(('[ERROR] Failed to write JSON "{0}": {1}' -f $jsonFile, $_.Exception.Message))
        }
    }

    if ($htmlFile) {
        try {
            $htmlParent = Split-Path -Path $htmlFile -Parent
            if (-not [string]::IsNullOrWhiteSpace($htmlParent) -and -not (Test-Path -LiteralPath $htmlParent)) {
                New-Item -Path $htmlParent -ItemType Directory -Force | Out-Null
            }
            $htmlText = ConvertTo-GowildHtml -Data $script:Data -Findings ([object[]]$script:Findings) -Lines ([string[]]$script:LogLines)
            [System.IO.File]::WriteAllText($htmlFile, $htmlText, $utf8NoBom)
            $exportMessages.Add(('HTML exported to: {0}' -f $htmlFile))
        }
        catch {
            $exportMessages.Add(('[ERROR] Failed to write HTML "{0}": {1}' -f $htmlFile, $_.Exception.Message))
        }
    }

    if ($csvFile) {
        try {
            $csvParent = Split-Path -Path $csvFile -Parent
            if (-not [string]::IsNullOrWhiteSpace($csvParent) -and -not (Test-Path -LiteralPath $csvParent)) {
                New-Item -Path $csvParent -ItemType Directory -Force | Out-Null
            }
            $flatRows = New-Object 'System.Collections.Generic.List[object]'
            Add-FlatRow -Node $script:Data -Path '' -List $flatRows
            foreach ($fr in $flatRows) {
                $pv = [string]$fr.Path
                $vv = [string]$fr.Value
                if ($pv -match '^[=+\-@\t\r]') { $fr.Path = "'" + $pv }
                if ($vv -match '^[=+\-@\t\r]') { $fr.Value = "'" + $vv }
            }
            $csvLines = @($flatRows | ConvertTo-Csv -NoTypeInformation)
            [System.IO.File]::WriteAllLines($csvFile, $csvLines, $utf8NoBom)
            $exportMessages.Add(('CSV exported to:  {0}' -f $csvFile))
        }
        catch {
            $exportMessages.Add(('[ERROR] Failed to write CSV "{0}": {1}' -f $csvFile, $_.Exception.Message))
        }
    }

    foreach ($m in $exportMessages) {
        $col = 'Green'
        if ($m.StartsWith('[ERROR]')) { $col = 'Red' }
        if ($script:UseColor) { Write-Host $m -ForegroundColor $col } else { Write-Host $m }
    }

    if ($PassThru) {
        [PSCustomObject]@{
            Metadata = $script:Data.Metadata
            Data     = $script:Data
            Findings = [object[]]$script:Findings
            Errors   = [string[]]$script:Errors
            LogFile  = $logFile
            JsonFile = $jsonFile
            HtmlFile = $htmlFile
            CsvFile  = $csvFile
        }
    }
}

# Explicit exit status for file-based runs so stray native exit codes never leak out.
if (-not $script:InMemory) {
    if ($script:HadFatal) { exit 1 }
    $criticalCount = @($script:Findings | Where-Object { $_.Severity -eq 'CRITICAL' }).Count
    if ($criticalCount -gt 0) { exit 3 }
    exit 0
}
