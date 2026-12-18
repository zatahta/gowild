<#
.SYNOPSIS
    Installs the gowild command for the current Windows user.

.DESCRIPTION
    Installs gowild-core.ps1 (the main script) and the gowild.cmd launcher shim into
    %LOCALAPPDATA%\Programs\gowild and adds that folder to the per-user PATH so that
    the word "gowild" works from cmd.exe, Windows PowerShell and PowerShell 7.
    No administrator rights are required.

.PARAMETER InstallDir
    Target folder. Defaults to %LOCALAPPDATA%\Programs\gowild.

.PARAMETER Uninstall
    Removes the install folder and the PATH entry.

.PARAMETER FromGitHub
    Optional HTTPS raw base URL, for example
    https://raw.githubusercontent.com/<user>/gowild/main
    When set, gowild.ps1 and SHA256SUMS are downloaded from that URL and the
    script checksum is verified before installation.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall

.EXAMPLE
    $base = 'https://raw.githubusercontent.com/<user>/gowild/main'
    & ([scriptblock]::Create((irm "$base/install.ps1"))) -FromGitHub $base
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\gowild'),
    [switch]$Uninstall,
    [string]$FromGitHub = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-UserPath {
    $key = Get-Item -Path 'HKCU:\Environment' -ErrorAction SilentlyContinue
    if ($null -eq $key) { return '' }
    $val = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if ($null -eq $val) { return '' }
    return [string]$val
}

function Update-UserPath {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Value)
    if (-not $PSCmdlet.ShouldProcess('HKCU:\Environment\Path', 'Update user PATH')) { return }
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Remove-ItemProperty -Path 'HKCU:\Environment' -Name 'Path' -ErrorAction SilentlyContinue
    }
    else {
        Set-ItemProperty -Path 'HKCU:\Environment' -Name 'Path' -Value $Value -Type ExpandString
    }
    # Broadcast WM_SETTINGCHANGE so new shells pick up the change.
    try {
        if (-not ('GowildNativeMethods' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class GowildNativeMethods {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
}
'@
        }
        $result = [UIntPtr]::Zero
        [void][GowildNativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
    }
    catch { }
}

$srcDir = $null
try { $srcDir = Split-Path -Parent $MyInvocation.MyCommand.Path } catch { $srcDir = $null }
$srcScript = if ($srcDir) { Join-Path $srcDir 'gowild.ps1' } else { $null }

$inMemory = [string]::IsNullOrWhiteSpace($PSCommandPath)

if ($Uninstall) {
    $current = Get-UserPath
    $normInstall = $InstallDir.TrimEnd('\')
    $parts = @($current -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ine $normInstall) })
    Update-UserPath -Value ($parts -join ';')
    if (Test-Path -LiteralPath $InstallDir) {
        $resolvedInstall = (Resolve-Path -LiteralPath $InstallDir -ErrorAction Stop).Path
        $homeNorm = [System.IO.Path]::GetFullPath($HOME).TrimEnd('\')
        if ([string]::IsNullOrWhiteSpace($resolvedInstall) -or $resolvedInstall.TrimEnd('\').Length -le 3 -or $resolvedInstall.TrimEnd('\') -ieq $homeNorm) {
            throw "Refusing to uninstall unsafe path: $resolvedInstall"
        }
        $markerCore = Join-Path $resolvedInstall 'gowild-core.ps1'
        $markerCmd = Join-Path $resolvedInstall 'gowild.cmd'
        if ((Test-Path -LiteralPath $markerCore) -or (Test-Path -LiteralPath $markerCmd)) {
            foreach ($knownName in @('gowild-core.ps1', 'gowild.cmd', 'gowild.ps1.cmd', 'gowild.ps1')) {
                $knownPath = Join-Path $resolvedInstall $knownName
                if (Test-Path -LiteralPath $knownPath) {
                    Remove-Item -LiteralPath $knownPath -Force -ErrorAction SilentlyContinue
                }
            }
            $remaining = @(Get-ChildItem -LiteralPath $resolvedInstall -Force -ErrorAction SilentlyContinue)
            if ($remaining.Count -eq 0) {
                Remove-Item -LiteralPath $resolvedInstall -Force -ErrorAction SilentlyContinue
                Write-Host "Removed $resolvedInstall"
            }
            else {
                Write-Host "Removed gowild files from $resolvedInstall (left $($remaining.Count) unexpected item(s) untouched)."
            }
        }
        else {
            Write-Host "Refusing to delete $InstallDir because it does not look like a gowild install directory."
        }
    }
    Write-Host 'Uninstalled gowild. Open a new terminal for PATH changes to take effect.'
    if ($inMemory) { return } else { exit 0 }
}

if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null
}

if ([string]::IsNullOrWhiteSpace($FromGitHub) -and ([string]::IsNullOrWhiteSpace($srcDir) -or -not (Test-Path -LiteralPath $srcScript))) {
    # Run without local files (e.g. via one-line download): fetch from GitHub automatically.
    $FromGitHub = 'https://raw.githubusercontent.com/zatahta/gowild/main'
}

# Install the main script under a non-command name (gowild-core.ps1) so PowerShell
# always resolves "gowild" to gowild.cmd (which applies -ExecutionPolicy Bypass)
# instead of trying to run gowild.ps1 directly and hitting execution-policy errors.
$corePath = Join-Path $InstallDir 'gowild-core.ps1'
foreach ($legacy in @('gowild.ps1', 'gowild.ps1.cmd')) {
    $legacyPath = Join-Path $InstallDir $legacy
    if (Test-Path -LiteralPath $legacyPath) {
        try { Remove-Item -LiteralPath $legacyPath -Force -ErrorAction SilentlyContinue } catch { }
    }
}

if (-not [string]::IsNullOrWhiteSpace($FromGitHub)) {
    $baseUrl = $FromGitHub.TrimEnd('/')
    $uri = $null
    if (-not [Uri]::TryCreate($baseUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ine 'https') {
        throw "-FromGitHub must be an https:// URL (plaintext http:// is not allowed): $FromGitHub"
    }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $tmpDownload = Join-Path ([System.IO.Path]::GetTempPath()) ('gowild-core-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.ps1')
    $manifestPath = Join-Path ([System.IO.Path]::GetTempPath()) ('gowild-sha256-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    try {
        Write-Host "Downloading gowild.ps1 from $baseUrl ..."
        Invoke-WebRequest -Uri ($baseUrl + '/gowild.ps1') -OutFile $tmpDownload -UseBasicParsing
        Invoke-WebRequest -Uri ($baseUrl + '/SHA256SUMS') -OutFile $manifestPath -UseBasicParsing
        $expected = $null
        foreach ($line in (Get-Content -LiteralPath $manifestPath -ErrorAction Stop)) {
            if ($line -match '^\s*([0-9A-Fa-f]{64})\s+\*?gowild\.ps1\s*$') { $expected = $Matches[1].ToLowerInvariant(); break }
        }
        if (-not $expected) { throw "SHA256SUMS did not contain an entry for gowild.ps1" }
        $actual = (Get-FileHash -LiteralPath $tmpDownload -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "SHA-256 verification failed for gowild.ps1 (expected $expected, got $actual)" }
        Move-Item -LiteralPath $tmpDownload -Destination $corePath -Force
    }
    finally {
        if (Test-Path -LiteralPath $tmpDownload) { try { Remove-Item -LiteralPath $tmpDownload -Force -ErrorAction SilentlyContinue } catch { } }
        if (Test-Path -LiteralPath $manifestPath) { try { Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue } catch { } }
    }
}
else {
    if ([string]::IsNullOrWhiteSpace($srcScript) -or -not (Test-Path -LiteralPath $srcScript)) {
        throw "Missing required file: $srcScript (or run with -FromGitHub <raw-base-url>)"
    }
    Copy-Item -LiteralPath $srcScript -Destination $corePath -Force
}

$shimText = "@echo off`r`nsetlocal`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0gowild-core.ps1`" %*`r`nexit /b %errorlevel%`r`n"
Set-Content -LiteralPath (Join-Path $InstallDir 'gowild.cmd') -Value $shimText -Encoding ASCII -NoNewline

$current = Get-UserPath
$entries = @($current -split ';' | Where-Object { $_ })
$already = $false
foreach ($e in $entries) {
    if ($e.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) { $already = $true }
}
if (-not $already) {
    $entries += $InstallDir
    Update-UserPath -Value ($entries -join ';')
    Write-Host "Added to user PATH: $InstallDir"
}
else {
    Write-Host "Already on user PATH: $InstallDir"
}

Write-Host ''
Write-Host "gowild installed to $InstallDir"
Write-Host 'Open a NEW Command Prompt or PowerShell window and type:'
Write-Host '  gowild'
Write-Host ''
Write-Host 'Examples:'
Write-Host '  gowild -Deep -Redact -OutputDir C:\Reports'
Write-Host '  gowild -Sections Stage1,Stage2,Stage3 -NoPrompt'
Write-Host '  gowild -Elevate -SkipSpeedTest'
