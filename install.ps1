<#
.SYNOPSIS
    Installs the gowild command for the current Windows user.

.DESCRIPTION
    Copies gowild.ps1 and gowild.cmd into %LOCALAPPDATA%\Programs\gowild and adds that
    folder to the per-user PATH so that the word "gowild" works from cmd.exe,
    Windows PowerShell and PowerShell 7. No administrator rights are required.

.PARAMETER InstallDir
    Target folder. Defaults to %LOCALAPPDATA%\Programs\gowild.

.PARAMETER Uninstall
    Removes the install folder and the PATH entry.

.PARAMETER FromGitHub
    Optional raw base URL, for example
    https://raw.githubusercontent.com/<user>/gowild/main
    When set, gowild.ps1 is downloaded from that URL instead of copied locally.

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

function Set-UserPath {
    param([string]$Value)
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
$srcCmd = if ($srcDir) { Join-Path $srcDir 'gowild.cmd' } else { $null }

if ($Uninstall) {
    $current = Get-UserPath
    $parts = @($current -split ';' | Where-Object { $_ -and ($_ -ne $InstallDir) })
    Set-UserPath -Value ($parts -join ';')
    if (Test-Path -LiteralPath $InstallDir) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Host "Removed $InstallDir"
    }
    Write-Host 'Uninstalled gowild. Open a new terminal for PATH changes to take effect.'
    exit 0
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
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
    Write-Host "Downloading gowild.ps1 from $baseUrl ..."
    Invoke-WebRequest -Uri ($baseUrl + '/gowild.ps1') -OutFile $corePath -UseBasicParsing
}
else {
    if ([string]::IsNullOrWhiteSpace($srcScript) -or -not (Test-Path -LiteralPath $srcScript)) {
        throw "Missing required file: $srcScript (or run with -FromGitHub <raw-base-url>)"
    }
    Copy-Item -LiteralPath $srcScript -Destination $corePath -Force
}

$shimText = "@echo off`r`nsetlocal`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0gowild-core.ps1`" %*`r`nexit /b %errorlevel%`r`n"
Set-Content -LiteralPath (Join-Path $InstallDir 'gowild.cmd') -Value $shimText -Encoding ASCII -NoNewline
Copy-Item -LiteralPath (Join-Path $InstallDir 'gowild.cmd') -Destination (Join-Path $InstallDir 'gowild.ps1.cmd') -Force

$current = Get-UserPath
$entries = @($current -split ';' | Where-Object { $_ })
$already = $false
foreach ($e in $entries) {
    if ($e.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) { $already = $true }
}
if (-not $already) {
    $entries += $InstallDir
    Set-UserPath -Value ($entries -join ';')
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
