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

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\gowild'),
    [switch]$Uninstall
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

$srcDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcScript = Join-Path $srcDir 'gowild.ps1'
$srcCmd = Join-Path $srcDir 'gowild.cmd'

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

foreach ($required in @($srcScript, $srcCmd)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Missing required file: $required" }
}

if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null
}
Copy-Item -LiteralPath $srcScript -Destination (Join-Path $InstallDir 'gowild.ps1') -Force
Copy-Item -LiteralPath $srcCmd -Destination (Join-Path $InstallDir 'gowild.cmd') -Force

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
