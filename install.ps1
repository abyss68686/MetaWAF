#Requires -Version 5.1
<#
.SYNOPSIS
    MetaWAF installer for Windows (native PowerShell, no WSL required).

.DESCRIPTION
    Deploys the MetaWAF Metasploit module and its WAF fingerprint database into
    a Metasploit Framework or Metasploit Pro installation so it is usable from
    msfconsole and the Pro web UI.

    No Python or Ruby is needed to run this installer; it only copies files and
    (optionally) locates your Metasploit install.

.PARAMETER Action
    install (default), uninstall, status, or help.

.PARAMETER User
    Per-user install into %USERPROFILE%\.msf4 (default; no admin needed).

.PARAMETER System
    Install into the detected Metasploit framework tree (needed so Metasploit
    Pro's web UI sees the module; usually requires an elevated shell).

.PARAMETER MsfPath
    Install into an explicit framework root (the folder that contains 'modules'
    and 'data'). Implies a system-style layout.

.PARAMETER Pro
    Hint: prefer a detected Metasploit Pro tree for -System.

.PARAMETER Yes
    Do not prompt for confirmation.

.EXAMPLE
    .\install.ps1
    Per-user install (works for msfconsole).

.EXAMPLE
    .\install.ps1 -System
    System install for Framework + Pro (run from an elevated PowerShell).

.EXAMPLE
    .\install.ps1 -MsfPath 'C:\metasploit-framework\embedded\framework'

.EXAMPLE
    .\install.ps1 -Action status

.EXAMPLE
    .\install.ps1 -Action uninstall -System
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'uninstall', 'status', 'help')]
    [string]$Action = 'install',

    [switch]$User,
    [switch]$System,
    [string]$MsfPath,
    [switch]$Pro,
    [switch]$Yes,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# ---------------------------------------------------------------------------
# Self-location and constants
# ---------------------------------------------------------------------------
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Build paths from segments so the native path separator is always used
# (Windows '\'); this keeps the script correct on any platform.
function Join-Segments {
    param([string]$Base, [string[]]$Segments)
    $p = $Base
    foreach ($s in $Segments) { $p = Join-Path $p $s }
    return $p
}
$ModSegments  = @('modules', 'auxiliary', 'scanner', 'http', 'metawaf.rb')
$DataSegments = @('data', 'metawaf', 'waf_fingerprints.json')

$SrcModule = Join-Segments $ScriptDir $ModSegments
$SrcData   = Join-Segments $ScriptDir $DataSegments
$VersionFile = Join-Path $ScriptDir 'VERSION'
$Version = if (Test-Path $VersionFile) { (Get-Content $VersionFile -Raw).Trim() } else { 'unknown' }

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
function Write-Info($msg) { Write-Host '[*] ' -ForegroundColor Cyan   -NoNewline; Write-Host $msg }
function Write-Ok($msg)   { Write-Host '[+] ' -ForegroundColor Green  -NoNewline; Write-Host $msg }
function Write-Warn($msg) { Write-Host '[!] ' -ForegroundColor Yellow -NoNewline; Write-Host $msg }
function Write-Err($msg)  { Write-Host '[-] ' -ForegroundColor Red    -NoNewline; Write-Host $msg }

function Show-Usage {
    Write-Host @"
MetaWAF installer (Windows)  v$Version

Usage: .\install.ps1 [-Action <install|uninstall|status|help>] [options]

Actions (default: install):
  -Action install     Install the MetaWAF module and fingerprint DB
  -Action uninstall   Remove a previously installed MetaWAF
  -Action status      Show installation status and detected Metasploit
  -Action help        Show this help  (or -Help)

Target selection (for install/uninstall):
  -User               Per-user install into %USERPROFILE%\.msf4 (default)
  -System             Install into the detected Metasploit framework tree
                      (needed so Metasploit Pro's web UI sees the module;
                      run from an elevated PowerShell)
  -MsfPath <DIR>      Install into an explicit framework root (contains
                      'modules' and 'data'); implies a system-style layout
  -Pro                Prefer a detected Metasploit Pro tree for -System

Other:
  -Yes                Do not prompt for confirmation
  -Verbose            Verbose output

Examples:
  .\install.ps1
  .\install.ps1 -System
  .\install.ps1 -MsfPath 'C:\metasploit-framework\embedded\framework'
  .\install.ps1 -Action status
  .\install.ps1 -Action uninstall -System
"@
}

# ---------------------------------------------------------------------------
# Elevation / environment helpers
# ---------------------------------------------------------------------------
function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-UserMsf4 {
    if ($env:MSF4_HOME -and $env:MSF4_HOME.Trim()) { return $env:MSF4_HOME }
    return (Join-Path $env:USERPROFILE '.msf4')
}

# ---------------------------------------------------------------------------
# Metasploit detection
# ---------------------------------------------------------------------------
function Get-FrameworkCandidates {
    $pro = @(
        'C:\metasploit\apps\pro\metasploit-framework',
        'C:\metasploit-pro\apps\pro\metasploit-framework',
        'C:\metasploit\embedded\framework'
    )
    $std = @(
        'C:\metasploit-framework\embedded\framework',
        "$env:ProgramFiles\metasploit-framework\embedded\framework",
        "${env:ProgramFiles(x86)}\metasploit-framework\embedded\framework",
        "$env:ProgramFiles\Metasploit\embedded\framework",
        'C:\metasploit\embedded\framework'
    )
    if ($Pro) { return @($pro + $std) }
    return @($std + $pro)
}

function Test-FrameworkRoot($dir) {
    if (-not $dir) { return $false }
    # Guard against a candidate that names a non-existent drive or an invalid
    # path, which would otherwise throw under $ErrorActionPreference='Stop'.
    try {
        $hasMods = Test-Path -LiteralPath (Join-Path $dir 'modules') -ErrorAction SilentlyContinue
        $hasData = Test-Path -LiteralPath (Join-Path $dir 'data') -ErrorAction SilentlyContinue
        return ($hasMods -and $hasData)
    } catch {
        return $false
    }
}

function Get-FrameworkFromBinary {
    $cmd = $null
    foreach ($n in @('msfconsole.bat', 'msfconsole.cmd', 'msfconsole')) {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c) { $cmd = $c; break }
    }
    if (-not $cmd) { return $null }
    $path = $cmd.Source
    if (-not $path) { return $null }
    $dir = Split-Path -Parent $path
    for ($i = 0; $i -lt 6; $i++) {
        if (Test-FrameworkRoot $dir) { return $dir }
        $embedded = Join-Segments $dir @('embedded','framework')
        if (Test-FrameworkRoot $embedded) { return $embedded }
        $parent = Split-Path -Parent $dir
        if (-not $parent -or $parent -eq $dir) { break }
        $dir = $parent
    }
    return $null
}

function Get-FrameworkFromRegistry {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($k in $keys) {
        try {
            $hits = Get-ItemProperty $k -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -and $_.DisplayName -match 'Metasploit' -and $_.InstallLocation }
            foreach ($h in $hits) {
                $loc = $h.InstallLocation
                if (Test-FrameworkRoot $loc) { return $loc }
                $embedded = Join-Segments $loc @('embedded','framework')
                if (Test-FrameworkRoot $embedded) { return $embedded }
            }
        } catch { }
    }
    return $null
}

function Find-FrameworkRoot {
    $d = Get-FrameworkFromBinary
    if ($d) { return $d }
    foreach ($c in Get-FrameworkCandidates) {
        if (Test-FrameworkRoot $c) { return $c }
    }
    $r = Get-FrameworkFromRegistry
    if ($r) { return $r }
    return $null
}

function Get-MsfVersion {
    foreach ($n in @('msfconsole.bat', 'msfconsole.cmd', 'msfconsole')) {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c) {
            try {
                $out = & $c.Source --version 2>$null | Select-Object -First 1
                if ($out) { return $out }
            } catch { }
            return "$($c.Source) (version query failed)"
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# Target resolution
# ---------------------------------------------------------------------------
function Resolve-Target {
    $mode = 'user'
    if ($MsfPath) { $mode = 'custom' }
    elseif ($System) { $mode = 'system' }
    elseif ($User) { $mode = 'user' }

    switch ($mode) {
        'user' {
            $root = Get-UserMsf4
            return [pscustomobject]@{
                Mode = 'user'; Root = $root
                Module = (Join-Segments $root $ModSegments)
                Data   = (Join-Segments $root $DataSegments)
                Label  = "per-user ($root)"
            }
        }
        'system' {
            $root = Find-FrameworkRoot
            if (-not $root) {
                Write-Err "Could not locate a Metasploit framework tree for -System."
                Write-Err "Specify it explicitly:  .\install.ps1 -System -MsfPath 'C:\path\to\framework'"
                Write-Err "(the folder that contains 'modules' and 'data')"
                exit 3
            }
            return [pscustomobject]@{
                Mode = 'system'; Root = $root
                Module = (Join-Segments $root $ModSegments)
                Data   = (Join-Segments $root $DataSegments)
                Label  = "system framework ($root)"
            }
        }
        'custom' {
            if (-not (Test-FrameworkRoot $MsfPath)) {
                Write-Warn "$MsfPath does not look like a framework root (missing modules\ or data\)."
                Write-Warn "Proceeding anyway; folders will be created as needed."
            }
            return [pscustomobject]@{
                Mode = 'custom'; Root = $MsfPath
                Module = (Join-Segments $MsfPath $ModSegments)
                Data   = (Join-Segments $MsfPath $DataSegments)
                Label  = "custom ($MsfPath)"
            }
        }
    }
}

function Confirm-Action($prompt) {
    if ($Yes) { return $true }
    $reply = Read-Host "$prompt [y/N]"
    return ($reply -match '^(y|yes)$')
}

# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------
function Invoke-Install {
    if (-not (Test-Path $SrcModule)) { Write-Err "Source module not found: $SrcModule"; exit 4 }
    if (-not (Test-Path $SrcData))   { Write-Err "Source fingerprint DB not found: $SrcData"; exit 4 }

    $t = Resolve-Target
    Write-Info "MetaWAF v$Version - installing ($($t.Label))"
    Write-Verbose "module: $SrcModule -> $($t.Module)"
    Write-Verbose "data:   $SrcData -> $($t.Data)"

    if (($t.Mode -ne 'user') -and (-not (Test-Admin))) {
        Write-Warn "Not running elevated; writing into $($t.Root) may fail."
        Write-Warn "If it does, re-run this script from an Administrator PowerShell."
    }

    if (-not (Confirm-Action "Install MetaWAF into $($t.Root)?")) { Write-Warn 'Aborted.'; return }

    try {
        $modDir = Split-Path -Parent $t.Module
        $datDir = Split-Path -Parent $t.Data
        New-Item -ItemType Directory -Force -Path $modDir | Out-Null
        New-Item -ItemType Directory -Force -Path $datDir | Out-Null
        Copy-Item -Force -Path $SrcModule -Destination $t.Module
        Copy-Item -Force -Path $SrcData   -Destination $t.Data
    } catch {
        Write-Err "Install failed: $($_.Exception.Message)"
        if ($t.Mode -ne 'user') { Write-Err "Try an elevated (Administrator) PowerShell for a system install." }
        exit 5
    }

    Write-Ok "Installed module:         $($t.Module)"
    Write-Ok "Installed fingerprint DB: $($t.Data)"
    Write-Host ''
    Write-Ok "MetaWAF v$Version installed."
    Write-Info 'Use it from msfconsole:'
    Write-Host '      msfconsole.bat -q'
    Write-Host '      msf6 > reload_all           # or loadpath / restart to pick up new modules'
    Write-Host '      msf6 > use auxiliary/scanner/http/metawaf'
    Write-Host '      msf6 > set RHOSTS target.example.com'
    Write-Host '      msf6 > set ACTION Detect    # Detect (default) | Test | All'
    Write-Host '      msf6 > run'
    if ($t.Mode -eq 'system') {
        Write-Host ''
        Write-Info 'Metasploit Pro: restart the service so the web UI loads the module:'
        Write-Host '      net stop metasploit && net start metasploit    # (service name may vary)'
    }
}

function Invoke-Uninstall {
    $t = Resolve-Target
    Write-Info "MetaWAF - uninstalling ($($t.Label))"
    $removed = $false
    if (Test-Path $t.Module) {
        Remove-Item -Force $t.Module; Write-Ok "Removed $($t.Module)"; $removed = $true
    } else {
        Write-Verbose "module not present: $($t.Module)"
    }
    if (Test-Path $t.Data) {
        Remove-Item -Force $t.Data; Write-Ok "Removed $($t.Data)"; $removed = $true
        $dd = Split-Path -Parent $t.Data
        try {
            if ((Get-ChildItem -Force $dd -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0) {
                Remove-Item -Force $dd -ErrorAction SilentlyContinue
            }
        } catch { }
    } else {
        Write-Verbose "data not present: $($t.Data)"
    }
    if ($removed) { Write-Ok "MetaWAF removed from $($t.Root)" } else { Write-Warn "Nothing to remove in $($t.Root)" }
}

function Invoke-Status {
    Write-Info "MetaWAF v$Version - status"
    Write-Host ''
    Write-Host 'Source package:'
    Write-Host "  dir:    $ScriptDir"
    Write-Host "  module: $(if (Test-Path $SrcModule) { 'present' } else { 'MISSING' })"
    if (Test-Path $SrcData) {
        $sz = (Get-Item $SrcData).Length
        Write-Host "  data:   present ($sz bytes)"
    } else {
        Write-Host '  data:   MISSING'
    }
    Write-Host ''
    Write-Host 'Metasploit detection:'
    $mv = Get-MsfVersion
    Write-Host "  msfconsole: $(if ($mv) { $mv } else { 'not found on PATH' })"
    $root = Find-FrameworkRoot
    Write-Host "  framework root: $(if ($root) { $root } else { 'not detected (use -MsfPath for -System installs)' })"
    Write-Host "  elevated: $(Test-Admin)"
    Write-Host ''
    Write-Host 'Installed locations:'
    $uRoot = Get-UserMsf4
    $uMod = Join-Segments $uRoot $ModSegments
    $uDat = Join-Segments $uRoot $DataSegments
    Write-Host "  user module: $(if (Test-Path $uMod) { "INSTALLED  $uMod" } else { "absent     $uMod" })"
    Write-Host "  user data:   $(if (Test-Path $uDat) { "INSTALLED  $uDat" } else { "absent     $uDat" })"
    if ($root) {
        $sMod = Join-Segments $root $ModSegments
        $sDat = Join-Segments $root $DataSegments
        Write-Host "  system module: $(if (Test-Path $sMod) { "INSTALLED  $sMod" } else { "absent     $sMod" })"
        Write-Host "  system data:   $(if (Test-Path $sDat) { "INSTALLED  $sDat" } else { "absent     $sDat" })"
    }
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
if ($Help -or $Action -eq 'help') { Show-Usage; exit 0 }

switch ($Action) {
    'install'   { Invoke-Install }
    'uninstall' { Invoke-Uninstall }
    'status'    { Invoke-Status }
    default     { Write-Err "Unknown action: $Action"; Show-Usage; exit 2 }
}
