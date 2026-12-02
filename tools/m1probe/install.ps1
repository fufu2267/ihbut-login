param([switch]$Uninstall)

# M1 probe installer (no admin required).
# Install: copy exe to %LOCALAPPDATA%\iHBUT-Login and put a shortcut in Startup.
# Uninstall: move the shortcut to removed\ (nothing is deleted).
# NOTE: ASCII only on purpose - PowerShell 5.1 reads .ps1 as ANSI without a BOM.

$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:LOCALAPPDATA 'iHBUT-Login'
$exe = Join-Path $dir 'm1probe.exe'
$startup = [Environment]::GetFolderPath('Startup')
$lnk = Join-Path $startup 'm1probe.lnk'

if ($Uninstall) {
    if (Test-Path $lnk) {
        $keep = Join-Path $dir 'removed'
        New-Item -ItemType Directory -Force -Path $keep | Out-Null
        Move-Item -LiteralPath $lnk -Destination (Join-Path $keep 'm1probe.lnk') -Force
        "Removed startup entry -> $keep"
    } else {
        "No startup entry found"
    }
    return
}

$src = Join-Path $PSScriptRoot 'target\release\m1probe.exe'
if (-not (Test-Path $src)) { throw "Missing $src - run cargo build --release first" }

New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item -LiteralPath $src -Destination $exe -Force

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($lnk)
$shortcut.TargetPath = $exe
$shortcut.Arguments = '240'
$shortcut.WorkingDirectory = $dir
$shortcut.WindowStyle = 7
$shortcut.Description = 'M1 probe - observation only'
$shortcut.Save()

"Installed: $exe"
"Startup:   $lnk (runs 240s after logon, CSV in $dir)"
