<#
.SYNOPSIS
  Creates "Cortextrace.lnk" on the Desktop that starts the app through launch-cortextrace.ps1 (no console window).
#>
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$launcher = Join-Path $PSScriptRoot 'launch-cortextrace.ps1'
$desktop = [Environment]::GetFolderPath('Desktop')  # follows OneDrive Desktop redirection
$lnkPath = Join-Path $desktop 'Cortextrace.lnk'

$icon = @(
  (Join-Path $env:LOCALAPPDATA 'Programs\Cortextrace\Cortextrace.exe'),
  (Join-Path $repo 'release\win-unpacked\Cortextrace.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1

$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($lnkPath)
$lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$lnk.Arguments = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcher`""
$lnk.WorkingDirectory = $repo
$lnk.WindowStyle = 7  # minimized, so the hidden PowerShell host never flashes a window
$lnk.Description = 'Cortextrace: local-first observability and threat detection for AI agents'
if ($icon) { $lnk.IconLocation = "$icon,0" }
$lnk.Save()
Write-Output "Created $lnkPath"
