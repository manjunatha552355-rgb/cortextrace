<#
.SYNOPSIS
  Starts Cortextrace on Windows and logs the launch. Used by the Desktop shortcut.

.DESCRIPTION
  Picks the first available build:
    1. installed copy        %LOCALAPPDATA%\Programs\Cortextrace\Cortextrace.exe
    2. packaged repo build   <repo>\release\win-unpacked\Cortextrace.exe   (npm run dist:win)
    3. source build          <repo>\node_modules\electron\dist\electron.exe <repo>  (npm run build)
  Logs go to the app's own log folder (%APPDATA%\Cortextrace\logs):
    launcher.log             one block per launch: build used, version, PID, exit code, duration
    app-console.log          the app's stdout/stderr for the latest run (previous run kept as app-console.prev.log)
    cortextrace.log          written by the app itself (engine, collectors, API)
#>
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $env:APPDATA 'Cortextrace\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$launcherLog = Join-Path $logDir 'launcher.log'
$consoleLog = Join-Path $logDir 'app-console.log'
$consoleErr = Join-Path $logDir 'app-console.err.log'

if ((Test-Path $launcherLog) -and (Get-Item $launcherLog).Length -gt 1MB) { Move-Item -Force $launcherLog "$launcherLog.1" }
function Log([string]$level, [string]$msg) {
  $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $level, $msg
  Add-Content -Path $launcherLog -Value $line -Encoding utf8
}
function Alert([string]$msg) {
  Add-Type -AssemblyName System.Windows.Forms
  [System.Windows.Forms.MessageBox]::Show($msg, 'Cortextrace', 'OK', 'Error') | Out-Null
}

try {
  Log 'INFO' "---- launch requested (user session, PowerShell $($PSVersionTable.PSVersion))"
  $candidates = @(
    @{ kind = 'installed'; exe = Join-Path $env:LOCALAPPDATA 'Programs\Cortextrace\Cortextrace.exe'; args = @() },
    @{ kind = 'packaged repo build'; exe = Join-Path $repo 'release\win-unpacked\Cortextrace.exe'; args = @() },
    @{ kind = 'source build'; exe = Join-Path $repo 'node_modules\electron\dist\electron.exe'; args = @("`"$repo`""); needs = Join-Path $repo 'dist\main.js' }
  )
  $pick = $candidates | Where-Object { (Test-Path $_.exe) -and (-not $_.needs -or (Test-Path $_.needs)) } | Select-Object -First 1
  if (-not $pick) {
    Log 'ERROR' 'no Cortextrace build found'
    Alert "Cortextrace could not be found.`n`nBuild it from $repo with:`n  npm run dist:win`n`nDetails: $launcherLog"
    exit 1
  }
  $version = (Get-Item $pick.exe).VersionInfo.ProductVersion
  Log 'INFO' "build: $($pick.kind) | $($pick.exe) | version $version | built $((Get-Item $pick.exe).LastWriteTime.ToString('yyyy-MM-dd HH:mm'))"

  $running = Get-CimInstance Win32_Process -Filter "Name='Cortextrace.exe'" | Where-Object { $_.CommandLine -notmatch '--type=' } | Select-Object -First 1
  if ($running) { Log 'INFO' "already running (PID $($running.ProcessId)); the new instance will bring that window to the front and exit" }

  # A leftover ELECTRON_RUN_AS_NODE makes Electron start as plain Node and exit without a window.
  Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
  if (Test-Path $consoleLog) { Move-Item -Force $consoleLog (Join-Path $logDir 'app-console.prev.log') }

  $started = Get-Date
  $startArgs = @{ FilePath = $pick.exe; PassThru = $true; RedirectStandardOutput = $consoleLog; RedirectStandardError = $consoleErr; WorkingDirectory = (Split-Path $pick.exe) }
  if ($pick.args.Count) { $startArgs.ArgumentList = $pick.args }
  $p = Start-Process @startArgs
  $null = $p.Handle  # Windows PowerShell only reports ExitCode if the handle is opened while the process is alive
  Log 'INFO' "started PID $($p.Id)"

  $p.WaitForExit()
  $secs = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
  if (Test-Path $consoleErr) { Get-Content $consoleErr | Add-Content $consoleLog; Remove-Item $consoleErr }
  if ($p.ExitCode -eq 0) {
    Log 'INFO' "exited normally after ${secs}s"
  } else {
    Log 'ERROR' "exited with code $($p.ExitCode) after ${secs}s; see $consoleLog and $(Join-Path $logDir 'cortextrace.log')"
    Alert "Cortextrace stopped unexpectedly (exit code $($p.ExitCode)).`n`nLogs:`n$launcherLog`n$consoleLog"
  }
  exit $p.ExitCode
} catch {
  Log 'ERROR' "launcher failed: $($_.Exception.Message)"
  Alert "Cortextrace could not be started:`n$($_.Exception.Message)`n`nDetails: $launcherLog"
  exit 1
}
