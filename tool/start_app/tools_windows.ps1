# Starts the finished Windows app alone, with a library that has the name of a tool, with a
# debugger and with Frida, and compares the answers of `debug` and `hooks`.
#
#   tools_windows.ps1 -Release build\windows\x64\runner\Release [-Frida]
param(
  [Parameter(Mandatory)][string] $Release,
  # Gets a fixed version of Frida for x64 and attaches it to the own app.
  [switch] $Frida
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only for a CI computer' }
if (-not $env:RUNNER_TEMP) { throw 'no RUNNER_TEMP' }

$folder = Join-Path $env:RUNNER_TEMP 'tools'
New-Item -ItemType Directory $folder | Out-Null
$log = Join-Path $folder 'start.log'
$program = Join-Path (Resolve-Path $Release) 'start_app.exe'
$env:START_APP_CASE = 'tools'
$env:START_APP_LOG = $log

function Find-Line([string] $line) {
  (Test-Path $log) -and (Select-String $log -Pattern $line -SimpleMatch -Quiet)
}
function Wait-Line([string] $line) {
  for ($i = 0; $i -lt 60; $i++) {
    if (Find-Line $line) { return }
    Start-Sleep 1
  }
  if (Test-Path $log) { Get-Content $log | Write-Host }
  throw "missing: $line"
}
function Start-App([string] $name) {
  Write-Host "copy: $name"
  Remove-Item $log -ErrorAction SilentlyContinue
  $script:app = Start-Process $program -PassThru
  Wait-Line '"debug","value":"clean"'
  Wait-Line '"hooks","value":"clean"'
}
function Wait-End {
  if (-not $app.WaitForExit(120000)) { $app.Kill(); throw 'the app did not end' }
  Get-Content $log | Write-Host
  if (-not (Find-Line 'START_APP_OK')) { throw 'the app failed' }
}

foreach ($number in 1..3) {
  Start-App "alone, start $number"
  Wait-End
  if (Find-Line 'detected') { throw 'a sign in a clean start' }
}

# A copy of a small library of Windows. Only its name is the one of a tool.
$library = Join-Path $folder 'frida-gadget.dll'
Copy-Item "$env:SystemRoot\System32\version.dll" $library
$env:START_APP_LIBRARY = $library
Start-App 'a library with the name of a tool'
Wait-End
Wait-Line '"hooks","value":"detected win_tool_library:frida-gadget.dll"'
Remove-Item env:START_APP_LIBRARY

Add-Type @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

public static class Debugger {
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool DebugActiveProcess(int process);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool DebugActiveProcessStop(int process);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool DebugSetProcessKillOnExit(bool kill);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool WaitForDebugEvent(int[] debugEvent, int milliseconds);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool ContinueDebugEvent(int process, int thread, uint status);

  // Windows wants all these calls on one thread.
  public static void Attach(int process, int seconds) {
    if (!DebugActiveProcess(process)) throw new Win32Exception();
    if (!DebugSetProcessKillOnExit(false)) throw new Win32Exception();
    // DEBUG_EVENT: the kind, the process, the thread, then 4 empty bytes and the details.
    var debugEvent = new int[64];
    var watch = Stopwatch.StartNew();
    while (watch.Elapsed.TotalSeconds < seconds) {
      if (!WaitForDebugEvent(debugEvent, 100)) continue;
      // Only the first stop of an attached program belongs to the debugger.
      var isStop = debugEvent[4] == unchecked((int)0x80000003) || debugEvent[4] == 0x4000001F;
      var status = debugEvent[0] == 1 && !isStop ? 0x80010001u : 0x00010002u;
      if (!ContinueDebugEvent(debugEvent[1], debugEvent[2], status)) throw new Win32Exception();
    }
    if (!DebugActiveProcessStop(process)) throw new Win32Exception();
  }
}
'@
$env:START_APP_WAIT = '30'
Start-App 'a debugger that comes and goes'
[Debugger]::Attach($app.Id, 10)
Wait-End
$answers = @(Select-String $log -Pattern '"debug","value":"([^"]+)"' | ForEach-Object { $_.Matches[0].Groups[1].Value })
if (($answers -join ', ') -ne 'clean, detected win_debugger, clean') { throw "wrong answers: $answers" }

if ($Frida) {
  'frida==17.32.3 --hash=sha256:37d1ad053566ef65c33551962df8d734254e64b148aafe3385f94fd157e7df87' |
    Set-Content (Join-Path $folder 'requirements.txt') -Encoding ascii
  $python = Join-Path $folder 'python'
  python -m venv $python
  if ($LASTEXITCODE -ne 0) { throw 'no Python' }
  & "$python\Scripts\python.exe" -m pip install --quiet --only-binary :all: --require-hashes -r (Join-Path $folder 'requirements.txt')
  if ($LASTEXITCODE -ne 0) { throw 'no Frida' }
  @'
import sys, time
import frida
session = frida.attach(int(sys.argv[1]))
script = session.create_script("send(Process.id);")
script.on("message", lambda message, data: print(message))
script.load()
time.sleep(10)
session.detach()
'@ | Set-Content (Join-Path $folder 'attach.py') -Encoding ascii
  $env:START_APP_WAIT = '60'
  Start-App 'Frida that comes and goes'
  & "$python\Scripts\python.exe" (Join-Path $folder 'attach.py') $app.Id
  if ($LASTEXITCODE -ne 0) { throw 'Frida did not attach' }
  Wait-Line '"hooks","value":"detected win_tool_library:frida-agent.dll"'
  Wait-End
  # Frida decides if its library goes away. Both answers are honest.
  $last = @(Select-String $log -Pattern '"hooks","value":"([^"]+)"')[-1].Matches[0].Groups[1].Value
  Write-Host "::notice::hooks after Frida left: $last"
}
Write-Host 'TOOLS_OK'
