# Starts the finished Windows app with and without administrator rights, with a watched program
# and with each kind of a proxy, and compares the answers about the computer and its network
# with the tools of Windows. It undoes each setting.
#
#   computer_windows.ps1 -Release build\windows\x64\runner\Release
param([Parameter(Mandatory)][string] $Release)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only for a CI computer' }
if (-not $env:RUNNER_TEMP) { throw 'no RUNNER_TEMP' }

$folder = Join-Path $env:RUNNER_TEMP 'computer'
New-Item -ItemType Directory $folder | Out-Null
$copy = Join-Path $folder 'app'
Copy-Item (Resolve-Path $Release) $copy -Recurse
$program = Join-Path $copy 'start_app.exe'
$log = Join-Path $folder 'start.log'
# Another user does not get the environment of this script.
"START_APP_CASE=computer`nSTART_APP_LOG=$log" | Set-Content (Join-Path $copy 'start_app.env') -Encoding ascii

function Start-App([string] $name, [hashtable] $options = @{}) {
  Write-Host "copy: $name"
  Remove-Item $log -ErrorAction SilentlyContinue
  $app = Start-Process $program -PassThru -WorkingDirectory $copy @options
  if (-not $app.WaitForExit(120000)) { $app.Kill(); throw 'the app did not end' }
  Get-Content $log | Write-Host
  Assert-Line 'START_APP_OK'
}
function Assert-Line([string] $line) {
  if (-not (Select-String $log -Pattern $line -SimpleMatch -Quiet)) { throw "missing: $line" }
}
function Invoke-Tool([string] $tool, [string[]] $arguments) {
  & $tool @arguments | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "$tool ended with $LASTEXITCODE" }
}

$computer = Get-CimInstance Win32_ComputerSystem
Write-Host "hardware: $($computer.Manufacturer), $($computer.Model)"
if ($computer.Model -ne 'Virtual Machine') { throw 'the runner is not the known virtual machine' }
$start = bcdedit /enum '{current}'
if ($LASTEXITCODE -ne 0) { throw 'bcdedit failed' }
$start | Out-Host
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard | Out-Host
$boot = if ($start -match '^testsigning\s+Yes') { 'detected win_test_signing' } else { 'clean' }
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'the runner is no administrator' }

Start-App 'as it is'
Assert-Line '"privilegedAccess","value":"detected win_process_elevated"'
Assert-Line '"simulator","value":"detected win_virtual_machine:hyper_v"'
Assert-Line "`"bootloader`",`"value`":`"$boot`""
Assert-Line '"systemVPN","value":"clean"'
Assert-Line '"proxy","value":"clean"'
Assert-Line '"malware","value":"notSupported win_not_configured"'

# A user with no administrator rights, only for this start.
$user = 'rg_test'
$password = ConvertTo-SecureString "Rg1!$([guid]::NewGuid())" -AsPlainText -Force
New-LocalUser $user -Password $password | Out-Null
try {
  Add-LocalGroupMember -SID S-1-5-32-545 -Member $user
  Invoke-Tool icacls @($folder, '/grant', "${user}:(OI)(CI)F", '/T', '/Q')
  Start-App 'as a normal user' @{ Credential = [pscredential]::new(".\$user", $password) }
  Assert-Line '"privilegedAccess","value":"clean"'
} finally {
  Remove-LocalUser $user
}

$watched = Join-Path $folder 'rg-watched.exe'
Copy-Item "$env:SystemRoot\System32\ping.exe" $watched
# ping needs its texts, also under the new name.
New-Item -ItemType Directory (Join-Path $folder 'en-US') | Out-Null
Copy-Item "$env:SystemRoot\System32\en-US\ping.exe.mui" (Join-Path $folder 'en-US\rg-watched.exe.mui')
$env:START_APP_WATCHED = 'RG-Watched.exe|rg-none.exe'
Start-App 'a watched program that does not run'
Assert-Line '"malware","value":"clean"'
$ping = Start-Process $watched -ArgumentList '-n', '120', '127.0.0.1' -PassThru
try {
  Start-App 'a watched program'
  if ($ping.HasExited) { throw 'the watched program ended too early' }
} finally {
  if (-not $ping.HasExited) { $ping.Kill() }
}
Assert-Line '"malware","value":"detected win_watched_program:RG-Watched.exe"'
Remove-Item env:START_APP_WATCHED

Add-Type @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

// The proxy settings of the user, as the settings window of Windows changes them.
public static class UserProxy {
  [StructLayout(LayoutKind.Sequential)] struct Option { public int Kind; public IntPtr Value; }
  [StructLayout(LayoutKind.Sequential)] struct OptionList {
    public int Size; public IntPtr Connection; public int Count; public int Error; public IntPtr Options;
  }
  [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
  static extern bool Set(IntPtr handle, int option, ref OptionList list, int size);
  [DllImport("wininet.dll", EntryPoint = "InternetQueryOptionW", SetLastError = true)]
  static extern bool Query(IntPtr handle, int option, ref OptionList list, ref int size);

  const int PerConnection = 75;
  static readonly int OptionSize = Marshal.SizeOf(typeof(Option));

  static OptionList Make(Option[] options) {
    var memory = Marshal.AllocHGlobal(OptionSize * options.Length);
    for (var i = 0; i < options.Length; i++) Marshal.StructureToPtr(options[i], memory + i * OptionSize, false);
    return new OptionList { Size = Marshal.SizeOf(typeof(OptionList)), Count = options.Length, Options = memory };
  }

  public static int Flags() {
    var list = Make(new[] { new Option { Kind = 1 } });
    var size = list.Size;
    if (!Query(IntPtr.Zero, PerConnection, ref list, ref size)) throw new Win32Exception();
    return (int)(((Option)Marshal.PtrToStructure(list.Options, typeof(Option))).Value.ToInt64() & 0xFFFFFFFF);
  }

  // Flags: 1 direct, 2 a proxy, 4 a script, 8 search for one.
  public static void Change(int flags, string server, string script) {
    var list = Make(new[] {
      new Option { Kind = 1, Value = (IntPtr)flags },
      new Option { Kind = 2, Value = Marshal.StringToHGlobalUni(server) },
      new Option { Kind = 4, Value = Marshal.StringToHGlobalUni(script) },
    });
    if (!Set(IntPtr.Zero, PerConnection, ref list, list.Size)) throw new Win32Exception();
  }
}
'@
# The first start had no proxy, so only the flags must come back.
$flags = [UserProxy]::Flags()
Write-Host "proxy flags of the user: $flags"
try {
  [UserProxy]::Change(3, '127.0.0.1:9', '')
  Start-App 'a proxy of the user'
  Assert-Line '"proxy","value":"detected win_user_proxy"'
  [UserProxy]::Change(5, '', 'http://127.0.0.1:9/proxy.pac')
  Start-App 'a proxy script of the user'
  Assert-Line '"proxy","value":"detected win_automatic_proxy"'
  [UserProxy]::Change(9, '', '')
  Start-App 'Windows searches for a proxy'
  Assert-Line '"proxy","value":"clean"'
} finally {
  [UserProxy]::Change($flags, '', '')
}

try {
  Invoke-Tool netsh @('winhttp', 'set', 'proxy', '127.0.0.1:9')
  Start-App 'a proxy of the computer'
  Assert-Line '"proxy","value":"detected win_machine_proxy"'
} finally {
  Invoke-Tool netsh @('winhttp', 'reset', 'proxy')
}

$env:HTTPS_PROXY = 'http://user:secret@127.0.0.1:9'
Start-App 'a proxy in the environment'
Remove-Item env:HTTPS_PROXY
Assert-Line '"proxy","value":"detected win_proxy_variable"'
if (Select-String $log -Pattern 'secret' -SimpleMatch -Quiet) { throw 'the password is in the answer' }

Start-App 'with no proxy again'
Assert-Line '"proxy","value":"clean"'
Write-Host 'COMPUTER_OK'
