# Starts copies of the finished Windows app and compares the facts of `systemFacts()` with the
# tools of Windows. It undoes each setting.
#
#   facts_windows.ps1 -Release build\windows\x64\runner\Release -Architecture x64
param([Parameter(Mandatory)][string] $Release, [Parameter(Mandatory)][string] $Architecture)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only for a CI computer' }
if (-not $env:RUNNER_TEMP) { throw 'no RUNNER_TEMP' }

$folder = Join-Path $env:RUNNER_TEMP 'facts'
$logs = Join-Path $folder 'logs'
New-Item -ItemType Directory $logs | Out-Null
$copy = Join-Path $folder 'app'
Copy-Item (Resolve-Path $Release) $copy -Recurse
$program = Join-Path $copy 'start_app.exe'
$log = Join-Path $logs 'start.log'
# Another user does not get the environment of this script.
"START_APP_CASE=facts`nSTART_APP_LOG=$log" | Set-Content (Join-Path $copy 'start_app.env') -Encoding ascii

function Start-App([string] $name, [hashtable] $options = @{}) {
  Write-Host "copy: $name"
  Remove-Item $log -ErrorAction SilentlyContinue
  $app = Start-Process $program -PassThru -WorkingDirectory $copy @options
  if (-not $app.WaitForExit(120000)) { $app.Kill(); throw 'the app did not end' }
  Get-Content $log | Write-Host
  if (-not (Select-String $log -Pattern 'START_APP_OK' -SimpleMatch -Quiet)) { throw 'the app failed' }
}
function Assert-Fact([string] $name, $value) {
  $json = if ($null -eq $value) { 'null' } else { ConvertTo-Json $value -Compress }
  $line = "`"$name`",`"value`":$json"
  if (-not (Select-String $log -Pattern $line -SimpleMatch -Quiet)) { throw "missing: $line" }
}
function Invoke-Tool([string] $tool, [string[]] $arguments) {
  & $tool @arguments | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "$tool ended with $LASTEXITCODE" }
}

# A computer with an old BIOS gives an error here.
$secureBoot = try { [bool](Confirm-SecureBootUEFI) } catch { Write-Host "Confirm-SecureBootUEFI: $_"; $null }
$guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard
$memoryIntegrity = $guard.SecurityServicesRunning -contains 2
$tpm = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm Win32_Tpm -ErrorAction SilentlyContinue
$hasTpm2 = [bool]($tpm -and $tpm.SpecVersion -like '2.0*')
$unlock = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
$developerMode = (Get-ItemProperty $unlock -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense -eq 1
$isEmulated = $Architecture -eq 'x64' -and (Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture -eq 12
$certificates = 'HKCU:\Software\Microsoft\SystemCertificates'
function Get-RootCount {
  if (-not (Test-Path "$certificates\Root")) { return $null }
  @(Get-ChildItem "$certificates\Root\Certificates" -ErrorAction SilentlyContinue).Count
}
$roots = Get-RootCount
Write-Host "Secure Boot $secureBoot, memory integrity $memoryIntegrity, TPM $($tpm.SpecVersion), Developer Mode $developerMode, emulated $isEmulated"
Write-Host "root certificates of this user: $roots"

function Assert-Computer {
  Assert-Fact 'secureBoot' $secureBoot
  Assert-Fact 'memoryIntegrity' $memoryIntegrity
  Assert-Fact 'secureHardware' $hasTpm2
  Assert-Fact 'developerMode' $developerMode
  Assert-Fact 'emulatedProcessor' $isEmulated
  Assert-Fact 'sandbox' ''
  # Stop rule: with a value in a clean start, the fact must go away.
  if (-not (Select-String $log -Pattern '"changedAppCode","value":[]' -SimpleMatch -Quiet)) { throw 'changedAppCode in a clean start' }
}
foreach ($number in 1..3) {
  Start-App "as it is, start $number"
  Assert-Computer
  Assert-Fact 'addedRootCertificates' $roots
  # The runner is an administrator.
  Assert-Fact 'appFolderWritable' $null
}

$library = Join-Path $folder 'rg_other.dll'
Copy-Item "$env:SystemRoot\System32\version.dll" $library
$env:START_APP_LIBRARY = $library
Start-App 'a library from outside'
Remove-Item env:START_APP_LIBRARY
if (-not (Select-String $log -Pattern '"foreignLibraries".*"rg_other\.dll"' -Quiet)) { throw 'missing: rg_other.dll' }

$env:START_APP_CHANGE = '1'
Start-App 'one written byte of the code'
Remove-Item env:START_APP_CHANGE
if (-not (Select-String $log -Pattern '"changedAppCode","value":["flutter_windows.dll"]' -SimpleMatch -Quiet)) { throw 'the written byte is not found' }

# A user with no administrator rights, only for these starts.
$user = 'rg_facts'
$password = ConvertTo-SecureString "Rg1!$([guid]::NewGuid())" -AsPlainText -Force
New-LocalUser $user -Password $password | Out-Null
$options = @{ Credential = [pscredential]::new(".\$user", $password) }
try {
  Add-LocalGroupMember -SID S-1-5-32-545 -Member $user
  Invoke-Tool icacls @($logs, '/grant', "${user}:(OI)(CI)F", '/Q')
  # Only the folder: the files take the rights from it.
  Invoke-Tool icacls @($copy, '/inheritance:r', '/grant', '*S-1-5-32-544:(OI)(CI)F', '/grant', "${user}:(OI)(CI)RX", '/Q')
  Start-App 'a normal user who cannot write the folder' $options
  Assert-Computer
  Assert-Fact 'appFolderWritable' $false
  Invoke-Tool icacls @($copy, '/grant', "${user}:(OI)(CI)F", '/Q')
  Start-App 'a normal user who can write the folder' $options
  Assert-Fact 'appFolderWritable' $true
} finally {
  Remove-LocalUser $user
}

# Windows asks the user before it adds a certificate here, and it ignores one that a program
# writes in the registry. So the script presses "Yes" in the question of this CI computer.
$certificate = New-SelfSignedCertificate -Subject 'CN=runtime_guard test' -CertStoreLocation Cert:\CurrentUser\My
$file = Join-Path $folder 'root.cer'
Export-Certificate -Cert $certificate -FilePath $file | Out-Null
$target = "$certificates\Root\Certificates\$($certificate.Thumbprint)"
$adder = Start-Process certutil.exe @('-user', '-addstore', 'Root', $file) -PassThru
try {
  $keys = New-Object -ComObject WScript.Shell
  for ($second = 0; $second -lt 60 -and -not $adder.HasExited; $second++) {
    Start-Sleep 1
    if ($keys.AppActivate('Security Warning')) { Start-Sleep -Milliseconds 300; $keys.SendKeys('%y') }
  }
  if (Test-Path $target) {
    Start-App 'one more root certificate of this user'
    Assert-Fact 'addedRootCertificates' ([int]$roots + 1)
    Write-Host 'ROOT_CERTIFICATE_OK'
  } else {
    Get-Process | Where-Object MainWindowTitle | Select-Object Id, ProcessName, MainWindowTitle | Out-Host
    Write-Host '::warning::Windows did not add the root certificate, so its count is not tested'
  }
} finally {
  if (-not $adder.HasExited) { $adder.Kill() }
  Remove-Item $target -Recurse -ErrorAction SilentlyContinue
  Remove-Item "Cert:\CurrentUser\My\$($certificate.Thumbprint)"
}
Write-Host 'FACTS_OK'
