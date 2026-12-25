# Starts copies of the finished Windows app with no signature, with signatures of two test
# certificates and as an MSIX package, and compares who signed them and where they are from.
# Only for a CI computer: it changes the trusted certificates and the setting for developers.
#
#   own_copy_windows.ps1 -Release build\windows\x64\runner\Release -Architecture x64
param(
  [Parameter(Mandatory)][string] $Release,
  [Parameter(Mandatory)][string] $Architecture
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only for a CI computer' }
if (-not $env:RUNNER_TEMP) { throw 'no RUNNER_TEMP' }

$folder = Join-Path $env:RUNNER_TEMP 'own_copy'
New-Item -ItemType Directory $folder | Out-Null
$log = Join-Path $env:PUBLIC 'start_app.log'
$copy = Join-Path $folder 'app'
Copy-Item $Release $copy -Recurse
$program = Join-Path $copy 'start_app.exe'
$subject = 'CN=Runtime Guard A, O=Runtime Guard A'
$nameA = 'CN=Runtime Guard A; O=Runtime Guard A'
$nameB = 'CN=Runtime Guard B; O=Runtime Guard B'

function New-Certificate([string] $name) {
  New-SelfSignedCertificate -Type CodeSigningCert -Subject $name -CertStoreLocation Cert:\CurrentUser\My
}
function Add-Trust($certificate) {
  $file = Join-Path $folder "$($certificate.Thumbprint).cer"
  Export-Certificate -Cert $certificate -FilePath $file | Out-Null
  Import-Certificate -FilePath $file -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
}
function Remove-Trust($certificate) { Remove-Item "Cert:\LocalMachine\Root\$($certificate.Thumbprint)" }
function Add-Signature($certificate) {
  # An untrusted certificate gives a status here that is no error, so only the file counts.
  Set-AuthenticodeSignature -FilePath $program -Certificate $certificate -HashAlgorithm SHA256 | Out-Null
  $found = (Get-AuthenticodeSignature $program).SignerCertificate
  if ($found.Thumbprint -ne $certificate.Thumbprint) { throw 'the program did not get its signature' }
}

function Wait-Log([string] $name, [string[]] $expected) {
  Write-Host "copy: $name"
  for ($i = 0; $i -lt 120; $i++) {
    if ((Test-Path $log) -and (Select-String $log -Pattern '^START_APP_' -Quiet)) { break }
    Start-Sleep 1
  }
  if (-not (Test-Path $log)) { throw 'the app did not start' }
  Get-Content $log | Write-Host
  foreach ($line in @('START_APP_OK') + $expected) {
    if (-not (Select-String $log -Pattern $line -SimpleMatch -Quiet)) { throw "missing: $line" }
  }
}
function Start-Copy([string] $name, [string[]] $expected) {
  Remove-Item $log -ErrorAction SilentlyContinue
  # Windows locks the file until the app ends.
  Start-Process $program -Wait
  Wait-Log $name $expected
}

$env:START_APP_CASE = 'own_copy'
$env:START_APP_LOG = $log
$env:START_APP_SIGNERS = $nameA
$env:START_APP_SOURCES = 'microsoftStore'
$a = New-Certificate $subject
$b = New-Certificate 'CN=Runtime Guard B, O=Runtime Guard B'

Start-Copy 'no signature' @(
  '"signers","value":[]', '"source","value":"unknown win_no_package"',
  '"appIntegrity","value":"detected win_not_signed"',
  '"unofficialStore","value":"detected win_source_not_allowed:no_package"')

Add-Signature $b
Start-Copy 'another certificate that this computer does not trust' @('"signers","value":[]')
# The answer decides if a copy with a self-made certificate is found. Both are honest.
if (Select-String $log -Pattern '"appIntegrity","value":"detected win_other_signer"' -SimpleMatch -Quiet) {
  Write-Host '::notice::Windows gives the name of an untrusted certificate.'
} elseif (Select-String $log -Pattern '"appIntegrity","value":"unknown win_root_missing"' -SimpleMatch -Quiet) {
  Write-Host '::notice::Windows gives no name of an untrusted certificate.'
} else { throw 'a wrong answer for an untrusted certificate' }

Add-Trust $b
Start-Copy 'another certificate that this computer trusts' @(
  "`"signers`",`"value`":[`"$nameB`"]", '"appIntegrity","value":"detected win_other_signer"')
Remove-Trust $b

Add-Signature $a
Start-Copy 'the own certificate that this computer does not trust' @(
  '"signers","value":[]', '"appIntegrity","value":"unknown win_root_missing"')
Add-Trust $a
Start-Copy 'the own certificate' @(
  "`"signers`",`"value`":[`"$nameA`"]", '"appIntegrity","value":"clean win_only_exe_checked"')

# The text of the DOS header: Windows does not read it, but it is a part of the signature.
$bytes = [IO.File]::ReadAllBytes($program)
$bytes[0x50] = $bytes[0x50] -bxor 1
[IO.File]::WriteAllBytes($program, $bytes)
Start-Copy 'one changed byte' @('"signers","value":[]', '"appIntegrity","value":"detected win_signature_broken"')

# An MSIX package.
$tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" | Select-Object -Last 1
if (-not $tool) { throw 'no makeappx' }
$signtool = Join-Path $tool.DirectoryName 'signtool.exe'
$layout = Join-Path $folder 'layout'
Copy-Item $Release $layout -Recurse
[IO.File]::WriteAllBytes((Join-Path $layout 'logo.png'), [Convert]::FromBase64String(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='))
@"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
    xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
    xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
    IgnorableNamespaces="uap rescap">
  <Identity Name="RuntimeGuard.StartApp" Publisher="$subject" Version="1.0.0.0" ProcessorArchitecture="$Architecture" />
  <Properties>
    <DisplayName>start_app</DisplayName>
    <PublisherDisplayName>runtime_guard</PublisherDisplayName>
    <Logo>logo.png</Logo>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0" />
  </Dependencies>
  <Resources><Resource Language="en-us" /></Resources>
  <Applications>
    <Application Id="App" Executable="start_app.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="start_app" Description="start_app" BackgroundColor="transparent"
          Square150x150Logo="logo.png" Square44x44Logo="logo.png" />
    </Application>
  </Applications>
  <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
</Package>
"@ | Set-Content (Join-Path $layout 'AppxManifest.xml') -Encoding ascii

# The settings are in the package, because Windows starts the app and not this script.
Remove-Item env:START_APP_*
function Set-Settings([string] $signers) {
  @('START_APP_CASE=own_copy', "START_APP_LOG=$log", "START_APP_SIGNERS=$signers", 'START_APP_SOURCES=packageFile') |
    Set-Content (Join-Path $layout 'start_app.env') -Encoding ascii
}
function Start-Package([string] $name, [string[]] $expected) {
  Remove-Item $log -ErrorAction SilentlyContinue
  Start-Process "shell:AppsFolder\$((Get-AppxPackage RuntimeGuard.StartApp).PackageFamilyName)!App"
  Wait-Log $name $expected
}

# A family name is the name and a hash of the publisher, so the first run finds it.
$file = Join-Path $folder 'start_app.msix'
Set-Settings 'Other.App_8wekyb3d8bbwe'
& $tool.FullName pack /d $layout /p $file
if ($LASTEXITCODE -ne 0) { throw 'makeappx failed' }
& $signtool sign /fd SHA256 /sha1 $a.Thumbprint $file
if ($LASTEXITCODE -ne 0) { throw 'signtool failed' }
Add-AppxPackage $file
$family = (Get-AppxPackage RuntimeGuard.StartApp).PackageFamilyName
Start-Package 'an MSIX file' @(
  "`"signers`",`"value`":[`"$family`"]", '"source","value":"packageFile"',
  '"appIntegrity","value":"detected win_other_package"', '"unofficialStore","value":"clean"')
Get-AppxPackage RuntimeGuard.StartApp | Remove-AppxPackage

# Windows deletes the data of an MSIX app with the app, so the next one gets a new identifier.
@('START_APP_CASE=device', "START_APP_LOG=$log") | Set-Content (Join-Path $layout 'start_app.env') -Encoding ascii
Remove-Item $file
& $tool.FullName pack /d $layout /p $file
if ($LASTEXITCODE -ne 0) { throw 'makeappx failed' }
& $signtool sign /fd SHA256 /sha1 $a.Thumbprint $file
if ($LASTEXITCODE -ne 0) { throw 'signtool failed' }
$ids = foreach ($number in 1, 2) {
  Add-AppxPackage $file
  # The package has an identifier, so no signal names the path.
  Start-Package "the identifier of installation $number" @('"device_mark","value":"new_identifier"', '"deviceBinding","value":"clean"')
  $id = (Select-String $log -Pattern '"device_id","value":"([0-9a-f]{32})"').Matches.Groups[1].Value
  Start-Package "the second start of installation $number" @("`"device_id`",`"value`":`"$id`"", '"device_mark","value":""')
  Get-AppxPackage RuntimeGuard.StartApp | Remove-AppxPackage
  $id
}
if ($ids[0] -eq $ids[1]) { throw 'the identifier stayed after the uninstall' }

# It also makes the key when it is missing.
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock /f /v AllowDevelopmentWithoutDevLicense /t REG_DWORD /d 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'reg add failed' }
Set-Settings $family
Add-AppxPackage -Register (Join-Path $layout 'AppxManifest.xml')
Start-Package 'a folder with a manifest' @(
  "`"signers`",`"value`":[`"$family`"]", '"source","value":"development"',
  '"appIntegrity","value":"clean"', '"unofficialStore","value":"detected win_source_not_allowed:development"')
Get-AppxPackage RuntimeGuard.StartApp | Remove-AppxPackage
Write-Host 'OWN_COPY_OK'
