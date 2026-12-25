# Starts the finished Windows app many times and compares its identifier and the check
# `deviceBinding`. The app changes its own record. It also makes a second user, starts the app
# there with a copy of the record and removes the user.
#
#   device_windows.ps1 -Release build\windows\x64\runner\Release
param([Parameter(Mandatory)][string] $Release)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only for a CI computer' }
if (-not $env:RUNNER_TEMP) { throw 'no RUNNER_TEMP' }

$folder = Join-Path $env:RUNNER_TEMP 'device'
New-Item -ItemType Directory $folder | Out-Null
$copy = Join-Path $folder 'app'
Copy-Item (Resolve-Path $Release) $copy -Recurse
$program = Join-Path $copy 'start_app.exe'
$log = Join-Path $folder 'start.log'

function Start-App([string] $name, [string] $change = '', [string] $case = 'device', [hashtable] $options = @{}) {
  Write-Host "copy: $name"
  Remove-Item $log -ErrorAction SilentlyContinue
  # Another user does not get the environment of this script.
  @("START_APP_CASE=$case", "START_APP_LOG=$log", "START_APP_RECORD=$change") |
    Set-Content (Join-Path $copy 'start_app.env') -Encoding ascii
  $app = Start-Process $program -PassThru -WorkingDirectory $copy @options
  if (-not $app.WaitForExit(120000)) { $app.Kill(); throw 'the app did not end' }
  Get-Content $log | Write-Host
  Assert-Line 'START_APP_OK'
}
function Assert-Line([string[]] $lines) {
  foreach ($line in $lines) {
    if (-not (Select-String $log -Pattern $line -SimpleMatch -Quiet)) { throw "missing: $line" }
  }
}
function Get-Value([string] $name) {
  $line = Get-Content $log | Where-Object { $_.StartsWith("{`"name`":`"$name`"") } | Select-Object -First 1
  ($line | ConvertFrom-Json).value
}

# This app is not an MSIX package, so each answer names the path.
$clean = '"deviceBinding","value":"clean"'
$known = '"device_mark","value":"win_id_from_path"'
Start-App 'no record' 'remove'
Start-App 'a scan that does not select the check' '' ''
Start-App 'the first start'
Assert-Line '"device_file_exists","value":false', '"device_mark","value":"new_identifier win_id_from_path"', $clean
$id = Get-Value 'device_id'
if ($id -notmatch '^[0-9a-f]{32}$') { throw 'no identifier' }
$file = Get-Value 'device_file'
$same = "`"device_id`",`"value`":`"$id`""

Start-App 'the second start'
Assert-Line $same, $known, $clean
Start-App 'the record of another computer' 'other'
Assert-Line $same, '"device_mark","value":"win_identifier_from_other_device win_id_from_path"',
  '"deviceBinding","value":"detected win_data_from_other_device"'
Start-App 'after the reset' 'reset'
Assert-Line $same, $known, $clean

# A second user with no administrator rights: the identifier of the computer is readable, and a
# copy of the record on the same computer is clean.
$user = 'rg_test'
$password = ConvertTo-SecureString "Rg1!$([guid]::NewGuid())" -AsPlainText -Force
New-LocalUser $user -Password $password | Out-Null
try {
  Add-LocalGroupMember -SID S-1-5-32-545 -Member $user
  icacls $folder /grant "${user}:(OI)(CI)F" /T /Q | Out-Host
  if ($LASTEXITCODE -ne 0) { throw 'icacls failed' }
  $options = @{ Credential = [pscredential]::new(".\$user", $password); LoadUserProfile = $true }
  Start-App 'a normal user' '' 'device' $options
  Assert-Line '"device_mark","value":"new_identifier win_id_from_path"', $clean
  if ((Get-Value 'device_id') -eq $id) { throw 'two users have one identifier' }
  $other = Get-Value 'device_file'
  if ($other -eq $file) { throw 'the second user has the folder of the first one' }
  Copy-Item $file $other -Force
  Start-App 'a normal user with a copy of the record' '' 'device' $options
  Assert-Line $same, $known, $clean
} finally {
  Remove-LocalUser $user
}

$unreadable = '"device_id","value":null', '"device_mark","value":"win_identifier_unreadable"',
  '"deviceBinding","value":"unknown win_device_record_unreadable"'
Start-App 'half of a record' 'broken'
Assert-Line $unreadable
Start-App 'half of a record, the next start'
Assert-Line $unreadable
Start-App 'after the reset of half of a record' 'reset'
Assert-Line '"device_mark","value":"new_identifier win_id_from_path"', $clean
if ((Get-Value 'device_id') -eq $id) { throw 'the identifier came back' }
Start-App 'no record again' 'remove'
Write-Host 'DEVICE_OK'
