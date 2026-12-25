#!/usr/bin/env bash
# Starts the finished macOS or Linux app many times and compares its identifier and the check
# `deviceBinding`. The app changes its own record. Only on a Linux CI computer it also makes a
# second user, starts a copy of the app with a copy of the record there and removes the user.
#
#   device_unix.sh build/macos/Build/Products/Release/start_app.app/Contents/MacOS/start_app
#   device_unix.sh xvfb-run -a build/linux/x64/release/bundle/start_app
set -euo pipefail

folder=$(mktemp -d "${TMPDIR:-/tmp}/device.XXXXXX")
test -n "$folder"
user=
cleanup() {
  if [ -n "$user" ]; then sudo userdel --remove "$user" 2> /dev/null || true; fi
  rm -rf "$folder"
}
trap cleanup EXIT
log="$folder/start.log"
if [ "$(uname)" = Darwin ]; then system=mac; else system=linux; fi

expect() {
  for line in "$@"; do
    grep -qF -- "$line" "$log" || { echo "missing: $line" >&2; exit 1; }
  done
}
start() {
  echo "copy: $1"
  shift
  "$@" | tee "$log"
  expect START_APP_OK
}
value() { sed -n "s/^{\"name\":\"$1\",\"value\":\"\(.*\)\"}\$/\1/p" "$log"; }

export START_APP_CASE=device
start 'no record' env START_APP_RECORD=remove "$@"
start 'a scan that does not select the check' env START_APP_CASE= "$@"
start 'the first start' "$@"
expect '"device_file_exists","value":false' '"device_mark","value":"new_identifier"' \
  '"deviceBinding","value":"clean"' '"device_mode","value":"600"'
id=$(value device_id)
grep -qE '^[0-9a-f]{32}$' <<< "$id"
file=$(value device_file)

same="\"device_id\",\"value\":\"$id\""
start 'the second start' "$@"
expect "$same" '"device_mark","value":""' '"deviceBinding","value":"clean"'
start 'the record of another computer' env START_APP_RECORD=other "$@"
expect "$same" "\"device_mark\",\"value\":\"${system}_identifier_from_other_device\"" \
  "\"deviceBinding\",\"value\":\"detected ${system}_data_from_other_device\""
start 'after the reset' env START_APP_RECORD=reset "$@"
expect "$same" '"device_mark","value":""' '"deviceBinding","value":"clean"'

if [ "$system" = linux ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
  user=rg_test
  sudo useradd --create-home "$user"
  # The second user can have no right to enter the folder of the runner.
  chmod 755 "$folder"
  cp -R "$(dirname "${!#}")" "$folder/app"
  home=$(getent passwd "$user" | cut -d: -f6)
  copy="$home/.local/share/$(basename "$(dirname "$file")")"
  sudo -u "$user" mkdir -p "$copy"
  sudo cp "$file" "$copy/"
  sudo chown -R "$user" "$copy"
  start 'a second user with a copy of the record' \
    sudo -u "$user" env -u XDG_DATA_HOME -u XDG_RUNTIME_DIR HOME="$home" START_APP_CASE=device \
    xvfb-run -a "$folder/app/start_app"
  expect "$same" '"device_mark","value":""' '"deviceBinding","value":"clean"'
else
  echo 'not run: a second user, only for a Linux CI computer'
fi

start 'half of a record' env START_APP_RECORD=broken "$@"
unreadable=("\"device_id\",\"value\":null" "\"device_mark\",\"value\":\"${system}_identifier_unreadable\"" \
  "\"deviceBinding\",\"value\":\"unknown ${system}_device_record_unreadable\"")
expect "${unreadable[@]}"
start 'half of a record, the next start' "$@"
expect "${unreadable[@]}"
start 'after the reset of half of a record' env START_APP_RECORD=reset "$@"
expect '"device_mark","value":"new_identifier"' '"deviceBinding","value":"clean"'
if [ "$(value device_id)" = "$id" ]; then echo 'the identifier came back' >&2; exit 1; fi
start 'no record again' env START_APP_RECORD=remove "$@"
echo DEVICE_OK
