#!/usr/bin/env bash
# Starts copies of the finished macOS app with another signature, mark or file, and compares
# who signed them and where they are from. It changes only its own copies.
#
#   own_copy_macos.sh build/macos/Build/Products/Release/start_app.app
set -euo pipefail

app=$1
folder=$(mktemp -d "${TMPDIR:?}/own_copy.XXXXXX")
test -n "$folder"
trap 'rm -rf "$folder"' EXIT
copy="$folder/start_app.app"
program="$copy/Contents/MacOS/start_app"
log="$folder/start.log"
export START_APP_CASE=own_copy START_APP_SIGNERS=ABCDE12345 START_APP_SOURCES=appStore

expect() {
  for line in "$@"; do
    grep -qF -- "$line" "$log" || { echo "missing: $line" >&2; exit 1; }
  done
}
start() {
  echo "copy: $1"
  "$program" | tee "$log"
  expect START_APP_OK
}

cp -R "$app" "$copy"
start 'as flutter build makes it'
expect '"signers","value":[]' '"source","value":"localBuild mac_outside_applications"' \
  '"appIntegrity","value":"detected mac_signature_mismatch"' \
  '"unofficialStore","value":"detected mac_source_not_allowed:localBuild"'

START_APP_SOURCES=localBuild start 'the source is permitted'
expect '"unofficialStore","value":"clean"'

START_APP_SIGNERS='wrong"' start 'a wrong Team ID'
expect '"appIntegrity","value":"unknown mac_bad_configuration"'

# Only the folder gets the mark, because macOS can refuse to start a program that has it.
xattr -w com.apple.quarantine '0081;0;Test;' "$copy"
start 'the mark of a download'
expect 'mac_quarantined'
xattr -d com.apple.quarantine "$copy"

echo 'copy: an update replaces the files of the running app'
START_APP_WAIT=10 "$program" > "$log" &
running=$!
for _ in $(seq 60); do
  if grep -q '"waiting"' "$log"; then break; fi
  sleep 1
done
expect '"waiting"'
rm -rf "$copy"
cp -R "$app" "$copy"
codesign --force --sign - --identifier com.example.other "$copy"
wait "$running"
cat "$log"
expect START_APP_OK '"later appIntegrity","value":"detected mac_signature_mismatch"' \
  '"later source","value":"localBuild'
echo OWN_COPY_OK
