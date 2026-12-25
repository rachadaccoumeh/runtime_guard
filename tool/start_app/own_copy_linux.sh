#!/usr/bin/env bash
# Starts the finished Linux app from a plain folder, from /opt and as a Snap, and compares
# where it is from. Only for a CI computer: it writes in /opt and installs a Snap.
#
#   own_copy_linux.sh build/linux/x64/release/bundle
set -euo pipefail
test "${GITHUB_ACTIONS:?only for a CI computer}" = true

bundle=$(realpath "$1")
folder=$(mktemp -d "${RUNNER_TEMP:?}/own_copy.XXXXXX")
test -n "$folder"
log="$folder/start.log"
export START_APP_CASE=own_copy START_APP_SIGNERS=runtime-guard-start START_APP_SOURCES=systemPackage

expect() {
  for line in "$@"; do
    grep -qF -- "$line" "$log" || { echo "missing: $line" >&2; exit 1; }
  done
}
start() {
  echo "copy: $1"
  shift
  "$@" | tee "$log"
  expect START_APP_OK '"signers","value":[]'
}

start 'a plain folder' xvfb-run -a "$bundle/start_app"
expect '"source","value":"unknown linux_no_package"' '"appIntegrity","value":"notSupported linux_not_configured"' \
  '"unofficialStore","value":"unknown linux_source_unreadable"'

# Not a real AppImage, only its two values.
start 'the values of an AppImage' env APPIMAGE=/tmp/start.AppImage APPDIR="$bundle" xvfb-run -a "$bundle/start_app"
expect '"source","value":"appImage"' '"unofficialStore","value":"detected linux_source_not_allowed:appImage"'

start 'the values of an AppImage that started this program' \
  env APPIMAGE=/tmp/start.AppImage APPDIR="$folder" xvfb-run -a "$bundle/start_app"
expect '"source","value":"unknown linux_no_package"'

sudo cp -R "$bundle" /opt/runtime_guard_start
sudo chown -R root:root /opt/runtime_guard_start
sudo chmod -R go-w /opt/runtime_guard_start
start 'a folder in /opt that only root can write' xvfb-run -a /opt/runtime_guard_start/start_app
expect '"source","value":"systemPackage"' '"unofficialStore","value":"clean"'

mkdir -p "$folder/snap/meta"
cp -R "$bundle/." "$folder/snap/"
cat > "$folder/snap/meta/snap.yaml" <<'YAML'
name: runtime-guard-start
version: '1'
summary: The start app of runtime_guard
description: A test of the package runtime_guard.
base: core24
confinement: classic
grade: devel
apps:
  runtime-guard-start:
    command: start_app
YAML
snap pack "$folder/snap" "$folder"
sudo snap install --dangerous --classic "$folder"/runtime-guard-start_1_*.snap
start 'a Snap from a local file' xvfb-run -a snap run runtime-guard-start
expect '"source","value":"development linux_snap_local"' '"appIntegrity","value":"clean"' \
  '"unofficialStore","value":"detected linux_source_not_allowed:development"'
START_APP_SIGNERS=other start 'another Snap' xvfb-run -a snap run runtime-guard-start
expect '"appIntegrity","value":"detected linux_other_package"'
echo OWN_COPY_OK
