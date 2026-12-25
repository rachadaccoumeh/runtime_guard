#!/usr/bin/env bash
# Starts copies of the finished Linux app and compares the facts of `systemFacts()` with the
# files and the tools of Linux. It needs `sudo`, a C compiler and `cryptsetup`.
#
#   facts_linux.sh build/linux/x64/release/bundle
set -euo pipefail

[ "${GITHUB_ACTIONS:-}" = true ] || { echo 'only for a CI computer' >&2; exit 1; }
folder=$(mktemp -d /tmp/facts.XXXXXX)
test -n "$folder"
chmod 755 "$folder"
cleanup() {
  sudo umount "$folder/disk" 2> /dev/null || true
  sudo cryptsetup close rg_test 2> /dev/null || true
  chmod -R u+w "$folder"
  rm -rf "$folder"
}
trap cleanup EXIT
cp -R "$1" "$folder/app"
program="$folder/app/start_app"
log="$folder/start.log"
export START_APP_CASE=facts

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

firmware=/sys/firmware/efi/efivars
value_of() { sudo od -An -tu1 -j4 -N1 "$firmware/$1-8be4df61-93ca-11d2-aa0d-00e098032b8c" | tr -d ' '; }
if [ ! -d /sys/firmware/efi ]; then
  secure='"secureBoot"' # in the list of the missing facts
elif [ -e "$firmware/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c" ]; then
  secure='"secureBoot","value":false'
  if [ "$(value_of SecureBoot)" = 1 ] && [ "$(value_of SetupMode)" = 0 ]; then secure='"secureBoot","value":true'; fi
else
  secure='"secureBoot","value":null'
fi
if [ ! -d /sys/class/tpm ]; then
  chip=null
elif grep -qx 2 /sys/class/tpm/*/tpm_version_major 2> /dev/null; then
  chip=true
else
  chip=false
fi
echo "expected: $secure, secureHardware $chip"

for number in 1 2 3; do
  start "as it is, start $number" env -u LD_LIBRARY_PATH xvfb-run -a "$program"
  expect "$secure" "\"secureHardware\",\"value\":$chip" '"sandbox","value":""' '"foreignLibraries","value":[]' \
    '"appFolderWritable","value":true' '"programReplaced","value":false' '"displayServer","value":"x11"' \
    '"loaderVariables","value":[]'
  if grep -q '"storageEncrypted","value":false' "$log"; then exit 1; fi
done

cc -shared -fPIC -o "$folder/other.so" -x c - <<< 'int runtime_guard_test(void) { return 1; }'
start 'a library from outside' xvfb-run -a env LD_PRELOAD="$folder/other.so" "$program"
expect '"foreignLibraries","value":["other.so"]' '"loaderVariables","value":["LD_PRELOAD"]'

chmod -R a-w "$folder/app"
start 'a folder that this user cannot write' xvfb-run -a "$program"
expect '"appFolderWritable","value":false'
start 'as root' sudo env START_APP_CASE=facts xvfb-run -a "$program"
expect '"appFolderWritable","value":null'
chmod -R u+w "$folder/app"

mkdir "$folder/disk"
truncate --size 200M "$folder/disk.img"
printf test | sudo cryptsetup luksFormat --batch-mode --type luks1 --iter-time 100 "$folder/disk.img" -
printf test | sudo cryptsetup open --key-file - "$folder/disk.img" rg_test
sudo mkfs.ext4 -q /dev/mapper/rg_test
sudo mount /dev/mapper/rg_test "$folder/disk"
sudo chown "$(id -u)" "$folder/disk"
start 'app data on an encrypted disk' env XDG_DATA_HOME="$folder/disk" xvfb-run -a "$program"
expect '"storageEncrypted","value":true'

# The mount of a Btrfs volume names one disk, also when another one is not encrypted.
sudo umount "$folder/disk"
sudo mkfs.btrfs -q -f /dev/mapper/rg_test
sudo mount /dev/mapper/rg_test "$folder/disk"
sudo chown "$(id -u)" "$folder/disk"
start 'app data on an encrypted Btrfs disk' env XDG_DATA_HOME="$folder/disk" xvfb-run -a "$program"
expect '"storageEncrypted","value":true'
truncate --size 200M "$folder/plain.img"
plain=$(sudo losetup --find --show "$folder/plain.img")
sudo btrfs device add -f "$plain" "$folder/disk"
start 'app data on two Btrfs disks, one of them not encrypted' env XDG_DATA_HOME="$folder/disk" xvfb-run -a "$program"
expect '"storageEncrypted","value":null'

start 'a program that is gone' env START_APP_REMOVE=1 xvfb-run -a "$program"
expect '"programReplaced","value":true'
echo FACTS_OK
