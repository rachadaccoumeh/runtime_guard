#!/usr/bin/env bash
# Starts copies of the finished macOS app and compares the facts of `systemFacts()` with the
# tools of macOS. It changes only its own copies. Only on a CI computer it also adds a
# trusted certificate for some seconds.
#
#   facts_macos.sh build/macos/Build/Products/Release/start_app.app
set -euo pipefail

folder=$(mktemp -d "${TMPDIR:?}/facts.XXXXXX")
test -n "$folder"
certificate=
cleanup() {
  if [ -n "$certificate" ]; then sudo security remove-trusted-cert -d "$certificate" || true; fi
  rm -rf "$folder"
}
trap cleanup EXIT
copy="$folder/start_app.app"
program="$copy/Contents/MacOS/start_app"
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
# This list also has the certificates with the rule "never trust". A computer has normally none.
trusted() {
  { security dump-trust-settings; security dump-trust-settings -d; } 2> /dev/null | grep -c '^Cert ' || true
}

cp -R "$1" "$copy"
sandbox=
if codesign -d --entitlements - --xml "$copy" 2> /dev/null | grep -q com.apple.security.app-sandbox; then
  sandbox=app_sandbox
fi
if ioreg -rc AppleSEPManager -d1 | grep -q AppleSEPManager; then chip=true; else chip=false; fi
for number in 1 2 3; do
  start "as it is, start $number" "$program"
  expect "\"sandbox\",\"value\":\"$sandbox\"" "\"secureHardware\",\"value\":$chip" \
    '"emulatedProcessor","value":false' '"foreignLibraries","value":[]'
done
before=$(trusted)
echo "certificates of security: $before"
expect "\"addedRootCertificates\",\"value\":$before"
start 'as a program for Intel' arch -x86_64 "$program"
expect '"emulatedProcessor","value":true'

# Outside the folder of the app, the App Sandbox stops a library of the script.
if [ -z "$sandbox" ]; then
  clang -arch arm64 -arch x86_64 -dynamiclib -o "$folder/other.dylib" -x c - <<< 'int runtime_guard_test(void) { return 1; }'
  start 'a library from outside' env START_APP_LIBRARY="$folder/other.dylib" "$program"
  expect '"foreignLibraries","value":["other.dylib"]'
fi

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo 'not run: a trusted certificate, only for a CI computer'
  exit 0
fi
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$folder/key.pem" -out "$folder/root.pem" -days 1 \
  -subj '/CN=runtime_guard test' 2> /dev/null
certificate="$folder/root.pem"
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$certificate"
start 'with one more certificate' "$program"
expect "\"addedRootCertificates\",\"value\":$((before + 1))"
sudo security add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain "$certificate"
start 'with a certificate that nobody trusts' "$program"
expect "\"addedRootCertificates\",\"value\":$before"
echo FACTS_OK
