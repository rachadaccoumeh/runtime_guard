#!/usr/bin/env bash
# Starts the finished macOS app and compares its answers about the computer and its network
# with the tools of macOS. Only on a CI computer it also starts the app as root and turns on a
# proxy for some seconds.
#
#   computer_macos.sh <normal build> <build with RUNTIME_GUARD_SIP>
set -euo pipefail

program="$1/Contents/MacOS/start_app"
sip_program="$2/Contents/MacOS/start_app"
folder=$(mktemp -d "${TMPDIR:?}/computer.XXXXXX")
test -n "$folder"
service=
cleanup() {
  if [ -n "$service" ]; then sudo networksetup -setwebproxystate "$service" off; fi
  rm -rf "$folder"
}
trap cleanup EXIT
log="$folder/start.log"
export START_APP_CASE=computer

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
has_name() { LC_ALL=C grep -qa csr_get_active_config "$1/Contents/Frameworks/App.framework/App"; }

# The name is not a public function of Apple, so an app for the store must not have it.
has_name "$2" || { echo 'the build with RUNTIME_GUARD_SIP does not have the name' >&2; exit 1; }
if has_name "$1"; then echo 'the normal build has the name' >&2; exit 1; fi

if [ "$(sysctl -n kern.hv_vmm_present)" = 1 ]; then machine='detected mac_virtual_machine'; else machine=clean; fi
arguments=$(sysctl -n kern.bootargs)
echo "start arguments: $arguments"
rights='clean mac_sip_not_checked'
if grep -qE 'amfi_|cs_enforcement_disable' <<< "$arguments"; then rights='detected mac_boot_argument:'; fi
interface=$(scutil <<< 'show State:/Network/Global/IPv4' | awk '/PrimaryInterface/ { print $3 }')
echo "main interface: $interface"
case $interface in
  en*) route=clean ;;
  utun* | ipsec* | ppp*) route='detected mac_vpn_route' ;;
  *) route= ;;
esac
start 'as it is' "$program"
expect "\"simulator\",\"value\":\"$machine\"" "\"privilegedAccess\",\"value\":\"$rights" \
  "\"systemVPN\",\"value\":\"$route" '"malware","value":"notSupported mac_not_configured"' '"bootloader","value":"notSupported'

start 'the Finder' env 'START_APP_WATCHED=com.apple.finder|com.example.none' "$program"
expect '"malware","value":"detected mac_watched_program:com.apple.finder"'
if grep -q com.example.none "$log"; then exit 1; fi
start 'a program that does not run' env START_APP_WATCHED=com.example.none "$program"
expect '"malware","value":"clean"'

state=$(csrutil status)
echo "$state"
start 'with RUNTIME_GUARD_SIP' "$sip_program"
if grep -q mac_sip_not_checked "$log"; then exit 1; fi
case $state in
  *'status: enabled.'*) if grep -q mac_sip_ "$log"; then exit 1; fi ;;
  *'status: disabled.'*) expect mac_sip_debug_off ;;
  *) expect mac_sip_ ;;
esac

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo 'not run: root and proxy, only for a CI computer'
  exit 0
fi
expect '"proxy","value":"clean"'
start 'as root' sudo env START_APP_CASE=computer "$program"
expect mac_running_as_root

service=$(networksetup -listnetworkserviceorder | grep -B 1 "Device: $interface)" | sed -n '1s/^([^)]*) //p')
test -n "$service"
sudo networksetup -setwebproxy "$service" 127.0.0.1 9
start 'with a proxy' "$program"
expect '"proxy","value":"detected mac_http_proxy"'
sudo networksetup -setwebproxystate "$service" off
service=
start 'with no proxy again' "$program"
expect '"proxy","value":"clean"'
echo COMPUTER_OK
