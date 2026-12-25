#!/usr/bin/env bash
# Starts the finished Linux app as a normal user, as root, with a tunnel and with a proxy, and
# compares the answers about the computer and its network with the tools of Linux. It needs
# `sudo`, and it removes its two network interfaces at the end.
#
#   computer_linux.sh build/linux/x64/release/bundle
set -euo pipefail

[ "${GITHUB_ACTIONS:-}" = true ] || { echo 'only for a CI computer' >&2; exit 1; }
# The root user of the container below can have no right to enter the folder of the runner.
folder=$(mktemp -d /tmp/computer.XXXXXX)
test -n "$folder"
chmod 755 "$folder"
cp -R "$1" "$folder/app"
program="$folder/app/start_app"
remove_interface() { sudo ip link delete rg_test 2> /dev/null || true; }
trap 'remove_interface; rm -rf "$folder"' EXIT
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

machine=$(systemd-detect-virt --vm || true)
echo "systemd-detect-virt: $machine"
case $machine in
  none) hardware=clean ;;
  microsoft) hardware='detected linux_virtual_machine:hyper_v' ;;
  amazon | google | alibaba) hardware='detected linux_virtual_machine:cloud' ;;
  *) hardware="detected linux_virtual_machine:$machine" ;;
esac
start 'as it is' xvfb-run -a "$program"
expect '"privilegedAccess","value":"clean"' "\"simulator\",\"value\":\"$hardware\"" \
  '"systemVPN","value":"clean"' '"proxy","value":"clean"' '"unsecureWifi","value":"notSupported'

start 'as root' sudo env START_APP_CASE=computer xvfb-run -a "$program"
expect '"privilegedAccess","value":"detected linux_runs_as_root"'
# The number 0 of such a container is not the root user of the computer. The container has
# only this user: a list of more users needs a line in /etc/subuid, also for root.
start 'as root of a container' \
  sudo env START_APP_CASE=computer unshare --user --map-root-user xvfb-run -a "$program"
expect '"privilegedAccess","value":"clean"'

# Only the addresses for documents go there, so the runner keeps its network.
for mode in tun tap; do
  sudo ip tuntap add dev rg_test mode "$mode"
  sudo ip address add 198.51.100.1/32 dev rg_test
  sudo ip link set rg_test up
  start "$mode with no route" xvfb-run -a "$program"
  expect '"systemVPN","value":"clean"'
  sudo ip route add 192.0.2.0/24 dev rg_test
  ip route get 192.0.2.1 | tee "$folder/route"
  grep -q rg_test "$folder/route"
  start "$mode with a route" xvfb-run -a "$program"
  if [ "$mode" = tun ]; then
    expect '"systemVPN","value":"detected linux_vpn_route"'
  else
    expect '"systemVPN","value":"clean"'
  fi
  remove_interface
done
start 'with no tunnel again' xvfb-run -a "$program"
expect '"systemVPN","value":"clean"'

start 'with a proxy' env https_proxy=http://user:secret@127.0.0.1:9 xvfb-run -a "$program"
expect '"proxy","value":"detected linux_proxy_variable"'
if grep -q secret "$log"; then exit 1; fi
echo COMPUTER_OK
