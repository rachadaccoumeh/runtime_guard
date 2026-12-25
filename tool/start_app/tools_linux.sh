#!/usr/bin/env bash
# Starts the finished Linux app alone, with a debugger, in a container and with foreign
# libraries and with Frida, and compares the answers of `debug` and `hooks`. It needs `gdb`,
# `sudo` and Python. Run it in this folder.
#
#   tools_linux.sh build/linux/x64/release/bundle
set -euo pipefail

program=$(realpath "$1")/start_app
folder=$(mktemp -d "${RUNNER_TEMP:?}/tools.XXXXXX")
test -n "$folder"
trap 'rm -rf "$folder"' EXIT
log="$folder/start.log"
export START_APP_CASE=tools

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
library() { cc -shared -fPIC -pthread -o "$folder/$1" -x c - <<< "$2"; }

library frida-agent-64.so 'int runtime_guard_test(void) { return 1; }'
library other.so 'int runtime_guard_test(void) { return 2; }'
library thread.so '#define _GNU_SOURCE
#include <pthread.h>
#include <unistd.h>
static void *run(void *unused) { for (;;) pause(); }
__attribute__((constructor)) static void start(void) {
  pthread_t thread;
  if (pthread_create(&thread, 0, run, 0) == 0) pthread_setname_np(thread, "gum-js-loop");
}'

for number in 1 2 3; do
  start "alone, start $number" xvfb-run -a "$program"
  expect '"debug","value":"clean"' '"hooks","value":"clean"'
done

START_APP_LIBRARY="$folder/other.so" start 'another library' xvfb-run -a "$program"
expect '"opened","value":"other.so"' '"hooks","value":"clean"'
if grep -q detected "$log"; then exit 1; fi
START_APP_LIBRARY="$folder/thread.so" start 'a thread with the name of a tool' xvfb-run -a "$program"
expect '"hooks","value":"clean"' '"hooks","value":"detected linux_hook_thread:gum-js-loop"'
start 'a library with the name of a tool' xvfb-run -a env LD_PRELOAD="$folder/frida-agent-64.so" "$program"
expect '"debug","value":"clean"' '"hooks","value":"detected linux_hook_library:frida-agent-64.so"'

start 'with a debugger' xvfb-run -a gdb -batch -iex 'set debuginfod enabled off' -ex run "$program"
expect '"debug","value":"detected linux_tracer"'

echo 'copy: Frida that comes and goes'
python3 -m venv "$folder/python"
"$folder/python/bin/pip" install --quiet --only-binary :all: --require-hashes -r frida.txt
START_APP_WAIT=60 xvfb-run -a "$program" > "$log" &
running=$!
for _ in $(seq 60); do if grep -qF '"hooks","value":"clean"' "$log"; then break; fi; sleep 1; done
expect '"hooks","value":"clean"'
number=$(sed -n 's/.*"process","value":\([0-9]*\).*/\1/p' "$log")
# Linux lets only the administrator attach to a program that already runs.
sudo "$folder/python/bin/python" attach_frida.py "$number"
wait "$running"
cat "$log"
expect START_APP_OK '"hooks","value":"detected linux_hook_library:frida-agent-64.so'

# A debugger outside of these process numbers looks like none.
# shellcheck disable=SC2016
start 'in a container' xvfb-run -a sh -c 'sudo unshare --pid --fork --mount-proc \
  setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups \
  env HOME="$HOME" DISPLAY="$DISPLAY" XAUTHORITY="$XAUTHORITY" START_APP_CASE=tools "$0"' "$program"
expect '"debug","value":"notSupported linux_tracer_hidden_by_sandbox"' '"hooks","value":"clean"'
echo TOOLS_OK
