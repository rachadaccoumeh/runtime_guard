#!/usr/bin/env bash
# Starts copies of the finished macOS app alone, with a debugger, with foreign libraries and
# with Rosetta, and compares the answers of `debug` and `hooks`. It changes only its own
# copies and stops only its own apps.
#
#   tools_macos.sh build/macos/Build/Products/Release/start_app.app
set -euo pipefail

app=$1
folder=$(mktemp -d "${TMPDIR:?}/tools.XXXXXX")
test -n "$folder"
running=
cleanup() {
  if [ -n "$running" ]; then kill "$running" 2> /dev/null || true; fi
  rm -rf "$folder"
}
trap cleanup EXIT
copy="$folder/start_app.app"
program="$copy/Contents/MacOS/start_app"
log="$folder/start.log"
export START_APP_CASE=tools

expect() {
  for line in "$@"; do
    grep -qF -- "$line" "$log" || { cat "$log"; echo "missing: $line" >&2; exit 1; }
  done
}
start() {
  echo "copy: $1"
  shift
  "$@" | tee "$log"
  expect START_APP_OK '"debug","value":"clean"'
}
wait_for() {
  for _ in $(seq 60); do
    if grep -qF -- "$1" "$log"; then return; fi
    sleep 1
  done
  expect "$1"
}
library() {
  clang -arch arm64 -arch x86_64 -dynamiclib -o "$folder/$1" -x c - <<< "$2"
}

library frida-agent-test.dylib 'int runtime_guard_test(void) { return 1; }'
library other.dylib 'int runtime_guard_test(void) { return 2; }'
library memory.dylib '#include <sys/mman.h>
__attribute__((constructor)) static void start(void) {
  mmap(0, 16384, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
}'

cp -R "$app" "$copy"
# lldb can attach only to an app that permits it. The App Sandbox stays as it is.
codesign -d --entitlements "$folder/rights.plist" --xml "$copy" 2> /dev/null
right=com.apple.security.get-task-allow
grep -q "$right" "$folder/rights.plist" || /usr/libexec/PlistBuddy -c "Add :$right bool true" "$folder/rights.plist"
mkdir "$copy/Contents/Frameworks/tools"
cp "$folder"/*.dylib "$copy/Contents/Frameworks/tools/"
for file in "$copy"/Contents/Frameworks/tools/*.dylib; do codesign --force --sign - "$file"; done
codesign --force --sign - --entitlements "$folder/rights.plist" "$copy"

for number in 1 2 3; do
  start "alone, start $number" "$program"
  expect '"hooks","value":"clean"'
done

for name in frida-agent-test other; do
  start "$name.dylib in the app" env START_APP_LIBRARY="$copy/Contents/Frameworks/tools/$name.dylib" "$program"
  expect '"hooks","value":"clean"'
  if [ "$name" = other ]; then
    if grep -q detected "$log"; then exit 1; fi
  else
    expect '"hooks","value":"detected mac_hook_tool:frida-agent-test.dylib"'
  fi
done

start 'memory with code and no file' env START_APP_LIBRARY="$copy/Contents/Frameworks/tools/memory.dylib" "$program"
expect '"hooks","value":"detected mac_unnamed_executable_memory"'

start 'a library from outside at the start' env DYLD_INSERT_LIBRARIES="$folder/other.dylib" "$program"
expect '"hooks","value":"detected mac_library_outside_app:other.dylib mac_library_insert_variable"'
start 'a tool from outside at the start' env DYLD_INSERT_LIBRARIES="$folder/frida-agent-test.dylib" "$program"
expect '"hooks","value":"detected mac_hook_tool:frida-agent-test.dylib mac_library_insert_variable"'
start 'a permitted library from outside' \
  env DYLD_INSERT_LIBRARIES="$folder/other.dylib" START_APP_ALLOWED=other.dylib "$program"
expect '"hooks","value":"detected mac_library_insert_variable"'

start 'as a program for Intel' arch -x86_64 "$program"
if grep -q mac_unnamed_executable_memory "$log"; then exit 1; fi
expect '"hooks","value":"clean"'

echo 'copy: a debugger that comes and goes'
START_APP_WAIT=40 "$program" > "$log" &
running=$!
wait_for '"debug","value":"clean"'
lldb --batch -p "$running" \
  -o 'script lldb.debugger.SetAsync(True)' -o 'process continue' -o 'script import time; time.sleep(5)' \
  -o 'script lldb.debugger.SetAsync(False)' -o 'process interrupt' -o 'process detach' > "$folder/lldb.log" 2>&1 \
  || { cat "$folder/lldb.log"; exit 1; }
wait_for '"debug","value":"detected mac_was_debugged"'
wait "$running"
running=
cat "$log"
expect START_APP_OK '"debug","value":"detected mac_traced mac_was_debugged"'

# Only on a CI computer: it needs the administrator.
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  echo 'copy: Frida that comes and goes'
  python3 -m venv "$folder/python"
  "$folder/python/bin/pip" install --quiet --only-binary :all: --require-hashes -r frida.txt
  START_APP_WAIT=60 "$program" > "$log" &
  running=$!
  wait_for '"hooks","value":"clean"'
  sudo "$folder/python/bin/python" attach_frida.py "$running"
  wait "$running"
  running=
  cat "$log"
  expect START_APP_OK '"hooks","value":"detected mac_'
fi
echo TOOLS_OK
