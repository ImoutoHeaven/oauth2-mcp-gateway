#!/usr/bin/env bash
set -euo pipefail

binary=${1:?expected an Android test executable}
test -x "$binary"
adb shell '
  set -eu
  uid=$(id -u)
  sdk=$(getprop ro.build.version.sdk)
  arch=$(uname -m)
  printf "Android shell UID %s, API %s, arch %s\n" "$uid" "$sdk" "$arch"
  test "$uid" = 2000
  test "$sdk" = 35
  test "$arch" = x86_64
'

remote=$(adb shell 'mktemp -d /data/local/tmp/gateway-tests.XXXXXX' | tr -d '\r')
if [[ ! "$remote" =~ ^/data/local/tmp/gateway-tests\.[[:alnum:]]{6}$ ]]; then
  printf 'Unexpected test directory: %s\n' "$remote" >&2
  exit 1
fi
trap 'adb shell "rm -rf -- \"$remote\"" >/dev/null || true' EXIT
adb push "$binary" "$remote/tests"
adb shell "chmod 700 '$remote/tests'"

run_test() {
  local name=$1 output status=0
  output=$(adb shell "cd '$remote' && TMPDIR='$remote' ./tests '$name' --exact") || status=$?
  printf '%s\n' "$output"
  test "$status" -eq 0
  grep -Eq '^test result: ok\. 1 passed;' <<< "$output"
}

run_test store::tests::save_open_roundtrip_prunes_expired_and_rejects_malformed_inputs
run_test store::tests::open_cleans_stale_tmp_and_enforces_private_permissions
run_test store::tests::open_rejects_shared_parent_without_modifying_it
run_test upstream_http::tests::android_ca_discovery_enforces_authoritative_overrides_and_fallback_order
