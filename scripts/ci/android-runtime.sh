#!/usr/bin/env bash
set -euo pipefail

binaries=${1:?expected a directory of Android test executables}
adb shell '
  set -eu
  uid=$(id -u)
  sdk=$(getprop ro.build.version.sdk)
  arch=$(uname -m)
  printf "Android shell UID %s, API %s, arch %s, initial umask %s\n" "$uid" "$sdk" "$arch" "$(umask)"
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
hardlink_unit=()
hardlink_oauth=()
if ! adb shell "cd '$remote' && touch hardlink-source && ln hardlink-source hardlink-target"; then
  printf 'Skipping two hard-link fixtures: shell cannot create a hard link in %s.\n' "$remote"
  hardlink_unit=(--skip store::tests::rejects_multiple_hard_links_on_open_and_save)
  hardlink_oauth=(--skip engine_rejects_hard_linked_state)
fi

run_suite() {
  local suite=$1
  shift
  local output status=0
  test -x "$binaries/$suite"
  adb push "$binaries/$suite" "$remote/$suite"
  adb shell "chmod 700 '$remote/$suite'"
  output=$(timeout 240s adb shell "umask 022 && cd '$remote' && TMPDIR='$remote' './$suite' --test-threads=2 $*") || status=$?
  printf '%s\n' "$output"
  test "$status" -eq 0
  grep -Eq '^test result: ok\. [1-9][0-9]* passed;' <<< "$output"
}

printf 'Library skips the Python child fixture and the root-only chown fixture.\n'
run_suite oauth2_mcp_gateway \
  --skip upstream_stdio::tests::sessionless_notification_reaches_child_before_reap \
  --skip store::tests::unix_save_rejects_existing_file_owned_by_another_uid \
  "${hardlink_unit[@]}"
run_suite oauth_compliance "${hardlink_oauth[@]}"
run_suite mcp_events_http

printf 'End-to-end suite skips Python stdio and host-path CLI fixtures.\n'
run_suite full_e2e \
  --skip e2e_stdio_grant_isolation_revocation_process_reap_and_cli_smoke \
  --skip examples_gateway_http_and_stdio_pass_cli_check_subcommand

printf 'Bridge suite selects HTTP and pre-dispatch rejection; Python stdio lifecycle suites stay on desktop CI.\n'
run_suite upstream_bridge http_ server_routing_order server_origin_validation stdio_old_protocol_version
