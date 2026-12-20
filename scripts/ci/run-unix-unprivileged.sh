#!/usr/bin/env bash
set -euo pipefail

# Run the unprivileged contract test binary under an ephemeral standard Unix user.
# CLI: scripts/ci/run-unix-unprivileged.sh --bin <bin_path> --test-bin <test_bin>
#      --env-prefix <PREFIX> --min-passed <N> [--log <log_path>]

BIN_PATH=""
TEST_BIN_PATH=""
ENV_PREFIX="GATEWAY"
MIN_PASSED=3
LOG_PATH=""

usage() {
    echo "Usage: $0 --bin <bin_path> --test-bin <test_bin> [--env-prefix <PREFIX>] [--min-passed <N>] [--log <log_path>]" >&2
    exit 2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin)
            [ "$#" -ge 2 ] || usage
            BIN_PATH="$2"
            shift 2
            ;;
        --test-bin)
            [ "$#" -ge 2 ] || usage
            TEST_BIN_PATH="$2"
            shift 2
            ;;
        --env-prefix)
            [ "$#" -ge 2 ] || usage
            ENV_PREFIX="$2"
            shift 2
            ;;
        --min-passed)
            [ "$#" -ge 2 ] || usage
            MIN_PASSED="$2"
            shift 2
            ;;
        --log)
            [ "$#" -ge 2 ] || usage
            LOG_PATH="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage
            ;;
    esac
done

[ -n "$BIN_PATH" ] || usage
[ -n "$TEST_BIN_PATH" ] || usage

resolve_path() {
    local target="$1"
    local dir base
    dir="$(cd "$(dirname "$target")" && pwd)"
    base="$(basename "$target")"
    printf '%s/%s\n' "$dir" "$base"
}

[ -f "$BIN_PATH" ] || { echo "FAIL: --bin not found: $BIN_PATH" >&2; exit 1; }
[ -f "$TEST_BIN_PATH" ] || { echo "FAIL: --test-bin not found: $TEST_BIN_PATH" >&2; exit 1; }

SCRIPT_PATH="$(resolve_path "$0")"
BIN_ABS="$(resolve_path "$BIN_PATH")"
TEST_BIN_ABS="$(resolve_path "$TEST_BIN_PATH")"
LOG_ABS=""
if [ -n "$LOG_PATH" ]; then
    mkdir -p "$(dirname "$LOG_PATH")"
    LOG_ABS="$(resolve_path "$LOG_PATH")"
fi

if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
        reexec_args=(--bin "$BIN_ABS" --test-bin "$TEST_BIN_ABS" --env-prefix "$ENV_PREFIX" --min-passed "$MIN_PASSED")
        if [ -n "$LOG_ABS" ]; then
            reexec_args+=(--log "$LOG_ABS")
        fi
        exec sudo -n "$SCRIPT_PATH" "${reexec_args[@]}"
    fi
    echo "FAIL: must run as root or with passwordless sudo (sudo -n)" >&2
    exit 1
fi

rand_hex() {
    if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
        od -An -tx1 -N3 /dev/urandom | tr -d ' \n'
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 3
    else
        printf '%06x' "$(( $$ % 16777216 ))"
    fi
}

OS_NAME="$(uname -s)"
HEX="$(rand_hex)"
USER_NAME="gwu_${HEX}"
USER_BACKEND=""
USER_UID=0
STAGE="$(mktemp -d /tmp/gwu-XXXXXX)"

cleanup() {
    local rc=$?
    set +e
    if [ "${USER_UID:-0}" -gt 0 ]; then
        if command -v pkill >/dev/null 2>&1; then
            pkill -KILL -u "$USER_UID" >/dev/null 2>&1
        elif command -v killall >/dev/null 2>&1; then
            killall -KILL -u "$USER_NAME" >/dev/null 2>&1
        fi
        sleep 0.2
    fi
    if [ -n "$USER_BACKEND" ]; then
        case "$USER_BACKEND" in
            useradd) userdel "$USER_NAME" ;;
            adduser) deluser "$USER_NAME" ;;
            pw) pw userdel "$USER_NAME" ;;
            dscl) dscl . -delete "/Users/${USER_NAME}" ;;
        esac || {
            echo "FAIL: could not delete $USER_NAME" >&2
            rc=1
        }
        if id "$USER_NAME" >/dev/null 2>&1; then
            echo "FAIL: ephemeral user $USER_NAME still exists after deletion" >&2
            rc=1
        fi
    fi
    cd /
    rm -rf "$STAGE" || rc=1
    if [ -e "$STAGE" ]; then
        echo "FAIL: staging directory $STAGE still exists after cleanup" >&2
        rc=1
    fi
    if [ "$rc" -eq 0 ]; then
        echo "PASS: unprivileged Unix contract tests passed as $USER_NAME"
    fi
    exit "$rc"
}
trap cleanup EXIT

chmod 0755 "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/home" "$STAGE/tmp" "$STAGE/work" \
         "$STAGE/fixtures/foreign-dir" "$STAGE/fixtures/ro-dir" "$STAGE/fixtures/sticky-dir"

BIN_NAME="$(basename "$BIN_ABS")"
cp "$BIN_ABS" "$STAGE/bin/$BIN_NAME"
cp "$TEST_BIN_ABS" "$STAGE/bin/unpriv-test"
chmod 0755 "$STAGE/bin" "$STAGE/bin/$BIN_NAME" "$STAGE/bin/unpriv-test"

printf '%s\n' '{"foreign":"sentinel"}' > "$STAGE/fixtures/foreign-dir/state.json"
printf '%s\n' '{"ro":"sentinel"}' > "$STAGE/fixtures/ro-dir/sentinel.json"
chown -R 0:0 "$STAGE/fixtures"
chmod 0755 "$STAGE/fixtures" "$STAGE/fixtures/foreign-dir"
chmod 0600 "$STAGE/fixtures/foreign-dir/state.json"
chmod 0555 "$STAGE/fixtures/ro-dir"
chmod 0444 "$STAGE/fixtures/ro-dir/sentinel.json"
chmod 1777 "$STAGE/fixtures/sticky-dir"

create_user() {
    if [ "$OS_NAME" = "Darwin" ]; then
        local uid=501 users used_uids
        users="$(dscl . -list /Users UniqueID)"
        if grep -Eiq "^$USER_NAME([[:space:]]|$)" <<< "$users"; then
            echo "FAIL: $USER_NAME already exists" >&2
            exit 1
        fi
        used_uids="$(awk '{print $2}' <<< "$users")"
        while grep -qx "$uid" <<< "$used_uids"; do
            uid=$((uid + 1))
        done
        dscl . -create "/Users/${USER_NAME}"
        USER_BACKEND="dscl"
        dscl . -create "/Users/${USER_NAME}" UserShell /bin/sh
        dscl . -create "/Users/${USER_NAME}" RealName "unprivileged contract test"
        dscl . -create "/Users/${USER_NAME}" UniqueID "$uid"
        dscl . -create "/Users/${USER_NAME}" PrimaryGroupID 20
        dscl . -create "/Users/${USER_NAME}" NFSHomeDirectory "$STAGE/home"
    elif [ "$OS_NAME" = "FreeBSD" ] && command -v pw >/dev/null 2>&1; then
        pw useradd "$USER_NAME" -d "$STAGE/home" -s /bin/sh
        USER_BACKEND="pw"
    elif command -v useradd >/dev/null 2>&1; then
        useradd -M -s /bin/sh "$USER_NAME"
        USER_BACKEND="useradd"
    elif command -v adduser >/dev/null 2>&1; then
        adduser -D -H -s /bin/sh "$USER_NAME"
        USER_BACKEND="adduser"
    else
        echo "FAIL: no supported user creation tool found on $OS_NAME" >&2
        exit 1
    fi
}

create_user

USER_UID="$(id -u "$USER_NAME")"
USER_GID="$(id -g "$USER_NAME")"
chown "$USER_UID:$USER_GID" "$STAGE/home" "$STAGE/tmp" "$STAGE/work"
chmod 0700 "$STAGE/home" "$STAGE/tmp" "$STAGE/work"

RUN_PATH="/usr/bin:/bin:/usr/sbin:/sbin"
if [ -d /usr/local/bin ]; then
    RUN_PATH="${RUN_PATH}:/usr/local/bin"
fi
if [ "$OS_NAME" = "Darwin" ] && [ -d /opt/homebrew/bin ]; then
    RUN_PATH="${RUN_PATH}:/opt/homebrew/bin"
fi

ENV_ARGS=(
    env -i
    "HOME=$STAGE/home"
    "TMPDIR=$STAGE/tmp"
    "PATH=$RUN_PATH"
    "USER=$USER_NAME"
    "LOGNAME=$USER_NAME"
    "${ENV_PREFIX}_UNPRIV_BIN=$STAGE/bin/$BIN_NAME"
    "${ENV_PREFIX}_UNPRIV_USER=$USER_NAME"
    "${ENV_PREFIX}_UNPRIV_UID=$USER_UID"
    "${ENV_PREFIX}_UNPRIV_WORK_DIR=$STAGE/work"
    "${ENV_PREFIX}_UNPRIV_FOREIGN_DIR=$STAGE/fixtures/foreign-dir"
    "${ENV_PREFIX}_UNPRIV_FOREIGN_FILE=$STAGE/fixtures/foreign-dir/state.json"
    "${ENV_PREFIX}_UNPRIV_RO_DIR=$STAGE/fixtures/ro-dir"
    "${ENV_PREFIX}_UNPRIV_STICKY_DIR=$STAGE/fixtures/sticky-dir"
    "$STAGE/bin/unpriv-test"
    --test-threads=1
    --nocapture
)

OUT_LOG="$STAGE/unprivileged.log"
cd "$STAGE/work"
set +e
if command -v su-exec >/dev/null 2>&1; then
    su-exec "$USER_NAME" "${ENV_ARGS[@]}" 2>&1 | tee "$OUT_LOG"
    TEST_RC=$?
elif command -v runuser >/dev/null 2>&1; then
    runuser -u "$USER_NAME" -- "${ENV_ARGS[@]}" 2>&1 | tee "$OUT_LOG"
    TEST_RC=$?
elif [ "$OS_NAME" = "FreeBSD" ] && command -v su >/dev/null 2>&1; then
    CMD_STR=""
    for arg in "${ENV_ARGS[@]}"; do
        escaped="$(printf "%s" "$arg" | sed "s/'/'\\\\''/g")"
        CMD_STR="${CMD_STR} '${escaped}'"
    done
    su -m "$USER_NAME" -c "$CMD_STR" 2>&1 | tee "$OUT_LOG"
    TEST_RC=$?
elif command -v sudo >/dev/null 2>&1; then
    sudo -n -u "$USER_NAME" -- "${ENV_ARGS[@]}" 2>&1 | tee "$OUT_LOG"
    TEST_RC=$?
else
    echo "FAIL: no supported privilege-drop tool found (su-exec, runuser, su, sudo)" >&2
    exit 1
fi
set -e

if [ -n "$LOG_ABS" ]; then
    mkdir -p "$(dirname "$LOG_ABS")"
    cp "$OUT_LOG" "$LOG_ABS"
fi

for dir in foreign-dir ro-dir sticky-dir; do
    case "$dir" in
        foreign-dir) expected=state.json ;;
        ro-dir) expected=sentinel.json ;;
        sticky-dir) expected="" ;;
    esac
    entries="$(cd "$STAGE/fixtures/$dir" && find . ! -name . -print)"
    if [ "$entries" != "${expected:+./$expected}" ]; then
        echo "FAIL: unexpected contents in $dir: $entries" >&2
        exit 1
    fi
done
printf '%s\n' '{"foreign":"sentinel"}' | cmp - "$STAGE/fixtures/foreign-dir/state.json"
printf '%s\n' '{"ro":"sentinel"}' | cmp - "$STAGE/fixtures/ro-dir/sentinel.json"

if [ "$TEST_RC" -ne 0 ]; then
    echo "FAIL: unprivileged test process exited with code $TEST_RC" >&2
    exit 1
fi

if ! awk -v min="$MIN_PASSED" '
    /panicked at|test result: FAILED/ { bad = 1 }
    /^test result:/ { summaries++ }
    /^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;/ { passed = $4 }
    END { exit (bad || summaries != 1 || !passed || passed + 0 < min + 0) }
' "$OUT_LOG"; then
    echo "FAIL: expected one clean test summary with at least $MIN_PASSED passed" >&2
    exit 1
fi
