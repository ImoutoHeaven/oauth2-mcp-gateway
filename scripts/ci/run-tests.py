#!/usr/bin/env python3
"""Build and run every test binary and doc-test serially with per-target timeouts.

Each `profile.test` binary from `cargo test --locked --no-run --message-format=json`
runs in its own session or Windows process group so a timeout kills the whole
child process tree. All binaries and `cargo test --locked --doc` run even after
an earlier failure so `ci-test.log` records every failing target in one pass.
"""

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

LOG_NAME = "ci-test.log"
DEFAULT_EXCLUDED_TESTS = ["unprivileged"]
TEST_TARGETS = {
    "full_e2e", "mcp_events_http", "mcp_events_lifecycle", "mcp_events_protocol",
    "oauth_compliance", "unprivileged", "upstream_bridge",
}
REQUIRED_TARGETS = {("lib", "oauth2_mcp_gateway"), ("bin", "oauth2_mcp_gateway")}
REQUIRED_TARGETS.update(("test", name) for name in TEST_TARGETS)


def target_stem(path):
    return re.sub(r"-[0-9a-f]+$", "", stem_of(path))


def require_full_suite(executables):
    if any(len(kinds) != 1 for kinds in executables.values()):
        raise SystemExit("FAIL: each test executable must have exactly one Cargo target kind")
    targets = [(kinds[0], target_stem(path)) for path, kinds in executables.items()]
    if len(targets) != len(REQUIRED_TARGETS) or set(targets) != REQUIRED_TARGETS:
        raise SystemExit(f"FAIL: expected {sorted(REQUIRED_TARGETS)}, got {sorted(targets)}")


def valid_test_log(content, minimum=1):
    if "panicked at" in content or "test result: FAILED" in content:
        return False
    summaries = [line for line in content.splitlines() if line.startswith("test result:")]
    if len(summaries) != 1:
        return False
    match = re.match(r"^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;", summaries[0])
    return bool(match and int(match.group(1)) >= minimum)


def say(line, handle):
    print(line, flush=True)
    handle.write(line + "\n")
    handle.flush()


def artifact_executables(lines):
    """Return {executable_path: target_kind_list} from Cargo JSONL compiler-artifact lines."""
    executables = {}
    complete = False
    for number, line in enumerate(lines, 1):
        try:
            message = json.loads(line)
        except json.JSONDecodeError as err:
            raise SystemExit(f"FAIL: invalid Cargo JSON at line {number}: {err}")
        if complete or not isinstance(message, dict) or not message.get("reason"):
            raise SystemExit(f"FAIL: unexpected Cargo record at line {number}")
        if message["reason"] == "build-finished":
            if message.get("success") is not True:
                raise SystemExit("FAIL: unsuccessful Cargo build")
            complete = True
        if (
            message.get("reason") == "compiler-artifact"
            and (message.get("profile") or {}).get("test") is True
            and message.get("executable")
        ):
            if message["executable"] in executables:
                raise SystemExit(f"FAIL: duplicate Cargo executable at line {number}")
            executables[message["executable"]] = (message.get("target") or {}).get("kind") or []
    if not complete:
        raise SystemExit("FAIL: missing successful Cargo build-finished message")
    if not executables:
        raise SystemExit("FAIL: cargo reported no profile.test executables")
    return executables


def find_test_executable(jsonl_path, stem):
    """Return the single test executable matching `stem` from a Cargo JSONL log."""
    with open(jsonl_path, encoding="utf-8") as manifest:
        every = artifact_executables(manifest)
    matches = [path for path in every if target_stem(path) == stem]
    if len(matches) != 1:
        raise SystemExit(
            f"FAIL: expected exactly 1 test executable for stem {stem!r} in {jsonl_path}, "
            f"found {len(matches)}: {matches}"
        )
    return matches[0]


def test_executables(handle, features=None, target=None, save_artifacts=None):
    command = ["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics"]
    if features:
        command += ["--features", features]
    if target:
        command += ["--target", target]
    say(f"$ {' '.join(command)}", handle)
    build = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if build.stderr:
        say(build.stderr.decode("utf-8", errors="replace").rstrip("\n"), handle)
    if build.returncode != 0:
        say("FAIL: the test suite did not compile", handle)
        sys.exit(1)
    if save_artifacts:
        with open(save_artifacts, "wb") as artifact_file:
            artifact_file.write(build.stdout)
    return artifact_executables(build.stdout.decode("utf-8").splitlines())


def kill_process_tree(process):
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(process.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except OSError:
            pass
    try:
        process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_target(command, timeout, env, log_path, handle):
    say(f"$ {' '.join(command)}", handle)
    started = time.time()
    child_env = dict(os.environ, **env)
    # CREATE_NEW_PROCESS_GROUP (0x200) isolates tree termination on Windows; start_new_session creates a Unix process group.
    creationflags = 0x00000200 if os.name == "nt" else 0
    with open(log_path, "w", errors="replace") as output:
        process = subprocess.Popen(
            command,
            stdout=output,
            stderr=subprocess.STDOUT,
            env=child_env,
            start_new_session=(os.name != "nt"),
            creationflags=creationflags,
        )
        try:
            status = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            status = None
            kill_process_tree(process)
    with open(log_path, errors="replace") as output:
        content = output.read().rstrip("\n")
        if content:
            say(content, handle)
    say(f"exit {status} after {time.time() - started:.1f}s", handle)
    return status


def stem_of(path):
    name = os.path.basename(path)
    base, extension = os.path.splitext(name)
    return base if extension in (".exe", ".dylib", ".so") else name


def collect_ignored(log_paths):
    ignored = []
    for log_path in log_paths:
        with open(log_path, errors="replace") as log:
            for line in log:
                stripped = line.strip()
                if re.search(r"^test .+ \.\.\. ignored\b", stripped):
                    ignored.append(stripped)
    return ignored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=600, help="seconds allowed per target")
    parser.add_argument("--only", action="append", default=[], help="run only matching name stems")
    parser.add_argument(
        "--exclude-test",
        action="append",
        default=None,
        help="exclude test binary stems (default: unprivileged)",
    )
    parser.add_argument("--env", action="append", default=[], help="KEY=VALUE override per target")
    parser.add_argument("--features", help="Cargo features for cargo test --no-run")
    parser.add_argument("--target", help="Cargo target triple for cargo test --no-run")
    parser.add_argument(
        "--save-artifacts",
        metavar="PATH",
        help="save Cargo's raw JSONL stdout from cargo test --no-run",
    )
    parser.add_argument(
        "--prebuilt",
        metavar="CARGO_JSONL",
        help="run prebuilt Rust test executables from an existing cargo test --no-run JSON log",
    )
    parser.add_argument(
        "--find-test",
        metavar="STEM",
        help="with --prebuilt, print the single matching test executable and exit",
    )
    parser.add_argument(
        "--note",
        action="append",
        default=[],
        help="a line the log carries for what this platform does not run",
    )
    parser.add_argument(
        "--log-dir",
        default=os.environ.get("CI_LOG_DIR", "."),
        help="directory for ci-test.log and ci-<stem>.log",
    )
    parser.add_argument("tests", nargs="*", help="extra arguments passed to each test target")
    argv = sys.argv[1:]
    extra_args = []
    if "--" in argv:
        split_at = argv.index("--")
        extra_args = argv[split_at + 1 :]
        argv = argv[:split_at]
    options = parser.parse_args(argv)
    test_args = [*options.tests, *extra_args]

    if options.find_test:
        if not options.prebuilt:
            parser.error("--find-test requires --prebuilt")
        if (
            options.features
            or options.target
            or test_args
            or options.only
            or options.save_artifacts
        ):
            parser.error("--find-test only accepts --prebuilt")
        print(find_test_executable(options.prebuilt, options.find_test))
        return

    if options.save_artifacts and options.prebuilt:
        parser.error("--save-artifacts cannot be used with --prebuilt")

    excluded = DEFAULT_EXCLUDED_TESTS + (options.exclude_test or [])

    for item in options.env:
        if "=" not in item:
            parser.error(f"--env expects KEY=VALUE, got {item!r}")
    env = dict(item.split("=", 1) for item in options.env)

    os.makedirs(options.log_dir, exist_ok=True)
    main_log = os.path.join(options.log_dir, LOG_NAME)

    with open(main_log, "a", errors="replace") as handle:
        say(f"=== run-tests.py: {sys.platform} {' '.join(sys.argv[1:])}", handle)
        for note in options.note:
            say(f"not run here: {note}", handle)

        if options.prebuilt:
            if options.features or options.target or test_args or options.only:
                parser.error("--prebuilt takes an unfiltered test build and runs the full suite")
            with open(options.prebuilt, encoding="utf-8") as manifest:
                every = artifact_executables(manifest)
        else:
            every = test_executables(
                handle,
                features=options.features,
                target=options.target,
                save_artifacts=options.save_artifacts,
            )

        if not options.only and not test_args:
            require_full_suite(every)

        chosen = [
            path for path in every
            if target_stem(path) not in excluded
            and (not options.only or any(stem_of(path).startswith(stem) for stem in options.only))
        ]
        if options.prebuilt:
            kinds = {kind for path in chosen for kind in every[path]}
            if "test" not in kinds or kinds.isdisjoint({"lib", "bin"}):
                say("FAIL: prebuilt exclusions must retain unit and integration tests", handle)
                sys.exit(1)
        run_doctests = (not options.prebuilt) and (
            not options.only or any("doctest".startswith(stem) for stem in options.only)
        )
        if not chosen and not run_doctests:
            say("FAIL: no test target selected", handle)
            sys.exit(1)

        log_paths = []
        failures = []

        for path in chosen:
            log_path = os.path.join(options.log_dir, f"ci-{stem_of(path)}.log")
            log_paths.append(log_path)
            status = run_target([path, *test_args], options.timeout, env, log_path, handle)
            if status is None:
                failures.append(f"{os.path.basename(path)} timed out after {options.timeout}s")
            elif status != 0:
                failures.append(f"{os.path.basename(path)} exit {status}")
            else:
                with open(log_path, errors="replace") as log:
                    content = log.read()
                    # Direct libtest options include filters, --list and alternate formats.
                    if test_args:
                        if "panicked at" in content or "test result: FAILED" in content:
                            failures.append(f"{os.path.basename(path)} reported failure")
                    elif not valid_test_log(content):
                        failures.append(f"{os.path.basename(path)} missing a single clean test summary or panicked")

        if run_doctests:
            doc_log = os.path.join(options.log_dir, "ci-doctest.log")
            log_paths.append(doc_log)
            doc_cmd = ["cargo", "test", "--locked", "--doc"]
            if options.features:
                doc_cmd += ["--features", options.features]
            if options.target:
                doc_cmd += ["--target", options.target]
            if test_args:
                doc_cmd += ["--", *test_args]
            status = run_target(doc_cmd, options.timeout, env, doc_log, handle)
            if status is None:
                failures.append(f"doctests timed out after {options.timeout}s")
            elif status != 0:
                failures.append(f"doctests exit {status}")

        ignored = collect_ignored(log_paths)
        say(f"ignored tests on {sys.platform}: {len(ignored)}", handle)
        for line in ignored:
            say(f"  {line}", handle)

        if failures:
            say(f"FAIL: {'; '.join(failures)}", handle)
            sys.exit(1)
        say("PASS", handle)


if __name__ == "__main__":
    main()
