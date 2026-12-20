"""Host unit tests for Tier 3 CI scripts and unprivileged runners."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

CI = Path(__file__).resolve().parent


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, CI / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TESTS = _load_module("run_tests", "run-tests.py")
OK = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"


def executables():
    return {f"{name}-{i:04x}": [kind] for i, (kind, name) in enumerate(sorted(TESTS.REQUIRED_TARGETS))}


def win_manifest():
    return {
        "workspace": r"D:\a\oauth2-mcp-gateway\oauth2-mcp-gateway",
        "executables": [{"rel_path": f"target/debug/deps/{stem}.exe", "kind": kind}
                        for stem, kind in executables().items()],
    }


class Tier3GatewayTests(unittest.TestCase):
    def test_suite_requires_every_target_and_complete_json(self):
        self.assertEqual(TESTS.TEST_TARGETS, {p.stem for p in (CI.parents[1] / "tests").glob("*.rs")})
        self.assertEqual(TESTS.target_stem("some-test-1234.exe"), "some-test")
        for missing in executables():
            suite = executables()
            del suite[missing]
            with self.assertRaises(SystemExit):
                TESTS.require_full_suite(suite)
        artifact = json.dumps({"reason": "compiler-artifact", "target": {"kind": ["test"]},
                               "profile": {"test": True}, "executable": "some-test-1234"})
        success = json.dumps({"reason": "build-finished", "success": True})
        for records in ([artifact], [artifact, "{", success], [artifact, success, success]):
            with self.assertRaises(SystemExit):
                TESTS.artifact_executables(records)

    def test_native_and_prebuilt_reject_incomplete_results(self):
        for content in ("", OK * 2, OK.replace("1 passed", "0 passed"), OK + "panicked at",
                        OK.replace("0 ignored", "1 ignored"), "test result: FAILED.\n" + OK):
            self.assertFalse(TESTS.valid_test_log(content))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = []
            suite = {}
            for stem, kinds in executables().items():
                path = root / stem
                suite[str(path)] = kinds
                records.append(json.dumps({"reason": "compiler-artifact", "target": {"kind": kinds},
                                           "profile": {"test": True}, "executable": str(path)}))
                path.write_text("#!/bin/sh\necho '" + OK.strip() + "'\n")
                path.chmod(0o755)
            records.append(json.dumps({"reason": "build-finished", "success": True}))
            manifest = root / "artifacts.jsonl"
            manifest.write_text("\n".join(records) + "\n")
            unpriv = next(root.glob("unprivileged-*"))
            self.assertEqual(TESTS.find_test_executable(manifest, "unprivileged"), str(unpriv))
            unpriv.write_text("#!/bin/sh\nexit 1\n")
            runner = [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest), "--log-dir", tmp]
            result = subprocess.run(runner, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(result.returncode, 0, result.stdout)
            for excluded in (["oauth2_mcp_gateway"], sorted(TESTS.TEST_TARGETS - {"unprivileged"})):
                with self.subTest(excluded=excluded):
                    args = [arg for name in excluded for arg in ("--exclude-test", name)]
                    result = subprocess.run(runner + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(b"unit and integration", result.stdout)
            next(root.glob("full_e2e-*")).write_text("#!/bin/sh\nexit 0\n")
            self.assertNotEqual(subprocess.run(runner, stdout=subprocess.PIPE).returncode, 0)
            self.assertEqual(subprocess.run(runner + ["--exclude-test", "full_e2e"], stdout=subprocess.PIPE).returncode, 0)
            with mock.patch.object(TESTS, "test_executables", return_value=suite), \
                    mock.patch.object(sys, "argv", ["run-tests.py", "--only", "full_e2e", "--log-dir", tmp]), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                TESTS.main()

            for arg in ("--list", "--help", "--format=terse"):
                with mock.patch.object(TESTS, "test_executables", return_value=suite), \
                        mock.patch.object(sys, "argv", ["run-tests.py", "--only", "full_e2e", "--log-dir", tmp, "--", arg]), \
                        contextlib.redirect_stdout(io.StringIO()):
                    TESTS.main()
            with mock.patch.object(TESTS, "test_executables", return_value=suite), \
                    mock.patch.object(sys, "argv", ["run-tests.py", "--only", "unprivileged", "--log-dir", tmp]), \
                    mock.patch.object(TESTS, "run_target") as run, \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                TESTS.main()
            run.assert_not_called()

    def test_win7_pe_checker_rejects_bad_versions_and_non_amd64(self):
        check = runpy.run_path(str(CI / "check-win7-imports.py"))["check"]
        with tempfile.TemporaryDirectory() as tmp:
            exe, allow = Path(tmp, "fixture.exe"), Path(tmp, "exports.txt")
            allow.write_text("")
            data = bytearray(200)
            data[0:2] = b"MZ"
            struct.pack_into("<I", data, 60, 64)
            data[64:68] = b"PE\0\0"
            struct.pack_into("<H", data, 84, 112)
            struct.pack_into("<H", data, 88, 0x20B)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                for os_ver, sub_ver, expected in [
                    ((6, 0), (6, 1), 0), ((6, 1), (6, 0), 0),
                    ((5, 2), (6, 1), 1), ((6, 2), (6, 1), 1), ((6, 1), (5, 1), 1),
                ]:
                    struct.pack_into("<H", data, 68, 0x8664)
                    struct.pack_into("<2H", data, 128, *os_ver)
                    struct.pack_into("<2H", data, 136, *sub_ver)
                    exe.write_bytes(data)
                    self.assertEqual(check(exe, allow), expected)
                struct.pack_into("<H", data, 68, 0xAA64)
                exe.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "expected AMD64"):
                    check(exe, allow)

    def test_seccomp_linux_310_contract(self):
        profile = json.loads((CI / "seccomp-linux-3.10.json").read_text(encoding="utf-8"))
        enosys = set()
        for rule in profile["syscalls"]:
            if rule.get("action") == "SCMP_ACT_ERRNO" and rule.get("errnoRet") == 38:
                enosys.update(rule.get("names", ()))
        for name in (
            "pidfd_open", "pidfd_send_signal", "renameat2", "openat2", "close_range",
            "clone3", "faccessat2", "memfd_create", "io_uring_setup", "io_uring_enter",
            "io_uring_register", "copy_file_range",
        ):
            self.assertIn(name, enosys)
        self.assertNotIn("statx", enosys)
        self.assertNotIn("getrandom", enosys)

    def test_centos7_guest_env_and_provision_syntax(self):
        runner = _load_module("run_centos7_kvm_suite", "run-centos7-kvm-suite.py")
        valid = {
            "release": "CentOS Linux release 7.9.2009 (Core)",
            "glibc": "glibc 2.17",
            "kernel": "3.10.0-1160.80.1.el7.x86_64",
            "selinux": "Enforcing",
            "df": "Filesystem Type 1K-blocks Used Available Use% Mounted on\n/dev/vda1 xfs 1 1 1 1% /",
        }
        self.assertEqual(runner.validate_guest_env(valid), [])
        self.assertTrue(runner.validate_guest_env(dict(valid, release="CentOS Linux release 7.8")))
        self.assertTrue(runner.validate_guest_env(dict(valid, glibc="glibc 2.28")))
        self.assertTrue(runner.validate_guest_env(dict(valid, kernel="6.8.0-45-generic")))
        self.assertTrue(runner.validate_guest_env(dict(valid, selinux="Permissive")))
        res = subprocess.run(["bash", "-n"], input=runner.build_provision_script(), text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_win7_guest_script_includes_unprivileged_and_py38_pin(self):
        runner = _load_module("run_win7_kvm_suite", "run-win7-kvm-suite.py")
        self.assertEqual(
            runner.PY38_SHA256,
            "abbe314e9b41603dde0a823b76f5bbbe17b3de3e5ac4ef06b759da5466711271",
        )
        manifest = win_manifest()
        script = runner.build_guest_script(manifest)
        subprocess.run(["bash", "-n"], input=script.encode(), check=True)
        self.assertNotIn("%ps_rc%", script)
        self.assertIn("schtasks /delete /tn oauth2-mcp-gateway-ci-win7 /f || exit 1", script)
        with self.assertRaises(SystemExit):
            runner.build_guest_script(dict(manifest, executables=manifest["executables"][1:]))
        self.assertIn("run-windows-unprivileged.ps1", script)
        self.assertIn("-EnvPrefix GATEWAY -MinPassed 3", script)
        self.assertIn("oauth2-mcp-gateway-ci-win7", script)
        self.assertIn("GATEWAY_TEST_PYTHON", script)
        probe = script[script.index("FAIL: missing Python"):script.index("function Invoke-WithTimeout")]
        self.assertIn("sys.version_info[:3]", probe)
        self.assertIn("$pyRc -ne 0", probe)
        self.assertIn("$pyOut[0] -cne '3.8.10'", probe)
        self.assertEqual(probe.count("exit 1"), 2)
        self.assertIn("GATEWAY_TEST_WORKSPACE", script)
        self.assertIn("^PASS: unprivileged Windows contract tests passed", script)
        self.assertIn(r"panicked at|test result: FAILED\.", script)
        self.assertIn(r"^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;", script)
        self.assertIn("Test-CleanSummary $unprivLines 3", script)
        self.assertIn("-cmdArgs $unprivCmdArgs -timeoutSec 480", script)

    def test_win7_audit_requires_each_returned_log(self):
        runner = _load_module("run_win7_kvm_suite", "run-win7-kvm-suite.py")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "run.exit").write_text("0")
            for key in ("test", "progress", "smoke"):
                (directory / f"ci-{key}.log").write_text("ok")
            contract = "".join(f"test unprivileged_{i} ... ok\n" for i in range(3))
            contract += OK.replace("1 passed", "3 passed")
            (directory / "ci-unprivileged.log").write_text(contract)
            (directory / "ci-unpriv-runner.log").write_text(
                contract + "PASS: unprivileged Windows contract tests passed\n")
            for stem in executables():
                if not stem.startswith("unprivileged-"):
                    (directory / f"ci-{stem}.log").write_text(OK)
            runner.audit_guest_logs(directory, win_manifest())
            unpriv = directory / "ci-unprivileged.log"
            unpriv.write_text(contract.replace("unprivileged_0", "win7_ole32_thunk::test"))
            with self.assertRaises(SystemExit):
                runner.audit_guest_logs(directory, win_manifest())
            unpriv.write_text(contract)
            target = next(directory.glob("ci-full_e2e-*.log"))
            for content in ("", "panicked at", OK * 2, OK.replace("1 passed", "0 passed")):
                target.write_text(content)
                with self.assertRaises(SystemExit):
                    runner.audit_guest_logs(directory, win_manifest())
            target.unlink()
            with self.assertRaises(FileNotFoundError):
                runner.audit_guest_logs(directory, win_manifest())

    def test_windows_unprivileged_launch_and_exit_evidence(self):
        ps1 = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("$useScheduledTask = [Environment]::OSVersion.Version -lt [Version]'6.2'", ps1)
        _, setup, launch = ps1.split("    if ($useScheduledTask) {")
        legacy, desktop = launch.split("\n    } else {", 1)
        desktop, checks = desktop.split("\n    }\n", 1)
        self.assertIn("secedit /configure (grant)", setup.split("\n    }\n", 1)[0])
        self.assertIn("schtasks /run", legacy)
        self.assertIn("if ($policyModified)", checks)
        self.assertIn("secedit /configure (restore)", checks)
        self.assertNotIn("secedit", desktop)
        self.assertNotIn("schtasks", desktop)
        for step in ("$start.LoadUserProfile = $false", "$start.UserName = $userName",
                     "$start.Password = $secret", "$start.EnvironmentVariables.Clear()",
                     "$process.WaitForExit(300000)", "stop test process tree", "$process.WaitForExit(10000)",
                     "$launcherExit = $process.ExitCode", "$process.Dispose()", "$secret.Dispose()"):
            self.assertIn(step, desktop)
        self.assertIn("exit /b %rc%", setup)
        self.assertIn("$launcherExit -ne $rc", checks)
        self.assertIn("if ($rc -ne 0)", checks)
        self.assertIn("Remove-TestProfile $sid", checks)

    def test_windows_unprivileged_ps1_avoids_throw_finally_false_green(self):
        ps1 = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("$exitCode = 0", ps1)
        self.assertIn("} catch {", ps1)
        self.assertIn("$exitCode = 1", ps1)
        self.assertIn("^test result: FAILED\\.", ps1)
        self.assertIn("exit $exitCode", ps1)
        self.assertIn("exit 0", ps1)
        self.assertIn("Get-LocalRecords 'Win32_UserProfile'", ps1)
        self.assertIn("Remove-TestProfile $sid", ps1)
        self.assertIn("$item.LocalPath -ne $path", ps1)
        self.assertIn("$unregistered -and $observed -and $directory", ps1)
        self.assertIn("[System.IO.FileAttributes]::ReparsePoint", ps1)
        self.assertIn("$timer.Elapsed.TotalSeconds -ge 90", ps1)
        self.assertIn("$contractCount -lt $MinPassed", ps1)
        self.assertIn("Assert-Fixture $stickyDir", ps1)
        self.assertIn("_UNPRIV_SID=$userSid", ps1)
        for directory in ("roDir", "stickyDir"):
            acl = next(line for line in ps1.splitlines() if f"'icacls.exe' @(${directory}," in line)
            self.assertIn(":(OI)(CI)RX", acl)
            self.assertIn("'/deny', \"*$($userSid):(OI)(CI)(WD,AD,WEA,WA)\"", acl)

    def test_unix_unprivileged_script_syntax(self):
        res = subprocess.run(["bash", "-n", str(CI / "run-unix-unprivileged.sh")], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
