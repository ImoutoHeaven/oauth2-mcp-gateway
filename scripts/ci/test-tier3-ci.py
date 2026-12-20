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

CI = Path(__file__).resolve().parent


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, CI / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Tier3GatewayTests(unittest.TestCase):
    def test_prebuilt_runs_and_excludes_unprivileged_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "unpriv-ran"
            unit = root / "oauth2_mcp_gateway-1111"
            unit.write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed;'\n")
            unit.chmod(0o755)
            integ = root / "full_e2e-2222"
            integ.write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed;'\n")
            integ.chmod(0o755)
            unpriv = root / "unprivileged-3333"
            unpriv.write_text(f"#!/bin/sh\ntouch {marker}\necho 'test result: ok. 3 passed; 0 failed;'\n")
            unpriv.chmod(0o755)

            manifest = root / "artifacts.jsonl"
            manifest.write_text("\n".join([
                json.dumps({"reason": "compiler-artifact", "target": {"kind": ["lib"]},
                            "profile": {"test": True}, "executable": str(unit)}),
                json.dumps({"reason": "compiler-artifact", "target": {"kind": ["test"]},
                            "profile": {"test": True}, "executable": str(integ)}),
                json.dumps({"reason": "compiler-artifact", "target": {"kind": ["test"]},
                            "profile": {"test": True}, "executable": str(unpriv)}),
                json.dumps({"reason": "build-finished", "success": True}),
            ]) + "\n", encoding="utf-8")

            res = subprocess.run(
                [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest), "--log-dir", str(root)],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(marker.exists(), "unprivileged binary must be excluded by default")

            find_res = subprocess.run(
                [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest), "--find-test", "unprivileged"],
                capture_output=True, text=True,
            )
            self.assertEqual(find_res.returncode, 0, find_res.stderr)
            self.assertEqual(find_res.stdout.strip(), str(unpriv))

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
            "kernel": "3.10.0-1160.80.1.el7.x86_64",
            "selinux": "Enforcing",
            "df": "Filesystem Type 1K-blocks Used Available Use% Mounted on\n/dev/vda1 xfs 1 1 1 1% /",
        }
        self.assertEqual(runner.validate_guest_env(valid), [])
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
        manifest = {
            "workspace": r"D:\a\oauth2-mcp-gateway\oauth2-mcp-gateway",
            "executables": [
                {"rel_path": "target/debug/deps/oauth2_mcp_gateway-1111.exe", "kind": ["lib"]},
                {"rel_path": "target/debug/deps/full_e2e-2222.exe", "kind": ["test"]},
                {"rel_path": "target/debug/deps/unprivileged-3333.exe", "kind": ["test"]},
            ],
        }
        script = runner.build_guest_script(manifest)
        self.assertIn("run-windows-unprivileged.ps1", script)
        self.assertIn("-EnvPrefix GATEWAY -MinPassed 3", script)
        self.assertIn("oauth2-mcp-gateway-ci-win7", script)
        self.assertIn("GATEWAY_TEST_PYTHON", script)
        self.assertIn("GATEWAY_TEST_WORKSPACE", script)
        self.assertIn("^PASS: unprivileged Windows contract tests passed", script)
        self.assertIn(r"^test result: FAILED\.", script)
        self.assertIn(r"^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;", script)
        self.assertIn("$unprivPassedCount -ge 3", script)
        self.assertIn("foreach ($line in $runnerLines)", script)

    def test_windows_unprivileged_ps1_avoids_throw_finally_false_green(self):
        ps1 = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("$exitCode = 0", ps1)
        self.assertIn("} catch {", ps1)
        self.assertIn("$exitCode = 1", ps1)
        self.assertIn("^test result: FAILED\\.", ps1)
        self.assertIn("exit $exitCode", ps1)
        self.assertIn("exit 0", ps1)

    def test_unix_unprivileged_script_syntax(self):
        res = subprocess.run(["bash", "-n", str(CI / "run-unix-unprivileged.sh")], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
