#!/usr/bin/env python3
"""Provision and run the legacy-linux suite inside a CentOS 7.9 (Linux 3.10) KVM VM."""

import argparse
import fnmatch
import hashlib
import io
import os
from pathlib import Path
import re
import runpy
import shlex
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

REPO_NAME = "oauth2-mcp-gateway"
BIN_NAME = "oauth2-mcp-gateway"
ENV_PREFIX = "GATEWAY"
UNPRIV_TEST_NAME = "unprivileged"
UNPRIV_MIN_PASSED = 3
EXTRA_STAGE_PATHS = ("examples", "tests/fixtures")

IMAGE_URL = "https://cloud.centos.org/centos/7/images/CentOS-7-x86_64-GenericCloud-2211.qcow2c"
IMAGE_SHA256 = "8540fcfb73b41d2322644b7c4301b52cb1753c6daf9539866214d725870db673"
IMAGE = Path(".centos7-kvm/centos7-ci.qcow2")
LOGS_DIR = Path("ci-centos7-logs")
MANIFEST = Path("ci-legacy-linux-artifacts.json")
BINARY = Path(f"target/x86_64-unknown-linux-musl/debug/{BIN_NAME}")
USER = "ci"
SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "BatchMode=yes",
]
SKIP_NAMES = {".git", ".centos7-kvm", "target", "ci-centos7-logs"}
TEST_NOTE = "unprivileged contract runs separately via run-unix-unprivileged.sh"
PROVISION_POWEROFF_SENTINEL = "PROVISION_POWEROFF_READY"


def _load_artifact_executables():
    return runpy.run_path(str(Path(__file__).resolve().with_name("run-tests.py")))["artifact_executables"]


def allocate_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def ssh_cmd(port, key_path, remote_cmd, extra_opts=()):
    return [
        "ssh", "-p", str(port), "-i", str(key_path),
        *SSH_OPTS, *extra_opts,
        f"{USER}@127.0.0.1", remote_cmd,
    ]


def prepare_seed_iso(directory):
    key_path = directory / f"id_{uuid.uuid4().hex}"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-C", "ci", "-N", "", "-f", str(key_path)],
        check=True,
    )
    pub_key = key_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
    instance_id = f"centos7-ci-{uuid.uuid4()}"
    meta_data = directory / f"meta-{uuid.uuid4().hex}.yaml"
    user_data = directory / f"user-{uuid.uuid4().hex}.yaml"
    seed_iso = directory / f"seed-{uuid.uuid4().hex}.iso"
    meta_data.write_text(
        f"instance-id: {instance_id}\nlocal-hostname: centos7-ci\n",
        encoding="utf-8",
    )
    # Write authorized_keys in runcmd and run restorecon so SELinux Enforcing allows SSH login.
    quoted_pub = shlex.quote(pub_key)
    user_data.write_text(
        "\n".join([
            "#cloud-config",
            "users:",
            f"  - name: {USER}",
            "    sudo: ALL=(ALL) NOPASSWD:ALL",
            "    shell: /bin/bash",
            "    lock_passwd: true",
            "    ssh_authorized_keys:",
            f"      - {pub_key}",
            "runcmd:",
            f"  - mkdir -p /home/{USER}/.ssh",
            f"  - printf '%s\\n' {quoted_pub} > /home/{USER}/.ssh/authorized_keys",
            f"  - chmod 700 /home/{USER}/.ssh",
            f"  - chmod 600 /home/{USER}/.ssh/authorized_keys",
            f"  - chown -R {USER}:{USER} /home/{USER}/.ssh",
            f"  - restorecon -R /home/{USER}/.ssh",
            "",
        ]),
        encoding="utf-8",
    )
    subprocess.run(["cloud-localds", str(seed_iso), str(user_data), str(meta_data)], check=True)
    return key_path, seed_iso


def qemu_cmd(image_path, seed_iso, port, snapshot):
    cmd = [
        "qemu-system-x86_64", "-enable-kvm", "-cpu", "host",
        "-m", "4096", "-smp", "4", "-nographic",
        "-drive", f"file={image_path},format=qcow2,if=virtio",
        "-drive", f"file={seed_iso},media=cdrom,readonly=on",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=n0",
    ]
    if snapshot:
        cmd.append("-snapshot")
    return cmd


def wait_ssh_ready(proc, port, key_path, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"FAIL: QEMU exited early with code {proc.returncode}")
        try:
            res = subprocess.run(
                ssh_cmd(port, key_path, "true", extra_opts=("-o", "ConnectTimeout=5")),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            if res.returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(2)
    raise SystemExit(f"FAIL: timed out waiting {timeout}s for SSH on port {port}")


def validate_guest_env(probe):
    errors = []
    release = probe.get("release", "").strip()
    if not release.startswith("CentOS Linux release 7.9."):
        errors.append(f"expected CentOS Linux 7.9, got {release!r}")
    glibc = probe.get("glibc", "").strip()
    if glibc != "glibc 2.17":
        errors.append(f"expected glibc 2.17, got {glibc!r}")
    kernel = probe.get("kernel", "").strip()
    if not kernel.startswith("3.10.0-"):
        errors.append(f"expected kernel 3.10.0-*, got {kernel!r}")
    selinux = probe.get("selinux", "").strip()
    if selinux != "Enforcing":
        errors.append(f"expected SELinux Enforcing, got {selinux!r}")
    df_lines = probe.get("df", "").splitlines()
    df_fields = " ".join(df_lines[1:]).split() if len(df_lines) >= 2 else []
    fstype = df_fields[1] if len(df_fields) >= 2 else ""
    if fstype != "xfs":
        errors.append(f"expected root filesystem xfs, got {fstype!r}")
    return errors


def assert_guest_env(port, key_path):
    script = "\n".join([
        "set -u",
        'export PATH="$PATH:/usr/sbin:/sbin"',
        "printf '===RELEASE===\\n'",
        "cat /etc/centos-release",
        "printf '===GLIBC===\\n'",
        "getconf GNU_LIBC_VERSION",
        "printf '===KERNEL===\\n'",
        "uname -r",
        "printf '===SELINUX===\\n'",
        "getenforce",
        "printf '===DF===\\n'",
        "df -T /",
        "printf '===CA===\\n'",
        "test -s /etc/pki/tls/certs/ca-bundle.crt && echo ok || echo missing",
    ])
    res = subprocess.run(
        ssh_cmd(port, key_path, "bash -s", extra_opts=("-o", "ConnectTimeout=5")),
        input=script,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )
    sections = {}
    current = None
    for line in res.stdout.splitlines():
        if line.startswith("===") and line.endswith("==="):
            current = line.strip("=").lower()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    probe = {k: "\n".join(v) for k, v in sections.items()}
    print("CentOS guest environment:", probe, flush=True)
    errors = validate_guest_env(probe)
    if errors:
        msg = "FAIL: guest environment check failed: " + "; ".join(errors)
        stderr = (res.stderr or "").strip()
        if stderr:
            msg += f" (stderr: {stderr})"
        raise SystemExit(msg)
    if probe.get("ca", "").strip() != "ok":
        raise SystemExit("FAIL: missing CentOS 7 CA bundle /etc/pki/tls/certs/ca-bundle.crt")


def slim_archive_members(root, manifest_path, binary_path):
    root = Path(root).resolve()
    manifest_path = Path(manifest_path)
    binary_path = Path(binary_path)
    members = set()
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_NAMES and not fnmatch.fnmatch(d, "*.qcow2*")
        ]
        for name in filenames:
            if name in SKIP_NAMES or fnmatch.fnmatch(name, "*.qcow2*"):
                continue
            members.add((rel_dir / name).as_posix())

    def _rel(path_obj):
        resolved = path_obj if path_obj.is_absolute() else (root / path_obj)
        return resolved.resolve().relative_to(root).as_posix()

    members.add(_rel(manifest_path))
    members.add(_rel(binary_path))
    for extra in EXTRA_STAGE_PATHS:
        extra_path = root / extra
        if extra_path.is_file():
            members.add(_rel(extra_path))
        elif extra_path.is_dir():
            for p in extra_path.rglob("*"):
                if p.is_file():
                    members.add(_rel(p))
    artifact_executables = _load_artifact_executables()
    with manifest_path.open(encoding="utf-8") as handle:
        executables = artifact_executables(handle)
    for exe in executables:
        members.add(_rel(Path(exe)))
    return sorted(members)


def check_guest_tls(port, key_path, ws_q):
    with MANIFEST.open(encoding="utf-8") as handle:
        executables = _load_artifact_executables()(handle)
    [lib] = [path for path, kinds in executables.items() if "lib" in kinds]
    runner = runpy.run_path(str(Path(__file__).resolve().with_name("run-tests.py")))
    for source in ("system", "SSL_CERT_FILE"):
        override = "SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt " if source == "SSL_CERT_FILE" else ""
        cmd = (
            f"cd {ws_q} && unset SSL_CERT_DIR SSL_CERT_FILE && {override}{shlex.quote(lib)} "
            "--exact upstream_http::tests::https_upstream_loads_native_roots"
        )
        result = subprocess.run(ssh_cmd(port, key_path, cmd), timeout=90,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        print(f"CentOS TLS roots ({source}):\n{result.stdout}", flush=True)
        if result.returncode or not runner["valid_test_log"](result.stdout):
            raise SystemExit(f"FAIL: CentOS HTTPS client initialization ({source})")


def cargo_version(cargo_toml=Path("Cargo.toml")):
    in_package = False
    for line in cargo_toml.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
            continue
        if in_package:
            match = re.match(r'^version\s*=\s*"([^"]+)"$', stripped)
            if match:
                return match.group(1)
    raise SystemExit(f"FAIL: could not find package version in {cargo_toml}")


def retrieve_logs(port, key_path, workspace, logs_dir=LOGS_DIR):
    logs_dir = Path(logs_dir)
    ws_q = shlex.quote(str(workspace))
    remote = (
        f"cd {ws_q} 2>/dev/null || exit 0; "
        "shopt -s nullglob; files=(ci-*.log); "
        'if [ ${#files[@]} -gt 0 ]; then tar -cf - "${files[@]}"; fi'
    )
    try:
        logs_dir.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            ssh_cmd(port, key_path, f"bash -c {shlex.quote(remote)}",
                    extra_opts=("-o", "ConnectTimeout=5")),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        if res.returncode == 0 and res.stdout:
            with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:") as tf:
                tf.extractall(logs_dir, filter="data")
    except (subprocess.SubprocessError, OSError, tarfile.TarError) as err:
        print(f"WARN: failed to retrieve guest logs: {err}", file=sys.stderr)


def shutdown_qemu(proc, port=None, key_path=None):
    if proc.poll() is not None:
        return
    if port is not None and key_path is not None:
        try:
            subprocess.run(
                ssh_cmd(port, key_path, "sudo poweroff",
                        extra_opts=("-o", "ConnectTimeout=5")),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            proc.wait(timeout=15)
            return
        except (subprocess.SubprocessError, OSError):
            pass
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_provision_script():
    return "\n".join([
        "set -euo pipefail",
        "rewrite_repo() {",
        '  local base="$1"',
        "  local py=python",
        "  command -v python3 >/dev/null 2>&1 && py=python3",
        '  sudo "$py" - "$base" <<\'PY\'',
        "import re, sys",
        "base = sys.argv[1].rstrip('/')",
        "subs = {'base': 'os', 'updates': 'updates', 'extras': 'extras'}",
        "path = '/etc/yum.repos.d/CentOS-Base.repo'",
        "text = open(path).read()",
        "out = []",
        "section = None",
        "saw_baseurl = False",
        "def finish_section():",
        "    if section in subs and not saw_baseurl:",
        "        out.append('baseurl=' + base + '/' + subs[section] + '/$basearch/')",
        "for line in text.splitlines():",
        "    m = re.match(r'^\\[([^\\]]+)\\]$', line.strip())",
        "    if m:",
        "        finish_section()",
        "        section = m.group(1)",
        "        saw_baseurl = False",
        "        out.append(line)",
        "        continue",
        "    if section in subs:",
        "        if re.match(r'^\\s*mirrorlist\\s*=', line):",
        "            out.append('#' + line)",
        "            continue",
        "        if re.match(r'^\\s*#?\\s*baseurl\\s*=', line):",
        "            out.append('baseurl=' + base + '/' + subs[section] + '/$basearch/')",
        "            saw_baseurl = True",
        "            continue",
        "    out.append(line)",
        "finish_section()",
        "open(path, 'w').write('\\n'.join(out) + '\\n')",
        "PY",
        "}",
        "install_pkgs() {",
        "  sudo yum clean all",
        "  sudo yum makecache fast",
        "  sudo yum install -y python3 perl gcc ca-certificates",
        "}",
        "rewrite_repo https://vault.centos.org/7.9.2009",
        "if ! install_pkgs; then",
        "  rewrite_repo https://archive.kernel.org/centos-vault/7.9.2009",
        "  install_pkgs",
        "fi",
        "sudo yum clean all",
        "sudo fstrim -av || true",
        f"sudo rm -f /home/{USER}/.ssh/authorized_keys",
        "sudo rm -rf /var/lib/cloud/*",
        f"echo {PROVISION_POWEROFF_SENTINEL}",
        "sudo poweroff",
        "",
    ])


def provision():
    IMAGE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        qcow2c = tmp_dir / "base.qcow2c"
        work_img = tmp_dir / "work.qcow2"
        compact_img = IMAGE.parent / f".centos7-ci-{uuid.uuid4().hex}.qcow2.tmp"
        console_log = tmp_dir / "qemu.log"
        subprocess.run(
            ["curl", "-fsSL", "--retry", "5", "--retry-delay", "3", "-o", str(qcow2c), IMAGE_URL],
            check=True,
        )
        actual_sha = sha256_file(qcow2c)
        if actual_sha != IMAGE_SHA256:
            raise SystemExit(f"FAIL: SHA-256 mismatch: expected {IMAGE_SHA256}, got {actual_sha}")
        subprocess.run(["qemu-img", "convert", "-O", "qcow2", str(qcow2c), str(work_img)], check=True)
        subprocess.run(["qemu-img", "resize", str(work_img), "10G"], check=True)

        port = allocate_port()
        key_path, seed_iso = prepare_seed_iso(tmp_dir)
        with console_log.open("wb") as log_handle:
            proc = subprocess.Popen(
                qemu_cmd(work_img, seed_iso, port, snapshot=False),
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
            )
            try:
                wait_ssh_ready(proc, port, key_path, timeout=180)
                provision_script = build_provision_script()
                res = subprocess.run(
                    ssh_cmd(port, key_path, "bash -s"),
                    input=provision_script,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    universal_newlines=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=900,
                )
                sys.stdout.write(res.stdout)
                poweroff_ready = PROVISION_POWEROFF_SENTINEL in res.stdout.splitlines()
                if res.returncode != 0 and not (res.returncode == 255 and poweroff_ready):
                    raise SystemExit(f"FAIL: provisioning script exited {res.returncode}")
                proc.wait(timeout=120)
            finally:
                shutdown_qemu(proc)

        try:
            subprocess.run(
                ["qemu-img", "convert", "-O", "qcow2", "-c", str(work_img), str(compact_img)],
                check=True,
            )
            check_port = allocate_port()
            check_key, check_seed = prepare_seed_iso(tmp_dir)
            with (tmp_dir / "selfcheck.log").open("wb") as log_handle:
                check_proc = subprocess.Popen(
                    qemu_cmd(compact_img, check_seed, check_port, snapshot=True),
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                )
                try:
                    wait_ssh_ready(check_proc, check_port, check_key, timeout=120)
                    assert_guest_env(check_port, check_key)
                finally:
                    shutdown_qemu(check_proc, check_port, check_key)
            os.replace(compact_img, IMAGE)
            print(f"PASS: provisioned and verified {IMAGE}")
        except BaseException:
            if compact_img.exists():
                compact_img.unlink()
            raise


def run_suite():
    if not IMAGE.is_file():
        raise SystemExit(f"FAIL: missing image {IMAGE} (run with --provision first)")
    if not MANIFEST.is_file():
        raise SystemExit(f"FAIL: missing manifest {MANIFEST}")
    if not BINARY.is_file():
        raise SystemExit(f"FAIL: missing binary {BINARY}")

    version = cargo_version()
    root = Path.cwd().resolve()
    ws = Path(os.environ.get("GITHUB_WORKSPACE") or root).resolve()
    members = slim_archive_members(root, MANIFEST, BINARY)
    ws_q = shlex.quote(str(ws))

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        port = allocate_port()
        key_path, seed_iso = prepare_seed_iso(tmp_dir)
        with (tmp_dir / "qemu.log").open("wb") as log_handle:
            proc = subprocess.Popen(
                qemu_cmd(IMAGE, seed_iso, port, snapshot=True),
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
            )
            try:
                wait_ssh_ready(proc, port, key_path, timeout=120)
                assert_guest_env(port, key_path)

                prep_ws = (
                    f"sudo mkdir -p {ws_q} && "
                    f"p={ws_q}; while [ \"$p\" != / ]; do sudo chmod a+rx \"$p\"; p=$(dirname \"$p\"); done && "
                    f"sudo chown {USER}:{USER} {ws_q}"
                )
                subprocess.run(ssh_cmd(port, key_path, prep_ws), check=True, timeout=60)

                extractor = subprocess.Popen(
                    ssh_cmd(port, key_path, f"tar -xf - -C {ws_q}"),
                    stdin=subprocess.PIPE,
                )
                try:
                    with tarfile.open(fileobj=extractor.stdin, mode="w|") as tf:
                        for rel in members:
                            tf.add(root / rel, arcname=rel, recursive=False)
                    extractor.stdin.close()
                    if extractor.wait(timeout=300) != 0:
                        raise SystemExit(f"FAIL: streaming workspace archive exited {extractor.returncode}")
                except BaseException:
                    if extractor.stdin and not extractor.stdin.closed:
                        extractor.stdin.close()
                    if extractor.poll() is None:
                        extractor.terminate()
                        try:
                            extractor.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            extractor.kill()
                            extractor.wait(timeout=5)
                    raise

                check_guest_tls(port, key_path, ws_q)
                test_cmd = (
                    f"cd {ws_q} && "
                    f"umask 077 && "
                    f"GATEWAY_TEST_WORKSPACE={ws_q} "
                    f"SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt "
                    f"python3 scripts/ci/run-tests.py "
                    f"--prebuilt {shlex.quote(MANIFEST.as_posix())} "
                    f"--timeout 1200 --note {shlex.quote(TEST_NOTE)}"
                )
                test_res = subprocess.run(ssh_cmd(port, key_path, test_cmd), timeout=2400)
                if test_res.returncode != 0:
                    raise SystemExit(f"FAIL: CentOS 7 KVM test suite exited {test_res.returncode}")

                smoke_cmd = (
                    f"set -o pipefail && cd {ws_q} && "
                    f"{shlex.quote(BINARY.as_posix())} --version | grep -Fq {shlex.quote(version)} && "
                    f"printf 'smoke-password\\n' | {shlex.quote(BINARY.as_posix())} hash-password | grep -q '^pbkdf2-sha256\\$'"
                )
                smoke_res = subprocess.run(ssh_cmd(port, key_path, smoke_cmd), timeout=120)
                if smoke_res.returncode != 0:
                    raise SystemExit(f"FAIL: CentOS 7 KVM smoke exited {smoke_res.returncode}")

                unpriv_cmd = (
                    f"cd {ws_q} && "
                    f'test_bin="$(python3 scripts/ci/run-tests.py --prebuilt {shlex.quote(MANIFEST.as_posix())} --find-test {shlex.quote(UNPRIV_TEST_NAME)})" && '
                    f"sudo bash scripts/ci/run-unix-unprivileged.sh "
                    f"--bin {shlex.quote(BINARY.as_posix())} "
                    f'--test-bin "$test_bin" '
                    f"--env-prefix {shlex.quote(ENV_PREFIX)} "
                    f"--min-passed {UNPRIV_MIN_PASSED} "
                    f"--log ci-unprivileged.log"
                )
                unpriv_res = subprocess.run(ssh_cmd(port, key_path, unpriv_cmd), timeout=600)
                if unpriv_res.returncode != 0:
                    raise SystemExit(f"FAIL: CentOS 7 KVM unprivileged contract exited {unpriv_res.returncode}")

                print(f"PASS: CentOS 7.9 KVM suite and smoke completed for {REPO_NAME}")
            finally:
                try:
                    retrieve_logs(port, key_path, ws, LOGS_DIR)
                finally:
                    shutdown_qemu(proc, port, key_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--provision",
        action="store_true",
        help="download, provision, compact, self-check, and cache the CentOS 7.9 image",
    )
    options = parser.parse_args()
    if options.provision:
        provision()
    else:
        run_suite()


if __name__ == "__main__":
    main()
