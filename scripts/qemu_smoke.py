#!/usr/bin/env python3
"""Headless QEMU BIOS/UEFI boot smoke test for S.C.A.R. OS Phase 0 ISO."""

import argparse
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import tty

ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def find_ovmf() -> tuple[str, str] | None:
    candidates = [
        ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
        ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
    ]
    for code, vars_file in candidates:
        if os.path.isfile(code) and os.path.isfile(vars_file):
            return code, vars_file
    return None


def normalize_serial(text: str) -> str:
    return ANSI_CSI_RE.sub("", text).replace("\r", "")


def read_until_patterns(
    fd: int,
    proc: subprocess.Popen,
    patterns: list[str],
    timeout_s: float,
) -> str:
    deadline = time.monotonic() + timeout_s
    captured = ""
    compiled = [re.compile(p, re.MULTILINE) for p in patterns]
    while time.monotonic() < deadline:
        if proc.poll() is not None and not select.select([fd], [], [], 0.05)[0]:
            raise RuntimeError(
                f"QEMU exited prematurely with code {proc.returncode} while waiting for {patterns}; "
                f"tail={captured[-400:]!r}"
            )
        remaining = max(0.05, deadline - time.monotonic())
        r, _, _ = select.select([fd], [], [], min(0.25, remaining))
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            text = chunk.decode("utf-8", errors="replace")
            sys.stdout.write(text)
            sys.stdout.flush()
            captured += text
            cleaned = normalize_serial(captured)
            if all(rx.search(cleaned) for rx in compiled):
                return cleaned
    tail = normalize_serial(captured)[-400:]
    raise TimeoutError(
        f"Timed out after {timeout_s:.1f}s waiting for patterns: {patterns}; tail={tail!r}"
    )


def drain_pty(fd: int, duration_s: float = 0.25) -> None:
    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        sys.stdout.write(chunk.decode("utf-8", errors="replace"))
        sys.stdout.flush()


def wait_for_exit_streaming(fd: int, proc: subprocess.Popen, timeout_s: float) -> int:
    deadline = time.monotonic() + timeout_s
    captured = ""
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                text = chunk.decode("utf-8", errors="replace")
                sys.stdout.write(text)
                sys.stdout.flush()
                captured += text
        rc = proc.poll()
        if rc is not None:
            drain_pty(fd, 0.1)
            return rc
    tail = captured[-400:]
    raise TimeoutError(f"QEMU did not exit within {timeout_s:.1f}s after poweroff; raw_tail={tail!r}")


def run_smoke_test(iso_path: str, mode: str, kvm_timeout_s: float, tcg_timeout_s: float) -> tuple[float, str]:
    cmd = [
        "qemu-system-x86_64",
        "-m", "512M",
        "-smp", "2",
        "-cdrom", iso_path,
        "-boot", "d",
        "-net", "none",
        "-display", "none",
        "-monitor", "none",
        "-serial", "stdio",
        "-no-reboot",
    ]

    if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
        cmd.extend(["-enable-kvm", "-cpu", "host"])
        accel = "kvm"
        boot_timeout_s = kvm_timeout_s
    else:
        cmd.extend(["-cpu", "qemu64"])
        accel = "tcg"
        boot_timeout_s = tcg_timeout_s

    tmpdir = None
    if mode == "uefi":
        ovmf = find_ovmf()
        if ovmf is None:
            raise RuntimeError("UEFI requested but OVMF firmware files were not found.")
        code_fd, vars_fd = ovmf
        tmpdir = tempfile.mkdtemp(prefix="scar-ovmf-")
        vars_copy = os.path.join(tmpdir, "OVMF_VARS.fd")
        shutil.copy2(vars_fd, vars_copy)
        cmd.extend([
            "-drive", f"if=pflash,format=raw,readonly=on,file={code_fd}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
        ])

    print(f"\n=== [scar-smoke] Booting {iso_path} mode={mode} accel={accel} timeout={boot_timeout_s:.1f}s ===", flush=True)
    master_fd, slave_fd = pty.openpty()
    # Put host PTY slave in raw mode so host OPOST/ONLCR/ECHO never mangles guest ttyS0 bytes
    tty.setraw(slave_fd)
    start_time = time.monotonic()

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    os.close(slave_fd)

    try:
        read_until_patterns(
            master_fd,
            proc,
            [
                r"Linux version .*?-gintama",
                r"S\.C\.A\.A\.R\. OS - Scheduler-Controlled Adaptive Runtime",
                r"scar-initramfs:.*#",
            ],
            boot_timeout_s,
        )
        boot_elapsed = time.monotonic() - start_time
        drain_pty(master_fd, 0.25)
        print(f"\n[scar-smoke] ({mode}/{accel}) Reached interactive initramfs shell in {boot_elapsed:.2f}s", flush=True)

        # Commands use printf with %s format so serial TTY echo cannot trigger false positives
        assertions = [
            ("printf 'KREL=%s\\n' \"$(uname -r)\"", [r"^KREL=.*-gintama$", r"scar-initramfs:.*#"]),
            ("test -d /sys/kernel/sched_ext && printf 'SCX_%s\\n' PASS", [r"^SCX_PASS$", r"scar-initramfs:.*#"]),
            ("test -e /sys/fs/cgroup/cgroup.controllers && printf 'CG2_%s\\n' PASS", [r"^CG2_PASS$", r"scar-initramfs:.*#"]),
            ("test -b /dev/zram0 && printf 'ZRAM_%s\\n' PASS", [r"^ZRAM_PASS$", r"scar-initramfs:.*#"]),
            ("test -d /sys/fs/bpf && printf 'BPF_%s\\n' PASS", [r"^BPF_PASS$", r"scar-initramfs:.*#"]),
            ("printf 'PWR=%s:%s\\n' \"$(command -v poweroff)\" \"$(cat /sys/power/state 2>/dev/null || echo none)\"", [r"^PWR=/sbin/poweroff:", r"scar-initramfs:.*#"]),
        ]

        for shell_cmd, patterns in assertions:
            os.write(master_fd, (shell_cmd + "\n").encode("utf-8"))
            read_until_patterns(master_fd, proc, patterns, 10.0)
            drain_pty(master_fd, 0.1)

        os.write(master_fd, b"poweroff\n")
        exit_code = wait_for_exit_streaming(master_fd, proc, 20.0)
        if exit_code != 0:
            raise RuntimeError(f"QEMU did not exit cleanly after poweroff (exit_code={exit_code})")

        print(f"\n=== [scar-smoke] ({mode}/{accel}) PASS in {boot_elapsed:.2f}s ===", flush=True)
        return boot_elapsed, accel
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        try:
            os.close(master_fd)
        except OSError:
            pass
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("iso", help="Path to scar-os-amd64.iso")
    parser.add_argument("--kvm-timeout", type=float, default=15.0, help="Max seconds with KVM")
    parser.add_argument("--tcg-timeout", type=float, default=45.0, help="Max seconds under software TCG")
    args = parser.parse_args()

    if not os.path.isfile(args.iso):
        print(f"ERROR: ISO not found: {args.iso}", file=sys.stderr)
        return 1

    bios_time, accel = run_smoke_test(args.iso, "bios", args.kvm_timeout, args.tcg_timeout)
    if find_ovmf() is None:
        print("ERROR: OVMF not installed; UEFI boot verification is required.", file=sys.stderr)
        return 1
    uefi_time, _ = run_smoke_test(args.iso, "uefi", args.kvm_timeout, args.tcg_timeout)

    print(f"\n[scar-smoke] Summary ({accel}): BIOS={bios_time:.2f}s, UEFI={uefi_time:.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
