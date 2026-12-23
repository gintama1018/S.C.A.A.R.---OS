#!/usr/bin/env python3
"""Headless QEMU BIOS/UEFI boot smoke test for S.C.A.A.R. OS Phase 5 ISO."""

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
                f"tail={normalize_serial(captured)[-400:]!r}"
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


def wait_for_exit_streaming(fd: int, proc: subprocess.Popen, timeout_s: float) -> tuple[int, str]:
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
            return rc, normalize_serial(captured)
    tail = captured[-400:]
    raise TimeoutError(f"QEMU did not exit within {timeout_s:.1f}s after poweroff; raw_tail={tail!r}")


def run_smoke_test(iso_path: str, mode: str, kvm_timeout_s: float, tcg_timeout_s: float) -> tuple[float, str]:
    cmd = [
        "qemu-system-x86_64",
        "-m", "2048M",
        "-smp", "2",
        "-cdrom", iso_path,
        "-boot", "d",
        "-vga", "virtio",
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
                r"S\.C\.A\.A\.R\. OS - Scheduler-Controlled Adaptive Runtime \(Phase 5\)",
                r"sched_ext: scar \(enabled\)",
                r"scar-os:.*#",
            ],
            boot_timeout_s,
        )
        boot_elapsed = time.monotonic() - start_time
        drain_pty(master_fd, 0.25)
        print(f"\n[scar-smoke] ({mode}/{accel}) Reached S.C.A.A.R. OS root shell in {boot_elapsed:.2f}s", flush=True)

        # Commands use printf with %s so serial TTY echo cannot trigger false positives
        assertions = [
            ("printf 'PID1=%s\\n' \"$(ps -p 1 -o comm=)\"", [r"^PID1=scar-init$", r"scar-os:.*#"], 15.0),
            ("printf 'KREL=%s\\n' \"$(uname -r)\"", [r"^KREL=.*-gintama$", r"scar-os:.*#"], 15.0),
            ("grep -q '/dev/zram0' /proc/swaps && printf 'ZRAM_%s\\n' SWAP_OK", [r"^ZRAM_SWAP_OK$", r"scar-os:.*#"], 15.0),
            ("grep -q ' /sys/fs/cgroup cgroup2 ' /proc/mounts && grep -q ' /sys/fs/bpf bpf ' /proc/mounts && grep -q ' / overlay ' /proc/mounts && printf 'MOUNTS_%s\\n' OK", [r"^MOUNTS_OK$", r"scar-os:.*#"], 15.0),
            ("test -d /sys/fs/cgroup/system.slice && test -d /sys/fs/cgroup/interactive.slice && test -d /sys/fs/cgroup/devbuild.slice && test -d /sys/fs/cgroup/bgbrowser.slice && printf 'CGROUP_%s\\n' SLICES_OK", [r"^CGROUP_SLICES_OK$", r"scar-os:.*#"], 15.0),
            ("nft list ruleset | grep -q 'policy drop;' && printf 'NFT_%s\\n' DROP_OK", [r"^NFT_DROP_OK$", r"scar-os:.*#"], 15.0),
            ("test -S /run/scar-init.sock && test -L /sbin/poweroff && printf 'SOCK_%s\\n' OK", [r"^SOCK_OK$", r"scar-os:.*#"], 15.0),
            ("! test -e /lib/systemd/systemd && ! test -e /usr/lib/systemd/systemd && printf 'NOSYSTEMD_%s\\n' OK", [r"^NOSYSTEMD_OK$", r"scar-os:.*#"], 15.0),
            ("printf 'SCX_STATE=%s\\n' \"$(cat /sys/kernel/sched_ext/state)\"", [r"^SCX_STATE=enabled$", r"scar-os:.*#"], 15.0),
            ("printf 'SCX_OPS=%s\\n' \"$(cat /sys/kernel/sched_ext/root/ops)\"", [r"^SCX_OPS=scar$", r"scar-os:.*#"], 15.0),
            ("scx_scar --version | grep -q '^scx_scar ' && scar-ctl --version | grep -q '^scar-ctl ' && scar-ctl status | grep -qE 'scar\\.mode[[:space:]]*: auto' && printf 'CTL_%s\\n' STATUS_OK", [r"^CTL_STATUS_OK$", r"scar-os:.*#"], 15.0),
            ("scar-ctl mode build-max && test \"$(cat /sys/fs/cgroup/bgbrowser.slice/cgroup.freeze)\" = \"1\" && scar-ctl status | grep -qE 'scar\\.mode[[:space:]]*: build-max' && printf 'CTL_%s\\n' BUILDMAX_OK", [r"^CTL_BUILDMAX_OK$", r"scar-os:.*#"], 15.0),
            ("scar-ctl mode battery && test \"$(cat /sys/fs/cgroup/bgbrowser.slice/cgroup.freeze)\" = \"0\" && scar-ctl mode auto && scar-ctl stats | grep -q 'dispatch_total' && printf 'CTL_%s\\n' MODES_OK", [r"^CTL_MODES_OK$", r"scar-os:.*#"], 15.0),
            ("grep -q 'tty0' /proc/consoles && grep -q 'ttyS0' /proc/consoles && ps -eo tty= | grep -qE '^tty1[[:space:]]*$' && printf 'TTY_%s\\n' DUAL_OK", [r"^TTY_DUAL_OK$", r"scar-os:.*#"], 15.0),
            ("id -u dev | grep -qx '1000' && test -S /run/dbus/system_bus_socket && test -S /run/seatd.sock && test -e /dev/dri/card0 && printf 'P3_ENV_%s\\n' OK", [r"^P3_ENV_OK$", r"scar-os:.*#"], 15.0),
            ("pgrep -x systemd-udevd >/dev/null && pgrep -x NetworkManager >/dev/null && printf 'P3_SVC_%s\\n' OK", [r"^P3_SVC_OK$", r"scar-os:.*#"], 15.0),
            ("ctl_out=$(su -s /bin/sh dev -c 'scar-ctl status --json' 2>&1 || true); bar_out=$(/usr/local/bin/scar-statusbar 2>&1 || true); printf 'DEV_CTL=%s\\nSTATUSBAR=%s\\n' \"$ctl_out\" \"$bar_out\"; printf '%s' \"$ctl_out\" | grep -q '\"ops\":\"scar\"' && printf '%s' \"$bar_out\" | grep -q 'SCAR\\[scar:' && printf 'P3_BAR_%s\\n' OK || printf 'P3_BAR_%s\\n' FAIL", [r"^P3_BAR_OK$", r"scar-os:.*#"], 15.0),
            ("ls /usr/lib/x86_64-linux-gnu/dri/*_dri.so >/dev/null && ls /lib/firmware/iwlwifi-* >/dev/null && printf 'P3_DRV_%s\\n' OK", [r"^P3_DRV_OK$", r"scar-os:.*#"], 15.0),
            ("i=0; while [ $i -lt 20 ]; do [ -S /run/user/1000/wayland-1 ] || [ -S /run/user/1000/wayland-0 ] && break; sleep 0.5; i=$((i+1)); done; if pgrep -x sway >/dev/null; then printf 'WAYLAND_%s\\n' OK; else cat /run/user/1000/sway.log 2>/dev/null || cat /tmp/sway.log 2>/dev/null || true; printf 'WAYLAND_%s\\n' FAIL; fi", [r"^WAYLAND_OK$", r"scar-os:.*#"], 15.0),
            ("/usr/local/bin/scar-chromium --dry-run | grep -q -- '--ozone-platform=wayland' && /usr/local/bin/scar-chromium --dry-run | grep -q -- '--disk-cache-dir=/tmp/chrome-cache' && ! /usr/local/bin/scar-chromium --dry-run | grep -q -- '--no-sandbox' && su -s /bin/sh dev -c 'unshare -Ur true' && printf 'P4_CHROME_%s\\n' OK", [r"^P4_CHROME_OK$", r"scar-os:.*#"], 15.0),
            ("printf '#include <stdio.h>\\nint main(void){puts(\"C_RUN_OK\");return 0;}\\n' > /tmp/p4.c && gcc /tmp/p4.c -o /tmp/p4 && /tmp/p4 | grep -qx 'C_RUN_OK' && node -e 'console.log(\"NODE_OK\")' | grep -qx 'NODE_OK' && command -v git cmake npm rg nvim nano tmux curl fuzzel wl-copy grim slurp brightnessctl >/dev/null && test -s /etc/ssl/certs/ca-certificates.crt && printf 'P4_DEV_%s\\n' OK", [r"^P4_DEV_OK$", r"scar-os:.*#"], 15.0),
            ("su -s /bin/sh dev -c '/usr/local/bin/scar-build cat /proc/self/cgroup' | grep -q 'devbuild\\.slice' && pgrep -x chronyd >/dev/null && { i=0; while [ $i -lt 10 ]; do pgrep -u dev -x pipewire >/dev/null && break; sleep 0.5; i=$((i+1)); done; pgrep -u dev -x pipewire >/dev/null; } && printf 'P4_SLICE_%s\\n' OK", [r"^P4_SLICE_OK$", r"scar-os:.*#"], 15.0),
            ("grep ' /dev/pts devpts ' /proc/mounts | grep -vq 'nodev' && su -s /bin/bash dev -l -c 'printf \"%s\\n\" \"$LANG\"' | grep -qx 'C.UTF-8' && printf 'P4_PTY_%s\\n' OK", [r"^P4_PTY_OK$", r"scar-os:.*#"], 15.0),
            ("scar-ctl stats --watch --count 2 --interval 1 | grep -qE '^\\[2\\] .*dispatch_total=' && printf 'P5_WATCH_%s\\n' OK", [r"^P5_WATCH_OK$", r"scar-os:.*#"], 15.0),
            ("bench_out=$(scar-ctl bench --quick 2>&1); rc=$?; printf '%s\\n' \"$bench_out\"; [ $rc -eq 0 ] && printf '%s' \"$bench_out\" | grep -qE 'wakeup_p99_us[[:space:]]*:[[:space:]]*[0-9]+' && printf '%s' \"$bench_out\" | grep -qE 'build_elapsed_ms[[:space:]]*:[[:space:]]*[0-9]+' && printf 'P5_BENCH_%s\\n' OK || printf 'P5_BENCH_%s\\n' FAIL", [r"^P5_BENCH_OK$", r"scar-os:.*#"], 35.0),
            ("echo 1 > /proc/sys/kernel/sysrq; old_pid=$(pgrep -x scx_scar || true); echo S > /proc/sysrq-trigger; s1=$(cat /sys/kernel/sched_ext/state); i=0; recovered=0; while [ $i -lt 24 ]; do new_pid=$(pgrep -x scx_scar || true); if [ \"$(cat /sys/kernel/sched_ext/state)\" = \"enabled\" ] && [ \"$(cat /sys/kernel/sched_ext/root/ops)\" = \"scar\" ] && [ -n \"$new_pid\" ] && [ \"$new_pid\" != \"$old_pid\" ] && scar-ctl status >/dev/null 2>&1; then recovered=1; break; fi; sleep 0.5; i=$((i+1)); done; printf 'WATCHDOG_BEFORE=%s WATCHDOG_RECOVERED=%s\\n' \"$s1\" \"$recovered\"; { [ \"$s1\" = \"disabled\" ] || [ \"$s1\" = \"disabling\" ]; } && [ \"$recovered\" -eq 1 ] && printf 'P5_WATCHDOG_%s\\n' OK || printf 'P5_WATCHDOG_%s\\n' FAIL", [r"^P5_WATCHDOG_OK$", r"scar-os:.*#"], 20.0),
            ("audit_out=$(scar-audit 2>&1); rc=$?; printf '%s\\n' \"$audit_out\"; [ $rc -eq 0 ] && printf '%s' \"$audit_out\" | grep -q 'AUDIT_PASS:' && scar-ctl audit --json | grep -q '\"passed\":true' && printf 'P5_AUDIT_%s\\n' OK || printf 'P5_AUDIT_%s\\n' FAIL", [r"^P5_AUDIT_OK$", r"scar-os:.*#"], 15.0),
            ("i=0; while [ $i -lt 10 ]; do pgrep -u dev -x waybar >/dev/null && pgrep -u dev -x mako >/dev/null && break; sleep 0.5; i=$((i+1)); done; if pgrep -u dev -x waybar >/dev/null && pgrep -u dev -x mako >/dev/null && command -v thunar galculator gsimplecal cal bc pavucontrol mako wdisplays wlr-randr wlsunset swaybg imv mousepad swaylock xarchiver scar-session scar-greeter scar-about scar-center scar-frozen-status >/dev/null && test -s /usr/share/backgrounds/scar-wallpaper.png && test -s /usr/share/fonts/truetype/sahara/Manrope.ttf && test -s /usr/share/scar-os/control-center/index.html && test -s /usr/share/scar-os/startpage/index.html && test -s /etc/chromium/policies/managed/sahara.json && test -s /etc/pam.d/swaylock && test -d /home/dev/Pictures/Screenshots && test -d /home/dev/Documents && /usr/local/bin/scar-about >/dev/null && /usr/local/bin/scar-frozen-status | grep -q '\"class\"' && python3 /usr/share/scar-os/control-center/server.py --check >/dev/null && /usr/local/bin/scar-settings --list | grep -q 'Timezone' && /usr/local/bin/scar-power --list | grep -q 'Power Off' && /usr/local/bin/scar-volumebar | grep -q '\"text\":\"Vol' && grep -qx 'Asia/Kolkata' /etc/timezone && ! grep -rqE 'pam_systemd|pam_elogind' /etc/pam.d/; then printf 'P5_DESKTOP_%s\\n' OK; else ps -eo pid,uid,comm || true; echo '--- sway.log ---'; tail -n 80 /run/user/1000/sway.log 2>/dev/null || true; echo '--- audio.log ---'; tail -n 30 /run/user/1000/audio.log 2>/dev/null || true; printf 'P5_DESKTOP_%s\\n' FAIL; fi", [r"^P5_DESKTOP_OK$", r"scar-os:.*#"], 20.0),
        ]

        for shell_cmd, patterns, cmd_timeout in assertions:
            os.write(master_fd, (shell_cmd + "\n").encode("utf-8"))
            read_until_patterns(master_fd, proc, patterns, cmd_timeout)
            drain_pty(master_fd, 0.1)

        os.write(master_fd, b"/sbin/poweroff\n")
        exit_code, shutdown_log = wait_for_exit_streaming(master_fd, proc, 20.0)
        if exit_code != 0:
            raise RuntimeError(f"QEMU did not exit cleanly after poweroff (exit_code={exit_code})")
        if "[scar-init] Powering off S.C.A.A.R. OS." not in shutdown_log:
            raise RuntimeError(
                f"Expected scar-init shutdown banner not observed; shutdown_log={shutdown_log[-300:]!r}"
            )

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
    parser.add_argument("--tcg-timeout", type=float, default=90.0, help="Max seconds under software TCG")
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
