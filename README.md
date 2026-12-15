# S.C.A.A.R. OS — Scheduler-Controlled Adaptive Runtime

**By Team Gintama**

**S.C.A.A.R. OS** is a purpose-built, no-shortcut `x86_64` developer operating system built around a custom Linux 6.12 LTS kernel (`-gintama`), a custom Rust `PID 1` init/supervisor (`scar-init`), an in-kernel `sched_ext` eBPF CPU scheduler (`scx_scar`), a control CLI (`scar-ctl`), and a stripped `debootstrap` Debian-minimal Wayland + Chromium + developer toolchain root filesystem.

> **Local Disk Budget Discipline:** All heavy compilation (Linux kernel, Rust musl builds, `debootstrap` rootfs, SquashFS, ISO assembly, and headless QEMU smoke tests) executes inside GitHub Actions. Local disk usage stays under **2.5 GB**.

---

## Current Status: Phase 2 (In-Kernel `sched_ext` Scheduler `scx_scar` + `scar-ctl`)

- **Kernel:** Linux 6.12.122 LTS (`CONFIG_LOCALVERSION="-gintama"`), SHA-256 verified from `kernel.org`, `1000 Hz`, `PREEMPT`, `CONFIG_SCHED_CLASS_EXT=y`, `DEBUG_INFO_BTF=y`, `zram`/`zstd`, `cgroups v2`, `DRM`, Wi-Fi modules, `nftables`, and namespace/seccomp sandboxing.
- **PID 1 (`scar-init`):** Statically linked Rust binary (`x86_64-unknown-linux-musl`) mounted as `/sbin/scar-init` (`/sbin/init -> /sbin/scar-init`) with `prctl(PR_SET_NAME, "scar-init")`. Initializes `/proc`, `/sys`, `/dev`, `cgroup2`, `bpffs`, `/dev/zram0` (`zstd`, 50% RAM), `sysctl`, `cgroups v2` slices (`system.slice`, `interactive.slice`, `devbuild.slice`, `bgbrowser.slice`), default-deny `nftables`, populates `/sys/fs/bpf/scar/cgroup_tier_map`, supervises `scx_scar` + dual consoles (`tty1` & `ttyS0`), and serves `/run/scar-init.sock` control IPC (shutdown + `bgbrowser.slice` freeze/unfreeze).
- **Scheduler (`scx_scar` + `scar-ctl`):** Custom Linux 6.12 `sched_ext` eBPF scheduler (`ops.name = "scar"`, `timeout_ms = 5000` watchdog fallback to EEVDF) built with kernel-matched `vmlinux.h` CO-RE BTF, 3 priority dispatch queues (`DSQ_INTERACTIVE` 2 ms + `SCX_KICK_PREEMPT`, `DSQ_DEVBUILD` 10 ms batch, `DSQ_BACKGROUND` 4 ms with anti-starvation deadline), O(1) cgroup tier lookup + exec-time compiler tagging, and `scar-ctl` (`status`, `mode <auto|build-max|battery>`, `stats`).
- **Rootfs:** Stripped Debian `bookworm` (`--variant=minbase`, `systemd` excluded, apt caches/docs/manpages stripped) packed into `zstd` `rootfs.squashfs` with kernel modules and mounted via `tmpfs` `overlayfs` from live label `SCAR_LIVE`.
- **ISO Image:** Hybrid BIOS + UEFI `scar-os-amd64.iso` (`< 300 MB` gate, GRUB dual console output on VGA + serial).
- **Automated Verification:** `.github/workflows/build-os.yml` boots `scar-os-amd64.iso` in headless QEMU under **both BIOS and UEFI (OVMF)** and asserts `PID 1 == scar-init`, `-gintama`, `sched_ext/state == enabled`, `sched_ext/root/ops == scar`, `scar-ctl status` & mode toggling (`build-max` freezing `bgbrowser.slice`, `battery`, `auto`), dual console (`tty1` + `ttyS0`), `zram0` swap, `nftables`, and clean `/sbin/poweroff`.

---

## Repository Layout

```text
.
├── .github/workflows/build-os.yml   # Cloud CI build + QEMU BIOS/UEFI smoke test
├── kernel/
│   ├── version.env                  # Pinned Linux 6.12.122 LTS tarball + SHA-256
│   ├── scar.config                  # Curated x86_64 Kconfig fragment (-gintama)
│   └── patches/                     # Optional kernel patches
├── initramfs/
│   └── init                         # Locates SCAR_LIVE, mounts SquashFS + overlayfs, switch_root
├── init/                            # Phase 1: Custom Rust PID 1 (scar-init)
│   ├── Cargo.toml
│   └── src/
├── scheduler/                       # Phase 2: Custom sched_ext eBPF (scx_scar + scar-ctl)
├── rootfs-overlay/                  # Stripped debootstrap overlay (nftables, sysctl, profile)
├── scripts/
│   ├── build-kernel.sh              # Fetch, verify, configure, and build Linux 6.12
│   ├── build-rootfs.sh              # Build stripped debootstrap rootfs + SquashFS
│   ├── build-initramfs.sh           # Build early BusyBox initramfs.cpio.zst
│   ├── make-iso.sh                  # Package hybrid BIOS+UEFI scar-os-amd64.iso (SCAR_LIVE)
│   ├── smoke-test-qemu.sh           # Headless QEMU test runner
│   └── qemu_smoke.py                # Serial PTY BIOS/UEFI Phase 1 assertions
└── S.C.A.A.R.-OS-Blueprint/         # Original architecture & engineering blueprint docs
```

---

## Build & Test Workflow (GitHub Actions)

1. Push to `main` (or trigger `Build S.C.A.A.R. OS ISO` manually via `workflow_dispatch`).
2. Download the `scar-os-amd64-iso` artifact containing `scar-os-amd64.iso` and `SHA256SUMS`.
3. Optional local RAM boot test (zero virtual disk images needed):

```bash
qemu-system-x86_64 \
  -m 1024M \
  -smp 2 \
  -cdrom scar-os-amd64.iso \
  -boot d \
  -vga virtio
```
