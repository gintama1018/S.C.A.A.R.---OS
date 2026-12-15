# S.C.A.A.R. OS — Scheduler-Controlled Adaptive Runtime

**By Team Gintama**

**S.C.A.A.R. OS** is a purpose-built, no-shortcut `x86_64` developer operating system built around a custom Linux 6.12 LTS kernel (`-gintama`), a custom Rust `PID 1` init/supervisor (`scar-init`), an in-kernel `sched_ext` eBPF CPU scheduler (`scx_scar`), a control CLI (`scar-ctl`), and a stripped `debootstrap` Debian-minimal Wayland + Chromium + developer toolchain root filesystem.

> **Local Disk Budget Discipline:** All heavy compilation (Linux kernel, `debootstrap` rootfs, SquashFS, ISO assembly, and headless QEMU smoke tests) executes inside GitHub Actions. Local disk usage stays under **2.5 GB**.

---

## Current Status: Phase 0 (Kernel + Initramfs + Hybrid ISO + CI Smoke Test)

- **Kernel:** Linux 6.12 LTS (`CONFIG_LOCALVERSION="-gintama"`), SHA-256 verified from `kernel.org`, `1000 Hz`, `PREEMPT`, `CONFIG_SCHED_CLASS_EXT=y`, `DEBUG_INFO_BTF=y`, `zram`/`zstd`, `cgroups v2`, `DRM`, Wi-Fi modules, `nftables`, and namespace/seccomp sandboxing.
- **Initramfs:** Minimal static BusyBox `initramfs.cpio.zst` booting into `scar-initramfs:/#` and exposing `sched_ext`, `cgroups v2`, `zram0`, and `bpffs`.
- **ISO Image:** Hybrid BIOS + UEFI `scar-os-amd64.iso` (`< 150 MB` Phase 0 gate).
- **Automated Verification:** `.github/workflows/build-os.yml` boots `scar-os-amd64.iso` in headless QEMU under **both BIOS and UEFI (OVMF)** and asserts `-gintama`, `sched_ext`, `cgroup2`, `zram0`, `bpffs`, and clean ACPI `poweroff`.

---

## Repository Layout

```text
.
├── .github/workflows/build-os.yml   # Cloud CI build + QEMU BIOS/UEFI smoke test
├── kernel/
│   ├── version.env                  # Pinned Linux 6.12 LTS tarball + SHA-256
│   ├── scar.config                  # Curated x86_64 Kconfig fragment (-gintama)
│   └── patches/                     # Optional kernel patches
├── initramfs/
│   └── init                         # Phase 0 init script
├── init/                            # Phase 1: Custom Rust PID 1 (scar-init)
├── scheduler/                       # Phase 2: Custom sched_ext eBPF (scx_scar + scar-ctl)
├── rootfs-overlay/                  # Phase 3/4: Stripped debootstrap overlay & configs
├── scripts/
│   ├── build-kernel.sh              # Fetch, verify, configure, and build Linux 6.12
│   ├── build-initramfs.sh           # Build static BusyBox initramfs.cpio.zst
│   ├── make-iso.sh                  # Package hybrid BIOS+UEFI scar-os-amd64.iso
│   ├── smoke-test-qemu.sh           # Headless QEMU test runner
│   └── qemu_smoke.py                # Serial PTY BIOS/UEFI boot assertions
└── S.C.A.A.R.-OS-Blueprint/         # Original architecture & engineering blueprint docs
```

---

## Build & Test Workflow (GitHub Actions)

1. Push to `main` (or trigger `Build S.C.A.A.R. OS ISO` manually via `workflow_dispatch`).
2. Download the `scar-os-amd64-iso` artifact containing `scar-os-amd64.iso` and `SHA256SUMS`.
3. Optional local RAM boot test (zero virtual disk images needed):

```bash
qemu-system-x86_64 \
  -m 512M \
  -smp 2 \
  -cdrom scar-os-amd64.iso \
  -boot d \
  -vga virtio
```
