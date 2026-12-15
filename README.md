# S.C.A.A.R. OS — Scheduler-Controlled Adaptive Runtime

**By Team Gintama**

**S.C.A.A.R. OS** is a purpose-built, no-shortcut `x86_64` developer operating system built around a custom Linux 6.12 LTS kernel (`-gintama`), a custom Rust `PID 1` init/supervisor (`scar-init`), an in-kernel `sched_ext` eBPF CPU scheduler (`scx_scar`), a control CLI (`scar-ctl`), and a stripped `debootstrap` Debian-minimal Wayland + Chromium + developer toolchain root filesystem.

> **Local Disk Budget Discipline:** All heavy compilation (Linux kernel, Rust musl builds, `debootstrap` rootfs, SquashFS, ISO assembly, and headless QEMU smoke tests) executes inside GitHub Actions. Local disk usage stays under **2.5 GB**.

---

## Current Status: Phase 3 (Wayland Desktop, Mesa/Vulkan GPU & Wi-Fi Drivers)

- **Kernel:** Linux 6.12.122 LTS (`CONFIG_LOCALVERSION="-gintama"`), SHA-256 verified from `kernel.org`, `1000 Hz`, `PREEMPT`, `CONFIG_SCHED_CLASS_EXT=y`, `DEBUG_INFO_BTF=y`, `zram`/`zstd`, `cgroups v2`, `DRM` (`i915`, `xe`, `amdgpu`, `virtio-gpu`, `simpledrm`), Wi-Fi modules (`iwlwifi`, `rtw88`, `rtw89`, `ath10k`, `ath11k`), `nftables`, and namespace/seccomp sandboxing.
- **PID 1 (`scar-init`):** Statically linked Rust binary (`x86_64-unknown-linux-musl`) mounted as `/sbin/scar-init` (`/sbin/init -> /sbin/scar-init`). Initializes virtual filesystems, `udev` coldplug, `/dev/zram0` (`zstd`), `sysctl`, `cgroups v2` slices, default-deny `nftables`, `scx_scar`, `dbus`, `seatd`, `NetworkManager`, dual consoles (`tty1` Wayland `dev` session + `ttyS0` root serial), and `/run/scar-init.sock` allowlisted IPC.
- **Scheduler (`scx_scar` + `scar-ctl`):** Custom Linux 6.12 `sched_ext` eBPF scheduler (`ops.name = "scar"`, `timeout_ms = 5000` watchdog fallback to EEVDF) with `DSQ_INTERACTIVE` (2 ms + `SCX_KICK_PREEMPT`), `DSQ_DEVBUILD` (10 ms), `DSQ_BACKGROUND` (4 ms + anti-starvation deadline), and unprivileged IPC fallback for `dev`.
- **Graphics, Wireless & Desktop:** Stripped Debian `bookworm` (`systemd` excluded) with Mesa GL/EGL/Vulkan/VA-API, `firmware-{iwlwifi,realtek,atheros,amd-graphics}`, `NetworkManager` (`nmtui`/`nmcli`), `seatd`, `sway` (`Mod+Shift+D` toggles `auto <-> build-max`), `foot` terminal, and `waybar` wired to `/usr/local/bin/scar-statusbar`.
- **ISO Image:** Hybrid BIOS + UEFI `scar-os-amd64.iso` (`< 1.2 GB` gate, GRUB dual console output on VGA + serial).
- **Automated Verification:** `.github/workflows/build-os.yml` boots `scar-os-amd64.iso` in headless QEMU (`-vga virtio`) under **both BIOS and UEFI (OVMF)** and asserts `PID 1 == scar-init`, `sched_ext/root/ops == scar`, `scar-ctl` (root & `dev`), `systemd-udevd`, `NetworkManager`, `dbus`, `seatd`, `/dev/dri/card0`, Mesa DRI + Wi-Fi firmware, live `sway` Wayland compositor, and clean `/sbin/poweroff`.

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
