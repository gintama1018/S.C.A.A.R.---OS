# Repository Scaffold & Cloud CI Starter — DevForge OS

Keep your local repository clean, modular, and strictly free of large binaries so total local disk usage stays **under 2.5 GB** (leaving 8–9 GB free on a 10–12 GB storage budget).

---

## 1. Directory Structure

```text
devforge-os/
├── .github/
│   └── workflows/
│       └── build-os.yml          # Automated cloud kernel + rootfs + ISO + QEMU test
├── docs/
│   ├── PRD.md
│   ├── SYSTEM_DESIGN.md
│   ├── SECURITY.md
│   ├── KERNEL_CONFIG_SPEC.md
│   ├── SCHED_EXT_DESIGN.md
│   ├── BENCHMARKS.md
│   └── JUDGE_QA_DEFENSE.md
├── kernel/
│   ├── devforge.config           # Linux 6.12+ Kconfig fragment
│   └── patches/                  # Optional custom kernel patches
├── init/                         # Custom Rust PID 1 (forge-init)
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/
│       ├── main.rs               # PID 1 entry, mounts, zram, signal/reaper loop
│       ├── cgroups.rs            # cgroups v2 hierarchy + weight enforcement
│       ├── supervisor.rs         # Service spawning & crash backoff
│       └── ipc.rs                # /run/forge-init.sock control server
├── scheduler/                    # Custom sched_ext eBPF scheduler (scx_devforge)
│   ├── Cargo.toml                # Userspace loader + forge-ctl CLI
│   ├── bpf/
│   │   ├── scx_devforge.bpf.c    # Ring-0 eBPF scheduler logic
│   │   └── common.h              # Shared config & telemetry structs
│   └── src/
│       ├── main.rs               # libbpf/scx loader daemon
│       └── ctl.rs                # `forge-ctl` CLI & status bar formatter
├── rootfs-overlay/               # Files copied directly into OS root filesystem
│   ├── etc/
│   │   ├── nftables.conf         # Default-deny firewall
│   │   ├── sysctl.d/
│   │   │   └── 99-devforge.conf  # VM / zram / BPF hardening tuning
│   │   └── sway/config           # Minimal Wayland config + Mod+Shift+D keybind
│   └── usr/local/bin/
│       ├── dev-chromium          # Wayland + GPU + /tmp/chrome-cache wrapper
│       └── devforge-bench        # Reproducible benchmark runner
├── scripts/
│   ├── build-kernel.sh           # Fetches & builds Linux 6.12+ with devforge.config
│   ├── build-rootfs.sh           # Builds minimal rootfs + overlays + SquashFS
│   ├── make-iso.sh               # Packages hybrid UEFI/BIOS bootable ISO
│   └── smoke-test-qemu.sh        # Headless CI boot verification script
├── .gitignore                    # Ignores *.iso, target/, build/, work/, linux-*
├── PLAN.txt
└── README.md
```

---

## 2. Starter `.gitignore` (Prevents Accidental Disk/Git Bloat)

```gitignore
*.iso
*.img
*.squashfs
*.tar.xz
*.tar.gz
build/
work/
out/
linux-*/
init/target/
scheduler/target/
```

---

## 3. Starter GitHub Actions Workflow (`.github/workflows/build-os.yml`)

```yaml
name: Build DevForge OS ISO

on:
  workflow_dispatch:
  push:
    branches: [ main ]

jobs:
  build-devforge:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Free extra runner disk space
        run: |
          sudo rm -rf /usr/share/dotnet /opt/ghc /usr/local/lib/android
          df -h

      - name: Install build dependencies
        run: |
          sudo apt-get update
          sudo apt-get install -y             build-essential bc bison flex libssl-dev libelf-dev dwarves             clang llvm libbpf-dev pkg-config             squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin mtools             qemu-system-x86 debootstrap zstd

      - name: Install Rust toolchain
        uses: dtolnay/rust-toolchain@stable

      - name: Cache Linux kernel source & build artifacts
        uses: actions/cache@v4
        with:
          path: |
            build/kernel-cache
            init/target
            scheduler/target
          key: devforge-build-${{ hashFiles('kernel/devforge.config', 'init/Cargo.lock', 'scheduler/Cargo.lock') }}

      - name: Build custom Linux 6.12+ kernel
        run: bash scripts/build-kernel.sh

      - name: Build Rust PID 1 (forge-init) & scx_devforge
        run: |
          (cd init && cargo build --release)
          (cd scheduler && cargo build --release)

      - name: Assemble rootfs & hybrid UEFI ISO
        run: |
          sudo bash scripts/build-rootfs.sh
          sudo bash scripts/make-iso.sh
          sha256sum out/devforge-amd64.iso > out/SHA256SUMS

      - name: Headless QEMU Boot Smoke Test
        run: bash scripts/smoke-test-qemu.sh out/devforge-amd64.iso

      - name: Upload Bootable ISO Artifact
        uses: actions/upload-artifact@v4
        with:
          name: devforge-amd64-iso
          path: |
            out/devforge-amd64.iso
            out/SHA256SUMS
          retention-days: 7
```

---

## 4. Local Testing Command (Zero Virtual Disk Space)

Once you download `devforge-amd64.iso` from GitHub Actions (~1.1 GB):

```bash
# Test directly from ISO in RAM (no .qcow2 or .vdi disk image needed)
qemu-system-x86_64   -m 4096   -smp 4   -cdrom devforge-amd64.iso   -boot d   -vga virtio   -display default,gl=on
```

Add `-enable-kvm` on Linux (or `-accel whpx` on Windows with Hyper-V Platform enabled) for near-native speed.
