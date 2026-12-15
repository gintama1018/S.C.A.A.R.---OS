# System Architecture & Low-Level Design — DevForge OS

This document defines the end-to-end systems architecture of **DevForge OS**, from hardware power-on through kernel execution, `sched_ext` scheduling, Rust `PID 1` initialization, memory/I/O isolation, graphics compositing, and the cloud-backed build pipeline.

---

## 1. High-Level System Architecture

```text
+-----------------------------------------------------------------------------+
|                        USERSPACE (Ring 3)                                   |
|  +-----------------------+  +--------------------+  +--------------------+  |
|  |   Wayland Session     |  |  Developer Apps    |  |   forge-ctl CLI &  |  |
|  | (Sway/Labwc + Bar)    |  | Chromium (Wayland) |  |   Telemetry Daemon |  |
|  | [interactive.slice]   |  | VS Code / Term     |  |   (BPF Map Reader) |  |
|  +-----------+-----------+  +---------+----------+  +---------+----------+  |
|              |                        |                       |             |
|  +-----------v------------------------v-----------------------v----------+  |
|  |               forge-init (Custom Rust PID 1 Supervisor)               |  |
|  |  - Mounts /proc, /sys, /dev, cgroup2, bpffs                           |  |
|  |  - Configures zram (zstd) + tmpfs RAM caches + sysctl                 |  |
|  |  - Loads & supervises scx_devforge, seatd, NetworkManager, Compositor |  |
|  +------------------------------------+----------------------------------+  |
+---------------------------------------|-------------------------------------+
                                        | Syscalls / Netlink / BPF / DRM
+---------------------------------------v-------------------------------------+
|                     CUSTOM LINUX KERNEL 6.12+ (Ring 0)                      |
|  +-------------------------+  +----------------------+  +----------------+  |
|  |   sched_ext Subsystem   |  |  Memory & Block I/O  |  |  Hardware I/O  |  |
|  |  [scx_devforge eBPF]    |  |  - zram (zstd swap)  |  |  - DRM/KMS GPU |  |
|  |  - DSQ_INTERACTIVE      |  |  - tmpfs RAM caches  |  |  - NVMe / USB  |  |
|  |  - DSQ_DEVBUILD         |  |  - cgroups v2 mem/io |  |  - Wi-Fi / Eth |  |
|  |  - DSQ_BACKGROUND       |  |  - EEVDF Fallback    |  |  - nftables    |  |
|  +-------------------------+  +----------------------+  +----------------+  |
+-----------------------------------------------------------------------------+
|                  x86_64 HARDWARE / UEFI FIRMWARE / QEMU                     |
+-----------------------------------------------------------------------------+
```

---

## 2. Boot Chain Architecture

```text
[Power On / UEFI Firmware]
        |
        v
[Limine or GRUB2 EFI Bootloader]  (from Hybrid ISO / USB ESP partition)
        |  Loads compressed bzImage + initramfs.cpio.zst
        v
[Custom Linux 6.12+ Kernel]
        |  Initializes CPU, ACPI, PCIe, RAM, DRM framebuffer, USB/NVMe
        v
[Minimal initramfs (BusyBox/Rust switch_root)]
        |  Locates Live USB squashfs -> mounts overlayfs (RO squashfs + RW tmpfs)
        |  Executes switch_root -> hands off to /sbin/init
        v
[forge-init (Custom Rust PID 1)]
        |  1. Mounts virtual filesystems (/proc, /sys, /dev, /run, cgroup2, bpffs)
        |  2. Applies sysctl VM/network tuning
        |  3. Initializes /dev/zram0 (zstd, 50% RAM) & swapon
        |  4. Creates cgroups v2 hierarchy & attaches resource weights
        |  5. Loads scx_devforge eBPF scheduler into kernel
        |  6. Starts seatd -> NetworkManager -> Wayland Compositor (autologin dev user)
        v
[Ready Developer Desktop (< 3s userspace boot)]
```

### Live Overlay Filesystem Model
To guarantee zero risk to the host laptop's internal SSD while remaining fast:
- **Lowerdir (Read-Only):** `rootfs.squashfs` compressed with `zstd` (fast decompression, ~900 MB–1.1 GB on USB).
- **Upperdir (Read-Write):** `tmpfs` mounted in RAM (optional persistent partition mount if user passes `devforge.persist=LABEL` on kernel command line).
- **Result:** Every reboot returns to a clean, uncorrupted state unless persistence is explicitly enabled.

---

## 3. Custom `PID 1` Design (`forge-init` in Rust)

Written in safe, statically linked Rust (`x86_64-unknown-linux-musl` or minimal `glibc`) so it has zero external shared-library fragility at early boot.

### Core Responsibilities
1. **Early Filesystem Setup:**
   - Mount `devtmpfs` on `/dev`, `proc` on `/proc`, `sysfs` on `/sys`, `tmpfs` on `/run` and `/tmp`, `cgroup2` on `/sys/fs/cgroup`, and `bpf` on `/sys/fs/bpf`.
   - Enable controllers (`+cpu +io +memory +pids`) in `/sys/fs/cgroup/cgroup.subtree_control`.
2. **Memory & Storage Acceleration:**
   - Write `zstd` to `/sys/block/zram0/comp_algorithm`, size to 50% of `MemTotal`, run `mkswap` + `swapon -p 100 /dev/zram0`.
   - Pre-create `/tmp/chrome-cache` and `/tmp/build-cache` with proper permissions for the `dev` user.
3. **Deterministic Service Supervision:**
   - Maintains a lightweight declarative service table (no complex unit-file DAG parsing).
   - Starts `udevd` (or `mdevd`), `dbus-daemon`, `seatd`, `NetworkManager`, `scx_devforge_loader`, and the Wayland session.
   - Restarts crashed critical services with exponential backoff (capped to prevent boot loops).
4. **Signal & Zombie Management:**
   - Registers a `SIGCHLD` handler calling `waitpid(-1, ..., WNOHANG)` in a loop so orphaned processes never accumulate as zombies.
   - Handles `SIGTERM` / `SIGINT` / `SIGUSR1` (poweroff/reboot) by gracefully stopping children, syncing any persistent mounts, unloading `scx_devforge`, and invoking `reboot(LINUX_REBOOT_CMD_POWER_OFF)`.

---

## 4. `cgroups v2` Resource Isolation Hierarchy

Even with `scx_devforge` handling CPU scheduling in kernel space, `cgroups v2` provides hard **memory** and **I/O** protection that a CPU scheduler alone cannot enforce:

```text
/sys/fs/cgroup/
├── system.slice/          # forge-init, seatd, NetworkManager, udevd
│     cpu.weight = 100
│     memory.min = 128M
├── interactive.slice/     # Wayland compositor, focused terminal, VS Code UI, Chromium Browser/GPU proc
│     cpu.weight = 400
│     io.weight  = 400
│     memory.low = 1G      # Protected from aggressive page reclaim
├── devbuild.slice/        # Compilers, bundlers, Docker builds, test runners
│     cpu.weight = 200     # Boosted dynamically when user triggers Build-Max mode
│     io.weight  = 300
│     memory.high = 75%    # Prevents OOM-killing the compositor during huge C++/Rust links
└── bgbrowser.slice/       # Unfocused / idle Chromium renderer tabs
      cpu.weight = 20
      io.weight  = 50
      cgroup.freeze = 0    # Flipped to 1 automatically during Build-Max if enabled
```

---

## 5. Memory, Caching & VM Tuning

### Kernel `sysctl` Parameters (`/etc/sysctl.d/99-devforge.conf`)
- `vm.swappiness = 100` — Because swap is RAM-compressed `zram` (not slow SSD), aggressively compressing cold pages frees more uncompressed RAM for active page cache and builds.
- `vm.page-cluster = 0` — Disables multi-page swap readahead (ideal for random-access in-RAM `zram`).
- `vm.vfs_cache_pressure = 50` — Keeps directory/inode caches resident longer so `git status`, `grep`, and incremental builds stay instant.
- `vm.dirty_background_ratio = 5` and `vm.dirty_ratio = 10` — Flushes dirty pages smoothly instead of huge stalls.
- `fs.inotify.max_user_watches = 524288` — Prevents VS Code, Vite, and Webpack file-watcher limits from failing on large repositories.

### Chromium Hardware & Cache Profile (`/usr/local/bin/dev-chromium`)
Chromium is launched with a wrapper enforcing:
- Native Wayland backend (`--ozone-platform=wayland`)
- GPU acceleration (`--enable-gpu-rasterization`, `--enable-zero-copy`, `--enable-features=VaapiVideoDecoder,UseOzonePlatform`)
- RAM disk cache (`--disk-cache-dir=/tmp/chrome-cache`)
- Process tagging so the main browser/GPU processes run in `interactive.slice` while idle renderer processes can be tracked by `scx_devforge`.

---

## 6. Cloud CI/CD Build System (Zero Local Disk Bloat)

Compiling a custom Linux kernel + Buildroot rootfs + Chromium packages locally requires **25–40 GB** of build artifacts. DevForge OS separates **development** (laptop) from **compilation** (GitHub Actions):

```text
[Developer Laptop (< 2.5 GB used)]
  - Git repo: kernel config, Rust forge-init, eBPF scx_devforge, Buildroot overlay (< 20 MB)
  - QEMU binary (~400 MB)
  - Latest downloaded devforge-amd64.iso (~1.1 GB)
        |
        | git push
        v
[GitHub Actions Runner (ubuntu-latest, 14+ GB ephemeral scratch)]
  Job 1: Compile Custom Linux 6.12+ Kernel (cached via ccache/actions-cache)
  Job 2: Compile forge-init (Rust) + scx_devforge (clang/libbpf)
  Job 3: Assemble Rootfs (Buildroot/Debian-minimal hybrid) + SquashFS (zstd)
  Job 4: Package Hybrid UEFI/BIOS ISO (xorriso) + SHA-256 Checksum
  Job 5: Smoke-test ISO boot in headless QEMU (verify PID 1 + scx_devforge loaded)
        |
        v
[Artifact Download -> Flash to USB / Test in Local QEMU]
```
