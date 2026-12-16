# S.C.A.A.R. OS — Scheduler-Controlled Adaptive Runtime

**Team Gintama**

**S.C.A.A.R. OS** is a purpose-built `x86_64` developer operating system engineered from first principles around a curated mainline **Linux 6.12 LTS** kernel (`6.12.122-gintama`), a custom statically linked **Rust `PID 1`** supervisor (`scar-init`), an in-kernel **`sched_ext` eBPF CPU scheduler** (`scx_scar`), a control and telemetry utility (`scar-ctl`), and a stripped **Debian `bookworm`** (`--variant=minbase`) Wayland desktop root filesystem with **zero `systemd` PID 1** runtime.

---

## Table of Contents

1. [Problem Statement & Architectural Approach](#1-problem-statement--architectural-approach)
2. [System Architecture](#2-system-architecture)
3. [Custom Linux 6.12 Kernel (`6.12.122-gintama`)](#3-custom-linux-612-kernel-612122-gintama)
4. [In-Kernel `sched_ext` CPU Scheduler (`scx_scar`) & `scar-ctl`](#4-in-kernel-sched_ext-cpu-scheduler-scx_scar--scar-ctl)
5. [Custom Rust `PID 1` (`scar-init`) & Boot Chain](#5-custom-rust-pid-1-scar-init--boot-chain)
6. [`cgroups v2` Resource Hierarchy](#6-cgroups-v2-resource-hierarchy)
7. [Security, Firewall & Privilege Boundaries](#7-security-firewall--privilege-boundaries)
8. [Graphics, Wireless Firmware & Wayland Desktop](#8-graphics-wireless-firmware--wayland-desktop)
9. [Cloud CI/CD Pipeline & Automated QEMU Verification](#9-cloud-cicd-pipeline--automated-qemu-verification)
10. [Booting & Testing `scar-os-amd64.iso` Locally](#10-booting--testing-scar-os-amd64iso-locally)
11. [Repository Structure](#11-repository-structure)
12. [Engineering Roadmap & Current Status](#12-engineering-roadmap--current-status)

---

## 1. Problem Statement & Architectural Approach

Modern software development workflows place two competing classes of workloads on the same workstation simultaneously:

1. **Latency-sensitive interactive tasks:** Wayland compositor frame submission, terminal input, text editors, and foreground browser rendering.
2. **Throughput-intensive batch tasks:** Parallel C/C++/Rust compilation (`cc1`, `cc1plus`, `rustc`, `cargo`, `ld`, `lld`), JavaScript bundling (`node`, `vite`, `webpack`), and test suites.

General-purpose desktop distributions rely on monolithic init daemons, background telemetry/indexing services, disk-backed swap defaults, and general-purpose CPU scheduling heuristics that allow parallel build queues to induce UI input jitter and memory reclaim stalls.

S.C.A.A.R. OS addresses these at the kernel and `PID 1` boundary rather than through periodic userspace polling scripts:

- **Kernel-space microsecond scheduling (`sched_ext`):** `scx_scar` classifies runnable tasks in O(1) via `cgroup_tier_map` and `exec`-time binary tagging inside Linux 6.12's `sched_ext` framework, preempting batch cores immediately (`SCX_KICK_PREEMPT`) when interactive tasks wake up.
- **Deterministic Rust `PID 1` (`scar-init`):** Replaces `systemd` with a static-PIE `x86_64-unknown-linux-musl` binary that mounts kernel virtual filesystems, tunes VM `sysctl` parameters, activates compressed RAM swap (`/dev/zram0` with `zstd`), establishes four `cgroups v2` slices, loads a default-deny `nftables` ruleset, supervises core daemons, and exposes an allowlisted Unix control socket (`/run/scar-init.sock`).
- **Ephemeral Live Overlay Rootfs:** Boots read-only `zstd`-compressed `rootfs.squashfs` layered under a RAM-backed `tmpfs` `overlayfs` without auto-mounting or modifying host internal drives.
- **Cloud-first Build Discipline:** Kernel compilation, eBPF CO-RE builds, `debootstrap` rootfs assembly, hybrid ISO generation, and headless BIOS/UEFI QEMU smoke tests all execute in GitHub Actions, keeping local repository storage lightweight.

---

## 2. System Architecture

```text
+------------------------------------------------------------------------------+
|                            USERSPACE (Ring 3)                                |
|                                                                              |
|  +-------------------------+  +-------------------+  +--------------------+  |
|  |   Wayland Desktop (dev) |  |  CLI & Telemetry  |  |  System Daemons    |  |
|  |   - sway compositor     |  |  - scar-ctl       |  |  - systemd-udevd   |  |
|  |   - waybar status bar   |  |  - scar-statusbar |  |  - dbus-daemon     |  |
|  |   - foot terminal       |  |  - nmtui / nmcli  |  |  - seatd           |  |
|  |   [interactive.slice]   |  |                   |  |  - NetworkManager  |  |
|  +------------+------------+  +---------+---------+  +---------+----------+  |
|               |                         |                      |             |
|               +-------------------------+----------------------+             |
|                                         |                                    |
|  +--------------------------------------v---------------------------------+  |
|  |                  scar-init (Static Rust PID 1, system.slice)           |  |
|  |  - Virtual mounts: /proc, /sys, /dev, devpts, /dev/shm, /run, /tmp     |  |
|  |  - cgroups v2 (cpu, io, memory, pids) + bpffs (/sys/fs/bpf)            |  |
|  |  - zram0 (zstd, 50% RAM, priority 100) + sysctl VM/BPF hardening       |  |
|  |  - nftables default-deny policy + udev coldplug + scx_scar supervision |  |
|  |  - Allowlisted IPC server: /run/scar-init.sock (0660 root:scar)        |  |
|  +--------------------------------------+---------------------------------+  |
+-----------------------------------------|------------------------------------+
                                          | syscalls / netlink / BPF / DRM
+-----------------------------------------v------------------------------------+
|                   CUSTOM LINUX KERNEL 6.12.122-gintama (Ring 0)              |
|                                                                              |
|  +------------------------------+  +------------------+  +----------------+  |
|  |     sched_ext Subsystem      |  | Memory & Storage |  | Hardware & Net |  |
|  |  scx_scar (ops.name="scar")  |  | - zram + zstd    |  | - i915/xe/amd  |  |
|  |  - DSQ_INTERACTIVE (2 ms)    |  | - tmpfs caches   |  | - virtio-gpu   |  |
|  |  - DSQ_DEVBUILD    (10 ms)   |  | - squashfs       |  | - simpledrm    |  |
|  |  - DSQ_BACKGROUND  (4 ms)    |  | - overlayfs      |  | - iwlwifi/ath  |  |
|  |  - EEVDF Watchdog  (5000 ms) |  | - cgroups v2     |  | - nftables     |  |
|  +------------------------------+  +------------------+  +----------------+  |
+------------------------------------------------------------------------------+
|                  x86_64 Hardware / UEFI OVMF / SeaBIOS / QEMU                |
+------------------------------------------------------------------------------+
```

---

## 3. Custom Linux 6.12 Kernel (`6.12.122-gintama`)

The kernel is built in [scripts/build-kernel.sh](scripts/build-kernel.sh) from a SHA-256 verified mainline tarball pinned in [kernel/version.env](kernel/version.env) by merging [kernel/scar.config](kernel/scar.config) onto `x86_64_defconfig` via `merge_config.sh` + `olddefconfig`, followed by an automated config audit that aborts if any mandatory option is dropped.

| Subsystem | Enabled Kconfig Highlights | Role in S.C.A.A.R. OS |
| :--- | :--- | :--- |
| **Kernel Identity** | `CONFIG_LOCALVERSION="-gintama"` | Explicit release string `6.12.122-gintama` |
| **Extensibility & BPF** | `CONFIG_SCHED_CLASS_EXT=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_PAHOLE_HAS_SPLIT_BTF=y`, `CONFIG_BPF_LSM=y`, `CONFIG_FTRACE=y` | Enables `sched_ext` schedulers and exact CO-RE `vmlinux.h` BTF type generation |
| **Preemption & Timers** | `CONFIG_PREEMPT=y`, `CONFIG_PREEMPT_DYNAMIC=y`, `CONFIG_HZ_1000=y`, `CONFIG_NO_HZ_IDLE=y`, `CONFIG_HIGH_RES_TIMERS=y`, `CONFIG_X86_INTEL_PSTATE=y`, `CONFIG_X86_AMD_PSTATE=y` | 1 ms tick resolution and full kernel preemption for interactive responsiveness |
| **Memory & Live Root** | `CONFIG_ZRAM=y`, `CONFIG_ZRAM_DEF_COMP_ZSTD=y`, `CONFIG_TMPFS_POSIX_ACL=y`, `CONFIG_OVERLAY_FS=y`, `CONFIG_SQUASHFS=y`, `CONFIG_SQUASHFS_ZSTD=y`, `CONFIG_BLK_DEV_LOOP=y` | RAM-compressed `zram` swap and live `squashfs` + `tmpfs` `overlayfs` mounting |
| **Resource Control** | `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_BLK_CGROUP=y`, `CONFIG_CGROUP_SCHED=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_CGROUP_FREEZER=y`, `CONFIG_CPUSETS=y`, `CONFIG_PSI=y` | Unified `cgroups v2` CPU/I/O/memory weights and `bgbrowser.slice` freezing |
| **Graphics, Storage & Net** | `CONFIG_DRM_I915=m`, `CONFIG_DRM_XE=m`, `CONFIG_DRM_AMDGPU=m`, `CONFIG_DRM_VIRTIO_GPU=y`, `CONFIG_DRM_SIMPLEDRM=y`, `CONFIG_IWLWIFI=m`, `CONFIG_IWLMVM=m`, `CONFIG_RTW88=m`, `CONFIG_RTW89=m`, `CONFIG_ATH10K=m`, `CONFIG_ATH11K=m`, `CONFIG_R8169=m`, `CONFIG_E1000E=m`, `CONFIG_SND_HDA_INTEL=m` | Laptop GPU DRM/KMS, Wi-Fi/Ethernet adapters, NVMe/USB/UAS storage, HDA audio |
| **Security & Sandboxing** | `CONFIG_USER_NS=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_NF_TABLES=y`, `CONFIG_NF_TABLES_INET=y`, `CONFIG_NFT_CT=y`, `CONFIG_RANDOMIZE_BASE=y`, `CONFIG_STRICT_KERNEL_RWX=y`, `CONFIG_STACKPROTECTOR_STRONG=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` | KASLR, W^X kernel/module memory, connection-tracked `nftables`, browser sandboxing |
| **Removed Legacy Bloat** | Disabled `HAMRADIO`, `CAN`, `INFINIBAND`, `ISDN`, `FDDI`, `CEPH_FS`, `CIFS`, `NFS_FS`, `XFS_FS`, `BTRFS_FS`, `MEDIA_SUPPORT`, `SOUND_OSS_CORE` | Cuts compile time, `bzImage` footprint, and unused kernel attack surface |

---

## 4. In-Kernel `sched_ext` CPU Scheduler (`scx_scar`) & `scar-ctl`

The scheduler components live under [scheduler/](scheduler/) and are compiled by [scripts/build-scheduler.sh](scripts/build-scheduler.sh). To guarantee struct-offset fidelity and zero host `libbpf` drift, CI builds `bpftool` directly from the extracted Linux `6.12.122` source tree, dumps `vmlinux.h` from `build/kernel-obj/vmlinux` via `bpftool btf dump file ... format c`, compiles [scx_scar.bpf.c](scheduler/bpf/scx_scar.bpf.c) with `clang -target bpf -mcpu=v3`, generates `scx_scar.skel.h`, and statically links the loader ([scx_scar.c](scheduler/src/scx_scar.c)) against `bpftool`'s `libbpf v1.5` archive.

### Dispatch Queue (DSQ) Topology & Scheduling Policy

| Dispatch Queue | Default Slice | Mode Modifiers (`build-max` / `battery`) | Scheduling & Preemption Behavior |
| :--- | :--- | :--- | :--- |
| `DSQ_INTERACTIVE` (`1`) | `2 ms` | `2 ms` (`auto`, `build-max`) / `4 ms` (`battery`) | Drained first in `scar_dispatch`; triggers immediate `SCX_KICK_PREEMPT` on wakeup when any core runs a lower tier (suppressed in `battery` mode to limit wakeups). |
| `DSQ_DEVBUILD` (`2`) | `10 ms` | `20 ms` (`build-max`) / `20 ms` (`battery`) | Longer quanta reduce cache and TLB thrashing across parallel compiler/linker/bundler invocations. |
| `DSQ_BACKGROUND` (`3`) | `4 ms` | `2 ms` (`build-max`) / `8 ms` (`battery`) | Drained after interactive and build queues, gated by a `100 ms` (`SCAR_BG_STARVATION_NS`) anti-starvation deadline so tasks never trip the `5000 ms` `sched_ext` watchdog. |

### Classification & Pinned BPF Maps (`/sys/fs/bpf/scar/`)

1. **Primary O(1) Classification:** `scar_enqueue` fetches the task's cgroup (`scx_bpf_task_cgroup`, released immediately via `bpf_cgroup_release`) and looks up `cgrp->kn->id` in `cgroup_tier_map`, which is seeded by `scx_scar` and synchronized by `scar-init` (`system.slice` -> `INTERACTIVE`, `interactive.slice` -> `INTERACTIVE`, `devbuild.slice` -> `DEVBUILD`, `bgbrowser.slice` -> `BACKGROUND`).
2. **Secondary `exec`-Time Tagging:** Tracepoint `tp_btf/sched_process_exec` tags task storage (`task_ctx_map`) once per `execve` without string scanning in `enqueue`:
   - Build tools -> `SCAR_TIER_DEVBUILD`: `cc1`, `cc1plus`, `rustc`, `cargo`, `node`, `vite`, `webpack`, `ld`, `lld`, `ld.lld`.
   - Interactive tools -> `SCAR_TIER_INTERACTIVE`: `sway`, `labwc`, `foot`, `scar-ctl`.
3. **Interactive Burst Heuristic:** Tasks in `scar_stopping` that block voluntarily (`!runnable`) after running less than `500 us` receive `burst_boost = 1` for their next wakeup.
4. **Idle CPU Fast-Path:** `scar_select_cpu` uses `scx_bpf_select_cpu_dfl` and dispatches directly to `SCX_DSQ_LOCAL` when an idle CPU is available.
5. **Watchdog & Safety:** `scar_ops.timeout_ms = 5000U` plus `UEI_DEFINE` / `UEI_RECORD` user exit diagnostics ensure Linux automatically reverts to EEVDF on stall or `SysRq + S`.

| Pinned Map (`/sys/fs/bpf/scar/...`) | BPF Map Type | Schema & Purpose |
| :--- | :--- | :--- |
| `cgroup_tier_map` | `BPF_MAP_TYPE_HASH` (`1024`) | `u64 cgroup_id -> u8 tier` (`1=interactive`, `2=devbuild`, `3=background`) |
| `scar_cfg` | `BPF_MAP_TYPE_ARRAY` (`1`) | `struct scar_config`: live `mode` (`0=auto`, `1=build-max`, `2=battery`), tier slices, and `bg_starvation_ns` |
| `scar_stats` | `BPF_MAP_TYPE_PERCPU_ARRAY` (`1`) | `struct scar_stats`: per-CPU counters for tier enqueues, local fast-path hits, preemption kicks, total dispatches, anti-starvation dispatches, and `exec` tags |

### `scar-ctl` CLI Reference

Built as a static-PIE `x86_64-unknown-linux-musl` binary ([scheduler/src/main.rs](scheduler/src/main.rs)) installed at `/usr/bin/scar-ctl`:

- `scar-ctl status [--json]`: Reports `sched_ext.state`, `sched_ext.ops`, active `scar.mode`, slice timings, `bgbrowser.slice` freeze state, and `/run/scar-init.sock` connectivity.
- `scar-ctl mode <auto|build-max|battery>`: Updates `/sys/fs/bpf/scar/scar_cfg` live and freezes `bgbrowser.slice` (`cgroup.freeze = 1`) in `build-max` mode (unfreezing in `auto` / `battery`).
- `scar-ctl stats [--watch] [--interval <sec>] [--count <n>]`: Aggregates per-CPU counters across `/sys/fs/bpf/scar/scar_stats` and optionally streams live `+disp/s` and `+kicks/s` throughput deltas.
- `scar-ctl bench [--quick]`: Self-contained benchmark reporting RAM/`zram0` baseline, idle vs `devbuild.slice`-saturated `2 ms` wakeup latency (`min/p50/p95/p99/max` microseconds via `CLOCK_MONOTONIC`), and parallel C build duration (`gcc`/`make` in `devbuild.slice`).
- `scar-ctl audit [--json]` (also invoked via `/usr/local/bin/scar-audit`): Runs a 9-point runtime security audit checking `PID 1 == scar-init`, active `scx_scar`, BPF/kernel `sysctl` hardening, `nftables` default-drop policy, `/run/scar-init.sock` permissions, unprivileged `dev` + user namespaces, isolated host disks, and active `/dev/zram0`.
- `scar-ctl run <build|bg|interactive> <cmd...>`: Attaches the process to `devbuild.slice`, `bgbrowser.slice`, or `interactive.slice` via `/run/scar-init.sock` before `exec`ing the command (`/usr/local/bin/scar-build` wraps `scar-ctl run build`).
- **Unprivileged Access:** When invoked by the desktop user `dev` (`EACCES` on pinned BPF maps), `scar-ctl` transparently routes allowlisted `SCHED_STATUS`, `SCHED_STATS`, `SET_MODE`, and `ATTACH_*` commands through `/run/scar-init.sock`.

---

## 5. Custom Rust `PID 1` (`scar-init`) & Boot Chain

1. **Bootloader (`GRUB2` hybrid BIOS + UEFI):** Built by [scripts/make-iso.sh](scripts/make-iso.sh) with `serial --unit=0 --speed=115200`, `terminal_input console serial`, `terminal_output console serial`, and kernel parameters `console=tty0 console=ttyS0,115200`.
2. **Early Initramfs ([initramfs/init](initramfs/init)):** BusyBox-based `initramfs.cpio.zst` polls `/dev/sr*`, `/dev/sd*`, `/dev/vd*`, and `/dev/nvme*` for volume label `SCAR_LIVE` (checking ISO9660 PVD and `blkid`), loop-mounts `/live/rootfs.squashfs`, layers a 50% RAM `tmpfs` `overlayfs` at `/mnt/root`, moves `/dev` and `/live/*` mounts cleanly, and executes `exec switch_root /mnt/root /sbin/scar-init`.
3. **Rust `PID 1` ([init/src/main.rs](init/src/main.rs)):** Statically linked `x86_64-unknown-linux-musl` binary installed at `/sbin/scar-init` (`/sbin/init`, `/sbin/poweroff`, `/sbin/reboot`, `/sbin/halt` symlinked to `/sbin/scar-init`):
   - Sets process name via `prctl(PR_SET_NAME, "scar-init")`.
   - Mounts `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/run`, `/tmp` (`size=25%`), `/sys/fs/cgroup` (`cgroup2` with `nsdelegate`), and `/sys/fs/bpf` (`bpf`), creating `/run/user/1000` (`0700 dev:dev`), `/tmp/chrome-cache`, and `/tmp/build-cache`.
   - Applies [99-scar.conf](rootfs-overlay/etc/sysctl.d/99-scar.conf): `vm.swappiness=100`, `vm.page-cluster=0`, `vm.vfs_cache_pressure=50`, `vm.dirty_background_ratio=5`, `vm.dirty_ratio=10`, `fs.inotify.max_user_watches=524288`, `kernel.unprivileged_bpf_disabled=1`, `net.core.bpf_jit_harden=2`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`.
   - Initializes `/dev/zram0` (`zstd` compression, 50% of physical RAM, `mkswap`, `swapon -p 100`).
   - Triggers `systemd-udevd` + `udevadm trigger/settle` hardware coldplug (without `systemd` as PID 1), waits for `scx_scar` readiness and syncs `cgroup_tier_map` (automatically resetting and re-syncing `cgroup_tier_map` whenever `scx_scar` respawns after EEVDF watchdog/SysRq fallback), then launches `dbus-daemon --system`, `seatd -g seat`, `NetworkManager --no-daemon`, `chronyd -d`, dual console `agetty` (`ttyS0` as `root`, `tty1` as `dev`), reconciles compiler/background-renderer cgroup placement across `interactive.slice` -> `devbuild.slice` / `bgbrowser.slice`, reaps all zombies via `signalfd` (`SIGCHLD`), and executes clean shutdown sequences.

### `/run/scar-init.sock` Allowlisted IPC Commands

Socket permissions are `0660 root:scar`, permitting member `dev` to invoke allowlisted controls while keeping `CAP_BPF` and root cgroup writes inside `PID 1`:

- `STATUS`, `POWEROFF`, `REBOOT`, `HALT`
- `FREEZE_BG`, `UNFREEZE_BG`, `SYNC_TIERS`
- `SCHED_STATUS`, `SCHED_STATS`, `SET_MODE <auto|build-max|battery>`
- `ATTACH_BUILD <pid>`, `ATTACH_BGBROWSER <pid>`, `ATTACH_INTERACTIVE <pid>` (verified via `SO_PEERCRED` UID ownership)

---

## 6. `cgroups v2` Resource Hierarchy

Configured at boot in [init/src/cgroups.rs](init/src/cgroups.rs) after enabling `+cpu +io +memory +pids` in `/sys/fs/cgroup/cgroup.subtree_control`:

```text
/sys/fs/cgroup/
├── system.slice/          cpu.weight=100   memory.min=min(128 MiB, 25% RAM)
├── interactive.slice/     cpu.weight=400   io.weight=400   memory.low=clamp(25% RAM, 64 MiB..1 GiB)
├── devbuild.slice/        cpu.weight=200   io.weight=300   memory.high=75% RAM
└── bgbrowser.slice/       cpu.weight=20    io.weight=50    cgroup.freeze=0 (1 in build-max mode)
```

---

## 7. Security, Firewall & Privilege Boundaries

- **Non-Systemd Rootfs Enforcement:** [build-rootfs.sh](scripts/build-rootfs.sh) installs `/etc/apt/preferences.d/00-no-systemd` (`Pin-Priority: -1` for `systemd`, `systemd-sysv`, `libpam-systemd`), asserts `/lib/systemd/systemd` is absent and `dpkg-query` shows neither `systemd` nor `systemd-sysv` installed, strips `pam_elogind.so`/`pam_systemd.so` from PAM, and removes `org.freedesktop.login1*.service` / `org.freedesktop.elogind*.service` D-Bus activation files.
- **Default-Deny Inbound Firewall ([nftables.conf](rootfs-overlay/etc/nftables.conf)):** Loaded at boot by `scar-init` before `NetworkManager` starts. `input` and `forward` chains default to `policy drop;` allowing only loopback (`lo`), `ct state established,related`, DHCPv4 offers (`udp sport 67 udp dport 68`), ICMP echo-request, and IPv6 ICMP (`netbase` installed).
- **Least Privilege & Hardening:** The Wayland desktop session runs unprivileged as `dev` (UID `1000`, groups `scar,seat,video,render,input,audio,netdev,sudo`). `kernel.unprivileged_bpf_disabled = 1` prevents arbitrary user BPF loading.
- **Static Userspace Control Plane:** `scar-init`, `scx_scar`, and `scar-ctl` are verified via `readelf -lW` / `readelf -dW` during build to carry zero `INTERP` or `NEEDED` dynamic dependencies.
- **Host Storage Isolation:** Live ISO boots never auto-mount internal NVMe/SATA partitions.

---

## 8. Graphics, Browser, Dev Toolchain & Wayland Desktop

- **Graphics, Audio & Desktop Essentials:** Debian `bookworm` packages `libgl1-mesa-dri`, `libegl-mesa0`, `libgbm1`, `libgles2`, `mesa-vulkan-drivers`, `mesa-va-drivers`, `libdrm2`, `fonts-dejavu-core`, `adwaita-icon-theme`, `hicolor-icon-theme`, `xdg-utils`, PipeWire (`pipewire`, `pipewire-alsa`, `pipewire-pulse`, `wireplumber`, `pavucontrol`, `pulseaudio-utils`) via [scar-audio-session](rootfs-overlay/usr/local/bin/scar-audio-session), plus native Wayland/GTK3 desktop tools: `thunar` (file manager), `galculator` + `bc` (calculator), `gsimplecal` + `ncal` (calendar), `mako-notifier` + `notify-send`, `wdisplays` (display layout), `imv` (image viewer), `mousepad` (text editor), `xarchiver`/`unzip`/`zip`, and `swaylock` (default timezone `Asia/Kolkata`, configurable live via `scar-settings`).
- **Wireless & Time Sync:** `network-manager` (`nmtui`, `nmcli`), `wpasupplicant`, `wireless-tools`, `iw`, `rfkill`, `chrony`, plus `contrib non-free-firmware` packages `firmware-iwlwifi`, `firmware-realtek`, `firmware-atheros`, and `firmware-amd-graphics`.
- **Chromium & Developer Toolchain:** Sandboxed `chromium` wrapped by [scar-chromium](rootfs-overlay/usr/local/bin/scar-chromium) (`dev-chromium` symlink; `--ozone-platform=wayland`, `--disk-cache-dir=/tmp/chrome-cache`, hardware GPU flags on Intel/AMD), `git`, `build-essential`, `cmake`, `python3`, `nodejs`, `npm`, `ripgrep`, `neovim`, `tmux`, `curl`, `openssh-client`, and `ca-certificates`.
- **Compositor & Telemetry ([sway/config](rootfs-overlay/home/dev/.config/sway/config), [waybar/config](rootfs-overlay/home/dev/.config/waybar/config), [mako/config](rootfs-overlay/home/dev/.config/mako/config), [foot.ini](rootfs-overlay/home/dev/.config/foot/foot.ini), [fuzzel.ini](rootfs-overlay/home/dev/.config/fuzzel/fuzzel.ini)):**
  - `dev` autologins on `tty1`, sets Wayland-native environment variables (`LIBSEAT_BACKEND=seatd`, `GDK_BACKEND=wayland`, `QT_QPA_PLATFORM=wayland`), selects hardware GLES2 on Intel (`0x8086`) / AMD (`0x1002`) DRM devices or `WLR_RENDERER=pixman` + `WLR_NO_HARDWARE_CURSORS=1` on virtual QEMU DRM, and starts `dbus-run-session -- sway` alongside `mako`.
  - Top `waybar` status bar polls [scar-statusbar](rootfs-overlay/usr/local/bin/scar-statusbar) (`SCAR[scar:auto] <ram> z:<zram> d:<disp> k:<kicks>`) and [scar-volumebar](rootfs-overlay/usr/local/bin/scar-volumebar) (`Vol ...%`, clickable to `pavucontrol`), plus clickable `network` (`nmtui`), `cpu`, `battery`, `clock` (`{:%d %b %H:%M}` with calendar tooltip + click `gsimplecal`), `[Cfg]` ([scar-settings](rootfs-overlay/usr/local/bin/scar-settings)), and `[Pwr]` ([scar-power](rootfs-overlay/usr/local/bin/scar-power)).

| Shortcut / Action | Command Executed | Effect |
| :--- | :--- | :--- |
| `Alt + Return` | `foot` | Opens Wayland terminal (`Mod1` prevents Windows QEMU shortcut interception) |
| `Alt + D` | `fuzzel` | Opens Wayland application launcher |
| `Alt + B` | `/usr/local/bin/scar-chromium` | Launches Wayland-native sandboxed Chromium (`/tmp/chrome-cache`) |
| `Alt + F` | `thunar` | Opens GUI File Manager |
| `Alt + K` | `galculator` | Opens GUI Scientific/Standard Calculator |
| `Alt + C` | `/usr/local/bin/scar-settings` | Opens Settings menu (Wi-Fi, Audio, Displays, Timezone, Mode, Audit, Apps) |
| `Alt + P` / `Alt + L` | `/usr/local/bin/scar-power` / `swaylock` | Opens Power menu or locks screen |
| `Alt + Shift + D` (or `Super + Shift + D` / bar badge) | `/usr/local/bin/scar-toggle-mode` | Toggles `auto <-> build-max` with toast notification |
| `Alt + N` | `foot -T "S.C.A.A.R. Wi-Fi (nmtui)" nmtui` | Opens NetworkManager Wi-Fi TUI |
| `Alt + Shift + S` / `Print` | `grim` + `slurp` + `wl-copy` | Captures region to clipboard or full screen to `/tmp/` |
| `XF86Brightness` / `XF86Audio*` | `brightnessctl` / `wpctl` | Hardware backlight and PipeWire volume control |
| `Alt + Shift + Q` / `Alt + Shift + E` | `kill` / `exit` | Closes focused window or exits Sway session |

---

## 9. Cloud CI/CD Pipeline & Automated QEMU Verification

Every push to `main` or manual dispatch of [build-os.yml](.github/workflows/build-os.yml) builds the complete OS in `ubuntu-24.04` with `ccache` + Cargo caching and validates the resulting `out/scar-os-amd64.iso` (`< 1.2 GB` ISO gate) using [scripts/qemu_smoke.py](scripts/qemu_smoke.py) under **both BIOS (SeaBIOS) and UEFI (OVMF)** with `-vga virtio`:

- Confirms kernel release ends with `-gintama` and `PID 1` (`ps -p 1 -o comm=`) is `scar-init`.
- Verifies `/dev/zram0` swap, `cgroup2`, `bpffs`, `overlay`, all 4 cgroup slices, `/run/scar-init.sock`, `nftables` `policy drop;`, and absence of `/lib/systemd/systemd`.
- Verifies `/sys/kernel/sched_ext/state == enabled`, `/sys/kernel/sched_ext/root/ops == scar`, `scar-ctl status`, live mode switching (`build-max` setting `bgbrowser.slice/cgroup.freeze == 1`, `battery`, `auto`), and `scar-ctl stats` (`--watch` delta reporting).
- Verifies dual consoles (`tty0` + `ttyS0` + `tty1`), `systemd-udevd`, `NetworkManager`, `chronyd`, `pipewire`, `dbus`, `seatd`, `/dev/dri/card0`, unprivileged `dev` `scar-ctl status --json`, `scar-statusbar`, Mesa `*_dri.so` + `iwlwifi` firmware, running `sway`, `scar-chromium` Wayland/sandbox flags + unprivileged `unshare -Ur`, `gcc` + `node` execution, `scar-build` -> `devbuild.slice` cgroup placement, and clean `/sbin/poweroff` termination.
- Verifies Phase 5 benchmark and resilience gates: `scar-ctl bench --quick` (wakeup latency percentiles under `devbuild.slice` saturation + parallel C compilation), live kernel fallback to EEVDF via `SysRq + S` followed by automatic `scar-init` recovery back to `scar` (`ops=scar`), and `scar-audit` / `scar-ctl audit --json` passing all 9 runtime security checks.
- Verifies Desktop Essentials runtime: live `waybar` + `mako` processes running as `dev`, `thunar`, `galculator`, `gsimplecal`, `cal`, `bc`, `pavucontrol`, `wdisplays`, `imv`, `mousepad`, `swaylock`, `xarchiver`, `scar-settings`, `scar-power`, `scar-volumebar`, `Asia/Kolkata` timezone, and zero `pam_systemd.so` entries in `/etc/pam.d/`.

Artifacts (`scar-os-amd64.iso`, `SHA256SUMS`, `kernel.release`, `config`) are uploaded as `scar-os-amd64-iso` on every run. Pushing a version tag (`v*`) or dispatching [build-os.yml](.github/workflows/build-os.yml) with `release_tag` automatically creates a public GitHub Release attaching `scar-os-amd64.iso`, `SHA256SUMS`, `kernel.release`, and `scar-kernel.config` once both BIOS and UEFI smoke tests pass.

---

## 10. Booting & Testing `scar-os-amd64.iso` Locally

Download `scar-os-amd64.iso` and `SHA256SUMS` from the [GitHub Releases page](https://github.com/gintama1018/S.C.A.A.R.---OS/releases) (or the `scar-os-amd64-iso` Actions artifact), verify checksums (`sha256sum -c SHA256SUMS`), and boot directly in RAM without creating a virtual disk image:

```bash
# Linux (with KVM hardware acceleration)
qemu-system-x86_64 \
  -enable-kvm -cpu host \
  -m 2048M -smp 4 \
  -cdrom scar-os-amd64.iso \
  -boot d \
  -vga virtio
```

```powershell
# Windows (Software TCG or WHPX where supported)
qemu-system-x86_64.exe `
  -m 2048M -smp 2 `
  -cdrom scar-os-amd64.iso `
  -boot d `
  -vga virtio
```

Add `-serial stdio` if you also want interactive root serial console access on `ttyS0` alongside the Wayland desktop on the VGA window (`tty1`). To flash a physical USB drive on Linux (`lsblk` first to confirm target device path `/dev/sdX`):

```bash
sudo dd if=scar-os-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

---

## 11. Repository Structure

```text
.
├── .github/workflows/
│   └── build-os.yml               # Cloud build, cache, QEMU BIOS/UEFI smoke test & ISO upload
├── kernel/
│   ├── version.env                # Pinned Linux 6.12.122 tarball URL & SHA-256 checksum
│   ├── scar.config                # Curated x86_64 Kconfig fragment (-gintama)
│   └── patches/                   # Optional kernel patches
├── initramfs/
│   └── init                       # Live SCAR_LIVE discovery, SquashFS + overlayfs, switch_root
├── init/                          # Custom static Rust PID 1 (scar-init)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                # PID 1 entrypoint, runtime setup, signalfd & poll loop
│       ├── mounts.rs              # Early virtual filesystems, cgroup2, bpffs mount logic
│       ├── zram.rs                # zstd /dev/zram0 setup, mkswap/swapon & teardown
│       ├── sysctl.rs              # /etc/sysctl.d/*.conf loader
│       ├── cgroups.rs             # cgroups v2 slice hierarchy & bgbrowser freeze control
│       ├── firewall.rs            # Hostname, loopback, nftables ruleset loader
│       ├── bpf.rs                 # cgroup_tier_map sync & pinned BPF IPC handlers
│       ├── ipc.rs                 # /run/scar-init.sock allowlisted command server
│       └── supervisor.rs          # Service supervision with exponential crash backoff
├── scheduler/                     # Custom sched_ext eBPF scheduler & control CLI
│   ├── Cargo.toml
│   ├── bpf/
│   │   ├── common.h               # Shared DSQ/tier/mode constants and config/stats ABIs
│   │   └── scx_scar.bpf.c         # Ring-0 sched_ext eBPF callbacks & sched_process_exec tagger
│   └── src/
│       ├── scx_scar.c             # Static libbpf v1.5 skeleton loader & map pinner
│       └── main.rs                # Static musl scar-ctl CLI (status, mode, stats, bench, audit, run)
├── rootfs-overlay/                # Target OS filesystem overlay
│   ├── etc/
│   │   ├── hostname / hosts / issue / os-release / profile / securetty
│   │   ├── nftables.conf          # Default-deny inbound firewall ruleset
│   │   ├── sysctl.d/99-scar.conf  # VM, zram, inotify & BPF hardening sysctls
│   │   └── NetworkManager/NetworkManager.conf
│   ├── home/dev/                  # Unprivileged Wayland user session (sway, waybar, foot, fuzzel)
│   ├── root/                      # Root serial shell environment
│   ├── usr/local/bin/
│   │   ├── scar-audio-session     # PipeWire + WirePlumber + pipewire-pulse session starter
│   │   ├── scar-audit             # Security & runtime audit wrapper (scar-ctl audit)
│   │   ├── scar-build             # Executes build commands inside devbuild.slice
│   │   ├── scar-chromium          # Sandboxed Wayland Chromium + /tmp/chrome-cache wrapper
│   │   ├── scar-power             # Power, lock, logout & reboot menu (fuzzel dmenu)
│   │   ├── scar-settings          # Settings & utilities launcher (Wi-Fi, audio, TZ, displays)
│   │   ├── scar-statusbar         # Live telemetry JSON generator for Waybar
│   │   ├── scar-toggle-mode       # auto <-> build-max toggle helper with desktop toast
│   │   └── scar-volumebar         # Live PipeWire sink volume JSON for Waybar
│   └── usr/local/share/applications/
│       └── *.desktop              # App launcher entries for Chromium, Settings, Calendar, etc.
├── scripts/
│   ├── build-kernel.sh            # Kernel fetch, SHA-256 check, Kconfig merge & compile
│   ├── build-scheduler.sh         # Kernel bpftool + vmlinux.h + BPF + libbpf + scar-ctl build
│   ├── build-rootfs.sh            # Stripped Debian bookworm rootfs, systemd guard & SquashFS
│   ├── build-initramfs.sh         # BusyBox initramfs.cpio.zst packager
│   ├── make-iso.sh                # Hybrid BIOS+UEFI grub-mkrescue ISO & SHA256SUMS
│   ├── smoke-test-qemu.sh         # QEMU test wrapper
│   └── qemu_smoke.py              # PTY BIOS/UEFI automated verification suite
└── S.C.A.A.R.-OS-Blueprint/       # Original engineering design specifications & roadmap
```

---

## 12. Engineering Roadmap & Current Status

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 0** | Cloud CI pipeline, Linux `6.12.122-gintama` kernel build, BusyBox initramfs boot | Complete (`phase0-green`) |
| **Phase 1** | Custom static Rust `PID 1` (`scar-init`), `zram0`, `cgroups v2`, `nftables`, Debian `minbase` SquashFS | Complete (`phase1-green`) |
| **Phase 2** | Custom in-kernel `sched_ext` eBPF scheduler (`scx_scar`), `vmlinux.h` CO-RE, `scar-ctl`, dual console | Complete (`phase2-green`) |
| **Phase 3** | Mesa/Vulkan GPU stack, Wi-Fi firmware, `udev`, `dbus`, `seatd`, `NetworkManager`, `sway` + `waybar` + `foot` | Complete (`phase3-green`) |
| **Phase 4** | Native Wayland Chromium, full dev toolchain, PipeWire/fuzzel/tools, automatic slice placement | Complete (`phase4-green`) |
| **Phase 5** | `scar-ctl bench`/`audit`/`--watch`, compact bar, EEVDF fallback + `scar-init` recovery | Complete (`phase5-green`) |
| **Desktop** | Wayland desktop essentials (`thunar`, `galculator`, `gsimplecal`, `mako`, `pavucontrol`, `wdisplays`, `swaylock`, `scar-settings`, `scar-power`, IST clock) | Complete (`desktop-green`) |
| **Phase 6** | Automated GitHub Releases (`v*`), live hardware USB demo validation & benchmark comparison | Release CI automated; USB demo pending |
