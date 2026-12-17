# S.C.A.A.R. OS (`scar-os`)

[![Release](https://img.shields.io/badge/release-v1.0.0%20(pending%20tag)-1f6feb?style=flat-square)](https://github.com/gintama1018/S.C.A.A.R.---OS/releases)
[![Kernel](https://img.shields.io/badge/kernel-6.12.122--gintama-238636?style=flat-square)](kernel/version.env)
[![Arch](https://img.shields.io/badge/arch-x86__64-58a6ff?style=flat-square)](kernel/scar.config)
[![License](https://img.shields.io/badge/license-GPL--2.0%20%2B%20MIT-238636?style=flat-square)](LICENSE)

A lightweight `x86_64` Linux developer operating system built around a custom `sched_ext` eBPF CPU scheduler (`scx_scar`), a statically linked Rust `PID 1` supervisor (`scar-init`), and four `cgroups v2` isolation slices on a stripped Debian `bookworm` Wayland desktop with zero `systemd` runtime.

- **Releases (`scar-os-amd64.iso` + `SHA256SUMS`):** [github.com/gintama1018/S.C.A.A.R.---OS/releases](https://github.com/gintama1018/S.C.A.A.R.---OS/releases)

> `[TODO: Tag and publish v1.0.0, replace the release badge and URL above with the direct /releases/tag/v1.0.0 link, and align SHA256SUMS vs SHA256SUMS.txt naming in scripts/make-iso.sh and .github/workflows/build-os.yml if .txt is preferred.]`

> `[TODO: Capture a hero desktop screenshot showing Sway + Waybar telemetry + fuzzel/foot, commit it at docs/assets/hero-desktop.png, and replace this placeholder with a Markdown image embed.]`

---

## Why S.C.A.A.R. OS Exists

On 4-8 GB RAM developer laptops, interactive compositors, editors, and browser tabs share the same general-purpose CPU scheduler and page-reclaim queues as parallel compiler toolchains (`cc1`, `rustc`, `cargo`, `node`, `ld`). Under full-core builds, two failure modes appear repeatedly:

1. **Interactive runqueue starvation:** General-purpose fairness heuristics let parallel compiler worker threads monopolize physical cores long enough to delay compositor frame submission and terminal input wakeups.
2. **Browser memory pressure and swap thrashing:** Background browser renderer processes consume several gigabytes of anonymous memory while disk-backed swap induces multi-second UI freezes.

S.C.A.A.R. OS addresses both problems at the kernel and `PID 1` boundaries instead of relying on userspace polling daemons:

- **Kernel-space O(1) scheduling (`sched_ext`):** [scx_scar.bpf.c](scheduler/bpf/scx_scar.bpf.c) classifies runnable tasks via a pinned `cgroup_tier_map` and `tp_btf/sched_process_exec` tagging inside Linux `6.12`, preempting non-interactive CPUs (`SCX_KICK_PREEMPT`) when interactive tasks wake up.
- **Zero-`systemd` Rust `PID 1` (`scar-init`):** [init/src/main.rs](init/src/main.rs) sets up virtual filesystems, four `cgroups v2` slices, `zstd`-backed `/dev/zram0` swap, hardened `sysctl` parameters, and a default-deny `nftables` ruleset at boot before spawning `udevd`, `scx_scar`, `dbus-daemon`, `seatd`, `NetworkManager`, `chronyd`, and console sessions.
- **Explicit background tab containment:** `scar-init` performs two-way Chromium `--type=renderer` reconciliation across `interactive.slice` and `bgbrowser.slice` using `/proc/<pid>/oom_score_adj` (protecting foreground tabs and avoiding spare-renderer starvation), routes builds into `devbuild.slice`, and `build-max` freezes `bgbrowser.slice` via `cgroup.freeze = 1`.

---

## System Architecture

```text
+------------------------------------------------------------------------------+
| Userland / Wayland Session (UID 1000 `dev`, autologin on tty1)               |
|  sway  |  waybar ([Cfg],[Pwr],scar-statusbar,vol)  |  foot | fuzzel | mako   |
|  Chromium (Wayland, sandboxed, /tmp/chrome-cache)  |  Thunar, dev toolchain  |
+--------------------------------------+---------------------------------------+
                                       |  /run/scar-init.sock (0660 root:scar)
                                       |  allowlisted IPC (SO_PEERCRED checked)
+--------------------------------------v---------------------------------------+
| PID 1: /sbin/scar-init (static musl Rust binary)                             |
|  - Mounts proc/sys/dev/devpts/shm/run/tmp (25% RAM)/cgroup2/bpffs            |
|  - Configures /dev/zram0 (zstd, 75% RAM clamped 64M-4G, prio 100) + sysctl   |
|  - Loads default-deny /etc/nftables.conf (scar_filter) before NetworkManager |
|  - Supervises: udevd, scx_scar, dbus, seatd, NetworkManager, chronyd, agetty |
|  - Reconciles builds -> devbuild.slice, tabs -> 2-way oom_score_adj slices  |
+-------------------+--------------------------------------+-------------------+
                    | cgroup2 hierarchy + BPF map sync     | BPF syscalls
+-------------------v--------------------------------------v-------------------+
| cgroups v2 Slices (/sys/fs/cgroup)      | /sys/fs/bpf/scar/ Pinned Maps      |
|  - system.slice      (cpu.weight=100)   |  - cgroup_tier_map (HASH)          |
|  - interactive.slice (cpu.weight=400)   |  - scar_cfg        (ARRAY)         |
|  - devbuild.slice    (cpu.weight=200)   |  - scar_stats      (PERCPU_ARRAY)  |
|  - bgbrowser.slice   (w=20, high=50%)   |                                    |
+-----------------------------------------+------------------------------------+
                                          | struct_ops (scar_ops, 5s watchdog)
+-----------------------------------------v------------------------------------+
| Custom Linux 6.12.122-gintama Kernel (PREEMPT, HZ=1000, BTF, BPF_JIT)        |
|  - scx_scar DSQs: SCX_DSQ_LOCAL | DSQ_INTERACTIVE | DSQ_DEVBUILD | DSQ_BG    |
|  - Safe fallback to Linux EEVDF on SysRq+S or 5000ms watchdog timeout        |
+------------------------------------------------------------------------------+
| Boot Storage: SquashFS (zstd) on SCAR_LIVE + 50% RAM tmpfs overlayfs         |
+------------------------------------------------------------------------------+
```

### Component Breakdown

| Subsystem | Tech / Stack | Responsibility | Repository Path |
| :--- | :--- | :--- | :--- |
| **Kernel** | Linux `6.12.122` + `Kconfig` (`-gintama`) | `sched_ext`, BTF CO-RE, BPF JIT, `PREEMPT`, `HZ=1000`, `zram`/`zstd`, `cgroups v2`, `nftables`, `overlayfs` | [kernel/version.env](kernel/version.env), [kernel/scar.config](kernel/scar.config) |
| **Early Boot (`initramfs`)** | Static BusyBox `sh` + `switch_root` | Polls `/dev/{sr,sd,vd,nvme}*` for `SCAR_LIVE`, loop-mounts `live/rootfs.squashfs` + 50% RAM `tmpfs` `overlayfs` | [initramfs/init](initramfs/init), [scripts/build-initramfs.sh](scripts/build-initramfs.sh) |
| **PID 1 Supervisor** | Static-PIE Rust (`x86_64-unknown-linux-musl`) | Mounts filesystems, `sysctl`, `zram0`, `cgroups v2`, `nftables`, IPC server, zombie reaping, daemon supervision | [init/src/](init/src/main.rs), [init/Cargo.toml](init/Cargo.toml) |
| **Kernel Scheduler** | `sched_ext` C + CO-RE eBPF + `libbpf` v1.5 | O(1) DSQ dispatch (`interactive` / `devbuild` / `bg`), preemption kicks, anti-starvation, `scar_ops` pin & loader | [scheduler/bpf/scx_scar.bpf.c](scheduler/bpf/scx_scar.bpf.c), [scheduler/src/scx_scar.c](scheduler/src/scx_scar.c) |
| **Control & Benchmark CLI** | Static-PIE Rust (`scar-ctl`) | Live status, mode switching, streaming telemetry, latency/build benchmarks, 9-check security audit, slice launcher | [scheduler/src/](scheduler/src/main.rs), [scheduler/Cargo.toml](scheduler/Cargo.toml) |
| **Firewall & Hardening** | `nftables`, `sysctl`, PAM strip | Default-deny `input`/`forward` chains, `unprivileged_bpf_disabled=1`, `kptr_restrict=2`, `dmesg_restrict=1` | [nftables.conf](rootfs-overlay/etc/nftables.conf), [99-scar.conf](rootfs-overlay/etc/sysctl.d/99-scar.conf) |
| **Desktop & Utilities** | Stripped Debian `bookworm` + Sway + Waybar + PipeWire | Wayland desktop (`dev`), sandboxed Wayland Chromium, `mako`, desktop apps, Wi-Fi/audio/settings helpers | [scripts/build-rootfs.sh](scripts/build-rootfs.sh), [rootfs-overlay/](rootfs-overlay/) |
| **CI / ISO / Verification** | GitHub Actions, `grub-mkrescue`, QEMU | Kernel/BPF/rootfs/ISO builds, BIOS + UEFI QEMU smoke tests (`qemu_smoke.py`), Release publishing | [.github/workflows/build-os.yml](.github/workflows/build-os.yml), [scripts/](scripts/qemu_smoke.py) |

---

## Core Capabilities & Controls

### Scheduler Mechanics & Modes (`scx_scar`)

`scx_scar` implements three custom global Dispatch Queues (`DSQ_INTERACTIVE`, `DSQ_DEVBUILD`, `DSQ_BACKGROUND` defined in [scheduler/bpf/common.h](scheduler/bpf/common.h)) alongside `SCX_DSQ_LOCAL` idle-CPU fastpath dispatch in `scar_select_cpu`. Tasks are classified in `scar_enqueue` by:

1. `cgroup_tier_map` lookup using `scx_bpf_task_cgroup(p)->kn->id` (`system.slice` and `interactive.slice` -> Interactive, `devbuild.slice` -> DevBuild, `bgbrowser.slice` -> Background).
2. `exec`-time / `init_task` process-name classification (`cc1`, `cc1plus`, `rustc`, `cargo`, `cmake`, `meson`, `ninja`, `node`, `bun`, `pnpm`, `vite`, `webpack`, `esbuild`, `ld`, `lld`, `ld.lld`, `mold` -> DevBuild; `sway`, `labwc`, `foot`, `scar-ctl`, etc. -> Interactive).
3. Short-burst promotion: tasks yielding voluntarily after running `< 500 us` (`SCAR_BURST_THRESHOLD_NS`) receive `burst_boost = 1` on their next wakeup.
4. Safety invariants: `bg_starvation_ns` (`100 ms` default) guarantees queued background tasks drain before `DSQ_INTERACTIVE`/`DSQ_DEVBUILD`, and `.timeout_ms = 5000U` triggers kernel fallback to EEVDF on stalls. `scar-init` detects `scx_scar` exits via `SIGCHLD`, respawns `scx_scar`, and re-syncs `cgroup_tier_map`.

| Mode | Interactive Slice | DevBuild Slice | Background Slice | Wakeup `SCX_KICK_PREEMPT` | `bgbrowser.slice` State | Intended Use |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`auto`** (default) | `2 ms` | `10 ms` | `4 ms` | Enabled | Active (`cgroup.freeze = 0`) | General interactive coding, browsing, and concurrent builds |
| **`build-max`** | `2 ms` | `20 ms` (`2x`) | `2 ms` (`0.5x`) | Enabled | Frozen (`cgroup.freeze = 1`) | Peak multi-core compilation while pausing background browser tabs |
| **`battery`** | `4 ms` (`2x`) | `20 ms` (`2x`) | `8 ms` (`2x`) | Disabled | Active (`cgroup.freeze = 0`) | Longer slices without remote-CPU preemption kicks to reduce wakeups |

### `scar-ctl` & Wrapper CLI Reference

Implemented across [scheduler/src/](scheduler/src/main.rs) and helper scripts under [rootfs-overlay/usr/local/bin/](rootfs-overlay/usr/local/bin/) (plus `scar-run` in [packaging/bin/scar-run](packaging/bin/scar-run) for standalone `systemd` distros). When executed by the unprivileged `dev` user (`EACCES` on `/sys/fs/bpf/scar/`), `scar-ctl` falls back cleanly to allowlisted commands over `/run/scar-init.sock`:

| Command | Behavior | Implementation |
| :--- | :--- | :--- |
| `scar-ctl status [--json]` | Prints `sched_ext.state`, `ops`, active mode, tier slices, `bgbrowser.freeze`, and socket status | [systemd.rs](scheduler/src/systemd.rs) |
| `scar-ctl mode <auto\|build-max\|battery>` | Updates `scar_cfg` BPF map (preserving custom slice timings) and instructs `scar-init`/cgroups to freeze or unfreeze `bgbrowser.slice` | [systemd.rs](scheduler/src/systemd.rs), [bpf.rs](scheduler/src/bpf.rs) |
| `scar-ctl stats [--watch] [--interval <s>]` | Aggregates per-CPU counters from `scar_stats`; `--watch` streams live `+disp/s` and `+kicks/s` | [systemd.rs](scheduler/src/systemd.rs) |
| `scar-ctl statusbar [--stream] [--interval <s>]` | Emits compact Waybar JSON lines with rich tooltip telemetry; wakes immediately on `SIGUSR1` | [statusbar.rs](scheduler/src/statusbar.rs) |
| `scar-ctl bench [--quick]` | Measures baseline RAM/`zram0`, idle vs `devbuild.slice`-saturated `2 ms` wakeup latency (`PR_SET_TIMERSLACK=1`), and `gcc`/`make` build duration | [bench.rs](scheduler/src/bench.rs) |
| `scar-ctl audit [--json]` (or `scar-audit`) | Runs 9 runtime checks (`scar-init` PID 1, `scx_scar`, BPF/`kptr`/`dmesg` sysctls, `nftables`, socket perms, `dev`+`userns`, host disks isolated, `zram0`) | [audit.rs](scheduler/src/audit.rs), [scar-audit](rootfs-overlay/usr/local/bin/scar-audit) |
| `scar-ctl run <build\|bg\|interactive> <cmd...>` | Attaches PID to requested slice via `SO_PEERCRED`-verified IPC (or `systemd-run --user`) before `exec` (`scar-build` wraps `run build`; `scar-run` wraps standalone `systemd --user`) | [systemd.rs](scheduler/src/systemd.rs), [scar-build](rootfs-overlay/usr/local/bin/scar-build), [scar-run](packaging/bin/scar-run) |

### Standalone Install on Existing Linux `6.12+` Distros (`scx_scar` + `scar-ctl`)

Any `x86_64` distribution running Linux `6.12+` with `CONFIG_SCHED_CLASS_EXT=y` can run `scx_scar` and `scar-ctl` natively under `systemd` without flashing the full ISO. When `/run/scar-init.sock` is absent, `scar-ctl` switches automatically to `systemd-cgroup` mode (`cgroup.freeze` + `systemd-run --user` slice isolation), and `scx_scar` supports `--mode auto|build-max|battery`, `--stats`, and `scx_loader` profile flags:

| Package Format | Target Distros | Install / Packaging Source |
| :--- | :--- | :--- |
| **AUR (`PKGBUILD`)** | Arch Linux, CachyOS, EndeavourOS | [packaging/arch/PKGBUILD](packaging/arch/PKGBUILD), [PKGBUILD-git](packaging/arch/PKGBUILD-git), [PKGBUILD-bin](packaging/arch/PKGBUILD-bin) |
| **`.deb` (`nFPM`)** | Ubuntu, Debian, Pop!_OS | `sudo apt install ./scx-scar_*.deb` ([packaging/nfpm/nfpm.yaml](packaging/nfpm/nfpm.yaml)) |
| **`.rpm` (`nFPM`)** | Fedora, openSUSE | `sudo dnf install ./scx-scar-*.rpm` ([packaging/nfpm/nfpm.yaml](packaging/nfpm/nfpm.yaml)) |
| **Static `.tar.gz`** | NixOS, Void, Gentoo, all `x86_64` Linux | Extract `scx-scar-*-linux-x86_64.tar.gz` and run `sudo ./install.sh` |

Enable the bundled systemd unit ([scx_scar.service](packaging/systemd/scx_scar.service)) or integrate with `scx_loader` ([scx_loader.toml.example](packaging/systemd/scx_loader.toml.example)):

```bash
sudo systemctl enable --now scx_scar
sudo scar-ctl status
sudo scar-ctl mode build-max   # Freezes bgbrowser.slice; use `sudo scar-ctl mode auto` to unfreeze
```

### Desktop Keybindings (`sway`)

Extracted directly from [rootfs-overlay/home/dev/.config/sway/config](rootfs-overlay/home/dev/.config/sway/config) (`$mod` is `Mod1` / Left `Alt` so Windows hosts running QEMU do not intercept `Super` bindings):

| Keybinding | Action / Command |
| :--- | :--- |
| `Alt + Return` | Launch `foot` terminal (`10,000`-line scrollback) |
| `Alt + D` | Open `fuzzel` application launcher |
| `Alt + B` | Launch Wayland sandboxed Chromium ([scar-chromium](rootfs-overlay/usr/local/bin/scar-chromium)) |
| `Alt + F` | Launch `thunar` GUI file manager (with right-click **Open Terminal Here**) |
| `Alt + G` | Launch `galculator` GUI calculator |
| `Alt + C` | Open S.C.A.A.R. Settings menu ([scar-settings](rootfs-overlay/usr/local/bin/scar-settings)) |
| `Alt + P` | Open Power & Lock menu ([scar-power](rootfs-overlay/usr/local/bin/scar-power)) |
| `Alt + Ctrl + L` | Lock screen with styled `swaylock` ([config](rootfs-overlay/home/dev/.config/swaylock/config), password `scar`) |
| `Alt + N` | Open NetworkManager TUI (`nmtui`) for Wi-Fi / wired setup |
| `Alt + Shift + D` or `Super + Shift + D` | Toggle `auto <-> build-max` ([scar-toggle-mode](rootfs-overlay/usr/local/bin/scar-toggle-mode)) with instant `SIGUSR1` Waybar refresh |
| `Alt + Shift + S` / `Print` | Capture region to clipboard (`grim`/`slurp`/`wl-copy`) or fullscreen PNG to `~/Pictures/Screenshots/` |
| `Alt + Shift + /` | Open interactive shortcuts & CLI cheat-sheet ([scar-help](rootfs-overlay/usr/local/bin/scar-help)) |
| `Alt + H/J/K/L` or Arrow Keys | Focus movement across windows |
| `Alt + Shift + F` / `Alt + W` / `Alt + S` / `Alt + E` | Fullscreen toggle / tabbed / stacking / toggle split layout |
| `Alt + Shift + -` / `Alt + -` | Move focused window to scratchpad / show scratchpad |
| `Alt + 1..4`, `Alt + Shift + 1..4` | Switch workspace / move window to workspace |
| `Alt + Shift + Q` / `Alt + Shift + R` / `Alt + Shift + E` | Kill focused window / reload Sway config / logout to login screen ([scar-greeter](rootfs-overlay/usr/local/bin/scar-greeter)) |
| `XF86MonBrightnessUp/Down`, `XF86AudioRaise/Lower/Mute` | Adjust display backlight (`brightnessctl`) and PipeWire sink volume (`wpctl`) |

### Bundled Desktop Environment, Networking & Applications

Verified in [scripts/build-rootfs.sh](scripts/build-rootfs.sh) and [rootfs-overlay/](rootfs-overlay/):

- **Boot, Login & Lock Screen:** Styled GRUB menu (`timeout=3`, standard Wayland entry + `Safe Graphics - Nomodeset` + `Verbose Debug Serial`), fast first-boot Wayland session ([scar-session](rootfs-overlay/usr/local/bin/scar-session)), interactive login screen on logout/exit ([scar-greeter](rootfs-overlay/usr/local/bin/scar-greeter)), and PAM-backed `swaylock` lock screen ([swaylock PAM](rootfs-overlay/etc/pam.d/swaylock)).
- **Compositor, Wallpaper, Display & Bar:** `sway`, `swaybg` ([scar-wallpaper.png](rootfs-overlay/usr/share/backgrounds/scar-wallpaper.png)), `wlr-randr` + `wdisplays` (output resolution & scale presets), `wlsunset` (warm screen Night Light toggle), `waybar` ([waybar/config](rootfs-overlay/home/dev/.config/waybar/config): workspace switcher, streaming `SCAR[scar:mode] <ram> z:<zram> d:<disp>` badge, `backlight`, `scar-volumebar`, clickable `network`/`cpu`/`clock`, `[Cfg]`, `[Pwr]`), `mako-notifier`, `fuzzel`, `foot`.
- **Daily Desktop Apps & USB Media:** `thunar` (`thunar-volman` + `udisks2` + `gvfs` + `dosfstools` + [50-scar-udisks.rules](rootfs-overlay/etc/polkit-1/rules.d/50-scar-udisks.rules) for removable USB drives while keeping internal host drives restricted, **Open Terminal Here** via [uca.xml](rootfs-overlay/home/dev/.config/Thunar/uca.xml)), `xdg-user-dirs` (`Desktop`, `Documents`, `Downloads`, `Pictures/Screenshots`, `Projects`), `scar-about` system info, `galculator` + `bc`, `gsimplecal` + `ncal`, `mousepad`, `imv`, `xarchiver` + `unzip` + `zip`, `pavucontrol`.
- **Developer Toolchain & Browser:** Sandboxed `chromium` (`--ozone-platform=wayland`, `--disk-cache-dir=/tmp/chrome-cache`, hardware rasterization flags on Intel `0x8086` / AMD `0x1002`), `build-essential` (`gcc`/`g++`/`make`), `cmake`, `git`, `python3`, `nodejs`, `npm`, `neovim`, `nano`, `tmux`, `ripgrep`, `curl`, `openssh-client`.
- **Graphics, Audio & Wireless Firmware:** Mesa/Vulkan (`libgl1-mesa-dri`, `libegl-mesa0`, `libgbm1`, `libgles2`, `mesa-vulkan-drivers`, `mesa-va-drivers`), PipeWire (`pipewire`, `pipewire-alsa`, `pipewire-pulse`, `wireplumber`, `alsa-utils`), `NetworkManager` + `wpasupplicant` + `iw` + `rfkill`, `chrony` (default timezone `Asia/Kolkata`, configurable live in `scar-settings`), `firmware-iwlwifi`, `firmware-realtek`, `firmware-atheros`, and `firmware-amd-graphics`.
- **Installer Status:** None. S.C.A.A.R. OS runs strictly as a live RAM session (`rootfs.squashfs` + `tmpfs` `overlayfs`) and leaves internal host drives unmounted and untouched.

---

## Benchmarks & Empirical Proof (`scar-ctl bench`)

The self-contained benchmark subcommand `scar-ctl bench [--quick]` in [scheduler/src/bench.rs](scheduler/src/bench.rs) executes three measurements without external dependencies:

1. **System & memory baseline:** Reads `/proc/sys/kernel/osrelease`, `/sys/kernel/sched_ext/state`, online CPUs, and `/proc/meminfo` (`MemAvailable` / `MemTotal`).
2. **Interactive `2 ms` wakeup latency (`CLOCK_MONOTONIC`):** Attaches the benchmark process to `interactive.slice` (`ATTACH_INTERACTIVE`), lowers process timer slack (`PR_SET_TIMERSLACK = 1`), and measures `Instant::elapsed().saturating_sub(2 ms)` across 200 iterations (60 with `--quick`) both idle and under full `nr_cpus` CPU-burn threads attached to `devbuild.slice` via `scar-ctl run build ... --_burn-worker`.
3. **Parallel C compilation:** Compiles 24 generated C units (`6` with `--quick`) with `make -j$(nproc)` inside `devbuild.slice` under `/tmp/build-cache` and reports `sched_ext` dispatch, `SCX_KICK_PREEMPT`, and anti-starvation deltas.

No bare-metal hardware benchmark logs are committed to this repository yet. Reproduce and populate the table below on identical bare-metal hardware per [S.C.A.A.R.-os-docs/BENCHMARKS.md](S.C.A.A.R.-OS-Blueprint/S.C.A.A.R.-os-docs/BENCHMARKS.md):

> `[TODO: Paste exact bare-metal test rig specs here (CPU model/cores, RAM capacity/speed, NVMe drive, stock Linux kernel/distro baseline, power profile, ambient thermal control).]`

| Metric (Repro Command) | Stock Linux (EEVDF) | S.C.A.A.R. `scx_scar` (`auto`) | S.C.A.A.R. `scx_scar` (`build-max`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Idle RAM at Desktop** (`free -m` 30s after login) | `[TODO: MB]` | `[TODO: MB]` | N/A | Clean desktop, Wi-Fi active |
| **Interactive Wakeup p99 (under N-CPU build)** (`scar-ctl bench`) | `[TODO: us]` | `[TODO: us]` | `[TODO: us]` | `2 ms` sleep overshoot under `devbuild.slice` load |
| **Parallel C Build Time** (`scar-ctl bench` / `time make -j$(nproc)`) | `[TODO: ms]` | `[TODO: ms]` | `[TODO: ms]` | Check `/tmp/build-cache` `devbuild.slice` run |
| **20-Tab Browser + Build Peak RAM & `zram0` Ratio** (`zramctl`) | `[TODO: MB / ratio]` | `[TODO: MB / ratio]` | `bgbrowser.slice` frozen | Compare OOM stalls and compression ratio |
| **Runtime Security Audit** (`scar-audit`) | N/A | `[TODO: 9/9 PASS]` | `[TODO: 9/9 PASS]` | Must report `AUDIT_PASS: 9/9 checks passed` |

### Visual Verification Slots

- **60-Second Demo Capture:**
  `[TODO: Record a 60s screen capture showing parallel build compilation alongside smooth Wayland editor/Chromium input + live Waybar telemetry, save to docs/assets/demo-60s.gif, and embed it here.]`
- **`build-max` Mode Active (`SCAR[scar:build-max]`):**
  `[TODO: Capture screenshot of top Waybar badge in build-max mode and scar-ctl status showing bgbrowser.freeze: 1 at docs/assets/build-max.png.]`
- **`scar-ctl bench` & `scar-audit` Output:**
  `[TODO: Capture terminal screenshot running scar-ctl bench and scar-audit at docs/assets/scar-bench.png.]`

---

## Quick Start (QEMU & Bare Metal)

### 1. Verify Checksum

Download `scar-os-amd64.iso` and `SHA256SUMS` from [GitHub Releases](https://github.com/gintama1018/S.C.A.A.R.---OS/releases):

```bash
sha256sum -c SHA256SUMS
```

### 2. Boot in QEMU (RAM Only, No Virtual Disk Required)

```bash
# Linux (KVM hardware virtualization)
qemu-system-x86_64 \
  -enable-kvm -cpu host \
  -m 2048M -smp 4 \
  -cdrom scar-os-amd64.iso \
  -boot d \
  -vga virtio
```

```powershell
# Windows (WHPX hardware acceleration where Hyper-V Windows Hypervisor Platform is enabled)
qemu-system-x86_64.exe `
  -accel whpx -m 2048M -smp 2 `
  -cdrom scar-os-amd64.iso `
  -boot d `
  -vga virtio
```

*(If WHPX is unavailable or conflicts with your Windows hypervisor configuration, omit `-accel whpx` to run with standard QEMU software TCG.)*

Add `-serial stdio` to either command to attach an interactive `root` shell on `ttyS0` alongside the Wayland desktop (`dev`, password `scar`, autologged on `tty1`).

### 3. Flash to USB for Bare-Metal Boot

- **Linux (`dd`):** Identify your target USB drive via `lsblk` (for example `/dev/sdX`, never a partition like `sdX1`):

  ```bash
  sudo dd if=scar-os-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
  ```

- **Windows (Rufus):** Select `scar-os-amd64.iso`, click **START**, and choose **Write in DD Image mode** (required so [initramfs/init](initramfs/init) locates the `SCAR_LIVE` ISO9660 volume descriptor cleanly).
- **Ventoy / Bootloader Note:** Ventoy boots hybrid ISOs via virtual loop mapping rather than direct physical volume descriptors; if `SCAR_LIVE` fails detection under Ventoy, flash directly in DD mode instead.
- **UEFI & Secure Boot:** Hybrid BIOS (`i386-pc`) and UEFI (`x86_64-efi`) boot are both supported, and **UEFI Secure Boot must be disabled** in firmware settings because the custom `bzImage` and GRUB EFI binary are unsigned.

---

## Building from Source

All build scripts run cleanly inside an `Ubuntu 24.04` x86_64 environment (matching [.github/workflows/build-os.yml](.github/workflows/build-os.yml)). Do not build directly on Windows filesystems.

### Prerequisites (`Ubuntu 24.04` + Rust `x86_64-unknown-linux-musl`)

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  build-essential bc bison flex libssl-dev libelf-dev dwarves \
  clang llvm libbpf-dev pkg-config zlib1g-dev libzstd-dev \
  ccache curl ca-certificates xz-utils zstd cpio fakeroot \
  busybox-static debootstrap debian-archive-keyring squashfs-tools \
  musl-tools grub-common grub-pc-bin grub-efi-amd64-bin \
  xorriso mtools dosfstools ovmf qemu-system-x86 python3

rustup target add x86_64-unknown-linux-musl
```

### Build Steps (`scripts/`)

```bash
chmod +x scripts/*.sh scripts/*.py initramfs/init

# 1. Fetch verified Linux 6.12.122 tarball, merge kernel/scar.config, build bzImage + modules
bash scripts/build-kernel.sh

# 2. Test Rust workspace and compile static musl PID 1 (scar-init)
cargo test --workspace --locked
cargo build --locked --release --target x86_64-unknown-linux-musl -p scar-init

# 3. Build kernel-matched bpftool + vmlinux.h, compile scx_scar.bpf.o, scx_scar, and scar-ctl
bash scripts/build-scheduler.sh

# 4. Bootstrap stripped Debian bookworm minbase rootfs + Desktop Essentials and pack rootfs.squashfs
mkdir -p work out
sudo bash scripts/build-rootfs.sh

# 5. Build BusyBox initramfs (initramfs.cpio.zst)
bash scripts/build-initramfs.sh

# 6. Produce hybrid BIOS+UEFI ISO (out/scar-os-amd64.iso) and out/SHA256SUMS
bash scripts/make-iso.sh

# 7. Produce standalone .deb, .rpm, and .tar.gz packages (requires nfpm)
bash scripts/build-packages.sh

# 8. Run full automated BIOS (SeaBIOS) + UEFI (OVMF) QEMU verification suite
bash scripts/smoke-test-qemu.sh out/scar-os-amd64.iso
```

---

## Current Scope, Known Limitations & Roadmap

### Scope & Known Limitations

- **Live RAM runtime only:** No persistent OS installer or disk partitioning wizard exists yet; overlay modifications reside in RAM `tmpfs` and reset on reboot.
- **Unsigned boot artifacts:** Requires UEFI Secure Boot disabled until `sbsigntool`/MOK signing is wired into CI.
- **Platform & locale defaults:** Targets `x86_64` only, runs pure Wayland without `Xwayland`, sets `C.UTF-8` locale, and defaults timezone to `Asia/Kolkata` (changeable at runtime via `scar-settings`).
- **Excluded subsystems:** No Bluetooth stack (`bluez`), enterprise network filesystems (`NFS`, `CIFS`, `Ceph`, disabled in [kernel/scar.config](kernel/scar.config)), printing (`CUPS`), or `systemd` unit compatibility.
- **Observed runtime quirks:**
  - Kernel logs `sched_ext: "scar" does not implement cgroup cpu.weight`: `cgroups v2` `cpu.weight` governs fallback EEVDF behavior, while active `scx_scar` enforces tiering via `cgroup_tier_map` and the three custom DSQs.
  - Virtual QEMU video adapters run Sway on `WLR_RENDERER=pixman` + `WLR_NO_HARDWARE_CURSORS=1`; physical Intel (`0x8086`) and AMD (`0x1002`) GPUs use hardware `GLES2`.
  - Inbound traffic is default-dropped by [nftables.conf](rootfs-overlay/etc/nftables.conf) (only loopback, established/related, DHCPv4 client offers, and ICMP/ICMPv6 are accepted).

### Next-Step Roadmap

1. **Standalone AUR publishing & distro testing:** Publish `scx-scar`, `scx-scar-bin`, and `scx-scar-git` PKGBUILDs to the Arch User Repository (`[TODO: link AUR URLs once published]`) and collect multi-distro latency reports from Ubuntu, Fedora, and Arch `6.12+` testers.
2. **Bare-metal empirical report:** Run `scar-ctl bench` across real 4-8 GB laptops vs stock EEVDF kernels and publish hardware comparison traces.
3. **UEFI Secure Boot signing & persistence:** Add MOK/`sbsigntool` signing and optional encrypted persistence partition discovery in `initramfs/init`.

---

## Repository Layout, Contributing & Licensing

### Repository Layout

```text
.
├── .github/workflows/       # CI pipeline: kernel, eBPF, rootfs, ISO, standalone deb/rpm/tar, Releases
├── init/                    # Custom static Rust PID 1 daemon (scar-init)
├── initramfs/               # Early live-medium discovery & switch_root script
├── kernel/                  # Pinned Linux 6.12.122 checksum (version.env) and curated scar.config
├── packaging/               # Standalone systemd unit, scx_loader example, nFPM deb/rpm spec, AUR PKGBUILDs
├── rootfs-overlay/          # Sway, Waybar, Mako, Foot, Fuzzel, nftables, sysctl, desktop scripts & .desktop files
├── scheduler/               # scx_scar sched_ext eBPF scheduler, libbpf loader, and scar-ctl CLI
├── scripts/                 # Kernel, scheduler, standalone package, debootstrap rootfs, ISO & QEMU scripts
└── S.C.A.A.R.-OS-Blueprint/ # Initial engineering design specifications and defense docs
```

### Contributing

Hardware compatibility reports (`iwlwifi`/`rtw89`/`ath11k`, Intel/AMD/laptop touchpad/backlight behavior), `scar-ctl bench` results on bare metal, and scheduler latency traces are welcome via [GitHub Issues](https://github.com/gintama1018/S.C.A.A.R.---OS/issues) and Discussions. Keep `kernel/scar.config` minimal and verify scripts with `bash -n` and [scripts/qemu_smoke.py](scripts/qemu_smoke.py) before opening pull requests.

> `[TODO: Add a root CONTRIBUTING.md guide if external contributors need style, kernel config freeze rules, and sign-off conventions.]`

### Licensing

S.C.A.A.R. OS is dual-licensed by component (see [LICENSE](LICENSE)):

- **Kernel & `sched_ext` eBPF components ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)):** [kernel/](kernel/), [scheduler/bpf/scx_scar.bpf.c](scheduler/bpf/scx_scar.bpf.c) (`SEC("license") = "GPL"`), and [scheduler/src/scx_scar.c](scheduler/src/scx_scar.c) are licensed under `GPL-2.0-only`.
- **Userspace Rust crates, scripts, & packaging ([LICENSE-MIT](LICENSE-MIT)):** [init/](init/Cargo.toml), `scar-ctl` ([scheduler/](scheduler/Cargo.toml)), [initramfs/](initramfs/), [rootfs-overlay/](rootfs-overlay/), [scripts/](scripts/), and [packaging/](packaging/) are licensed under `MIT`.
- **Debian `bookworm` & third-party upstream sources:** Linux `6.12.122`, BusyBox, Debian packages, and third-party crates remain licensed under their respective upstream terms.
