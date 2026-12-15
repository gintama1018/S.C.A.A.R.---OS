# Product Requirements Document (PRD) — DevForge OS

**Version:** 1.0  
**Target Architecture:** `x86_64` (Intel / AMD PCs & Laptops)  
**Project Type:** Custom Linux-Kernel Developer Operating System (Systems Engineering Build)

---

## 1. Problem Statement

Modern developer workflows simultaneously combine two conflicting workloads on the same laptop:
1. **Latency-sensitive interactive apps:** Chromium/Chrome with 20–40 tabs, VS Code (Electron), Wayland compositor, and terminal input.
2. **Throughput-heavy batch workloads:** Compilers (`gcc`, `clang`, `rustc`), bundlers (`webpack`, `vite`), container builds (`docker build`), and dependency installs (`npm`, `pip`).

On stock Windows 11 or mainstream Linux distributions (Ubuntu/Fedora):
- Idle RAM consumption starts at **2.5–4.5 GB** before opening a single IDE or browser tab due to telemetry, background indexers, desktop shells, and Snap/update daemons.
- Heavy builds saturate CPU cores and SSD I/O queues, causing visible browser frame drops, sluggish editor typing, and audio/UI stutters.
- Heavy memory pressure triggers slow disk-backed swap thrashing, freezing 8 GB / 16 GB laptops mid-workflow.

**Why an OS instead of an app?**  
Userspace applications cannot eliminate desktop bloat, rewrite kernel scheduling decisions at microsecond granularity, control `PID 1` boot initialization, or enforce `cgroups v2` + `zram` + `tmpfs` resource isolation before other processes spawn. Solving this cleanly requires ownership of the kernel configuration, scheduler policy, init system, and root filesystem.

---

## 2. Vision & Core Value Proposition

Build a clean, minimal, bootable `x86_64` operating system engineered from first principles (custom kernel + custom `sched_ext` CPU scheduler + custom Rust `PID 1` + clean rootfs) that:
- Runs real **Chromium/Chrome** and full **development toolchains** natively with GPU acceleration.
- Boots from cold hardware (Live USB or disk) straight into a working developer environment in seconds.
- Keeps UI scrolling and typing silky smooth even while all CPU cores are pinned at 100% by a parallel build.
- Can be developed, version-controlled, and tested from a student laptop with **strictly <= 10–12 GB free storage** by delegating compilation to reproducible cloud CI runners.

---

## 3. Target Users & Use Cases

| Persona | Primary Need | Key Value Delivered |
| :--- | :--- | :--- |
| **Student / Hackathon Developers** | Fast, zero-bloat dev environment on 8–16 GB laptops without dual-booting or wiping Windows. | Bootable Live USB OS with persistent optional workspace; sub-350 MB idle RAM. |
| **Systems Engineers / Judges** | Proof of real low-level engineering beyond distro reskinning or UI wrappers. | Custom compiled kernel, inspectable Rust `PID 1`, live `sched_ext` eBPF scheduler telemetry, reproducible benchmarks. |
| **Budget / Older Laptop Users** | Recovering smooth Chrome + coding performance on 4–8 GB RAM laptops. | `zram` (`zstd`), `tmpfs` caches, zero background bloat, Wayland hardware acceleration. |

---

## 4. Functional Requirements

### FR-1: Boot & Hardware Initialization
- **FR-1.1:** Boot cleanly on `x86_64` UEFI laptops/desktops and QEMU/KVM virtual machines from a hybrid `.iso` flashed to USB.
- **FR-1.2:** Automatically detect and initialize standard laptop hardware: Intel/AMD integrated GPUs (`i915`/`amdgpu`), NVMe/SATA/USB storage, keyboard/trackpad, Ethernet, and common Wi-Fi chipsets (Intel `iwlwifi`, Realtek, Atheros with required firmware blobs).
- **FR-1.3:** Never mount or modify the host laptop's internal SSD/HDD by default in Live USB mode (read-only squashfs root + RAM overlay).

### FR-2: Custom `PID 1` Init System (`forge-init`)
- **FR-2.1:** Execute directly as `/sbin/init` (`PID 1`) without `systemd`.
- **FR-2.2:** Mount core kernel filesystems (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/run`, `/sys/fs/cgroup`, `/sys/fs/bpf`).
- **FR-2.3:** Configure `zram` compressed swap (`zstd`, 50% of physical RAM) and `tmpfs` RAM caches before starting the GUI.
- **FR-2.4:** Initialize the `cgroups v2` slice hierarchy (`interactive.slice`, `devbuild.slice`, `bgbrowser.slice`, `system.slice`).
- **FR-2.5:** Load and monitor the `scx_devforge` eBPF scheduler, reap orphaned zombie processes (`SIGCHLD`), supervise core services (`seatd`, `dbus`, `NetworkManager`, compositor), and handle clean `reboot`/`poweroff`.

### FR-3: Custom `sched_ext` CPU Scheduler (`scx_devforge`)
- **FR-3.1:** Attach to Linux 6.12+ `sched_ext` hook on boot with safe automatic fallback to the kernel's default EEVDF scheduler if any error or stall occurs.
- **FR-3.2:** Classify tasks dynamically into three priority tiers:
  - **Tier 1 (Interactive/Latency-Critical):** Wayland compositor, focused editor/terminal, active browser UI/compositor threads.
  - **Tier 2 (Build/Batch):** `gcc`, `g++`, `clang`, `rustc`, `cargo`, `node`, `webpack`, `vite`, `npm`, `python3`, `dockerd`, `make`, `ninja`.
  - **Tier 3 (Background/Throttled):** Unfocused background browser tabs/renderers and low-priority maintenance tasks during active builds.
- **FR-3.3:** Expose live scheduling telemetry (dispatches per DSQ, average dispatch latency, active Dev-Mode state, throttled background tasks) via BPF maps to a minimal status bar widget and CLI tool (`forge-ctl`).

### FR-4: Graphics, Browser & Developer Stack
- **FR-4.1:** Ship a lightweight Wayland compositor (Sway or Labwc) with pre-configured keyboard shortcuts and minimal status bar showing live RAM, CPU, `zram`, and `scx_devforge` mode.
- **FR-4.2:** Launch Chromium natively on Wayland with GPU rasterization, zero-copy compositing, VA-API hardware decode, and RAM-backed disk cache (`/tmp/chrome-cache`).
- **FR-4.3:** Pre-package core developer tools: `git`, `curl`, `openssh`, `gcc`/`g++`, `make`, `python3`, `nodejs`/`npm`, lightweight terminal (`foot` or `alacritty`), and VS Code / Neovim support.

### FR-5: Dev-Mode Control Utility (`forge-ctl`)
- **FR-5.1:** Provide a CLI and single-keybind toggle (`Mod+Shift+D`) to switch scheduler profiles:
  - `auto` (default): Dynamically boosts compilers when detected while preserving UI latency.
  - `build-max`: Freezes/throttles background browser cgroup and shifts CPU governor to `performance`.
  - `battery`: Switches governor to `powersave` and lowers aggressive wakeups.
- **FR-5.2:** Provide `forge-ctl bench` to run the built-in reproducible benchmark suite and print structured results.

---

## 5. Non-Functional Requirements & Measurable KPIs

| Metric | Target (DevForge OS) | Typical Baseline (Ubuntu / Windows 11) |
| :--- | :--- | :--- |
| **Idle RAM after GUI boot** | **<= 350 MB** | 1,200 MB (Ubuntu) / 3,500+ MB (Windows 11) |
| **Userspace Boot Time (`PID 1` to GUI)** | **<= 3.0 seconds** (NVMe / USB 3.0) | 12–25 seconds |
| **UI Frame Drops under 100% CPU Compile** | **< 2% dropped frames** at 60 Hz | Noticeable stutter / input lag spikes |
| **Scheduler Dispatch Latency (Tier 1)** | **p99 < 2 ms** under heavy batch load | Unbounded spikes under contention |
| **Bootable ISO Size** | **<= 1.2 GB** (including Chromium + dev tools) | 4.5–6.0 GB |
| **Local Dev Machine Disk Usage** | **<= 2.5 GB** (cloud CI build workflow) | 25–40 GB local build tree |

---

## 6. Explicit Non-Goals (Scope Discipline)

- **No Android / Apple Silicon support:** Strictly `x86_64` PCs/laptops and QEMU.
- **No from-scratch browser or GPU driver:** Chromium and Mesa/DRM are tens of millions of lines of C/C++; DevForge OS integrates them cleanly atop our custom kernel, scheduler, and init layers.
- **No general-purpose consumer app store / Snap / Flatpak bloat:** Focused purely on developer velocity and system control.
- **No destructive auto-installer:** Live USB execution comes first; optional disk persistence comes only as a later phase.
