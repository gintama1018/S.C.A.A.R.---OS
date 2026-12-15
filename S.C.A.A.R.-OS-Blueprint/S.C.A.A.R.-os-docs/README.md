# DevForge OS — Engineering Blueprint & Specification Pack

**DevForge OS** is a purpose-built, no-shortcut `x86_64` developer workstation operating system engineered to run modern web browsers (Chromium/Chrome) and heavy development toolchains (VS Code, Docker, Node.js, Python, GCC/Clang, Rust) with minimal idle overhead and deterministic foreground responsiveness.

Rather than reskinning an existing Linux distribution or writing a toy bootloader that cannot run real software, DevForge OS replaces the core systems layers that actually govern developer performance:

1. **Custom Mainline Linux Kernel (6.12+ LTS/Stable)** — Compiled from source with bloat drivers stripped, `1000 Hz` timer tick, full preemption (`PREEMPT`), and `sched_ext` enabled.
2. **Custom In-Kernel CPU Scheduler (`scx_devforge`)** — Written in eBPF/C using Linux's `sched_ext` framework to isolate latency-sensitive UI threads (Wayland compositor, Chromium renderer, editor input) from CPU-saturating background builds.
3. **Custom `PID 1` Init & Supervisor (`forge-init`)** — Written in Rust (replacing `systemd`) for sub-2-second userspace boot, deterministic `cgroups v2` setup, `zram` + `tmpfs` orchestration, and lightweight service supervision.
4. **Minimal Clean Root Filesystem** — Built via Buildroot (no Ubuntu/Debian/Snap baggage), shipping a lean Wayland session, hardware-accelerated Mesa/Vulkan/VA-API, Chromium, and core dev runtimes.
5. **Cloud-First Build Infrastructure** — Uses GitHub Actions containerized builds so heavy kernel/rootfs compilation happens in the cloud, keeping local laptop disk usage strictly **under 2.5 GB** (well inside a 10–12 GB storage limit).

---

## Files Included in This Pack

| File | Purpose |
| :--- | :--- |
| `PRD.md` | Product Requirements Document: goals, non-goals, performance KPIs, hardware targets, and user flows. |
| `SYSTEM_DESIGN.md` | End-to-end OS architecture: boot chain, `PID 1`, `sched_ext`, memory/I/O stack, Wayland graphics, and CI build pipeline. |
| `SECURITY.md` | Threat model, kernel hardening flags, `sched_ext` verifier boundaries, Chromium sandboxing, `nftables` firewall, and supply-chain integrity. |
| `PLAN.txt` | Phased no-shortcut engineering roadmap (Phase 0 to Phase 6) with deliverables, verification gates, and disk-space budget. |
| `KERNEL_CONFIG_SPEC.md` | Exact Linux 6.12+ Kconfig flags to enable and subsystems to strip for speed, low latency, and hardware compatibility. |
| `SCHED_EXT_DESIGN.md` | Technical design for `scx_devforge` eBPF scheduler: DSQ topology, task classification, BPF maps, and kernel watchdog fallback. |
| `BENCHMARKS.md` | Reproducible side-by-side benchmark harness comparing standard Windows/Ubuntu against DevForge OS on identical hardware. |
| `REPO_SCAFFOLD.md` | Recommended Git repository layout, GitHub Actions workflow starter, Rust `PID 1` crate structure, and local disk budget. |
| `JUDGE_QA_DEFENSE.md` | Technical defense guide covering deep systems questions on boot, `PID 1`, `sched_ext`, memory paging, and architecture trade-offs. |

---

## Local Hardware & Storage Constraints

- **Target Hardware:** Standard `x86_64` Intel/AMD laptops and desktops (UEFI preferred, legacy BIOS fallback supported).
- **Local Dev Machine Disk Budget:** Max **10–12 GB** available; this architecture keeps peak local usage to **~2.0–2.5 GB** (Git repo + QEMU + single active `.iso`).
- **Demo Media:** 8 GB or 16 GB USB 3.0 pendrive (Live USB boot with zero modification to host laptop's internal SSD).
