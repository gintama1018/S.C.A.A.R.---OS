# Benchmark & Evaluation Specification — DevForge OS

Never claim an OS is "faster" without controlled numbers on identical physical hardware. This document defines the exact, reproducible benchmark suite comparing **Stock OS (Windows 11 / Ubuntu 24.04)** vs **DevForge OS** on the exact same laptop.

---

## 1. Test Environment Rules (Scientific Control)

1. **Same Physical Laptop:** Identical CPU, RAM, SSD/NVMe, and power adapter plugged in.
2. **Thermal Parity:** Let CPU package temperature cool below 50°C between benchmark runs.
3. **Repeatable Runs:** Execute every benchmark **3 times**, discard run 1 (cold cache) only where specified, and report median + p99.
4. **No Fake Tricks:** Keep Chromium sandbox enabled, Wi-Fi active, and Wayland display running at native resolution & refresh rate.

---

## 2. Core Benchmark Suite (5 Head-to-Head Tests)

### Test 1: Idle Memory Footprint
- **Method:** Cold boot into graphical desktop, wait 30 seconds without opening apps, record `MemTotal - MemAvailable` (Linux `/proc/meminfo`) or Task Manager Committed/In-Use RAM (Windows).
- **Target:** DevForge OS <= 350 MB vs Baseline 1.2–4.0 GB.

### Test 2: Boot-to-Ready Latency
- **Method:** Measure from bootloader handoff (`kernel start`) to Wayland compositor + terminal ready for keystrokes.
  - Kernel time: read from `dmesg` / `forge-init` timestamp.
  - Userspace time: timestamp difference between `forge-init` start and compositor ready signal.
- **Target:** Userspace <= 3.0 s; total cold boot <= 8.0 s on USB 3.0.

### Test 3: Interactive Latency Under 100% Compile Saturation (The `sched_ext` Proof)
- **Workload:** Launch a full-core parallel build (`make -j$(nproc)` on a medium C project like SQLite/Redis or `npm run build` on a Next.js/Vite app) while running `schbench` or `cyclictest` + scrolling a heavy Chromium page (60 Hz).
- **Metrics Captured:**
  - Wakeup latency p50 / p95 / p99 (microseconds) via `schbench` / `devforge_stats` BPF map.
  - Chromium dropped frame percentage (`chrome://tracing` or FPS meter).
- **Comparison:** Compare **DevForge OS (`scx_devforge` enabled)** vs **DevForge OS (default EEVDF)** vs **Stock Ubuntu/Windows**.

### Test 4: Developer Build Throughput
- **Workload A (C/C++):** Clean build of SQLite or Lua (`make clean && time make -j$(nproc)`).
- **Workload B (JS/Node):** Clean `npm run build` on a pinned React/Vite template with `node_modules` pre-cached (eliminates network variance).
- **Workload C (RAM-cache I/O):** Measure incremental rebuilds using `/tmp/build-cache` vs standard disk `/home`.

### Test 5: Low-RAM Survival Stress Test (20 Tabs + Build)
- **Workload:** Open 20 real web pages in Chromium (GitHub, MDN, docs, YouTube, dashboards), open VS Code / editor, and trigger a parallel build.
- **Metrics Captured:**
  - Peak physical RAM + `zram` compression ratio (`zramctl`).
  - Whether UI remains responsive (`< 50 ms` terminal keystroke echo) vs freezing/OOM-killing tabs.

---

## 3. Results Reporting Table Template

Copy and fill this table after running `forge-ctl bench` on your demo hardware:

| Benchmark Metric | Baseline (Windows 11 / Ubuntu) | DevForge OS (EEVDF) | DevForge OS (`scx_devforge`) | Improvement |
| :--- | :---: | :---: | :---: | :---: |
| **Idle RAM at Desktop** | ___ MB | ___ MB | ___ MB | ___% less RAM |
| **Userspace Boot Time** | ___ s | ___ s | ___ s | ___x faster |
| **p99 Interactive Latency (under 100% CPU)** | ___ ms | ___ ms | ___ ms | ___x lower |
| **Chromium Dropped Frames (under Build)** | ___% | ___% | ___% | ___% smoother |
| **Parallel Build Time (C / Vite)** | ___ s | ___ s | ___ s | ___% faster |
| **zram Compression Ratio (20 Tabs + Build)** | N/A | ___ : 1 | ___ : 1 | Zero OOM freeze |

---

## 4. Quick Verification Commands on DevForge OS

```bash
# Verify custom PID 1
ps -p 1 -o pid,comm,rss

# Verify custom sched_ext scheduler active
cat /sys/kernel/sched_ext/state
cat /sys/kernel/sched_ext/root/ops

# Check zram efficiency & free RAM
zramctl
free -h

# Inspect live cgroups v2 slices
systemd-cgls 2>/dev/null || find /sys/fs/cgroup -maxdepth 2 -type d

# Live DevForge scheduler telemetry
forge-ctl stats --watch
```
