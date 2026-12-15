# Technical Q&A & Judge Grilling Defense Guide

The moment you present a custom OS, senior engineers and hackathon judges will probe whether you actually understand systems internals or just copy-pasted scripts. Memorize the architecture behind these 8 high-frequency questions.

---

### Q1: "Why didn't you write the kernel from scratch in Assembly/C? Isn't this just a Linux distro?"
**Direct Answer:**  
A bare-metal kernel written from scratch cannot run Google Chrome (~35 million lines of C++), Mesa/Vulkan GPU drivers, Wi-Fi stacks, or Node/Docker. Even Google (ChromeOS, Android) and Valve (SteamOS) build on the Linux kernel.  
What separates DevForge OS from a reskinned distro is that we did **not** repackage Ubuntu or Arch: we compiled a stripped mainline Linux 6.12+ kernel from source, replaced `systemd` with our own **Rust `PID 1` (`forge-init`)**, and wrote a custom **in-kernel `sched_ext` eBPF CPU scheduler (`scx_devforge`)** running in Ring 0.

---

### Q2: "How does `sched_ext` differ from simply using `nice` values or `cgroups`?"
**Direct Answer:**  
`nice` and `cgroups` only pass weight hints into the kernel's fixed EEVDF scheduler—you cannot change dispatch queue order, preemption behavior, or custom time-slice policies.  
With `sched_ext`, our `scx_devforge` eBPF program directly controls `select_cpu`, `enqueue`, and `dispatch` in kernel space: it enforces a strict high-priority `DSQ_INTERACTIVE` queue with 2 ms slices and immediate CPU preemption for Wayland/Chromium UI threads, while giving compilers longer 10 ms batch slices for better CPU cache locality.

---

### Q3: "What happens if your custom eBPF scheduler has a bug—does the laptop freeze or kernel-panic?"
**Direct Answer:**  
No. First, the kernel's **eBPF verifier** statically proves memory safety and bounded loops before the scheduler can even load. Second, `sched_ext` runs a built-in **kernel watchdog** (configured to 5 seconds): if any runnable task fails to make progress, the kernel automatically ejects `scx_devforge`, logs the exit reason, and seamlessly restores EEVDF without crashing the system.

---

### Q4: "What does your custom Rust `PID 1` actually do that makes it a real init system?"
**Direct Answer:**  
When the kernel finishes early init, it executes `/sbin/init` as `PID 1`—if `PID 1` exits, the kernel panics. Our `forge-init` mounts virtual filesystems (`/proc`, `/sys`, `/dev`, `cgroup2`, `bpffs`), configures `zram` (`zstd`) and `sysctl` VM tuning, creates our `cgroups v2` slice hierarchy, loads the `nftables` firewall, attaches `scx_devforge`, supervises core daemons (`seatd`, `NetworkManager`, Wayland compositor), reaps orphaned zombie processes via `SIGCHLD`/`waitpid`, and executes clean `reboot`/`poweroff` syscalls.

---

### Q5: "How does `zram` make Chrome and builds faster if it uses CPU to compress RAM?"
**Direct Answer:**  
Modern CPUs compress/decompress `zstd` pages in RAM at gigabytes per second (microsecond latency), whereas swapping to even an NVMe SSD is orders of magnitude slower (and causes massive stalls on SATA/eMMC laptops). Setting `vm.swappiness=100` with `zram` compresses cold browser tabs at ~2.5–3.5:1 ratio inside RAM, effectively turning an 8 GB laptop into ~12–14 GB of usable working memory without disk thrashing.

---

### Q6: "Why put Chromium's cache in `tmpfs` (RAM)? Doesn't that eat RAM?"
**Direct Answer:**  
We cap `/tmp` size via `tmpfs` mount options (e.g., `size=25%`) so cache can never starve applications. Because Chrome's disk cache is mostly tiny, short-lived web assets, serving it from RAM eliminates thousands of random small SSD writes per minute, cuts page-load latency, and saves SSD wear—especially on Live USB boots where writing back to a slow USB flash drive would destroy performance.

---

### Q7: "Why does `cgroups v2` still exist if you already wrote a `sched_ext` scheduler?"
**Direct Answer:**  
`sched_ext` governs **CPU time**, not RAM reclamation or disk I/O throttling. `cgroups v2` complements `scx_devforge` in three ways:
1. It acts as our `O(1)` task-classification tag (`cgroup_id` lookup in BPF).
2. It enforces `memory.low` on `interactive.slice` and `memory.high` on `devbuild.slice` so a massive C++/Rust linker never OOM-kills the compositor.
3. It allows instant `cgroup.freeze` on idle background browser tabs in `build-max` mode.

---

### Q8: "Walk me through what happens from pressing the power button to seeing Chromium on screen."
**Direct Answer (6-Step Crisp Walkthrough):**
1. **UEFI Firmware** locates the EFI System Partition on the Live USB and loads our bootloader (Limine/GRUB).
2. **Bootloader** loads our custom compiled Linux 6.12+ `bzImage` and `initramfs` into RAM and jumps to kernel entry.
3. **Kernel** initializes CPU cores, PCIe/ACPI, RAM, GPU DRM, and USB/NVMe, then runs `initramfs`.
4. **`initramfs`** mounts the read-only `zstd` SquashFS root paired with a writable RAM `tmpfs` via `overlayfs`, then calls `switch_root` into `/sbin/init`.
5. **`forge-init` (`PID 1`)** mounts virtual filesystems, enables `zram` + `cgroups v2` + `nftables`, loads `scx_devforge` into `sched_ext`, and starts `seatd`, `NetworkManager`, and the Wayland compositor.
6. **Wayland Compositor** launches inside `interactive.slice`, renders the live telemetry bar, and runs Chromium natively on Wayland with GPU acceleration and `/tmp/chrome-cache`.
