# Security Architecture & Threat Model — DevForge OS

DevForge OS is built as a high-performance developer OS, not a stripped-down insecure toy. Disabling bloat must never mean disabling isolation, sandboxing, or kernel memory protections.

---

## 1. Threat Model & Trust Boundaries

| Asset / Surface | Threat | Mitigation in DevForge OS |
| :--- | :--- | :--- |
| **Host Laptop Internal Drive** | Live USB accidentally corrupting, mounting, or leaking data from Windows/Linux host partitions. | Kernel + `forge-init` never auto-mount internal block devices (`/dev/nvme*`, `/dev/sd*`). Live root runs read-only SquashFS + RAM `tmpfs` overlay. |
| **Custom Kernel Scheduler (`scx_devforge`)** | Buggy or malicious eBPF scheduler causing infinite loops, kernel panic, or CPU starvation (DoS). | Kernel eBPF verifier enforces memory safety and bounded loops. Linux `sched_ext` kernel watchdog (default 5–30s timeout) automatically ejects `scx_devforge` and reverts to EEVDF if any task starves. |
| **Web Browser (Chromium)** | Malicious webpage exploiting renderer to read SSH keys, git credentials, or escape to host OS. | Full Chromium multi-process sandbox enabled (seccomp-BPF + user namespaces + PID/network namespaces). Never run Chromium with `--no-sandbox` or as `root`. |
| **Network Exposure (Hackathon / Public Wi-Fi)** | Unauthorized inbound port scans or access to local dev servers (`localhost:3000`, `8000`, Docker ports). | Default-deny inbound `nftables` firewall loaded by `forge-init` before `NetworkManager` connects. Only established/related traffic allowed inbound; local dev servers bind to `127.0.0.1` by default. |
| **Supply Chain / CI Artifacts** | Tampered kernel source, corrupted ISO download, or poisoned build dependencies. | Pinned kernel release tarballs + SHA-256 verification in CI; `Cargo.lock` frozen for `forge-init`; workflow emits signed/hashed `SHA256SUMS` alongside the `.iso`. |
| **Privilege Escalation via `PID 1` / `forge-ctl`** | Unprivileged process abusing `forge-ctl` to inject arbitrary BPF programs or modify system cgroups. | `CAP_BPF` and `CAP_SYS_ADMIN` remain strictly inside root-owned supervisor. `forge-ctl` communicates over a Unix domain socket (`/run/forge-init.sock`) supporting only an allowlisted enum of commands (`SetMode`, `GetStats`). |

---

## 2. Kernel Hardening Baseline (`Kconfig` & Boot Params)

The custom Linux 6.12+ kernel retains essential security mitigations rather than turning them off for synthetic benchmark inflation:

- **Memory Protection:**
  - `CONFIG_RANDOMIZE_BASE=y` (KASLR — Kernel Address Space Layout Randomization)
  - `CONFIG_STRICT_KERNEL_RWX=y` and `CONFIG_STRICT_MODULE_RWX=y` (W^X enforcement)
  - `CONFIG_STACKPROTECTOR_STRONG=y` (stack canary protection)
  - `CONFIG_HARDENED_USERCOPY=y` and `CONFIG_FORTIFY_SOURCE=y`
  - `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` (prevents uninitialized kernel memory leaks)
- **BPF & Syscall Hardening (`sysctl`):**
  - `kernel.unprivileged_bpf_disabled = 1` (only root/`forge-init` may load eBPF schedulers)
  - `net.core.bpf_jit_harden = 2` (constant blinding against JIT spraying)
  - `kernel.kptr_restrict = 2` and `kernel.dmesg_restrict = 1`
  - `kernel.yama.ptrace_scope = 1` (restricts ptrace to parent processes)
- **Chromium Sandbox Requirement:**
  - `CONFIG_USER_NS=y` and `CONFIG_SECCOMP_FILTER=y` remain enabled so Chromium's full sandbox operates without weakening browser security.

---

## 3. Default `nftables` Firewall Policy

Loaded automatically at boot by `forge-init` from `/etc/nftables.conf`:

```nft
#!/usr/sbin/nft -f
flush ruleset

table inet devforge_filter {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        ip protocol icmp icmp type echo-request limit rate 5/second accept
        ip6 nexthdr ipv6-icmp limit rate 5/second accept
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
    chain output {
        type filter hook output priority 0; policy accept;
    }
}
```

---

## 4. Secure Boot & Signing Strategy

- **Development / Hackathon Phase:** Demo machines disable UEFI Secure Boot in BIOS so unsigned custom kernels boot cleanly.
- **Production / Release Phase:** Sign the custom `bzImage` and EFI bootloader using **Machine Owner Keys (MOK)** via `sbsigntool` and chain-load via `shim-signed`, allowing DevForge OS to boot cleanly even with Secure Boot enabled.

---

## 5. Security Verification Checklist (Pre-Release Gate)

- [ ] `whoami` inside desktop session returns unprivileged `dev` user (never `root`).
- [ ] `chrome://sandbox` reports **Adequately Sandboxed** (SUID/Namespace + Seccomp-BPF active).
- [ ] `lsblk` confirms host internal SSD partitions are **not mounted**.
- [ ] `nft list ruleset` confirms `input` chain default policy is `drop`.
- [ ] `cat /proc/sys/kernel/unprivileged_bpf_disabled` returns `1` or `2`.
- [ ] Intentionally triggering an artificial stall in a test `sched_ext` build verifies the kernel watchdog cleanly falls back to EEVDF without locking the laptop.
