# Custom eBPF Scheduler Design — `scx_devforge`

`scx_devforge` is the flagship systems component of DevForge OS. Built on Linux 6.12+'s `sched_ext` (`struct sched_ext_ops`), it replaces general-purpose CFS/EEVDF scheduling decisions with a developer-aware priority and latency policy running directly inside the kernel.

---

## 1. Why `sched_ext` Beats a Userspace Daemon

A userspace Python/Bash script polling `/proc` every 1 second reacts **1,000,000 microseconds** too late—by then, the Wayland compositor has already missed multiple 16.6 ms display frames (60 Hz).

`scx_devforge` executes inside kernel scheduler hooks (`select_cpu`, `enqueue`, `dispatch`, `stopping`) in **sub-microsecond** latency with zero userspace context switches.

---

## 2. Dispatch Queue (DSQ) Topology

```text
Incoming Runnable Task (scx_devforge_enqueue)
        |
        +---> Is task in interactive.slice OR Wayland/Editor/Browser-UI?
        |         YES --> [ DSQ_INTERACTIVE ]  (slice = 2 ms, strict first dispatch)
        |
        +---> Is task in devbuild.slice OR compiler/bundler/test runner?
        |         YES --> [ DSQ_DEVBUILD ]     (slice = 10 ms, high throughput)
        |
        +---> Is task in bgbrowser.slice OR low-priority background job?
                  YES --> [ DSQ_BACKGROUND ]   (slice = 4 ms, dispatched ONLY when
                                                interactive & build queues permit,
                                                or deferred during Build-Max mode)
```

### Core Scheduling Rules
1. **Strict Interactive Preemption:** Whenever a CPU calls `dispatch()`, it ALWAYS drains `DSQ_INTERACTIVE` first. If an interactive task wakes up on a CPU currently running a `DSQ_DEVBUILD` or `DSQ_BACKGROUND` task, `scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT)` preempts immediately so compositor/typing latency stays under 2 ms.
2. **Longer Time Slices for Compilers:** Tasks in `DSQ_DEVBUILD` receive 10 ms slices (vs 2 ms for interactive), reducing L1/L2 cache thrashing and TLB flushes during heavy C++/Rust/Webpack compilation.
3. **Anti-Starvation Guarantee:** Every task tracks a virtual deadline (`vtime`) or max wait budget (e.g., 100 ms). Even in `build-max` mode, `DSQ_BACKGROUND` tasks receive a minimal starvation-prevention quantum unless explicitly frozen via `cgroups v2`, ensuring the kernel `sched_ext` watchdog never fires.
4. **Idle CPU Fast-Path (`select_cpu`):** If an idle CPU is available on the same LLC (Last Level Cache) domain, `select_cpu` dispatches directly to `SCX_DSQ_LOCAL` without touching global DSQ locks.

---

## 3. Task Classification Strategy

To keep the BPF hot path fast (`O(1)` lookup, zero string scanning on every enqueue):
1. **Primary Signal (Fastest):** Look up the task's `cgroup_id` (`bpf_get_current_cgroup_id()` / `scx_bpf_task_cgroup(p)`) in a BPF Hash Map populated by `forge-init`:
   - `interactive.slice` ID -> `TIER_INTERACTIVE`
   - `devbuild.slice` ID -> `TIER_DEVBUILD`
   - `bgbrowser.slice` ID -> `TIER_BACKGROUND`
2. **Secondary Signal (On `init_task` / `exec` only):** Inspect `p->comm` once when a new process executes (not on every wakeup) to auto-tag known compilers (`cc1`, `cc1plus`, `ld`, `lld`, `rustc`, `cargo`, `node`, `esbuild`, `python3`) or interactive leaders (`sway`, `labwc`, `foot`, `chrome`, `chromium`).
3. **Interactive Burst Heuristic:** Any unclassified task that voluntarily sleeps after consuming `< 500 us` of CPU (classic keyboard/mouse/IPC wakeup pattern) gets temporarily promoted to `DSQ_INTERACTIVE` for its next slice.

---

## 4. BPF Maps & Userspace Telemetry Interface

Pinned under `/sys/fs/bpf/devforge/` for `forge-ctl` and the Wayland status bar:

| Map Name | Type | Purpose |
| :--- | :--- | :--- |
| `devforge_cfg` | `BPF_MAP_TYPE_ARRAY` (1 entry) | Runtime config struct: `mode` (`0=auto`, `1=build-max`, `2=battery`), `slice_interactive_ns`, `slice_build_ns`. Updated live by `forge-ctl` without unloading the scheduler. |
| `cgroup_tier_map` | `BPF_MAP_TYPE_HASH` | Maps `u64 cgroup_id -> u8 tier` (`1=interactive`, `2=build`, `3=bg`). Populated by `forge-init`. |
| `devforge_stats` | `BPF_MAP_TYPE_PERCPU_ARRAY` | Lock-free per-CPU counters: dispatches per tier, preemptions triggered, local fast-path hits, and max/avg wakeup latency buckets. |

---

## 5. Skeleton BPF Hook Flow (`scx_devforge.bpf.c`)

```c
s32 BPF_STRUCT_OPS(devforge_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
    bool is_idle = false;
    s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

    if (is_idle) {
        u64 slice = get_task_slice(p);
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, 0);
    }
    return cpu;
}

void BPF_STRUCT_OPS(devforge_enqueue, struct task_struct *p, u64 enq_flags)
{
    u8 tier = classify_task(p);
    if (tier == TIER_INTERACTIVE) {
        scx_bpf_dsq_insert(p, DSQ_INTERACTIVE, cfg_slice_interactive(), enq_flags);
        kick_non_interactive_cpu();
    } else if (tier == TIER_DEVBUILD) {
        scx_bpf_dsq_insert(p, DSQ_DEVBUILD, cfg_slice_build(), enq_flags);
    } else {
        scx_bpf_dsq_insert(p, DSQ_BACKGROUND, cfg_slice_bg(), enq_flags);
    }
}

void BPF_STRUCT_OPS(devforge_dispatch, s32 cpu, struct task_struct *prev)
{
    if (scx_bpf_dsq_move_to_local(DSQ_INTERACTIVE))
        return;
    if (scx_bpf_dsq_move_to_local(DSQ_DEVBUILD))
        return;
    scx_bpf_dsq_move_to_local(DSQ_BACKGROUND);
}
```

---

## 6. Watchdog & Safety Fallbacks

- `ops.timeout_ms = 5000;` — If any runnable task fails to make forward progress for 5 seconds, the Linux kernel immediately detaches `scx_devforge`, logs the exact exit reason to `/sys/kernel/sched_ext/root/exit_info`, and seamlessly hands all tasks back to EEVDF.
- Users can also press `SysRq + S` (standard `sched_ext` abort key) at any time to eject the custom scheduler immediately.
