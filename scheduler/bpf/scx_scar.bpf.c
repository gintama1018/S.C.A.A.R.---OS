// SPDX-License-Identifier: GPL-2.0
/*
 * S.C.A.A.R. OS (Scheduler-Controlled Adaptive Runtime) — scx_scar
 * Custom Linux 6.12 sched_ext eBPF CPU scheduler by Team Gintama.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <scx/common.bpf.h>
#include "common.h"

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

struct task_ctx {
    u64 run_start_ns;
    u8  comm_tier;
    u8  burst_boost;
    u8  last_tier;
    u8  pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u8);
} cgroup_tier_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct scar_config);
} scar_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct scar_stats);
} scar_stats SEC(".maps");

struct cpu_tier_slot {
    __u8 tier;
    __u8 pad[63];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SCAR_MAX_CPUS);
    __type(key, __u32);
    __type(value, struct cpu_tier_slot);
} cpu_tier_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct task_ctx);
} task_ctx_map SEC(".maps");

/* Tracks oldest pending task timestamp per lower-priority DSQ on separate cachelines */
static volatile u64 devbuild_queue_since_ns __attribute__((aligned(64))) = 0;
static volatile u64 bg_queue_since_ns __attribute__((aligned(64))) = 0;

static __always_inline struct scar_config *get_cfg(void)
{
    u32 zero = 0;
    return bpf_map_lookup_elem(&scar_cfg, &zero);
}

static __always_inline struct scar_stats *get_stats(void)
{
    u32 zero = 0;
    return bpf_map_lookup_elem(&scar_stats, &zero);
}

static __always_inline void set_cpu_tier(s32 cpu, u8 tier)
{
    if (cpu < 0 || cpu >= SCAR_MAX_CPUS)
        return;
    u32 key = (u32)cpu;
    struct cpu_tier_slot *slot = bpf_map_lookup_elem(&cpu_tier_map, &key);
    if (slot && slot->tier != tier)
        slot->tier = tier;
}

static __always_inline u8 get_cpu_tier(s32 cpu)
{
    if (cpu < 0 || cpu >= SCAR_MAX_CPUS)
        return SCAR_TIER_UNSET;
    u32 key = (u32)cpu;
    struct cpu_tier_slot *slot = bpf_map_lookup_elem(&cpu_tier_map, &key);
    return slot ? slot->tier : SCAR_TIER_UNSET;
}

static __always_inline bool comm_eq(const char comm[16], const char *lit, int len)
{
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        if (i == len)
            return comm[i] == '\0';
        if (comm[i] != lit[i])
            return false;
    }
    return true;
}

#define COMM_IS(comm, lit) comm_eq((comm), (lit), (int)(sizeof(lit) - 1))

static __always_inline u8 classify_comm(struct task_struct *p)
{
    char comm[16] = {};
    BPF_CORE_READ_STR_INTO(&comm, p, comm);

    if (COMM_IS(comm, "cc1") ||
        COMM_IS(comm, "cc1plus") ||
        COMM_IS(comm, "clang") ||
        COMM_IS(comm, "clang++") ||
        COMM_IS(comm, "gcc") ||
        COMM_IS(comm, "g++") ||
        COMM_IS(comm, "make") ||
        COMM_IS(comm, "cmake") ||
        COMM_IS(comm, "meson") ||
        COMM_IS(comm, "ninja") ||
        COMM_IS(comm, "rustc") ||
        COMM_IS(comm, "cargo") ||
        COMM_IS(comm, "node") ||
        COMM_IS(comm, "bun") ||
        COMM_IS(comm, "pnpm") ||
        COMM_IS(comm, "vite") ||
        COMM_IS(comm, "webpack") ||
        COMM_IS(comm, "esbuild") ||
        COMM_IS(comm, "tsc") ||
        COMM_IS(comm, "ld") ||
        COMM_IS(comm, "lld") ||
        COMM_IS(comm, "ld.lld") ||
        COMM_IS(comm, "mold")) {
        return SCAR_TIER_DEVBUILD;
    }

    if (COMM_IS(comm, "sway") ||
        COMM_IS(comm, "labwc") ||
        COMM_IS(comm, "gnome-shell") ||
        COMM_IS(comm, "kwin_wayland") ||
        COMM_IS(comm, "Hyprland") ||
        COMM_IS(comm, "wayfire") ||
        COMM_IS(comm, "river") ||
        COMM_IS(comm, "waybar") ||
        COMM_IS(comm, "fuzzel") ||
        COMM_IS(comm, "mako") ||
        COMM_IS(comm, "pipewire") ||
        COMM_IS(comm, "wireplumber") ||
        COMM_IS(comm, "pipewire-pulse") ||
        COMM_IS(comm, "foot") ||
        COMM_IS(comm, "kitty") ||
        COMM_IS(comm, "alacritty") ||
        COMM_IS(comm, "ghostty") ||
        COMM_IS(comm, "scar-ctl")) {
        return SCAR_TIER_INTERACTIVE;
    }

    return SCAR_TIER_UNSET;
}

static __always_inline struct task_ctx *get_task_ctx(struct task_struct *p, bool create)
{
    u64 flags = create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0;
    return bpf_task_storage_get(&task_ctx_map, p, 0, flags);
}

static __always_inline u64 slice_for_tier(const struct scar_config *cfg, u8 tier)
{
    u32 mode = cfg ? cfg->mode : SCAR_MODE_AUTO;
    u64 si = (cfg && cfg->slice_interactive_ns) ? cfg->slice_interactive_ns : SCAR_SLICE_INTERACTIVE_NS;
    u64 sd = (cfg && cfg->slice_devbuild_ns) ? cfg->slice_devbuild_ns : SCAR_SLICE_DEVBUILD_NS;
    u64 sb = (cfg && cfg->slice_background_ns) ? cfg->slice_background_ns : SCAR_SLICE_BACKGROUND_NS;

    u64 base;
    if (tier == SCAR_TIER_INTERACTIVE)
        base = si;
    else if (tier == SCAR_TIER_DEVBUILD)
        base = (mode == SCAR_MODE_BUILD_MAX) ? (sd * 2) : sd;
    else
        base = (mode == SCAR_MODE_BUILD_MAX) ? (sb / 2) : sb;

    if (mode == SCAR_MODE_BATTERY)
        return base * 2;
    return base;
}

/* Classify task in enqueue context (rq lock held so scx_bpf_task_cgroup is valid) */
static __always_inline u8 classify_task_in_rq(struct task_struct *p, struct task_ctx *tctx)
{
    u8 tier = SCAR_TIER_UNSET;

    struct cgroup *cgrp = scx_bpf_task_cgroup(p);
    if (cgrp) {
        u64 cgid = BPF_CORE_READ(cgrp, kn, id);
        bpf_cgroup_release(cgrp);

        u8 *mapped = bpf_map_lookup_elem(&cgroup_tier_map, &cgid);
        if (mapped && *mapped != SCAR_TIER_UNSET)
            tier = *mapped;
    }

    /* Route compilers/bundlers out of interactive shells immediately unless explicitly in bgbrowser */
    if (tier != SCAR_TIER_BACKGROUND && tctx && tctx->comm_tier == SCAR_TIER_DEVBUILD)
        tier = SCAR_TIER_DEVBUILD;

    if (tier == SCAR_TIER_UNSET && tctx && tctx->comm_tier != SCAR_TIER_UNSET)
        tier = tctx->comm_tier;

    if (tier == SCAR_TIER_UNSET && tctx && tctx->burst_boost)
        tier = SCAR_TIER_INTERACTIVE;

    if (tier == SCAR_TIER_UNSET) {
        u32 pflags = BPF_CORE_READ(p, flags);
        if (pflags & 0x00200000U /* PF_KTHREAD */)
            tier = SCAR_TIER_INTERACTIVE;
        else
            tier = SCAR_TIER_BACKGROUND;
    }

    if (tctx)
        tctx->last_tier = tier;
    return tier;
}

static __always_inline u8 classify_cached_tier(struct task_struct *p, struct task_ctx *tctx)
{
    u8 tier = SCAR_TIER_UNSET;

    if (tctx) {
        if (tctx->last_tier != SCAR_TIER_UNSET)
            return tctx->last_tier;
        if (tctx->comm_tier != SCAR_TIER_UNSET)
            tier = tctx->comm_tier;
        else if (tctx->burst_boost)
            tier = SCAR_TIER_INTERACTIVE;
    }

    if (tier == SCAR_TIER_UNSET) {
        u32 pflags = BPF_CORE_READ(p, flags);
        if (pflags & 0x00200000U /* PF_KTHREAD */)
            tier = SCAR_TIER_INTERACTIVE;
    }

    if (tctx && tier != SCAR_TIER_UNSET)
        tctx->last_tier = tier;
    return tier;
}

static __always_inline void kick_non_interactive_cpu(struct task_struct *p)
{
    s32 prev_cpu = scx_bpf_task_cpu(p);
    u8 prev_tier = get_cpu_tier(prev_cpu);
    if (prev_tier > SCAR_TIER_INTERACTIVE) {
        /* Clear cpu_tier_map before IPI so concurrent interactive wakeups target other busy CPUs */
        set_cpu_tier(prev_cpu, SCAR_TIER_UNSET);
        scx_bpf_kick_cpu(prev_cpu, SCX_KICK_PREEMPT);
        struct scar_stats *st = get_stats();
        if (st)
            st->preempt_kicks++;
        return;
    }

    s32 nr_cpus = scx_bpf_nr_cpu_ids();
    if (nr_cpus > SCAR_MAX_SCAN_CPUS)
        nr_cpus = SCAR_MAX_SCAN_CPUS;

    s32 cpu;
    bpf_for(cpu, 0, nr_cpus) {
        if (cpu == prev_cpu)
            continue;
        u8 t = get_cpu_tier(cpu);
        if (t > SCAR_TIER_INTERACTIVE) {
            set_cpu_tier(cpu, SCAR_TIER_UNSET);
            scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
            struct scar_stats *st = get_stats();
            if (st)
                st->preempt_kicks++;
            return;
        }
    }
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(scar_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    struct task_ctx *tctx = get_task_ctx(p, true);
    if (!tctx)
        return 0;

    u8 tier = classify_comm(p);
    tctx->comm_tier = tier;

    struct scar_stats *st = get_stats();
    if (st) {
        if (tier == SCAR_TIER_DEVBUILD)
            st->exec_tagged_devbuild++;
        else if (tier == SCAR_TIER_INTERACTIVE)
            st->exec_tagged_interactive++;
    }
    return 0;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(scar_init_task, struct task_struct *p, struct scx_init_task_args *args)
{
    struct task_ctx *tctx = get_task_ctx(p, true);
    if (!tctx)
        return -12; /* -ENOMEM */

    tctx->comm_tier = classify_comm(p);
    tctx->last_tier = tctx->comm_tier;
    tctx->burst_boost = 0;
    tctx->run_start_ns = 0;
    return 0;
}

s32 BPF_STRUCT_OPS(scar_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
    bool is_idle = false;
    s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

    if (is_idle) {
        struct scar_config *cfg = get_cfg();
        struct task_ctx *tctx = get_task_ctx(p, false);
        u8 resolved = classify_cached_tier(p, tctx);
        u8 slice_tier = (resolved != SCAR_TIER_UNSET) ? resolved : SCAR_TIER_INTERACTIVE;
        u64 slice = slice_for_tier(cfg, slice_tier);

        scx_bpf_dispatch(p, SCX_DSQ_LOCAL, slice, 0);

        struct scar_stats *st = get_stats();
        if (st)
            st->local_fastpath++;
    }

    return cpu;
}

static __always_inline u64 next_starve_timestamp(u64 now, u64 starve_ns)
{
    u64 keep = starve_ns > SCAR_BG_DRAIN_STEP_NS ? (starve_ns - SCAR_BG_DRAIN_STEP_NS) : 0;
    return now > keep ? (now - keep) : now;
}

static __always_inline u64 refresh_queue_since_val(u64 prev, u64 dsq_id)
{
    if (scx_bpf_dsq_nr_queued(dsq_id) > 0) {
        u64 now = bpf_ktime_get_ns();
        /* Coalesce updates to avoid cross-core cacheline bouncing on busy builds */
        if (prev == 0 || now < prev || (now - prev) >= SCAR_STARVE_REFRESH_NS)
            return now;
        return prev;
    }
    return 0;
}

void BPF_STRUCT_OPS(scar_enqueue, struct task_struct *p, u64 enq_flags)
{
    struct scar_config *cfg = get_cfg();
    struct scar_stats *st = get_stats();
    struct task_ctx *tctx = get_task_ctx(p, false);

    u8 tier = classify_task_in_rq(p, tctx);
    u64 slice = slice_for_tier(cfg, tier);

    if (tier == SCAR_TIER_INTERACTIVE) {
        scx_bpf_dispatch(p, DSQ_INTERACTIVE, slice, enq_flags);
        if (st)
            st->enq_interactive++;

        u32 mode = cfg ? cfg->mode : SCAR_MODE_AUTO;
        if (mode != SCAR_MODE_BATTERY && (enq_flags & SCX_ENQ_WAKEUP))
            kick_non_interactive_cpu(p);
    } else if (tier == SCAR_TIER_DEVBUILD) {
        if (devbuild_queue_since_ns == 0)
            devbuild_queue_since_ns = bpf_ktime_get_ns();
        scx_bpf_dispatch(p, DSQ_DEVBUILD, slice, enq_flags);
        if (st)
            st->enq_devbuild++;
    } else {
        if (bg_queue_since_ns == 0)
            bg_queue_since_ns = bpf_ktime_get_ns();
        scx_bpf_dispatch(p, DSQ_BACKGROUND, slice, enq_flags);
        if (st)
            st->enq_background++;
    }
}

void BPF_STRUCT_OPS(scar_dispatch, s32 cpu, struct task_struct *prev)
{
    u64 now = 0;
    u64 bg_since = bg_queue_since_ns;
    if (bg_since != 0) {
        if (scx_bpf_dsq_nr_queued(DSQ_BACKGROUND) > 0) {
            struct scar_config *cfg = get_cfg();
            u64 starve_ns = (cfg && cfg->bg_starvation_ns) ? cfg->bg_starvation_ns : SCAR_BG_STARVATION_NS;
            now = bpf_ktime_get_ns();
            if (now > bg_since && (now - bg_since) >= starve_ns) {
                if (scx_bpf_consume(DSQ_BACKGROUND)) {
                    bg_queue_since_ns = scx_bpf_dsq_nr_queued(DSQ_BACKGROUND) > 0
                        ? next_starve_timestamp(now, starve_ns)
                        : 0;
                    struct scar_stats *st = get_stats();
                    if (st) {
                        st->anti_starve_dispatches++;
                        st->dispatch_total++;
                    }
                    return;
                }
            }
        } else {
            bg_queue_since_ns = 0;
        }
    }

    u64 db_since = devbuild_queue_since_ns;
    if (db_since != 0) {
        if (scx_bpf_dsq_nr_queued(DSQ_DEVBUILD) > 0) {
            if (now == 0)
                now = bpf_ktime_get_ns();
            if (now > db_since && (now - db_since) >= SCAR_DEVBUILD_STARVATION_NS) {
                if (scx_bpf_consume(DSQ_DEVBUILD)) {
                    devbuild_queue_since_ns = scx_bpf_dsq_nr_queued(DSQ_DEVBUILD) > 0
                        ? next_starve_timestamp(now, SCAR_DEVBUILD_STARVATION_NS)
                        : 0;
                    struct scar_stats *st = get_stats();
                    if (st) {
                        st->anti_starve_dispatches++;
                        st->dispatch_total++;
                    }
                    return;
                }
            }
        } else {
            devbuild_queue_since_ns = 0;
        }
    }

    if (scx_bpf_consume(DSQ_INTERACTIVE)) {
        struct scar_stats *st = get_stats();
        if (st)
            st->dispatch_total++;
        return;
    }

    if (scx_bpf_consume(DSQ_DEVBUILD)) {
        u64 db_prev = devbuild_queue_since_ns;
        u64 db_next = refresh_queue_since_val(db_prev, DSQ_DEVBUILD);
        if (db_next != db_prev)
            devbuild_queue_since_ns = db_next;
        struct scar_stats *st = get_stats();
        if (st)
            st->dispatch_total++;
        return;
    }

    if (scx_bpf_consume(DSQ_BACKGROUND)) {
        u64 bg_prev = bg_queue_since_ns;
        u64 bg_next = refresh_queue_since_val(bg_prev, DSQ_BACKGROUND);
        if (bg_next != bg_prev)
            bg_queue_since_ns = bg_next;
        struct scar_stats *st = get_stats();
        if (st)
            st->dispatch_total++;
    } else if (bg_queue_since_ns != 0) {
        bg_queue_since_ns = 0;
    }
}

void BPF_STRUCT_OPS(scar_running, struct task_struct *p)
{
    s32 cpu = scx_bpf_task_cpu(p);
    struct task_ctx *tctx = get_task_ctx(p, false);
    u8 tier = SCAR_TIER_BACKGROUND;
    if (tctx) {
        if (tctx->last_tier != SCAR_TIER_UNSET)
            tier = tctx->last_tier;
        else if (tctx->comm_tier != SCAR_TIER_UNSET)
            tier = tctx->comm_tier;
        tctx->run_start_ns = bpf_ktime_get_ns();
    }
    set_cpu_tier(cpu, tier);
}

void BPF_STRUCT_OPS(scar_stopping, struct task_struct *p, bool runnable)
{
    s32 cpu = scx_bpf_task_cpu(p);
    set_cpu_tier(cpu, SCAR_TIER_UNSET);

    struct task_ctx *tctx = get_task_ctx(p, false);
    if (tctx && tctx->run_start_ns != 0) {
        u64 delta = bpf_ktime_get_ns() - tctx->run_start_ns;
        tctx->burst_boost = (!runnable && delta < SCAR_BURST_THRESHOLD_NS) ? 1 : 0;
        tctx->run_start_ns = 0;
    }
}

s32 BPF_STRUCT_OPS_SLEEPABLE(scar_init)
{
    s32 err;

    err = scx_bpf_create_dsq(DSQ_INTERACTIVE, -1);
    if (err < 0)
        return err;

    err = scx_bpf_create_dsq(DSQ_DEVBUILD, -1);
    if (err < 0)
        return err;

    err = scx_bpf_create_dsq(DSQ_BACKGROUND, -1);
    if (err < 0)
        return err;

    return 0;
}

void BPF_STRUCT_OPS(scar_exit, struct scx_exit_info *ei)
{
    UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(scar_ops,
               .select_cpu  = (void *)scar_select_cpu,
               .enqueue     = (void *)scar_enqueue,
               .dispatch    = (void *)scar_dispatch,
               .running     = (void *)scar_running,
               .stopping    = (void *)scar_stopping,
               .init_task   = (void *)scar_init_task,
               .init        = (void *)scar_init,
               .exit        = (void *)scar_exit,
               .timeout_ms  = 5000U,
               .name        = "scar");
