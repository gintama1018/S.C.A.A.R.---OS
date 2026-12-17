#ifndef __SCAR_COMMON_H
#define __SCAR_COMMON_H

#ifndef __BPF__
#include <linux/types.h>
#endif

#define SCAR_BPF_PIN_DIR       "/sys/fs/bpf/scar"
#define SCAR_PIN_CGROUP_TIER   "/sys/fs/bpf/scar/cgroup_tier_map"
#define SCAR_PIN_CFG           "/sys/fs/bpf/scar/scar_cfg"
#define SCAR_PIN_STATS         "/sys/fs/bpf/scar/scar_stats"

#define SCAR_MAX_CPUS          256
#define SCAR_MAX_SCAN_CPUS     64

/* Dispatch queue IDs (custom DSQs; kernel built-ins use bit 63) */
#define DSQ_INTERACTIVE        1ULL
#define DSQ_DEVBUILD           2ULL
#define DSQ_BACKGROUND         3ULL

/* Task priority tiers */
#define SCAR_TIER_UNSET        0
#define SCAR_TIER_INTERACTIVE  1
#define SCAR_TIER_DEVBUILD     2
#define SCAR_TIER_BACKGROUND   3

/* Runtime scheduler modes */
#define SCAR_MODE_AUTO         0
#define SCAR_MODE_BUILD_MAX    1
#define SCAR_MODE_BATTERY      2

/* Default time slices & anti-starvation deadlines (nanoseconds) */
#define SCAR_SLICE_INTERACTIVE_NS     2000000ULL
#define SCAR_SLICE_DEVBUILD_NS       10000000ULL
#define SCAR_SLICE_BACKGROUND_NS      4000000ULL
#define SCAR_BG_STARVATION_NS       100000000ULL
#define SCAR_DEVBUILD_STARVATION_NS 200000000ULL
#define SCAR_BG_DRAIN_STEP_NS        10000000ULL
#define SCAR_STARVE_REFRESH_NS       25000000ULL

/* Burst heuristic threshold: tasks sleeping after < 500 us get interactive boost */
#define SCAR_BURST_THRESHOLD_NS     500000ULL

struct scar_config {
    __u32 mode;
    __u32 reserved;
    __u64 slice_interactive_ns;
    __u64 slice_devbuild_ns;
    __u64 slice_background_ns;
    __u64 bg_starvation_ns;
};

struct scar_stats {
    __u64 enq_interactive;
    __u64 enq_devbuild;
    __u64 enq_background;
    __u64 local_fastpath;
    __u64 preempt_kicks;
    __u64 dispatch_total;
    __u64 anti_starve_dispatches;
    __u64 exec_tagged_devbuild;
    __u64 exec_tagged_interactive;
};

#endif /* __SCAR_COMMON_H */
