// SPDX-License-Identifier: GPL-2.0
/*
 * S.C.A.A.R. OS (Scheduler-Controlled Adaptive Runtime) — scx_scar loader
 * Opens, loads, pins, populates, and attaches the sched_ext eBPF scheduler.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <scx/common.h>

#include "common.h"
#include "scx_scar.skel.h"

static volatile sig_atomic_t g_exiting = 0;

static void handle_signal(int sig)
{
    (void)sig;
    g_exiting = 1;
}

static int libbpf_print_cb(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static int ensure_pin_dir(const char *path)
{
    if (mkdir(path, 0755) == 0 || errno == EEXIST)
        return 0;
    return -errno;
}

static void unlink_if_exists(const char *path)
{
    if (unlink(path) != 0 && errno != ENOENT) {
        fprintf(stderr, "[scx_scar] WARN: unlink %s: %s\n", path, strerror(errno));
    }
}

static void populate_slice_tiers(int map_fd)
{
    struct {
        const char *path;
        __u8 tier;
    } slices[] = {
        { "/sys/fs/cgroup/system.slice",      SCAR_TIER_INTERACTIVE },
        { "/sys/fs/cgroup/interactive.slice", SCAR_TIER_INTERACTIVE },
        { "/sys/fs/cgroup/devbuild.slice",    SCAR_TIER_DEVBUILD    },
        { "/sys/fs/cgroup/bgbrowser.slice",   SCAR_TIER_BACKGROUND  },
    };

    for (size_t i = 0; i < sizeof(slices) / sizeof(slices[0]); i++) {
        struct stat st;
        if (stat(slices[i].path, &st) == 0) {
            __u64 cgid = (__u64)st.st_ino;
            __u8 tier = slices[i].tier;
            if (bpf_map_update_elem(map_fd, &cgid, &tier, BPF_ANY) != 0) {
                fprintf(stderr, "[scx_scar] WARN: failed seeding cgroup %s: %s\n",
                        slices[i].path, strerror(errno));
            }
        }
    }
}

static int init_default_config(int cfg_fd)
{
    __u32 key = 0;
    struct scar_config cfg = {
        .mode = SCAR_MODE_AUTO,
        .reserved = 0,
        .slice_interactive_ns = SCAR_SLICE_INTERACTIVE_NS,
        .slice_devbuild_ns = SCAR_SLICE_DEVBUILD_NS,
        .slice_background_ns = SCAR_SLICE_BACKGROUND_NS,
        .bg_starvation_ns = SCAR_BG_STARVATION_NS,
    };
    return bpf_map_update_elem(cfg_fd, &key, &cfg, BPF_ANY);
}

static bool is_sched_ext_enabled(void)
{
    FILE *fp = fopen("/sys/kernel/sched_ext/state", "r");
    if (!fp)
        return false;
    char buf[32] = {0};
    bool ok = fgets(buf, sizeof(buf), fp) != NULL;
    fclose(fp);
    if (!ok)
        return false;
    return strncmp(buf, "enabled", 7) == 0;
}

int main(void)
{
    struct sigaction sa;
    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    struct scx_scar_bpf *skel = NULL;
    struct bpf_link *exec_link = NULL;
    struct bpf_link *ops_link = NULL;
    int rc = 1;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    setrlimit(RLIMIT_MEMLOCK, &rl);
    libbpf_set_print(libbpf_print_cb);

    if (ensure_pin_dir(SCAR_BPF_PIN_DIR) != 0) {
        fprintf(stderr, "[scx_scar] ERROR: mkdir %s failed: %s\n",
                SCAR_BPF_PIN_DIR, strerror(errno));
        return 1;
    }

    unlink_if_exists(SCAR_PIN_CGROUP_TIER);
    unlink_if_exists(SCAR_PIN_CFG);
    unlink_if_exists(SCAR_PIN_STATS);

    skel = scx_scar_bpf__open();
    if (!skel) {
        fprintf(stderr, "[scx_scar] ERROR: failed to open BPF skeleton\n");
        return 1;
    }

    if (scx_scar_bpf__load(skel) != 0) {
        fprintf(stderr, "[scx_scar] ERROR: failed to load BPF object\n");
        goto cleanup;
    }

    if (init_default_config(bpf_map__fd(skel->maps.scar_cfg)) != 0) {
        fprintf(stderr, "[scx_scar] ERROR: failed to initialize scar_cfg: %s\n", strerror(errno));
        goto cleanup;
    }

    populate_slice_tiers(bpf_map__fd(skel->maps.cgroup_tier_map));

    if (bpf_map__pin(skel->maps.cgroup_tier_map, SCAR_PIN_CGROUP_TIER) != 0 ||
        bpf_map__pin(skel->maps.scar_cfg, SCAR_PIN_CFG) != 0 ||
        bpf_map__pin(skel->maps.scar_stats, SCAR_PIN_STATS) != 0) {
        fprintf(stderr, "[scx_scar] ERROR: failed pinning BPF maps under %s: %s\n",
                SCAR_BPF_PIN_DIR, strerror(errno));
        goto cleanup;
    }

    exec_link = bpf_program__attach(skel->progs.scar_exec);
    if (!exec_link) {
        fprintf(stderr, "[scx_scar] WARN: failed attaching tp_btf/sched_process_exec: %s\n",
                strerror(errno));
    }

    ops_link = bpf_map__attach_struct_ops(skel->maps.scar_ops);
    if (!ops_link) {
        fprintf(stderr, "[scx_scar] ERROR: failed attaching struct_ops scar_ops: %s\n",
                strerror(errno));
        goto cleanup;
    }

    printf("[scx_scar] Active sched_ext scheduler='scar' (timeout_ms=5000, pinned=%s)\n",
           SCAR_BPF_PIN_DIR);
    fflush(stdout);

    while (!g_exiting) {
        sleep(1);
        if (!g_exiting && !is_sched_ext_enabled()) {
            fprintf(stderr, "[scx_scar] ERROR: sched_ext disabled externally (watchdog or SysRq+S); exiting\n");
            goto cleanup;
        }
    }

    printf("[scx_scar] Detaching sched_ext scheduler cleanly...\n");
    fflush(stdout);
    rc = 0;

cleanup:
    if (ops_link)
        bpf_link__destroy(ops_link);
    if (exec_link)
        bpf_link__destroy(exec_link);
    unlink_if_exists(SCAR_PIN_CGROUP_TIER);
    unlink_if_exists(SCAR_PIN_CFG);
    unlink_if_exists(SCAR_PIN_STATS);
    if (skel)
        scx_scar_bpf__destroy(skel);
    return rc;
}
