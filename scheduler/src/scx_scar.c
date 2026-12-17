// SPDX-License-Identifier: GPL-2.0
/*
 * S.C.A.A.R. OS (Scheduler-Controlled Adaptive Runtime) — scx_scar loader
 * Opens, loads, pins, populates, and attaches the sched_ext eBPF scheduler.
 * Supports both S.C.A.A.R. OS (scar-init) and standalone systemd distros.
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <poll.h>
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

#define SCX_SCAR_VERSION "0.6.0"

static volatile sig_atomic_t g_exiting = 0;
static bool g_verbose = false;

struct cli_opts {
    uint32_t mode;
    uint64_t slice_interactive_ns;
    uint64_t slice_devbuild_ns;
    uint64_t slice_background_ns;
    bool print_stats;
    unsigned int stats_interval_s;
};

static void handle_signal(int sig)
{
    (void)sig;
    g_exiting = 1;
}

static int libbpf_print_cb(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG && !g_verbose)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static void print_help(const char *prog)
{
    printf("scx_scar %s -- S.C.A.A.R. OS sched_ext eBPF CPU scheduler\n\n"
           "Usage: %s [OPTIONS]\n\n"
           "Options:\n"
           "  -m, --mode <auto|build-max|battery>  Scheduler profile (default: auto)\n"
           "      --auto                           Alias for --mode auto\n"
           "      --lowlatency                     Alias for --mode auto\n"
           "      --build-max                      Alias for --mode build-max\n"
           "      --battery | --powersave          Alias for --mode battery\n"
           "      --slice-interactive-us <usec>    Interactive DSQ slice (default: 2000)\n"
           "      --slice-devbuild-us <usec>       DevBuild DSQ slice (default: 10000)\n"
           "      --slice-background-us <usec>     Background DSQ slice (default: 4000)\n"
           "  -s, --stats                          Print live dispatch telemetry periodically\n"
           "  -i, --interval <sec>                 Telemetry interval seconds (default: 5)\n"
           "  -v, --verbose                        Enable debug libbpf output\n"
           "  -V, --version                        Print version and exit\n"
           "  -h, --help                           Show this help and exit\n",
           SCX_SCAR_VERSION, prog);
}

static const char *mode_label(uint32_t mode)
{
    switch (mode) {
    case SCAR_MODE_BUILD_MAX:
        return "build-max";
    case SCAR_MODE_BATTERY:
        return "battery";
    default:
        return "auto";
    }
}

static int parse_mode_str(const char *s, uint32_t *out)
{
    if (!s)
        return -1;
    if (strcmp(s, "auto") == 0 || strcmp(s, "lowlatency") == 0) {
        *out = SCAR_MODE_AUTO;
        return 0;
    }
    if (strcmp(s, "build-max") == 0 || strcmp(s, "buildmax") == 0) {
        *out = SCAR_MODE_BUILD_MAX;
        return 0;
    }
    if (strcmp(s, "battery") == 0 || strcmp(s, "powersave") == 0) {
        *out = SCAR_MODE_BATTERY;
        return 0;
    }
    return -1;
}

static int ensure_dir_mode(const char *path, mode_t mode)
{
    if (mkdir(path, mode) == 0 || errno == EEXIST)
        return 0;
    return -errno;
}

static void unlink_if_exists(const char *path)
{
    if (unlink(path) != 0 && errno != ENOENT) {
        fprintf(stderr, "[scx_scar] WARN: unlink %s: %s\n", path, strerror(errno));
    }
}

static bool is_systemd_running(void)
{
    struct stat st;
    return stat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode);
}

static void ensure_standalone_cgroup_slices(void)
{
    const char *dirs[] = {
        "/sys/fs/cgroup/interactive.slice",
        "/sys/fs/cgroup/devbuild.slice",
        "/sys/fs/cgroup/bgbrowser.slice",
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        (void)mkdir(dirs[i], 0755);
    }
}

static void map_cgroup_path(int map_fd, const char *path, __u8 tier)
{
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        __u64 cgid = (__u64)st.st_ino;
        if (bpf_map_update_elem(map_fd, &cgid, &tier, BPF_ANY) != 0 && g_verbose) {
            fprintf(stderr, "[scx_scar] WARN: failed seeding cgroup %s: %s\n",
                    path, strerror(errno));
        }
    }
}

static void populate_slice_tiers(int map_fd, bool standalone_systemd)
{
    struct {
        const char *path;
        __u8 tier;
    } slices[] = {
        { "/sys/fs/cgroup/interactive.slice",      SCAR_TIER_INTERACTIVE },
        { "/sys/fs/cgroup/devbuild.slice",         SCAR_TIER_DEVBUILD    },
        { "/sys/fs/cgroup/bgbrowser.slice",        SCAR_TIER_BACKGROUND  },
        { "/sys/fs/cgroup/scar-interactive.slice", SCAR_TIER_INTERACTIVE },
        { "/sys/fs/cgroup/scar-devbuild.slice",    SCAR_TIER_DEVBUILD    },
        { "/sys/fs/cgroup/scar-bgbrowser.slice",   SCAR_TIER_BACKGROUND  },
    };

    /* On S.C.A.A.R. OS (scar-init), system.slice stays interactive; on systemd desktops
       system.slice hosts background OS daemons so leave it unmapped/background */
    if (!standalone_systemd) {
        map_cgroup_path(map_fd, "/sys/fs/cgroup/system.slice", SCAR_TIER_INTERACTIVE);
    }

    for (size_t i = 0; i < sizeof(slices) / sizeof(slices[0]); i++) {
        map_cgroup_path(map_fd, slices[i].path, slices[i].tier);
    }

    /* Discover systemd --user scar-*.slice hierarchies under /sys/fs/cgroup/user.slice */
    DIR *user_slice = opendir("/sys/fs/cgroup/user.slice");
    if (!user_slice)
        return;

    struct dirent *ent;
    while ((ent = readdir(user_slice)) != NULL) {
        if (strncmp(ent->d_name, "user-", 5) != 0)
            continue;
        size_t nlen = strlen(ent->d_name);
        if (nlen <= 11 || strcmp(ent->d_name + nlen - 6, ".slice") != 0)
            continue;

        char uid_buf[32];
        size_t uid_len = nlen - 11;
        if (uid_len >= sizeof(uid_buf))
            continue;
        memcpy(uid_buf, ent->d_name + 5, uid_len);
        uid_buf[uid_len] = '\0';

        char sub[PATH_MAX];
        if (snprintf(sub, sizeof(sub),
                     "/sys/fs/cgroup/user.slice/user-%s.slice/user@%s.service/scar-interactive.slice",
                     uid_buf, uid_buf) < (int)sizeof(sub)) {
            map_cgroup_path(map_fd, sub, SCAR_TIER_INTERACTIVE);
        }
        if (snprintf(sub, sizeof(sub),
                     "/sys/fs/cgroup/user.slice/user-%s.slice/user@%s.service/scar-devbuild.slice",
                     uid_buf, uid_buf) < (int)sizeof(sub)) {
            map_cgroup_path(map_fd, sub, SCAR_TIER_DEVBUILD);
        }
        if (snprintf(sub, sizeof(sub),
                     "/sys/fs/cgroup/user.slice/user-%s.slice/user@%s.service/scar-bgbrowser.slice",
                     uid_buf, uid_buf) < (int)sizeof(sub)) {
            map_cgroup_path(map_fd, sub, SCAR_TIER_BACKGROUND);
        }
    }
    closedir(user_slice);
}

static int init_default_config(int cfg_fd, const struct cli_opts *opts)
{
    __u32 key = 0;
    struct scar_config cfg = {
        .mode = opts->mode,
        .reserved = 0,
        .slice_interactive_ns = opts->slice_interactive_ns,
        .slice_devbuild_ns = opts->slice_devbuild_ns,
        .slice_background_ns = opts->slice_background_ns,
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

static void print_live_stats(int stats_fd, int nr_cpus)
{
    if (nr_cpus <= 0 || nr_cpus > SCAR_MAX_CPUS)
        return;

    struct scar_stats per_cpu[SCAR_MAX_CPUS];
    memset(per_cpu, 0, sizeof(per_cpu));
    __u32 key = 0;

    if (bpf_map_lookup_elem(stats_fd, &key, per_cpu) != 0)
        return;

    uint64_t total_disp = 0, kicks = 0, inter = 0, build = 0, bg = 0, starve = 0;
    for (int i = 0; i < nr_cpus; i++) {
        total_disp += per_cpu[i].dispatch_total;
        kicks += per_cpu[i].preempt_kicks;
        inter += per_cpu[i].enq_interactive;
        build += per_cpu[i].enq_devbuild;
        bg += per_cpu[i].enq_background;
        starve += per_cpu[i].anti_starve_dispatches;
    }

    printf("[scx_scar] disp=%llu kicks=%llu enq(i/b/bg)=%llu/%llu/%llu anti_starve=%llu\n",
           (unsigned long long)total_disp,
           (unsigned long long)kicks,
           (unsigned long long)inter,
           (unsigned long long)build,
           (unsigned long long)bg,
           (unsigned long long)starve);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    struct cli_opts opts = {
        .mode = SCAR_MODE_AUTO,
        .slice_interactive_ns = SCAR_SLICE_INTERACTIVE_NS,
        .slice_devbuild_ns = SCAR_SLICE_DEVBUILD_NS,
        .slice_background_ns = SCAR_SLICE_BACKGROUND_NS,
        .print_stats = false,
        .stats_interval_s = 5,
    };

    enum {
        OPT_AUTO = 1000,
        OPT_LOWLATENCY,
        OPT_BUILD_MAX,
        OPT_BATTERY,
        OPT_POWERSAVE,
        OPT_SLICE_INTER,
        OPT_SLICE_DEVBUILD,
        OPT_SLICE_BG,
    };

    static const struct option long_opts[] = {
        { "mode",                 required_argument, 0, 'm' },
        { "auto",                 no_argument,       0, OPT_AUTO },
        { "lowlatency",           no_argument,       0, OPT_LOWLATENCY },
        { "build-max",            no_argument,       0, OPT_BUILD_MAX },
        { "battery",              no_argument,       0, OPT_BATTERY },
        { "powersave",            no_argument,       0, OPT_POWERSAVE },
        { "slice-interactive-us", required_argument, 0, OPT_SLICE_INTER },
        { "slice-devbuild-us",    required_argument, 0, OPT_SLICE_DEVBUILD },
        { "slice-background-us",  required_argument, 0, OPT_SLICE_BG },
        { "stats",                no_argument,       0, 's' },
        { "interval",             required_argument, 0, 'i' },
        { "verbose",              no_argument,       0, 'v' },
        { "version",              no_argument,       0, 'V' },
        { "help",                 no_argument,       0, 'h' },
        { 0, 0, 0, 0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "m:si:vVh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'm':
            if (parse_mode_str(optarg, &opts.mode) != 0) {
                fprintf(stderr, "[scx_scar] ERROR: invalid mode '%s' (expected auto|build-max|battery)\n",
                        optarg);
                return 2;
            }
            break;
        case OPT_AUTO:
        case OPT_LOWLATENCY:
            opts.mode = SCAR_MODE_AUTO;
            break;
        case OPT_BUILD_MAX:
            opts.mode = SCAR_MODE_BUILD_MAX;
            break;
        case OPT_BATTERY:
        case OPT_POWERSAVE:
            opts.mode = SCAR_MODE_BATTERY;
            break;
        case OPT_SLICE_INTER: {
            long long us = strtoll(optarg, NULL, 10);
            if (us >= 200 && us <= 100000)
                opts.slice_interactive_ns = (uint64_t)us * 1000ULL;
            break;
        }
        case OPT_SLICE_DEVBUILD: {
            long long us = strtoll(optarg, NULL, 10);
            if (us >= 500 && us <= 200000)
                opts.slice_devbuild_ns = (uint64_t)us * 1000ULL;
            break;
        }
        case OPT_SLICE_BG: {
            long long us = strtoll(optarg, NULL, 10);
            if (us >= 500 && us <= 200000)
                opts.slice_background_ns = (uint64_t)us * 1000ULL;
            break;
        }
        case 's':
            opts.print_stats = true;
            break;
        case 'i': {
            long iv = strtol(optarg, NULL, 10);
            if (iv >= 1 && iv <= 3600)
                opts.stats_interval_s = (unsigned int)iv;
            break;
        }
        case 'v':
            g_verbose = true;
            break;
        case 'V':
            printf("scx_scar %s\n", SCX_SCAR_VERSION);
            return 0;
        case 'h':
            print_help(argv[0]);
            return 0;
        default:
            print_help(argv[0]);
            return 2;
        }
    }

    struct sigaction sa;
    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    struct scx_scar_bpf *skel = NULL;
    struct bpf_link *exec_link = NULL;
    struct bpf_link *ops_link = NULL;
    bool kernel_ejected = false;
    int rc = 1;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Interrupt poll immediately on SIGINT/SIGTERM */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    setrlimit(RLIMIT_MEMLOCK, &rl);
    libbpf_set_print(libbpf_print_cb);

    if (ensure_dir_mode(SCAR_BPF_PIN_DIR, 0755) != 0) {
        fprintf(stderr, "[scx_scar] ERROR: mkdir %s failed: %s\n",
                SCAR_BPF_PIN_DIR, strerror(errno));
        return 1;
    }

    bool standalone = is_systemd_running();
    if (standalone) {
        ensure_standalone_cgroup_slices();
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

    if (init_default_config(bpf_map__fd(skel->maps.scar_cfg), &opts) != 0) {
        fprintf(stderr, "[scx_scar] ERROR: failed to initialize scar_cfg: %s\n", strerror(errno));
        goto cleanup;
    }

    int tier_fd = bpf_map__fd(skel->maps.cgroup_tier_map);
    int stats_fd = bpf_map__fd(skel->maps.scar_stats);
    populate_slice_tiers(tier_fd, standalone);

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

    printf("[scx_scar] Active sched_ext scheduler='scar' mode=%s standalone=%s (timeout_ms=5000, pinned=%s)\n",
           mode_label(opts.mode), standalone ? "systemd" : "scar-init", SCAR_BPF_PIN_DIR);
    fflush(stdout);

    int nr_cpus = libbpf_num_possible_cpus();
    unsigned int wake_s = (opts.print_stats && opts.stats_interval_s < 3U) ? opts.stats_interval_s : 3U;
    unsigned int elapsed_s = 0;

    while (!g_exiting) {
        int poll_rc = poll(NULL, 0, (int)(wake_s * 1000U));
        if (poll_rc < 0 && errno == EINTR && g_exiting) {
            break;
        }
        elapsed_s += wake_s;

#ifdef UEI_EXITED
        if (!g_exiting && UEI_EXITED(skel, uei)) {
            fprintf(stderr, "[scx_scar] ERROR: sched_ext UEI exit detected; detaching\n");
            kernel_ejected = true;
            break;
        }
#endif
        if (!g_exiting && !is_sched_ext_enabled()) {
            fprintf(stderr, "[scx_scar] ERROR: sched_ext disabled externally (watchdog or SysRq+S); exiting\n");
            kernel_ejected = true;
            break;
        }
        if (standalone) {
            populate_slice_tiers(tier_fd, true);
        }
        if (opts.print_stats && elapsed_s >= opts.stats_interval_s) {
            print_live_stats(stats_fd, nr_cpus);
            elapsed_s = 0;
        }
    }

    if (!kernel_ejected) {
        printf("[scx_scar] Detaching sched_ext scheduler cleanly...\n");
        fflush(stdout);
        rc = 0;
    }

cleanup:
    if (ops_link)
        bpf_link__destroy(ops_link);
    if (exec_link)
        bpf_link__destroy(exec_link);
#ifdef UEI_EXITED
    if (kernel_ejected && skel && UEI_EXITED(skel, uei)) {
#ifdef UEI_REPORT
        unsigned long long ecode = (unsigned long long)UEI_REPORT(skel, uei);
        fprintf(stderr, "[scx_scar] UEI exit_code=%llu\n", ecode);
#endif
    }
#endif
    unlink_if_exists(SCAR_PIN_CGROUP_TIER);
    unlink_if_exists(SCAR_PIN_CFG);
    unlink_if_exists(SCAR_PIN_STATS);
    if (skel)
        scx_scar_bpf__destroy(skel);
    return rc;
}
