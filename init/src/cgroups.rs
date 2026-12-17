use std::fs;
use std::path::Path;

use crate::zram::read_mem_total_bytes;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

#[derive(Debug, PartialEq, Eq)]
pub struct SliceLimits {
    pub interactive_low_bytes: u64,
    pub devbuild_high_bytes: u64,
    pub bgbrowser_high_bytes: u64,
    pub system_min_bytes: u64,
}

pub fn compute_slice_limits(mem_total_bytes: u64) -> SliceLimits {
    let one_gib = 1024 * 1024 * 1024;
    let quarter = mem_total_bytes / 4;
    let interactive_low = quarter.min(one_gib).max(64 * 1024 * 1024);
    let devbuild_high = (mem_total_bytes * 3) / 4;
    let bgbrowser_high = (mem_total_bytes / 2).max(96 * 1024 * 1024);
    let system_min = (128 * 1024 * 1024).min(mem_total_bytes / 4);
    SliceLimits {
        interactive_low_bytes: interactive_low,
        devbuild_high_bytes: devbuild_high,
        bgbrowser_high_bytes: bgbrowser_high,
        system_min_bytes: system_min,
    }
}

fn write_cg(path: &Path, val: &str) {
    if let Err(e) = fs::write(path, val) {
        eprintln!("[scar-init] WARN: write {} = {val}: {e}", path.display());
    }
}

pub fn setup_cgroups() {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").exists() {
        eprintln!("[scar-init] WARN: cgroup2 controllers missing at {CGROUP_ROOT}");
        return;
    }

    let available = fs::read_to_string(root.join("cgroup.controllers")).unwrap_or_default();
    let mut enable_tokens = Vec::new();
    for ctrl in ["cpu", "io", "memory", "pids"] {
        if available.split_whitespace().any(|c| c == ctrl) {
            enable_tokens.push(format!("+{ctrl}"));
        }
    }
    if !enable_tokens.is_empty() {
        write_cg(
            &root.join("cgroup.subtree_control"),
            &enable_tokens.join(" "),
        );
    }

    let mem_bytes = read_mem_total_bytes();
    let limits = compute_slice_limits(mem_bytes);

    let system_slice = root.join("system.slice");
    let interactive_slice = root.join("interactive.slice");
    let devbuild_slice = root.join("devbuild.slice");
    let bgbrowser_slice = root.join("bgbrowser.slice");

    for dir in [
        &system_slice,
        &interactive_slice,
        &devbuild_slice,
        &bgbrowser_slice,
    ] {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("[scar-init] ERROR: mkdir {}: {e}", dir.display());
        }
    }

    write_cg(&system_slice.join("cpu.weight"), "100");
    write_cg(
        &system_slice.join("memory.min"),
        &limits.system_min_bytes.to_string(),
    );

    write_cg(&interactive_slice.join("cpu.weight"), "400");
    write_cg(&interactive_slice.join("io.weight"), "400");
    write_cg(
        &interactive_slice.join("memory.low"),
        &limits.interactive_low_bytes.to_string(),
    );

    write_cg(&devbuild_slice.join("cpu.weight"), "200");
    write_cg(&devbuild_slice.join("io.weight"), "300");
    write_cg(
        &devbuild_slice.join("memory.high"),
        &limits.devbuild_high_bytes.to_string(),
    );

    write_cg(&bgbrowser_slice.join("cpu.weight"), "20");
    write_cg(&bgbrowser_slice.join("io.weight"), "50");
    write_cg(
        &bgbrowser_slice.join("memory.high"),
        &limits.bgbrowser_high_bytes.to_string(),
    );

    // Place PID 1 itself into system.slice
    write_cg(&system_slice.join("cgroup.procs"), "1");
    println!(
        "[scar-init] cgroups v2 slices initialized (system, interactive, devbuild, bgbrowser)"
    );
}

pub fn attach_pid_to_slice(slice: &str, pid: u32) {
    let procs = Path::new(CGROUP_ROOT).join(slice).join("cgroup.procs");
    write_cg(&procs, &pid.to_string());
}

fn read_uid_from_status(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

pub fn attach_pid_verified(slice: &str, pid: u32, peer_uid: u32) -> Result<(), String> {
    if pid <= 1 {
        return Err("refusing to move PID <= 1".into());
    }
    if peer_uid != 0 {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))
            .map_err(|e| format!("read /proc/{pid}/status: {e}"))?;
        let proc_uid =
            read_uid_from_status(&status).ok_or_else(|| format!("missing Uid for PID {pid}"))?;
        if proc_uid != peer_uid {
            return Err(format!("permission denied for PID {pid}"));
        }
    }
    let procs = Path::new(CGROUP_ROOT).join(slice).join("cgroup.procs");
    fs::write(&procs, pid.to_string()).map_err(|e| format!("write {}: {e}", procs.display()))
}

pub fn is_devbuild_comm(comm: &str) -> bool {
    matches!(
        comm.trim(),
        "cc1"
            | "cc1plus"
            | "gcc"
            | "g++"
            | "clang"
            | "clang++"
            | "make"
            | "cmake"
            | "meson"
            | "ninja"
            | "cargo"
            | "rustc"
            | "ld"
            | "lld"
            | "ld.lld"
            | "mold"
            | "npm"
            | "pnpm"
            | "bun"
            | "vite"
            | "webpack"
            | "esbuild"
            | "tsc"
    )
}

fn parse_oom_score_adj(raw: &str) -> Option<i32> {
    raw.trim().parse::<i32>().ok()
}

fn read_oom_score_adj(pid: u32) -> i32 {
    fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
        .ok()
        .and_then(|s| parse_oom_score_adj(&s))
        .unwrap_or(1000)
}

fn is_chromium_renderer(comm: &str, cmdline: &[u8]) -> bool {
    (comm.starts_with("chrome") || comm.starts_with("chromium"))
        && cmdline.windows(15).any(|w| w == b"--type=renderer")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RendererCandidate {
    pid: u32,
    oom_score_adj: i32,
    in_bg: bool,
}

fn select_foreground_renderer(candidates: &[RendererCandidate]) -> Option<u32> {
    candidates
        .iter()
        .min_by_key(|c| (c.oom_score_adj, std::cmp::Reverse(c.pid)))
        .map(|c| c.pid)
}

fn scan_slice_pids(slice: &str, in_bg: bool, renderers: &mut Vec<RendererCandidate>) {
    let path = Path::new(CGROUP_ROOT).join(slice).join("cgroup.procs");
    let Ok(procs) = fs::read_to_string(path) else {
        return;
    };

    for line in procs.lines().take(256) {
        let Ok(pid) = line.trim().parse::<u32>() else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        let cname = comm.trim();
        if !in_bg && is_devbuild_comm(cname) {
            attach_pid_to_slice("devbuild.slice", pid);
            continue;
        }
        if cname.starts_with("chrome") || cname.starts_with("chromium") {
            if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) {
                if is_chromium_renderer(cname, &cmdline) {
                    renderers.push(RendererCandidate {
                        pid,
                        oom_score_adj: read_oom_score_adj(pid),
                        in_bg,
                    });
                }
            }
        }
    }
}

pub fn reconcile_task_cgroups() {
    let mut renderers = Vec::new();
    scan_slice_pids("interactive.slice", false, &mut renderers);
    scan_slice_pids("bgbrowser.slice", true, &mut renderers);

    // Keep the highest-priority (lowest oom_score_adj, newest tie-break) renderer
    // interactive across both slices so focused tabs are rescued from bgbrowser.slice
    // and spare/background renderers do not starve the active tab.
    let Some(fg_pid) = select_foreground_renderer(&renderers) else {
        return;
    };
    for c in renderers {
        if c.pid == fg_pid && c.in_bg {
            attach_pid_to_slice("interactive.slice", c.pid);
        } else if c.pid != fg_pid && !c.in_bg {
            attach_pid_to_slice("bgbrowser.slice", c.pid);
        }
    }
}

pub fn set_bg_freeze(freeze: bool) -> Result<(), String> {
    let freeze_path = Path::new(CGROUP_ROOT)
        .join("bgbrowser.slice")
        .join("cgroup.freeze");
    let val = if freeze { "1" } else { "0" };
    fs::write(&freeze_path, val)
        .map_err(|e| format!("write {} = {val}: {e}", freeze_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_bounded_limits_for_small_and_large_ram() {
        let small = compute_slice_limits(512 * 1024 * 1024);
        assert_eq!(small.interactive_low_bytes, 128 * 1024 * 1024);
        assert_eq!(small.devbuild_high_bytes, 384 * 1024 * 1024);
        assert_eq!(small.bgbrowser_high_bytes, 256 * 1024 * 1024);
        assert_eq!(small.system_min_bytes, 128 * 1024 * 1024);

        let large = compute_slice_limits(8 * 1024 * 1024 * 1024);
        assert_eq!(large.interactive_low_bytes, 1024 * 1024 * 1024);
        assert_eq!(large.devbuild_high_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(large.bgbrowser_high_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(large.system_min_bytes, 128 * 1024 * 1024);
    }

    #[test]
    fn identifies_devbuild_comms_and_proc_uid() {
        assert!(is_devbuild_comm("cc1plus\n"));
        assert!(is_devbuild_comm("cargo"));
        assert!(is_devbuild_comm("webpack"));
        assert!(!is_devbuild_comm("sway"));
        assert!(!is_devbuild_comm("foot"));

        let sample = "Name:\tmake\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(read_uid_from_status(sample), Some(1000));
    }

    #[test]
    fn parses_oom_score_and_selects_foreground_renderer() {
        assert_eq!(parse_oom_score_adj("300\n"), Some(300));
        assert_eq!(parse_oom_score_adj(" -500 "), Some(-500));
        assert_eq!(parse_oom_score_adj("not-a-num"), None);

        assert!(is_chromium_renderer(
            "chromium",
            b"/usr/lib/chromium/chromium\0--type=renderer\0--lang=en-US\0"
        ));
        assert!(!is_chromium_renderer(
            "chromium",
            b"/usr/lib/chromium/chromium\0--type=utility\0"
        ));

        // Lower oom_score_adj wins even if currently in bgbrowser.slice with older PID
        let candidates = [
            RendererCandidate {
                pid: 100,
                oom_score_adj: 300,
                in_bg: true,
            },
            RendererCandidate {
                pid: 250,
                oom_score_adj: 900,
                in_bg: false,
            },
        ];
        assert_eq!(select_foreground_renderer(&candidates), Some(100));

        // Equal scores fall back to newest PID
        let tied = [
            RendererCandidate {
                pid: 100,
                oom_score_adj: 300,
                in_bg: false,
            },
            RendererCandidate {
                pid: 250,
                oom_score_adj: 300,
                in_bg: true,
            },
        ];
        assert_eq!(select_foreground_renderer(&tied), Some(250));
        assert_eq!(select_foreground_renderer(&[]), None);
    }
}
