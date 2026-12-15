use std::fs;
use std::path::Path;

use crate::zram::read_mem_total_bytes;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

#[derive(Debug, PartialEq, Eq)]
pub struct SliceLimits {
    pub interactive_low_bytes: u64,
    pub devbuild_high_bytes: u64,
    pub system_min_bytes: u64,
}

pub fn compute_slice_limits(mem_total_bytes: u64) -> SliceLimits {
    let one_gib = 1024 * 1024 * 1024;
    let quarter = mem_total_bytes / 4;
    let interactive_low = quarter.min(one_gib).max(64 * 1024 * 1024);
    let devbuild_high = (mem_total_bytes * 3) / 4;
    let system_min = (128 * 1024 * 1024).min(mem_total_bytes / 4);
    SliceLimits {
        interactive_low_bytes: interactive_low,
        devbuild_high_bytes: devbuild_high,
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
        assert_eq!(small.system_min_bytes, 128 * 1024 * 1024);

        let large = compute_slice_limits(8 * 1024 * 1024 * 1024);
        assert_eq!(large.interactive_low_bytes, 1024 * 1024 * 1024);
        assert_eq!(large.devbuild_high_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(large.system_min_bytes, 128 * 1024 * 1024);
    }
}
