use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::thread;

pub const PIN_CGROUP_TIER_MAP: &str = "/sys/fs/bpf/scar/cgroup_tier_map";
pub const PIN_CFG_PATH: &str = "/sys/fs/bpf/scar/scar_cfg";
pub const PIN_STATS_PATH: &str = "/sys/fs/bpf/scar/scar_stats";

pub const TIER_INTERACTIVE: u8 = 1;
pub const TIER_DEVBUILD: u8 = 2;
pub const TIER_BACKGROUND: u8 = 3;

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_OBJ_GET: libc::c_long = 7;

pub const MODE_AUTO: u32 = 0;
pub const MODE_BUILD_MAX: u32 = 1;
pub const MODE_BATTERY: u32 = 2;

pub const SLICE_INTERACTIVE_NS: u64 = 2_000_000;
pub const SLICE_DEVBUILD_NS: u64 = 10_000_000;
pub const SLICE_BACKGROUND_NS: u64 = 4_000_000;
pub const BG_STARVATION_NS: u64 = 100_000_000;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScarConfig {
    pub mode: u32,
    pub reserved: u32,
    pub slice_interactive_ns: u64,
    pub slice_devbuild_ns: u64,
    pub slice_background_ns: u64,
    pub bg_starvation_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScarStats {
    pub enq_interactive: u64,
    pub enq_devbuild: u64,
    pub enq_background: u64,
    pub local_fastpath: u64,
    pub preempt_kicks: u64,
    pub dispatch_total: u64,
    pub anti_starve_dispatches: u64,
    pub exec_tagged_devbuild: u64,
    pub exec_tagged_interactive: u64,
}

#[repr(C)]
pub struct BpfAttrObj {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    _pad: [u8; 112],
}

#[repr(C)]
pub struct BpfAttrElem {
    map_fd: u32,
    _pad0: u32,
    key: u64,
    value: u64,
    flags: u64,
    _pad1: [u8; 96],
}

/// Open a pinned BPF object via `BPF_OBJ_GET`.
pub fn bpf_obj_get(path: &str) -> Result<OwnedFd, String> {
    let cpath = CString::new(path).map_err(|_| "invalid BPF pin path".to_string())?;
    let mut attr: BpfAttrObj = unsafe { std::mem::zeroed() };
    attr.pathname = cpath.as_ptr() as usize as u64;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET,
            &attr as *const BpfAttrObj,
            std::mem::size_of::<BpfAttrObj>(),
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("BPF_OBJ_GET({path}) failed: {err}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

pub fn bpf_map_lookup(fd: &OwnedFd, key: &[u8], value: &mut [u8]) -> Result<(), String> {
    let mut attr: BpfAttrElem = unsafe { std::mem::zeroed() };
    attr.map_fd = fd.as_raw_fd() as u32;
    attr.key = key.as_ptr() as usize as u64;
    attr.value = value.as_mut_ptr() as usize as u64;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_LOOKUP_ELEM,
            &attr as *const BpfAttrElem,
            std::mem::size_of::<BpfAttrElem>(),
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("BPF_MAP_LOOKUP_ELEM failed: {err}"));
    }
    Ok(())
}

pub fn bpf_map_update(fd: &OwnedFd, key: &[u8], value: &[u8]) -> Result<(), String> {
    let mut attr: BpfAttrElem = unsafe { std::mem::zeroed() };
    attr.map_fd = fd.as_raw_fd() as u32;
    attr.key = key.as_ptr() as usize as u64;
    attr.value = value.as_ptr() as usize as u64;
    attr.flags = 0; // BPF_ANY
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM,
            &attr as *const BpfAttrElem,
            std::mem::size_of::<BpfAttrElem>(),
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("BPF_MAP_UPDATE_ELEM failed: {err}"));
    }
    Ok(())
}

pub fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

pub fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_AUTO => "auto",
        MODE_BUILD_MAX => "build-max",
        MODE_BATTERY => "battery",
        _ => "unknown",
    }
}

pub fn merge_cfg_for_mode(
    existing: Option<ScarConfig>,
    mode_str: &str,
) -> Result<ScarConfig, String> {
    let mode = match mode_str {
        "auto" => MODE_AUTO,
        "build-max" => MODE_BUILD_MAX,
        "battery" => MODE_BATTERY,
        _ => {
            return Err(format!(
                "Invalid mode '{mode_str}'. Expected: auto | build-max | battery"
            ));
        }
    };
    let mut cfg = existing.unwrap_or(ScarConfig {
        mode,
        reserved: 0,
        slice_interactive_ns: SLICE_INTERACTIVE_NS,
        slice_devbuild_ns: SLICE_DEVBUILD_NS,
        slice_background_ns: SLICE_BACKGROUND_NS,
        bg_starvation_ns: BG_STARVATION_NS,
    });
    cfg.mode = mode;
    Ok(cfg)
}

pub fn read_cfg() -> Result<ScarConfig, String> {
    let fd = bpf_obj_get(PIN_CFG_PATH)?;
    let key = 0u32.to_ne_bytes();
    let mut cfg = ScarConfig {
        mode: 0,
        reserved: 0,
        slice_interactive_ns: 0,
        slice_devbuild_ns: 0,
        slice_background_ns: 0,
        bg_starvation_ns: 0,
    };
    let val_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut cfg as *mut ScarConfig) as *mut u8,
            std::mem::size_of::<ScarConfig>(),
        )
    };
    bpf_map_lookup(&fd, &key, val_bytes)?;
    Ok(cfg)
}

pub fn write_cfg(cfg: &ScarConfig) -> Result<(), String> {
    let fd = bpf_obj_get(PIN_CFG_PATH)?;
    let key = 0u32.to_ne_bytes();
    let val_bytes = unsafe {
        std::slice::from_raw_parts(
            (cfg as *const ScarConfig) as *const u8,
            std::mem::size_of::<ScarConfig>(),
        )
    };
    bpf_map_update(&fd, &key, val_bytes)
}

pub fn parse_possible_cpus_count(spec: &str) -> usize {
    let mut total = 0usize;
    for part in spec.trim().split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<usize>(), b.parse::<usize>()) {
                if end >= start {
                    total += end - start + 1;
                }
            }
        } else if p.parse::<usize>().is_ok() {
            total += 1;
        }
    }
    total.max(1)
}

pub fn read_stats() -> Result<ScarStats, String> {
    let fd = bpf_obj_get(PIN_STATS_PATH)?;
    let possible =
        fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_else(|_| "0".into());
    let nr_cpus = parse_possible_cpus_count(&possible);
    let elem_sz = std::mem::size_of::<ScarStats>();
    let stride = (elem_sz + 7) & !7;
    let mut buf = vec![0u8; stride * nr_cpus];
    let key = 0u32.to_ne_bytes();
    bpf_map_lookup(&fd, &key, &mut buf)?;

    let mut total = ScarStats::default();
    for cpu in 0..nr_cpus {
        let off = cpu * stride;
        let per_cpu: ScarStats = unsafe {
            std::ptr::read_unaligned(buf[off..off + elem_sz].as_ptr() as *const ScarStats)
        };
        total.enq_interactive += per_cpu.enq_interactive;
        total.enq_devbuild += per_cpu.enq_devbuild;
        total.enq_background += per_cpu.enq_background;
        total.local_fastpath += per_cpu.local_fastpath;
        total.preempt_kicks += per_cpu.preempt_kicks;
        total.dispatch_total += per_cpu.dispatch_total;
        total.anti_starve_dispatches += per_cpu.anti_starve_dispatches;
        total.exec_tagged_devbuild += per_cpu.exec_tagged_devbuild;
        total.exec_tagged_interactive += per_cpu.exec_tagged_interactive;
    }
    Ok(total)
}

pub fn parse_stats_kv(payload: &str) -> Result<(String, ScarStats), String> {
    let trimmed = payload.strip_prefix("OK ").unwrap_or(payload).trim();
    if trimmed.is_empty() {
        return Err("empty SCHED_STATS payload".into());
    }
    let mut mode = String::from("unknown");
    let mut st = ScarStats::default();
    let mut seen = 0usize;

    for tok in trimmed.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "mode" => {
                mode = v.to_string();
                seen += 1;
            }
            "enq_interactive" => {
                st.enq_interactive = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "enq_devbuild" => {
                st.enq_devbuild = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "enq_background" => {
                st.enq_background = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "local_fastpath" => {
                st.local_fastpath = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "preempt_kicks" => {
                st.preempt_kicks = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "dispatch_total" => {
                st.dispatch_total = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "anti_starve" => {
                st.anti_starve_dispatches = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "exec_tag_devbuild" => {
                st.exec_tagged_devbuild = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            "exec_tag_inter" => {
                st.exec_tagged_interactive = v.parse::<u64>().unwrap_or(0);
                seen += 1;
            }
            _ => {}
        }
    }

    if seen == 0 {
        return Err("malformed SCHED_STATS payload".into());
    }
    Ok((mode, st))
}

pub fn nr_online_cpus() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or_else(|_| {
            read_trimmed("/sys/devices/system/cpu/online")
                .map(|s| parse_possible_cpus_count(&s))
                .unwrap_or(2)
        })
        .max(1)
}

pub fn read_meminfo_mib() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kib = 0u64;
    let mut avail_kib = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    (total_kib / 1024, avail_kib / 1024)
}

pub fn has_tool_in_path(name: &str) -> bool {
    let path_var =
        std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    for dir in std::env::split_paths(&path_var) {
        if Path::new(&dir).join(name).is_file() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_possible_cpus_ranges() {
        assert_eq!(parse_possible_cpus_count("0\n"), 1);
        assert_eq!(parse_possible_cpus_count("0-1\n"), 2);
        assert_eq!(parse_possible_cpus_count("0-3,8-9\n"), 6);
    }

    #[test]
    fn validates_mode_presets_and_abi_sizes() {
        assert_eq!(merge_cfg_for_mode(None, "auto").unwrap().mode, MODE_AUTO);
        assert_eq!(
            merge_cfg_for_mode(None, "build-max").unwrap().mode,
            MODE_BUILD_MAX
        );
        assert_eq!(
            merge_cfg_for_mode(None, "battery").unwrap().mode,
            MODE_BATTERY
        );
        assert!(merge_cfg_for_mode(None, "turbo").is_err());

        let custom = ScarConfig {
            mode: MODE_AUTO,
            reserved: 0,
            slice_interactive_ns: 1_500_000,
            slice_devbuild_ns: 12_000_000,
            slice_background_ns: 5_000_000,
            bg_starvation_ns: 120_000_000,
        };
        let merged = merge_cfg_for_mode(Some(custom), "build-max").unwrap();
        assert_eq!(merged.mode, MODE_BUILD_MAX);
        assert_eq!(merged.slice_interactive_ns, 1_500_000);
        assert_eq!(merged.slice_devbuild_ns, 12_000_000);

        assert_eq!(std::mem::size_of::<ScarConfig>(), 40);
        assert_eq!(std::mem::size_of::<ScarStats>(), 72);
        assert_eq!(std::mem::size_of::<BpfAttrObj>(), 128);
        assert_eq!(std::mem::size_of::<BpfAttrElem>(), 128);
    }

    #[test]
    fn parses_stats_kv_payloads() {
        let kv = "OK mode=auto enq_interactive=12 enq_devbuild=34 enq_background=5 local_fastpath=9 preempt_kicks=7 dispatch_total=51 anti_starve=2 exec_tag_devbuild=3 exec_tag_inter=1";
        let (mode, st) = parse_stats_kv(kv).unwrap();
        assert_eq!(mode, "auto");
        assert_eq!(st.enq_interactive, 12);
        assert_eq!(st.enq_devbuild, 34);
        assert_eq!(st.enq_background, 5);
        assert_eq!(st.local_fastpath, 9);
        assert_eq!(st.preempt_kicks, 7);
        assert_eq!(st.dispatch_total, 51);
        assert_eq!(st.anti_starve_dispatches, 2);
        assert_eq!(st.exec_tagged_devbuild, 3);
        assert_eq!(st.exec_tagged_interactive, 1);
        assert!(parse_stats_kv("").is_err());
    }
}
