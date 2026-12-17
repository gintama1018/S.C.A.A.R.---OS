use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::cgroups;

const PIN_CGROUP_TIER_MAP: &str = "/sys/fs/bpf/scar/cgroup_tier_map";
const PIN_CFG_PATH: &str = "/sys/fs/bpf/scar/scar_cfg";
const PIN_STATS_PATH: &str = "/sys/fs/bpf/scar/scar_stats";

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_OBJ_GET: libc::c_long = 7;

const TIER_INTERACTIVE: u8 = 1;
const TIER_DEVBUILD: u8 = 2;
const TIER_BACKGROUND: u8 = 3;

const MODE_AUTO: u32 = 0;
const MODE_BUILD_MAX: u32 = 1;
const MODE_BATTERY: u32 = 2;

const SLICE_INTERACTIVE_NS: u64 = 2_000_000;
const SLICE_DEVBUILD_NS: u64 = 10_000_000;
const SLICE_BACKGROUND_NS: u64 = 4_000_000;
const BG_STARVATION_NS: u64 = 100_000_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct ScarConfig {
    mode: u32,
    reserved: u32,
    slice_interactive_ns: u64,
    slice_devbuild_ns: u64,
    slice_background_ns: u64,
    bg_starvation_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ScarStats {
    enq_interactive: u64,
    enq_devbuild: u64,
    enq_background: u64,
    local_fastpath: u64,
    preempt_kicks: u64,
    dispatch_total: u64,
    anti_starve_dispatches: u64,
    exec_tagged_devbuild: u64,
    exec_tagged_interactive: u64,
}

#[repr(C)]
struct BpfAttrObj {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    _pad: [u8; 112],
}

#[repr(C)]
struct BpfAttrElem {
    map_fd: u32,
    _pad0: u32,
    key: u64,
    value: u64,
    flags: u64,
    _pad1: [u8; 96],
}

fn bpf_obj_get(path: &str) -> Result<OwnedFd, String> {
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
        return Err(format!("BPF_OBJ_GET({path}): {err}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

fn bpf_map_lookup(fd: &OwnedFd, key: &[u8], value: &mut [u8]) -> Result<(), String> {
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
        return Err(format!("BPF_MAP_LOOKUP_ELEM: {err}"));
    }
    Ok(())
}

fn bpf_map_update(fd: &OwnedFd, key: &[u8], value: &[u8]) -> Result<(), String> {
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
        return Err(format!("BPF_MAP_UPDATE_ELEM: {err}"));
    }
    Ok(())
}

pub fn sync_cgroup_tier_map() -> Result<usize, String> {
    let fd = bpf_obj_get(PIN_CGROUP_TIER_MAP)?;
    let slices = [
        ("/sys/fs/cgroup/system.slice", TIER_INTERACTIVE),
        ("/sys/fs/cgroup/interactive.slice", TIER_INTERACTIVE),
        ("/sys/fs/cgroup/devbuild.slice", TIER_DEVBUILD),
        ("/sys/fs/cgroup/bgbrowser.slice", TIER_BACKGROUND),
    ];

    let mut updated = 0usize;
    for (path, tier) in slices {
        let meta = fs::metadata(path).map_err(|e| format!("stat {path}: {e}"))?;
        let cgid = meta.ino();
        bpf_map_update(&fd, &cgid.to_ne_bytes(), &[tier])?;
        updated += 1;
    }
    Ok(updated)
}

fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_AUTO => "auto",
        MODE_BUILD_MAX => "build-max",
        MODE_BATTERY => "battery",
        _ => "unknown",
    }
}

fn read_cfg() -> Result<ScarConfig, String> {
    let fd = bpf_obj_get(PIN_CFG_PATH)?;
    let mut cfg: ScarConfig = unsafe { std::mem::zeroed() };
    let val_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut cfg as *mut ScarConfig) as *mut u8,
            std::mem::size_of::<ScarConfig>(),
        )
    };
    bpf_map_lookup(&fd, &0u32.to_ne_bytes(), val_bytes)?;
    Ok(cfg)
}

pub fn set_mode(raw_mode: &str) -> Result<String, String> {
    let mode_norm = raw_mode.trim().to_ascii_lowercase();
    let mode_val = match mode_norm.as_str() {
        "auto" => MODE_AUTO,
        "build-max" => MODE_BUILD_MAX,
        "battery" => MODE_BATTERY,
        _ => return Err(format!("invalid mode '{raw_mode}'")),
    };

    let mut cfg = read_cfg().unwrap_or(ScarConfig {
        mode: mode_val,
        reserved: 0,
        slice_interactive_ns: SLICE_INTERACTIVE_NS,
        slice_devbuild_ns: SLICE_DEVBUILD_NS,
        slice_background_ns: SLICE_BACKGROUND_NS,
        bg_starvation_ns: BG_STARVATION_NS,
    });
    cfg.mode = mode_val;

    let fd = bpf_obj_get(PIN_CFG_PATH)?;
    let val_bytes = unsafe {
        std::slice::from_raw_parts(
            (&cfg as *const ScarConfig) as *const u8,
            std::mem::size_of::<ScarConfig>(),
        )
    };
    bpf_map_update(&fd, &0u32.to_ne_bytes(), val_bytes)?;
    cgroups::set_bg_freeze(mode_val == MODE_BUILD_MAX)?;
    let freeze_state = if mode_val == MODE_BUILD_MAX {
        "frozen"
    } else {
        "unfrozen"
    };
    Ok(format!("mode={mode_norm} bgbrowser.slice {freeze_state}"))
}

fn parse_possible_cpus_count(spec: &str) -> usize {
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

pub fn read_status_json() -> String {
    let state = fs::read_to_string("/sys/kernel/sched_ext/state")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unavailable".into());
    let ops = fs::read_to_string("/sys/kernel/sched_ext/root/ops")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "none".into());
    let bg_frozen = fs::read_to_string("/sys/fs/cgroup/bgbrowser.slice/cgroup.freeze")
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    let init_sock = Path::new("/run/scar-init.sock").exists();

    let (mode_str, si_ms, sd_ms, sb_ms) = match read_cfg() {
        Ok(c) => (
            mode_name(c.mode),
            c.slice_interactive_ns / 1_000_000,
            c.slice_devbuild_ns / 1_000_000,
            c.slice_background_ns / 1_000_000,
        ),
        Err(_) => ("unloaded", 0, 0, 0),
    };

    format!(
        "{{\"state\":\"{state}\",\"ops\":\"{ops}\",\"mode\":\"{mode_str}\",\"bg_frozen\":{bg_frozen},\"init_sock\":{init_sock},\"slices_ms\":[{si_ms},{sd_ms},{sb_ms}]}}"
    )
}

pub fn read_stats_kv() -> Result<String, String> {
    let fd = bpf_obj_get(PIN_STATS_PATH)?;
    let possible =
        fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_else(|_| "0".into());
    let nr_cpus = parse_possible_cpus_count(&possible);
    let elem_sz = std::mem::size_of::<ScarStats>();
    let stride = (elem_sz + 7) & !7;
    let mut buf = vec![0u8; stride * nr_cpus];
    bpf_map_lookup(&fd, &0u32.to_ne_bytes(), &mut buf)?;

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

    let mode_str = read_cfg().map(|c| mode_name(c.mode)).unwrap_or("unknown");
    Ok(format!(
        "mode={mode_str} enq_interactive={} enq_devbuild={} enq_background={} local_fastpath={} preempt_kicks={} dispatch_total={} anti_starve={} exec_tag_devbuild={} exec_tag_inter={}",
        total.enq_interactive,
        total.enq_devbuild,
        total.enq_background,
        total.local_fastpath,
        total.preempt_kicks,
        total.dispatch_total,
        total.anti_starve_dispatches,
        total.exec_tagged_devbuild,
        total.exec_tagged_interactive,
    ))
}
