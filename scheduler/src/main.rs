use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::{Duration, Instant};

const PIN_CGROUP_TIER_MAP: &str = "/sys/fs/bpf/scar/cgroup_tier_map";
const PIN_CFG_PATH: &str = "/sys/fs/bpf/scar/scar_cfg";
const PIN_STATS_PATH: &str = "/sys/fs/bpf/scar/scar_stats";
const SCAR_INIT_SOCK: &str = "/run/scar-init.sock";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const SCAR_CTL_VERSION: &str = env!("CARGO_PKG_VERSION");

const TIER_INTERACTIVE: u8 = 1;
const TIER_DEVBUILD: u8 = 2;
const TIER_BACKGROUND: u8 = 3;

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_OBJ_GET: libc::c_long = 7;

const MODE_AUTO: u32 = 0;
const MODE_BUILD_MAX: u32 = 1;
const MODE_BATTERY: u32 = 2;

const SLICE_INTERACTIVE_NS: u64 = 2_000_000;
const SLICE_DEVBUILD_NS: u64 = 10_000_000;
const SLICE_BACKGROUND_NS: u64 = 4_000_000;
const BG_STARVATION_NS: u64 = 100_000_000;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScarConfig {
    mode: u32,
    reserved: u32,
    slice_interactive_ns: u64,
    slice_devbuild_ns: u64,
    slice_background_ns: u64,
    bg_starvation_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
        return Err(format!("BPF_OBJ_GET({path}) failed: {err}"));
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
        return Err(format!("BPF_MAP_LOOKUP_ELEM failed: {err}"));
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
        return Err(format!("BPF_MAP_UPDATE_ELEM failed: {err}"));
    }
    Ok(())
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_AUTO => "auto",
        MODE_BUILD_MAX => "build-max",
        MODE_BATTERY => "battery",
        _ => "unknown",
    }
}

fn config_for_mode(mode_str: &str) -> Result<ScarConfig, String> {
    match mode_str {
        "auto" => Ok(ScarConfig {
            mode: MODE_AUTO,
            reserved: 0,
            slice_interactive_ns: SLICE_INTERACTIVE_NS,
            slice_devbuild_ns: SLICE_DEVBUILD_NS,
            slice_background_ns: SLICE_BACKGROUND_NS,
            bg_starvation_ns: BG_STARVATION_NS,
        }),
        "build-max" => Ok(ScarConfig {
            mode: MODE_BUILD_MAX,
            reserved: 0,
            slice_interactive_ns: SLICE_INTERACTIVE_NS,
            slice_devbuild_ns: SLICE_DEVBUILD_NS,
            slice_background_ns: SLICE_BACKGROUND_NS,
            bg_starvation_ns: BG_STARVATION_NS,
        }),
        "battery" => Ok(ScarConfig {
            mode: MODE_BATTERY,
            reserved: 0,
            slice_interactive_ns: SLICE_INTERACTIVE_NS,
            slice_devbuild_ns: SLICE_DEVBUILD_NS,
            slice_background_ns: SLICE_BACKGROUND_NS,
            bg_starvation_ns: BG_STARVATION_NS,
        }),
        _ => Err(format!(
            "Invalid mode '{mode_str}'. Expected: auto | build-max | battery"
        )),
    }
}

fn read_cfg() -> Result<ScarConfig, String> {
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

fn write_cfg(cfg: &ScarConfig) -> Result<(), String> {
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

fn read_stats() -> Result<ScarStats, String> {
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

fn send_init_ipc(cmd: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(SCAR_INIT_SOCK)
        .map_err(|e| format!("connect {SCAR_INIT_SOCK}: {e}"))?;
    writeln!(stream, "{cmd}").map_err(|e| format!("write {cmd}: {e}"))?;
    stream.flush().map_err(|e| format!("flush {cmd}: {e}"))?;
    let mut reader = BufReader::new(&stream);
    let mut resp = String::new();
    reader
        .read_line(&mut resp)
        .map_err(|e| format!("read {cmd} reply: {e}"))?;
    let trimmed = resp.trim().to_string();
    if trimmed.starts_with("OK") {
        Ok(trimmed)
    } else {
        Err(format!("scar-init rejected {cmd}: {trimmed}"))
    }
}

fn is_init_sock_present() -> bool {
    Path::new(SCAR_INIT_SOCK).exists()
}

fn is_systemd_present() -> bool {
    Path::new("/run/systemd/system").exists()
}

fn runtime_backend_name() -> &'static str {
    if is_init_sock_present() {
        "scar-init"
    } else if is_systemd_present() {
        "systemd-cgroup"
    } else {
        "cgroupfs"
    }
}

fn slice_dir_for_name(slice: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(slice)
}

fn slice_tier_for_name(slice: &str) -> u8 {
    match slice {
        "devbuild.slice" => TIER_DEVBUILD,
        "bgbrowser.slice" => TIER_BACKGROUND,
        _ => TIER_INTERACTIVE,
    }
}

fn ensure_standalone_slices() -> Result<(), String> {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").exists() {
        return Err(format!("cgroup2 controllers not mounted at {CGROUP_ROOT}"));
    }

    let mut enable_tokens = Vec::new();
    if let Ok(ctrls) = fs::read_to_string(root.join("cgroup.controllers")) {
        for ctrl in ["cpu", "io", "memory", "pids"] {
            if ctrls.split_whitespace().any(|c| c == ctrl) {
                enable_tokens.push(format!("+{ctrl}"));
            }
        }
        if !enable_tokens.is_empty() {
            let _ = fs::write(root.join("cgroup.subtree_control"), enable_tokens.join(" "));
        }
    }

    let slices = [
        ("interactive.slice", "400", TIER_INTERACTIVE),
        ("devbuild.slice", "200", TIER_DEVBUILD),
        ("bgbrowser.slice", "20", TIER_BACKGROUND),
    ];

    let tier_fd = bpf_obj_get(PIN_CGROUP_TIER_MAP).ok();
    for (name, weight, tier) in slices {
        let dir = slice_dir_for_name(name);
        if !dir.exists() {
            fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
            let _ = fs::write(dir.join("cpu.weight"), weight);
        }
        if let (Some(ref fd), Ok(meta)) = (&tier_fd, fs::metadata(&dir)) {
            let cgid = meta.ino();
            let _ = bpf_map_update(fd, &cgid.to_ne_bytes(), &[tier]);
        }
    }
    Ok(())
}

fn read_bg_frozen_flag() -> bool {
    let paths = [
        PathBuf::from("/sys/fs/cgroup/bgbrowser.slice/cgroup.freeze"),
        PathBuf::from("/sys/fs/cgroup/scar-bgbrowser.slice/cgroup.freeze"),
    ];
    for p in paths {
        if let Ok(s) = fs::read_to_string(&p) {
            if s.trim() == "1" {
                return true;
            }
        }
    }
    let uid = unsafe { libc::geteuid() };
    let user_bg = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/scar-bgbrowser.slice/cgroup.freeze"
    ));
    if let Ok(s) = fs::read_to_string(user_bg) {
        return s.trim() == "1";
    }
    false
}

fn find_scar_bg_freeze_paths() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from(
        "/sys/fs/cgroup/bgbrowser.slice/cgroup.freeze",
    )];
    for candidate in ["/sys/fs/cgroup/scar-bgbrowser.slice/cgroup.freeze"] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            out.push(p);
        }
    }
    if let Ok(entries) = fs::read_dir("/sys/fs/cgroup/user.slice") {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(uid) = name
                .strip_prefix("user-")
                .and_then(|s| s.strip_suffix(".slice"))
            {
                let freeze = p
                    .join(format!("user@{uid}.service"))
                    .join("scar-bgbrowser.slice")
                    .join("cgroup.freeze");
                if freeze.exists() {
                    out.push(freeze);
                }
            }
        }
    }
    out
}

fn set_bg_freeze_direct(freeze: bool) -> Result<String, String> {
    ensure_standalone_slices()?;
    let val = if freeze { "1" } else { "0" };
    let mut updated = 0usize;
    let mut first_err: Option<String> = None;

    for path in find_scar_bg_freeze_paths() {
        match fs::write(&path, val) {
            Ok(()) => updated += 1,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("write {} = {val}: {e}", path.display()));
                }
            }
        }
    }

    if updated > 0 {
        let state = if freeze { "frozen" } else { "unfrozen" };
        Ok(format!(
            "{} bgbrowser.slice {state} ({updated} slice target(s))",
            runtime_backend_name()
        ))
    } else {
        Err(first_err.unwrap_or_else(|| "no cgroup.freeze targets found".into()))
    }
}

fn extract_json_str<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let Some(start) = json.find(&needle) else {
        return "unknown";
    };
    let rest = &json[start + needle.len()..];
    rest.split('"').next().unwrap_or("unknown")
}

fn cmd_status(json: bool) -> i32 {
    let state = read_trimmed("/sys/kernel/sched_ext/state").unwrap_or_else(|| "unavailable".into());
    let ops = read_trimmed("/sys/kernel/sched_ext/root/ops").unwrap_or_else(|| "none".into());
    let bg_frozen = read_bg_frozen_flag();
    let init_sock = is_init_sock_present();
    let backend = runtime_backend_name();

    if let Ok(c) = read_cfg() {
        let mode_str = mode_name(c.mode);
        let si_ms = c.slice_interactive_ns / 1_000_000;
        let sd_ms = c.slice_devbuild_ns / 1_000_000;
        let sb_ms = c.slice_background_ns / 1_000_000;

        if json {
            println!(
                "{{\"state\":\"{state}\",\"ops\":\"{ops}\",\"mode\":\"{mode_str}\",\"bg_frozen\":{bg_frozen},\"init_sock\":{init_sock},\"backend\":\"{backend}\",\"slices_ms\":[{si_ms},{sd_ms},{sb_ms}]}}"
            );
        } else {
            println!("sched_ext.state   : {state}");
            println!("sched_ext.ops     : {ops}");
            println!("scar.mode         : {mode_str}");
            println!("scar.slices_ms    : interactive={si_ms} devbuild={sd_ms} background={sb_ms}");
            println!(
                "bgbrowser.freeze  : {}",
                if bg_frozen {
                    "1 (frozen)"
                } else {
                    "0 (active)"
                }
            );
            println!("scar.backend      : {backend}");
            println!(
                "scar-init.sock    : {}",
                if init_sock {
                    "connected"
                } else {
                    "missing (standalone)"
                }
            );
        }
        return if state == "enabled" && ops == "scar" {
            0
        } else {
            1
        };
    }

    // Fallback over /run/scar-init.sock for unprivileged dev user on S.C.A.A.R. OS
    if init_sock {
        if let Ok(reply) = send_init_ipc("SCHED_STATUS") {
            let payload = reply.strip_prefix("OK ").unwrap_or("{}").trim();
            let mode_str = extract_json_str(payload, "mode");
            if json {
                println!("{payload}");
            } else {
                println!("sched_ext.state   : {state}");
                println!("sched_ext.ops     : {ops}");
                println!("scar.mode         : {mode_str}");
                println!(
                    "bgbrowser.freeze  : {}",
                    if bg_frozen {
                        "1 (frozen)"
                    } else {
                        "0 (active)"
                    }
                );
                println!("scar.backend      : scar-init");
                println!("scar-init.sock    : connected (ipc)");
            }
            return if state == "enabled" && ops == "scar" && mode_str != "unloaded" {
                0
            } else {
                1
            };
        }
    }

    if json {
        println!(
            "{{\"state\":\"{state}\",\"ops\":\"{ops}\",\"mode\":\"unloaded\",\"bg_frozen\":{bg_frozen},\"init_sock\":{init_sock},\"backend\":\"{backend}\",\"slices_ms\":[0,0,0]}}"
        );
    } else {
        println!("sched_ext.state   : {state}");
        println!("sched_ext.ops     : {ops}");
        println!("scar.mode         : unloaded");
        println!("scar.backend      : {backend}");
        println!(
            "scar-init.sock    : {}",
            if init_sock {
                "connected"
            } else {
                "missing (standalone; run with sudo if BPF map unreadable)"
            }
        );
    }
    1
}

fn cmd_mode(target_mode: &str) -> i32 {
    let cfg = match config_for_mode(target_mode) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[scar-ctl] ERROR: {e}");
            return 2;
        }
    };

    match write_cfg(&cfg) {
        Ok(()) => {
            if is_init_sock_present() {
                let ipc_cmd = if target_mode == "build-max" {
                    "FREEZE_BG"
                } else {
                    "UNFREEZE_BG"
                };
                match send_init_ipc(ipc_cmd) {
                    Ok(reply) => {
                        println!("[scar-ctl] mode={target_mode} ({reply})");
                        return 0;
                    }
                    Err(e) => {
                        eprintln!(
                            "[scar-ctl] WARN: mode={target_mode} updated in BPF, but IPC {ipc_cmd} failed: {e}"
                        );
                        return 1;
                    }
                }
            }

            match set_bg_freeze_direct(target_mode == "build-max") {
                Ok(detail) => {
                    println!("[scar-ctl] mode={target_mode} ({detail})");
                    0
                }
                Err(e) => {
                    eprintln!(
                        "[scar-ctl] WARN: mode={target_mode} updated in BPF, but cgroup freeze failed: {e}"
                    );
                    1
                }
            }
        }
        Err(direct_err) => {
            if is_init_sock_present() {
                // Fallback via scar-init allowlisted SET_MODE IPC (for unprivileged dev user)
                match send_init_ipc(&format!("SET_MODE {target_mode}")) {
                    Ok(reply) => {
                        println!("[scar-ctl] {reply}");
                        0
                    }
                    Err(e) => {
                        eprintln!("[scar-ctl] ERROR: {e}");
                        1
                    }
                }
            } else {
                eprintln!(
                    "[scar-ctl] ERROR: {direct_err} (standalone mode requires root; retry with: sudo scar-ctl mode {target_mode})"
                );
                1
            }
        }
    }
}

fn parse_stats_kv(payload: &str) -> Result<(String, ScarStats), String> {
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

fn read_stats_any() -> Result<(String, ScarStats), String> {
    match read_stats() {
        Ok(st) => {
            let mode = read_cfg()
                .map(|c| mode_name(c.mode).to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            Ok((mode, st))
        }
        Err(direct_err) => match send_init_ipc("SCHED_STATS") {
            Ok(reply) => parse_stats_kv(&reply),
            Err(_) => Err(direct_err),
        },
    }
}

fn cmd_stats(args: &[String]) -> i32 {
    let mut watch = false;
    let mut interval_secs: u64 = 1;
    let mut count: Option<usize> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--watch" => {
                watch = true;
                i += 1;
            }
            "--interval" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[scar-ctl] ERROR: --interval requires a positive integer");
                    return 2;
                };
                match val.parse::<u64>() {
                    Ok(v) if v >= 1 => interval_secs = v,
                    _ => {
                        eprintln!("[scar-ctl] ERROR: invalid --interval '{val}'");
                        return 2;
                    }
                }
                i += 2;
            }
            "--count" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[scar-ctl] ERROR: --count requires a positive integer");
                    return 2;
                };
                match val.parse::<usize>() {
                    Ok(v) if v >= 1 => count = Some(v),
                    _ => {
                        eprintln!("[scar-ctl] ERROR: invalid --count '{val}'");
                        return 2;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("[scar-ctl] ERROR: unknown stats option '{other}'");
                return 2;
            }
        }
    }

    if !watch {
        match read_stats_any() {
            Ok((cfg_mode, st)) => {
                println!("mode              : {cfg_mode}");
                println!("enq_interactive   : {}", st.enq_interactive);
                println!("enq_devbuild      : {}", st.enq_devbuild);
                println!("enq_background    : {}", st.enq_background);
                println!("local_fastpath    : {}", st.local_fastpath);
                println!("preempt_kicks     : {}", st.preempt_kicks);
                println!("dispatch_total    : {}", st.dispatch_total);
                println!("anti_starve       : {}", st.anti_starve_dispatches);
                println!("exec_tag_devbuild : {}", st.exec_tagged_devbuild);
                println!("exec_tag_inter    : {}", st.exec_tagged_interactive);
                return 0;
            }
            Err(e) => {
                eprintln!("[scar-ctl] ERROR: {e}");
                return 1;
            }
        }
    }

    let mut prev: Option<(ScarStats, Instant)> = None;
    let mut sample = 0usize;
    let mut stdout = std::io::stdout().lock();
    loop {
        sample += 1;
        let now = Instant::now();
        let (mode, st) = match read_stats_any() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[scar-ctl] ERROR: {e}");
                return 1;
            }
        };

        let (disp_rate, kick_rate) = if let Some((p, t)) = prev {
            let dt = now.duration_since(t).as_secs_f64().max(0.001);
            let dd = st.dispatch_total.saturating_sub(p.dispatch_total) as f64 / dt;
            let dk = st.preempt_kicks.saturating_sub(p.preempt_kicks) as f64 / dt;
            (dd.round() as u64, dk.round() as u64)
        } else {
            (0, 0)
        };

        if let Err(e) = writeln!(
            stdout,
            "[{sample}] mode={mode} dispatch_total={} (+{disp_rate}/s) preempt_kicks={} (+{kick_rate}/s) enq(i/b/bg)={}/{}/{} anti_starve={}",
            st.dispatch_total,
            st.preempt_kicks,
            st.enq_interactive,
            st.enq_devbuild,
            st.enq_background,
            st.anti_starve_dispatches
        ) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return 0;
            }
            eprintln!("[scar-ctl] ERROR: write stdout: {e}");
            return 1;
        }
        if let Err(e) = stdout.flush() {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return 0;
            }
            eprintln!("[scar-ctl] ERROR: flush stdout: {e}");
            return 1;
        }

        if let Some(limit) = count {
            if sample >= limit {
                break;
            }
        }
        prev = Some((st, now));
        thread::sleep(Duration::from_secs(interval_secs));
    }
    0
}

fn nr_online_cpus() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or_else(|_| {
            read_trimmed("/sys/devices/system/cpu/online")
                .map(|s| parse_possible_cpus_count(&s))
                .unwrap_or(2)
        })
        .max(1)
}

fn cmd_burn_worker(args: &[String]) -> i32 {
    let ms = args
        .first()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2000)
        .clamp(100, 30_000);
    let workers = nr_online_cpus();
    let dur = Duration::from_millis(ms);

    let mut handles = Vec::with_capacity(workers);
    for seed in 0..workers {
        handles.push(thread::spawn(move || {
            let start = Instant::now();
            let mut acc: u64 = (seed as u64).wrapping_add(1);
            while start.elapsed() < dur {
                for _ in 0..8192 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                unsafe {
                    std::ptr::read_volatile(&acc);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    0
}

fn compute_percentile_us(sorted_us: &[u64], pct: usize) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    if pct == 0 {
        return sorted_us[0];
    }
    let rank = (sorted_us.len() * pct + 99) / 100;
    let idx = rank.saturating_sub(1).min(sorted_us.len() - 1);
    sorted_us[idx]
}

fn measure_wakeup_latency_us(samples: usize, sleep_ms: u64) -> (u64, u64, u64, u64, u64) {
    let mut overshoots = Vec::with_capacity(samples);
    let target = Duration::from_millis(sleep_ms);
    for _ in 0..samples {
        let t0 = Instant::now();
        thread::sleep(target);
        let elapsed = t0.elapsed();
        let overshoot_us = elapsed.saturating_sub(target).as_micros() as u64;
        overshoots.push(overshoot_us);
    }
    overshoots.sort_unstable();
    let min_v = overshoots.first().copied().unwrap_or(0);
    let p50 = compute_percentile_us(&overshoots, 50);
    let p95 = compute_percentile_us(&overshoots, 95);
    let p99 = compute_percentile_us(&overshoots, 99);
    let max_v = overshoots.last().copied().unwrap_or(0);
    (min_v, p50, p95, p99, max_v)
}

fn read_meminfo_mib() -> (u64, u64) {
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

fn run_c_build_microbench(exe_path: &Path, units: usize, jobs: usize) -> Result<u128, String> {
    let pid = process::id();
    let base = if Path::new("/tmp/build-cache").is_dir() {
        PathBuf::from(format!("/tmp/build-cache/scar-bench-{pid}"))
    } else {
        PathBuf::from(format!("/tmp/scar-bench-{pid}"))
    };
    if base.exists() {
        let _ = fs::remove_dir_all(&base);
    }
    fs::create_dir_all(&base).map_err(|e| format!("mkdir {}: {e}", base.display()))?;

    let mut objs = Vec::with_capacity(units);
    for idx in 0..units {
        let c_path = base.join(format!("unit_{idx}.c"));
        let code = format!(
            "#include <stdint.h>\n\
             uint64_t scar_bench_fn_{idx}(uint64_t x) {{\n\
             \x20   uint64_t v = x ^ {idx}ULL;\n\
             \x20   for (int i = 0; i < 64; i++) v = v * 6364136223846793005ULL + 1ULL;\n\
             \x20   return v;\n\
             }}\n"
        );
        fs::write(&c_path, code).map_err(|e| format!("write {}: {e}", c_path.display()))?;
        objs.push(format!("unit_{idx}.o"));
    }

    let main_path = base.join("main.c");
    let mut main_src = String::from("#include <stdint.h>\n");
    for idx in 0..units {
        main_src.push_str(&format!("uint64_t scar_bench_fn_{idx}(uint64_t x);\n"));
    }
    main_src.push_str("int main(void) {\n    uint64_t sum = 0;\n");
    for idx in 0..units {
        main_src.push_str(&format!("    sum ^= scar_bench_fn_{idx}({idx}ULL);\n"));
    }
    main_src.push_str("    return (sum == 0);\n}\n");
    fs::write(&main_path, main_src).map_err(|e| format!("write main.c: {e}"))?;
    objs.push("main.o".to_string());

    let objs_str = objs.join(" ");
    let makefile = format!(
        "CC := gcc\nCFLAGS := -O2 -Wall\nOBJS := {objs_str}\n\n\
         all: bench_app\n\n\
         bench_app: $(OBJS)\n\
         \t$(CC) $(CFLAGS) -o $@ $(OBJS)\n\n\
         %.o: %.c\n\
         \t$(CC) $(CFLAGS) -c $< -o $@\n"
    );
    fs::write(base.join("Makefile"), makefile).map_err(|e| format!("write Makefile: {e}"))?;

    let start = Instant::now();
    let status = process::Command::new(exe_path)
        .args([
            "run",
            "build",
            "make",
            "-C",
            &base.to_string_lossy(),
            "-s",
            &format!("-j{jobs}"),
        ])
        .status();
    let elapsed_ms = start.elapsed().as_millis();
    let _ = fs::remove_dir_all(&base);

    match status {
        Ok(s) if s.success() => Ok(elapsed_ms),
        Ok(s) => Err(format!("make exited with status {:?}", s.code())),
        Err(e) => Err(format!("failed launching make: {e}")),
    }
}

fn has_tool_in_path(name: &str) -> bool {
    let path_var = env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return true;
        }
    }
    false
}

fn cmd_bench(args: &[String]) -> i32 {
    let mut quick = false;
    for arg in args {
        match arg.as_str() {
            "--quick" => quick = true,
            other => {
                eprintln!("[scar-ctl] ERROR: unknown bench option '{other}'");
                return 2;
            }
        }
    }

    let krel = read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into());
    let state = read_trimmed("/sys/kernel/sched_ext/state").unwrap_or_else(|| "unavailable".into());
    let ops = read_trimmed("/sys/kernel/sched_ext/root/ops").unwrap_or_else(|| "none".into());
    let nr_cpus = nr_online_cpus();
    let (mem_total_mib, mem_avail_mib) = read_meminfo_mib();

    // Ensure benchmark controller stays in interactive.slice while load workers run in devbuild.slice
    let _ = send_init_ipc(&format!("ATTACH_INTERACTIVE {}", process::id()));

    let before_stats = read_stats_any().ok();
    let samples = if quick { 60 } else { 200 };
    let burn_ms = if quick { 1500 } else { 4000 };
    let build_units = if quick { 6 } else { 24 };

    println!("==================================================================");
    println!(
        "  S.C.A.A.R. OS Benchmark Suite ({})",
        if quick { "quick" } else { "full" }
    );
    println!("==================================================================");
    println!("kernel            : {krel}");
    println!("sched_ext         : {ops} ({state})");
    println!("cpus_online       : {nr_cpus}");
    println!("memory_mib        : avail={mem_avail_mib} / total={mem_total_mib}");
    if let Some((mode, _)) = &before_stats {
        println!("scar.mode         : {mode}");
    }

    let (imin, ip50, ip95, ip99, imax) = measure_wakeup_latency_us(samples, 2);
    println!("\n[1] Interactive 2ms wakeup latency (idle, n={samples})");
    println!("idle_min_us       : {imin}");
    println!("idle_p50_us       : {ip50}");
    println!("idle_p95_us       : {ip95}");
    println!("idle_p99_us       : {ip99}");
    println!("idle_max_us       : {imax}");

    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/scar-ctl"));
    let exe_str = exe.to_string_lossy().to_string();
    let burn_arg = burn_ms.to_string();
    let mut burn_child = match process::Command::new(&exe)
        .args(["run", "build", &exe_str, "--_burn-worker", &burn_arg])
        .spawn()
    {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("[scar-ctl] WARN: failed spawning devbuild burn worker: {e}");
            None
        }
    };

    // Give burn threads a brief moment to saturate all CPUs before sampling wakeups
    thread::sleep(Duration::from_millis(80));
    let (lmin, lp50, lp95, lp99, lmax) = measure_wakeup_latency_us(samples, 2);

    if let Some(ref mut child) = burn_child {
        let _ = child.wait();
    }

    println!(
        "\n[2] Interactive 2ms wakeup latency under {nr_cpus}-CPU devbuild.slice saturation (n={samples})"
    );
    println!("load_min_us       : {lmin}");
    println!("load_p50_us       : {lp50}");
    println!("load_p95_us       : {lp95}");
    println!("wakeup_p99_us     : {lp99}");
    println!("load_max_us       : {lmax}");

    println!("\n[3] Parallel C build inside devbuild.slice ({build_units} units, -j{nr_cpus})");
    if has_tool_in_path("gcc") && has_tool_in_path("make") {
        match run_c_build_microbench(&exe, build_units, nr_cpus) {
            Ok(ms) => println!("build_elapsed_ms  : {ms}"),
            Err(e) => {
                eprintln!("[scar-ctl] ERROR: build microbench failed: {e}");
                return 1;
            }
        }
    } else {
        println!("build_elapsed_ms  : skipped (gcc/make unavailable)");
    }

    if let (Some((_, b)), Some((_, a))) = (before_stats, read_stats_any().ok()) {
        println!("\n[4] sched_ext telemetry deltas during benchmark");
        println!(
            "delta_dispatches  : {}",
            a.dispatch_total.saturating_sub(b.dispatch_total)
        );
        println!(
            "delta_kicks       : {}",
            a.preempt_kicks.saturating_sub(b.preempt_kicks)
        );
        println!(
            "delta_anti_starve : {}",
            a.anti_starve_dispatches
                .saturating_sub(b.anti_starve_dispatches)
        );
    }

    println!("==================================================================");
    0
}

#[derive(Clone, Debug)]
struct AuditCheck {
    id: &'static str,
    passed: bool,
    detail: String,
}

fn is_disallowed_disk_mount(src: &str, target: &str) -> bool {
    if target == "/live/medium" || target == "/live/rootfs" {
        return false;
    }
    let prefixes = [
        "/dev/nvme",
        "/dev/sd",
        "/dev/vd",
        "/dev/hd",
        "/dev/mmcblk",
        "/dev/mapper/",
        "/dev/dm-",
    ];
    prefixes.iter().any(|p| src.starts_with(p))
}

fn has_unprivileged_dev_user(passwd: &str) -> bool {
    passwd.lines().any(|line| {
        let mut cols = line.split(':');
        let Some(name) = cols.next() else {
            return false;
        };
        let _pw = cols.next();
        let Some(uid) = cols.next().and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        let Some(gid) = cols.next().and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        name == "dev" && uid == 1000 && gid >= 1000
    })
}

fn json_escape(s: &str) -> String {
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

fn cmd_audit(args: &[String]) -> i32 {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                eprintln!("[scar-ctl] ERROR: unknown audit option '{other}'");
                return 2;
            }
        }
    }

    let mut checks = Vec::new();
    let standalone = !is_init_sock_present() && is_systemd_present();

    // 1. Runtime PID 1 mode
    let pid1_comm = read_trimmed("/proc/1/comm").unwrap_or_else(|| "unknown".into());
    let has_systemd_dir = is_systemd_present();
    if standalone {
        let cgroup_unified = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        checks.push(AuditCheck {
            id: "standalone_systemd_cgroup2",
            passed: has_systemd_dir && cgroup_unified,
            detail: format!("pid1_comm={pid1_comm} unified_cgroup2={cgroup_unified}"),
        });
    } else {
        checks.push(AuditCheck {
            id: "pid1_scar_init",
            passed: pid1_comm == "scar-init" && !has_systemd_dir,
            detail: format!("pid1_comm={pid1_comm} systemd_run_dir={has_systemd_dir}"),
        });
    }

    // 2. sched_ext attached with scx_scar
    let scx_state =
        read_trimmed("/sys/kernel/sched_ext/state").unwrap_or_else(|| "unavailable".into());
    let scx_ops = read_trimmed("/sys/kernel/sched_ext/root/ops").unwrap_or_else(|| "none".into());
    checks.push(AuditCheck {
        id: "sched_ext_scar",
        passed: scx_state == "enabled" && scx_ops == "scar",
        detail: format!("state={scx_state} ops={scx_ops}"),
    });

    // 3. BPF sysctl hardening
    let unpriv_bpf = read_trimmed("/proc/sys/kernel/unprivileged_bpf_disabled")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let bpf_harden = read_trimmed("/proc/sys/net/core/bpf_jit_harden")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    checks.push(AuditCheck {
        id: "bpf_hardening",
        passed: unpriv_bpf >= 1 && bpf_harden >= 1,
        detail: format!("unprivileged_bpf_disabled={unpriv_bpf} bpf_jit_harden={bpf_harden}"),
    });

    // 4. Kernel pointer / dmesg restriction
    let kptr = read_trimmed("/proc/sys/kernel/kptr_restrict")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let dmesg = read_trimmed("/proc/sys/kernel/dmesg_restrict")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    checks.push(AuditCheck {
        id: "kernel_info_restrict",
        passed: kptr >= 2 && dmesg >= 1,
        detail: format!("kptr_restrict={kptr} dmesg_restrict={dmesg}"),
    });

    // 5. nftables default-drop inbound policy (strict on S.C.A.A.R. OS; cgroup slices check when standalone)
    let is_root = unsafe { libc::geteuid() } == 0;
    if standalone {
        let slices_ok = Path::new("/sys/fs/cgroup/devbuild.slice").is_dir()
            && Path::new("/sys/fs/cgroup/bgbrowser.slice").is_dir();
        checks.push(AuditCheck {
            id: "standalone_cgroup_slices",
            passed: slices_ok,
            detail: format!("devbuild_bgbrowser_slices={slices_ok}"),
        });
    } else {
        let (fw_ok, fw_detail) = if is_root {
            match process::Command::new("nft")
                .args(["list", "ruleset"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let ok = text.contains("scar_filter") && text.contains("policy drop;");
                    (
                        ok,
                        format!(
                            "live nft ruleset scar_filter={}",
                            text.contains("scar_filter")
                        ),
                    )
                }
                Ok(out) => (
                    false,
                    format!(
                        "nft exited {:?}: {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ),
                Err(e) => (false, format!("failed running nft: {e}")),
            }
        } else {
            match fs::read_to_string("/etc/nftables.conf") {
                Ok(text) => {
                    let ok = text.contains("scar_filter") && text.contains("policy drop;");
                    (ok, "verified /etc/nftables.conf (unprivileged user)".into())
                }
                Err(e) => (false, format!("cannot read /etc/nftables.conf: {e}")),
            }
        };
        checks.push(AuditCheck {
            id: "nftables_drop_policy",
            passed: fw_ok,
            detail: fw_detail,
        });

        // 6. Control socket privilege boundary
        let sock_meta = fs::metadata(SCAR_INIT_SOCK);
        let (sock_ok, sock_detail) = match sock_meta {
            Ok(m) => {
                let mode = m.permissions().mode() & 0o777;
                let owner = m.uid();
                (
                    owner == 0 && (mode == 0o660 || mode == 0o600),
                    format!("uid={owner} mode={mode:04o}"),
                )
            }
            Err(e) => (false, format!("missing {SCAR_INIT_SOCK}: {e}")),
        };
        checks.push(AuditCheck {
            id: "init_sock_boundary",
            passed: sock_ok,
            detail: sock_detail,
        });

        // 7. Unprivileged desktop user and user namespace sandbox support
        let dev_exists = fs::read_to_string("/etc/passwd")
            .map(|s| has_unprivileged_dev_user(&s))
            .unwrap_or(false);
        let max_userns = read_trimmed("/proc/sys/user/max_user_namespaces")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        checks.push(AuditCheck {
            id: "unprivileged_dev_userns",
            passed: dev_exists && max_userns > 0,
            detail: format!("dev_uid1000={dev_exists} max_user_namespaces={max_userns}"),
        });

        // 8. Host internal storage isolation (must not mount host nvme/sd/vd outside /live/medium)
        let mut bad_mounts = Vec::new();
        let mounts_ok = if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
            for line in mounts.lines() {
                let mut cols = line.split_whitespace();
                let (Some(src), Some(target)) = (cols.next(), cols.next()) else {
                    continue;
                };
                if is_disallowed_disk_mount(src, target) {
                    bad_mounts.push(format!("{src}->{target}"));
                }
            }
            bad_mounts.is_empty()
        } else {
            false
        };
        checks.push(AuditCheck {
            id: "host_disks_isolated",
            passed: mounts_ok,
            detail: if bad_mounts.is_empty() {
                "no host block partitions mounted".into()
            } else {
                format!("mounted={}", bad_mounts.join(","))
            },
        });
    }

    // Swap / zram0 check (required on S.C.A.A.R. OS; any swap active when standalone)
    let zram_blk = Path::new("/sys/block/zram0").exists();
    let zram_swap = fs::read_to_string("/proc/swaps")
        .map(|s| s.lines().any(|l| l.starts_with("/dev/zram0")))
        .unwrap_or(false);
    let any_swap = fs::read_to_string("/proc/swaps")
        .map(|s| s.lines().count() > 1)
        .unwrap_or(false);
    checks.push(AuditCheck {
        id: if standalone {
            "swap_active"
        } else {
            "zram0_swap_active"
        },
        passed: if standalone {
            any_swap
        } else {
            zram_blk && zram_swap
        },
        detail: format!("sys_block={zram_blk} proc_swaps={zram_swap} any_swap={any_swap}"),
    });

    let passed_count = checks.iter().filter(|c| c.passed).count();
    let total_count = checks.len();
    let all_ok = passed_count == total_count;

    if json {
        print!("{{\"passed\":{all_ok},\"score\":\"{passed_count}/{total_count}\",\"checks\":[");
        for (idx, c) in checks.iter().enumerate() {
            if idx > 0 {
                print!(",");
            }
            print!(
                "{{\"id\":\"{}\",\"passed\":{},\"detail\":\"{}\"}}",
                c.id,
                c.passed,
                json_escape(&c.detail)
            );
        }
        println!("]}}");
    } else {
        println!("S.C.A.A.R. OS Security & Runtime Audit");
        println!("------------------------------------------------------------------");
        for c in &checks {
            let tag = if c.passed { "PASS" } else { "FAIL" };
            println!("[{tag}] {:<24} {}", c.id, c.detail);
        }
        println!("------------------------------------------------------------------");
        if all_ok {
            println!("AUDIT_PASS: {passed_count}/{total_count} checks passed");
        } else {
            println!("AUDIT_FAIL: {passed_count}/{total_count} checks passed");
        }
    }

    if all_ok {
        0
    } else {
        1
    }
}

fn run_ipc_command(slice: &str) -> Option<&'static str> {
    match slice {
        "build" | "devbuild" => Some("ATTACH_BUILD"),
        "bg" | "bgbrowser" => Some("ATTACH_BGBROWSER"),
        "interactive" => Some("ATTACH_INTERACTIVE"),
        _ => None,
    }
}

fn slice_name_for_arg(slice: &str) -> Option<&'static str> {
    match slice {
        "build" | "devbuild" => Some("devbuild.slice"),
        "bg" | "bgbrowser" => Some("bgbrowser.slice"),
        "interactive" => Some("interactive.slice"),
        _ => None,
    }
}

fn systemd_user_slice_for_arg(slice: &str) -> Option<&'static str> {
    match slice {
        "build" | "devbuild" => Some("scar-devbuild.slice"),
        "bg" | "bgbrowser" => Some("scar-bgbrowser.slice"),
        "interactive" => Some("scar-interactive.slice"),
        _ => None,
    }
}

fn read_zram0_orig_mib() -> u64 {
    let Ok(text) = fs::read_to_string("/sys/block/zram0/mm_stat") else {
        return 0;
    };
    let mut cols = text.split_whitespace();
    let orig = cols.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let comp = cols.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    if comp > 0 {
        orig / (1024 * 1024)
    } else {
        0
    }
}

fn format_bar_json(
    ops: &str,
    mode: &str,
    ram_used_mib: u64,
    zram_mib: u64,
    dispatches: u64,
    kicks: u64,
) -> String {
    let text = format!("SCAR[{ops}:{mode}] {ram_used_mib}M z:{zram_mib}M d:{dispatches} k:{kicks}");
    let tooltip = format!(
        "ops={ops} mode={mode} | RAM={ram_used_mib}M | zram={zram_mib}M | dispatches={dispatches} | kicks={kicks} (Alt+Shift+D or click)"
    );
    format!(
        "{{\"text\":\"{}\",\"tooltip\":\"{}\",\"class\":\"{}\"}}",
        json_escape(&text),
        json_escape(&tooltip),
        json_escape(mode)
    )
}

fn cmd_bar() -> i32 {
    let ops = read_trimmed("/sys/kernel/sched_ext/root/ops")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    let (mem_total_mib, mem_avail_mib) = read_meminfo_mib();
    let ram_used_mib = mem_total_mib.saturating_sub(mem_avail_mib);
    let zram_mib = read_zram0_orig_mib();

    let (mode, st) = read_stats_any().unwrap_or_else(|_| ("unloaded".into(), ScarStats::default()));
    println!(
        "{}",
        format_bar_json(
            &ops,
            &mode,
            ram_used_mib,
            zram_mib,
            st.dispatch_total,
            st.preempt_kicks
        )
    );
    0
}

fn cmd_run(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("Usage: scar-ctl run <build|bg|interactive> <command> [args...]");
        return 2;
    }
    let slice = &args[0];
    let (Some(ipc_prefix), Some(cg_slice), Some(sd_user_slice)) = (
        run_ipc_command(slice),
        slice_name_for_arg(slice),
        systemd_user_slice_for_arg(slice),
    ) else {
        eprintln!("[scar-ctl] ERROR: unknown slice '{slice}'. Expected: build | bg | interactive");
        return 2;
    };
    let pid = process::id();
    if is_init_sock_present() {
        if let Err(e) = send_init_ipc(&format!("{ipc_prefix} {pid}")) {
            eprintln!("[scar-ctl] WARN: failed attaching to slice '{slice}': {e}");
        }
    } else if unsafe { libc::geteuid() } == 0 {
        if let Err(e) = ensure_standalone_slices() {
            eprintln!("[scar-ctl] WARN: standalone cgroup setup: {e}");
        } else {
            let procs = slice_dir_for_name(cg_slice).join("cgroup.procs");
            if let Err(e) = fs::write(&procs, pid.to_string()) {
                eprintln!("[scar-ctl] WARN: attach {cg_slice}: {e}");
            } else if let (Ok(fd), Ok(meta)) = (
                bpf_obj_get(PIN_CGROUP_TIER_MAP),
                fs::metadata(slice_dir_for_name(cg_slice)),
            ) {
                let cgid = meta.ino();
                let tier = slice_tier_for_name(cg_slice);
                let _ = bpf_map_update(&fd, &cgid.to_ne_bytes(), &[tier]);
            }
        }
    } else if is_systemd_present() && has_tool_in_path("systemd-run") {
        let mut cmd = process::Command::new("systemd-run");
        cmd.args([
            "--user",
            "--scope",
            "--quiet",
            &format!("--slice={sd_user_slice}"),
            "--",
        ])
        .arg(&args[1])
        .args(&args[2..]);
        let err = cmd.exec();
        eprintln!("[scar-ctl] WARN: systemd-run failed ({err}); falling back to direct exec");
    }
    let err = process::Command::new(&args[1]).args(&args[2..]).exec();
    eprintln!("[scar-ctl] ERROR: failed exec '{}': {err}", args[1]);
    127
}

fn print_usage() {
    eprintln!("scar-ctl {SCAR_CTL_VERSION} (S.C.A.A.R. OS sched_ext & cgroup control CLI)");
    eprintln!("Usage:");
    eprintln!("  scar-ctl status [--json]");
    eprintln!("  scar-ctl mode <auto|build-max|battery>");
    eprintln!("  scar-ctl stats [--watch] [--interval <sec>] [--count <n>]");
    eprintln!("  scar-ctl bench [--quick]");
    eprintln!("  scar-ctl audit [--json]");
    eprintln!("  scar-ctl bar");
    eprintln!("  scar-ctl run <build|bg|interactive> <command> [args...]");
    eprintln!("  scar-ctl --version | --help");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("scar-ctl {SCAR_CTL_VERSION}");
            0
        }
        Some("--help") | Some("-h") => {
            print_usage();
            0
        }
        Some("status") => cmd_status(args.get(1).map(String::as_str) == Some("--json")),
        Some("mode") => match args.get(1) {
            Some(m) => cmd_mode(m),
            None => {
                print_usage();
                2
            }
        },
        Some("stats") => cmd_stats(&args[1..]),
        Some("bench") => cmd_bench(&args[1..]),
        Some("audit") => cmd_audit(&args[1..]),
        Some("bar") => cmd_bar(),
        Some("run") => cmd_run(&args[1..]),
        Some("--_burn-worker") => cmd_burn_worker(&args[1..]),
        _ => {
            print_usage();
            2
        }
    };
    process::exit(code);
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
        assert_eq!(config_for_mode("auto").unwrap().mode, MODE_AUTO);
        assert_eq!(config_for_mode("build-max").unwrap().mode, MODE_BUILD_MAX);
        assert_eq!(config_for_mode("battery").unwrap().mode, MODE_BATTERY);
        assert!(config_for_mode("turbo").is_err());

        assert_eq!(run_ipc_command("build"), Some("ATTACH_BUILD"));
        assert_eq!(run_ipc_command("bg"), Some("ATTACH_BGBROWSER"));
        assert_eq!(run_ipc_command("interactive"), Some("ATTACH_INTERACTIVE"));
        assert_eq!(run_ipc_command("other"), None);

        assert_eq!(std::mem::size_of::<ScarConfig>(), 40);
        assert_eq!(std::mem::size_of::<ScarStats>(), 72);
        assert_eq!(std::mem::size_of::<BpfAttrObj>(), 128);
        assert_eq!(std::mem::size_of::<BpfAttrElem>(), 128);
    }

    #[test]
    fn computes_percentiles_and_parses_stats() {
        let empty: [u64; 0] = [];
        assert_eq!(compute_percentile_us(&empty, 99), 0);

        let samples: Vec<u64> = (1..=100).collect();
        assert_eq!(compute_percentile_us(&samples, 0), 1);
        assert_eq!(compute_percentile_us(&samples, 50), 50);
        assert_eq!(compute_percentile_us(&samples, 95), 95);
        assert_eq!(compute_percentile_us(&samples, 99), 99);
        assert_eq!(compute_percentile_us(&samples, 100), 100);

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

    #[test]
    fn detects_disallowed_host_disk_mounts() {
        assert!(!is_disallowed_disk_mount("/dev/sr0", "/live/medium"));
        assert!(!is_disallowed_disk_mount("/dev/sda1", "/live/medium"));
        assert!(!is_disallowed_disk_mount("overlay", "/"));
        assert!(!is_disallowed_disk_mount("tmpfs", "/run"));
        assert!(is_disallowed_disk_mount("/dev/nvme0n1p3", "/mnt/win"));
        assert!(is_disallowed_disk_mount("/dev/sda2", "/media/usb"));
        assert!(is_disallowed_disk_mount("/dev/mapper/vg-root", "/host"));

        assert!(has_unprivileged_dev_user(
            "root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1002::/home/dev:/bin/bash\n"
        ));
        assert!(has_unprivileged_dev_user(
            "dev:x:1000:1000::/home/dev:/bin/bash\n"
        ));
        assert!(!has_unprivileged_dev_user(
            "dev:x:0:0::/home/dev:/bin/bash\n"
        ));

        assert_eq!(slice_name_for_arg("build"), Some("devbuild.slice"));
        assert_eq!(slice_name_for_arg("bg"), Some("bgbrowser.slice"));
        assert_eq!(slice_name_for_arg("interactive"), Some("interactive.slice"));
        assert_eq!(
            systemd_user_slice_for_arg("build"),
            Some("scar-devbuild.slice")
        );
        assert_eq!(
            systemd_user_slice_for_arg("bg"),
            Some("scar-bgbrowser.slice")
        );

        let bar = format_bar_json("scar", "auto", 98, 4, 1200, 15);
        assert!(bar.contains("\"text\":\"SCAR[scar:auto] 98M z:4M d:1200 k:15\""));
        assert!(bar.contains("\"class\":\"auto\""));
    }
}
