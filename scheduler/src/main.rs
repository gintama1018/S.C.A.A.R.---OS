use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process;

const PIN_CFG_PATH: &str = "/sys/fs/bpf/scar/scar_cfg";
const PIN_STATS_PATH: &str = "/sys/fs/bpf/scar/scar_stats";
const SCAR_INIT_SOCK: &str = "/run/scar-init.sock";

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
    let bg_frozen =
        read_trimmed("/sys/fs/cgroup/bgbrowser.slice/cgroup.freeze").unwrap_or_else(|| "0".into());
    let init_sock = Path::new(SCAR_INIT_SOCK).exists();

    if let Ok(c) = read_cfg() {
        let mode_str = mode_name(c.mode);
        let si_ms = c.slice_interactive_ns / 1_000_000;
        let sd_ms = c.slice_devbuild_ns / 1_000_000;
        let sb_ms = c.slice_background_ns / 1_000_000;

        if json {
            println!(
                "{{\"state\":\"{state}\",\"ops\":\"{ops}\",\"mode\":\"{mode_str}\",\"bg_frozen\":{},\"init_sock\":{},\"slices_ms\":[{si_ms},{sd_ms},{sb_ms}]}}",
                bg_frozen == "1",
                init_sock
            );
        } else {
            println!("sched_ext.state   : {state}");
            println!("sched_ext.ops     : {ops}");
            println!("scar.mode         : {mode_str}");
            println!("scar.slices_ms    : interactive={si_ms} devbuild={sd_ms} background={sb_ms}");
            println!(
                "bgbrowser.freeze  : {}",
                if bg_frozen == "1" {
                    "1 (frozen)"
                } else {
                    "0 (active)"
                }
            );
            println!(
                "scar-init.sock    : {}",
                if init_sock { "connected" } else { "missing" }
            );
        }
        return if state == "enabled" && ops == "scar" {
            0
        } else {
            1
        };
    }

    // Fallback over /run/scar-init.sock for unprivileged dev user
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
                if bg_frozen == "1" {
                    "1 (frozen)"
                } else {
                    "0 (active)"
                }
            );
            println!("scar-init.sock    : connected (ipc)");
        }
        return if state == "enabled" && ops == "scar" && mode_str != "unloaded" {
            0
        } else {
            1
        };
    }

    if json {
        println!(
            "{{\"state\":\"{state}\",\"ops\":\"{ops}\",\"mode\":\"unloaded\",\"bg_frozen\":{},\"init_sock\":{init_sock},\"slices_ms\":[0,0,0]}}",
            bg_frozen == "1"
        );
    } else {
        println!("sched_ext.state   : {state}");
        println!("sched_ext.ops     : {ops}");
        println!("scar.mode         : unloaded");
        println!(
            "scar-init.sock    : {}",
            if init_sock { "connected" } else { "missing" }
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

    if write_cfg(&cfg).is_ok() {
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
}

fn cmd_stats() -> i32 {
    match read_stats() {
        Ok(st) => {
            let cfg_mode = read_cfg().map(|c| mode_name(c.mode)).unwrap_or("unknown");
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
            0
        }
        Err(direct_err) => match send_init_ipc("SCHED_STATS") {
            Ok(reply) => {
                let payload = reply.strip_prefix("OK ").unwrap_or("");
                for tok in payload.split_whitespace() {
                    if let Some((k, v)) = tok.split_once('=') {
                        println!("{k:<18}: {v}");
                    }
                }
                0
            }
            Err(_) => {
                eprintln!("[scar-ctl] ERROR: {direct_err}");
                1
            }
        },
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

fn cmd_run(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("Usage: scar-ctl run <build|bg|interactive> <command> [args...]");
        return 2;
    }
    let slice = &args[0];
    let Some(ipc_prefix) = run_ipc_command(slice) else {
        eprintln!("[scar-ctl] ERROR: unknown slice '{slice}'. Expected: build | bg | interactive");
        return 2;
    };
    let pid = process::id();
    if let Err(e) = send_init_ipc(&format!("{ipc_prefix} {pid}")) {
        eprintln!("[scar-ctl] WARN: failed attaching to slice '{slice}': {e}");
    }
    let err = process::Command::new(&args[1]).args(&args[2..]).exec();
    eprintln!("[scar-ctl] ERROR: failed exec '{}': {err}", args[1]);
    127
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  scar-ctl status [--json]");
    eprintln!("  scar-ctl mode <auto|build-max|battery>");
    eprintln!("  scar-ctl stats");
    eprintln!("  scar-ctl run <build|bg|interactive> <command> [args...]");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("status") => cmd_status(args.get(1).map(String::as_str) == Some("--json")),
        Some("mode") => match args.get(1) {
            Some(m) => cmd_mode(m),
            None => {
                print_usage();
                2
            }
        },
        Some("stats") => cmd_stats(),
        Some("run") => cmd_run(&args[1..]),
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
}
