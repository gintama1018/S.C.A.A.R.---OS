use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::{Duration, Instant};

use crate::bpf::{
    bpf_map_update, bpf_obj_get, has_tool_in_path, merge_cfg_for_mode, mode_name, read_cfg,
    read_trimmed, write_cfg, ScarStats, PIN_CGROUP_TIER_MAP, TIER_BACKGROUND, TIER_DEVBUILD,
    TIER_INTERACTIVE,
};
use crate::ipc::{
    extract_json_str, is_init_sock_present, is_systemd_present, read_stats_any,
    runtime_backend_name, send_init_ipc,
};

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

pub fn run_ipc_command(slice: &str) -> Option<&'static str> {
    match slice {
        "build" | "devbuild" => Some("ATTACH_BUILD"),
        "bg" | "bgbrowser" => Some("ATTACH_BGBROWSER"),
        "interactive" => Some("ATTACH_INTERACTIVE"),
        _ => None,
    }
}

pub fn slice_name_for_arg(slice: &str) -> Option<&'static str> {
    match slice {
        "build" | "devbuild" => Some("devbuild.slice"),
        "bg" | "bgbrowser" => Some("bgbrowser.slice"),
        "interactive" => Some("interactive.slice"),
        _ => None,
    }
}

pub fn systemd_user_slice_for_arg(slice: &str) -> Option<&'static str> {
    match slice {
        "build" | "devbuild" => Some("scar-devbuild.slice"),
        "bg" | "bgbrowser" => Some("scar-bgbrowser.slice"),
        "interactive" => Some("scar-interactive.slice"),
        _ => None,
    }
}

pub fn slice_dir_for_name(slice: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(slice)
}

pub fn slice_tier_for_name(slice: &str) -> u8 {
    match slice {
        "devbuild.slice" => TIER_DEVBUILD,
        "bgbrowser.slice" => TIER_BACKGROUND,
        _ => TIER_INTERACTIVE,
    }
}

pub fn ensure_standalone_slices() -> Result<(), String> {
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

pub fn discover_bg_freeze_paths(cgroup_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for cand in [
        cgroup_root.join("bgbrowser.slice").join("cgroup.freeze"),
        cgroup_root
            .join("scar-bgbrowser.slice")
            .join("cgroup.freeze"),
    ] {
        if cand.exists() {
            out.push(cand);
        }
    }
    if let Ok(entries) = fs::read_dir(cgroup_root.join("user.slice")) {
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

pub fn read_bg_frozen_flag() -> bool {
    discover_bg_freeze_paths(Path::new(CGROUP_ROOT))
        .into_iter()
        .any(|p| {
            fs::read_to_string(p)
                .map(|s| s.trim() == "1")
                .unwrap_or(false)
        })
}

pub fn find_scar_bg_freeze_paths() -> Vec<PathBuf> {
    discover_bg_freeze_paths(Path::new(CGROUP_ROOT))
}

pub fn set_bg_freeze_direct(freeze: bool) -> Result<String, String> {
    let slice_err = ensure_standalone_slices().err();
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
        Err(first_err
            .or(slice_err)
            .unwrap_or_else(|| "no cgroup.freeze targets found".into()))
    }
}

pub fn cmd_status(json: bool) -> i32 {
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

pub fn cmd_mode(target_mode: &str) -> i32 {
    let cfg = match merge_cfg_for_mode(read_cfg().ok(), target_mode) {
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

pub fn cmd_stats(watch: bool, interval_secs: u64, count: Option<usize>) -> i32 {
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

pub fn cmd_run(slice: &str, command: &[String]) -> i32 {
    if command.is_empty() {
        eprintln!("Usage: scar-ctl run <build|bg|interactive> <command> [args...]");
        return 2;
    }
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
        .arg(&command[0])
        .args(&command[1..]);
        let err = cmd.exec();
        eprintln!("[scar-ctl] WARN: systemd-run failed ({err}); falling back to direct exec");
    }
    let err = process::Command::new(&command[0])
        .args(&command[1..])
        .exec();
    eprintln!("[scar-ctl] ERROR: failed exec '{}': {err}", command[0]);
    127
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_slice_names_and_tiers() {
        assert_eq!(run_ipc_command("build"), Some("ATTACH_BUILD"));
        assert_eq!(run_ipc_command("devbuild"), Some("ATTACH_BUILD"));
        assert_eq!(run_ipc_command("bg"), Some("ATTACH_BGBROWSER"));
        assert_eq!(run_ipc_command("bgbrowser"), Some("ATTACH_BGBROWSER"));
        assert_eq!(run_ipc_command("interactive"), Some("ATTACH_INTERACTIVE"));
        assert_eq!(run_ipc_command("other"), None);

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
        assert_eq!(
            systemd_user_slice_for_arg("interactive"),
            Some("scar-interactive.slice")
        );

        assert_eq!(slice_tier_for_name("devbuild.slice"), TIER_DEVBUILD);
        assert_eq!(slice_tier_for_name("bgbrowser.slice"), TIER_BACKGROUND);
        assert_eq!(slice_tier_for_name("interactive.slice"), TIER_INTERACTIVE);
        assert_eq!(
            slice_dir_for_name("devbuild.slice"),
            PathBuf::from("/sys/fs/cgroup/devbuild.slice")
        );
    }

    #[test]
    fn discovers_system_and_user_delegated_bg_freeze_paths() {
        let base = std::env::temp_dir().join(format!("scar-cg-test-{}", process::id()));
        let _ = fs::remove_dir_all(&base);

        let sys_bg = base.join("bgbrowser.slice");
        let sys_scar_bg = base.join("scar-bgbrowser.slice");
        let user_bg = base
            .join("user.slice")
            .join("user-1000.slice")
            .join("user@1000.service")
            .join("scar-bgbrowser.slice");

        fs::create_dir_all(&sys_bg).unwrap();
        fs::create_dir_all(&sys_scar_bg).unwrap();
        fs::create_dir_all(&user_bg).unwrap();
        fs::write(sys_bg.join("cgroup.freeze"), "0\n").unwrap();
        fs::write(sys_scar_bg.join("cgroup.freeze"), "0\n").unwrap();
        fs::write(user_bg.join("cgroup.freeze"), "0\n").unwrap();

        let found = discover_bg_freeze_paths(&base);
        assert!(found.contains(&sys_bg.join("cgroup.freeze")));
        assert!(found.contains(&sys_scar_bg.join("cgroup.freeze")));
        assert!(found.contains(&user_bg.join("cgroup.freeze")));
        assert_eq!(found.len(), 3);

        let _ = fs::remove_dir_all(&base);
    }
}
