use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use crate::{bpf, cgroups};

pub const CONTROL_SOCK_PATH: &str = "/run/scar-init.sock";

#[derive(Debug, PartialEq, Eq)]
pub enum ControlCommand {
    Poweroff,
    Reboot,
    Halt,
    Status,
    FreezeBg,
    UnfreezeBg,
    SyncTiers,
    SchedStatus,
    SchedStats,
    SetMode(String),
    AttachBuild(u32),
    AttachBgBrowser(u32),
    AttachInteractive(u32),
}

fn parse_attach_pid(arg: &str) -> Option<u32> {
    let pid = arg.trim().parse::<u32>().ok()?;
    (pid > 1).then_some(pid)
}

pub fn parse_command(raw: &str) -> Option<ControlCommand> {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    match upper.as_str() {
        "POWEROFF" => Some(ControlCommand::Poweroff),
        "REBOOT" => Some(ControlCommand::Reboot),
        "HALT" => Some(ControlCommand::Halt),
        "STATUS" => Some(ControlCommand::Status),
        "FREEZE_BG" => Some(ControlCommand::FreezeBg),
        "UNFREEZE_BG" => Some(ControlCommand::UnfreezeBg),
        "SYNC_TIERS" => Some(ControlCommand::SyncTiers),
        "SCHED_STATUS" => Some(ControlCommand::SchedStatus),
        "SCHED_STATS" => Some(ControlCommand::SchedStats),
        _ => {
            if let Some(arg) = upper.strip_prefix("SET_MODE ") {
                let mode = arg.trim().to_ascii_lowercase();
                if matches!(mode.as_str(), "auto" | "build-max" | "battery") {
                    return Some(ControlCommand::SetMode(mode));
                }
            } else if let Some(arg) = upper.strip_prefix("ATTACH_BUILD ") {
                return parse_attach_pid(arg).map(ControlCommand::AttachBuild);
            } else if let Some(arg) = upper.strip_prefix("ATTACH_BGBROWSER ") {
                return parse_attach_pid(arg).map(ControlCommand::AttachBgBrowser);
            } else if let Some(arg) = upper.strip_prefix("ATTACH_INTERACTIVE ") {
                return parse_attach_pid(arg).map(ControlCommand::AttachInteractive);
            }
            None
        }
    }
}

fn get_peer_uid(stream: &UnixStream) -> u32 {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred) as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        cred.uid
    } else {
        u32::MAX
    }
}

fn lookup_group_gid(group_name: &str) -> Option<u32> {
    let contents = fs::read_to_string("/etc/group").ok()?;
    for line in contents.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _pw = parts.next();
        let gid_str = parts.next()?;
        if name == group_name {
            return gid_str.parse::<u32>().ok();
        }
    }
    None
}

pub fn bind_control_socket() -> Option<UnixListener> {
    let path = Path::new(CONTROL_SOCK_PATH);
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let listener = match UnixListener::bind(path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[scar-init] ERROR: bind {CONTROL_SOCK_PATH}: {e}");
            return None;
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("[scar-init] WARN: set_nonblocking on control socket: {e}");
    }

    if let Some(gid) = lookup_group_gid("scar") {
        let cpath = std::ffi::CString::new(CONTROL_SOCK_PATH).expect("valid CString sock path");
        unsafe {
            libc::chown(cpath.as_ptr(), 0, gid);
        }
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o660)) {
            eprintln!("[scar-init] WARN: chmod 0660 {CONTROL_SOCK_PATH}: {e}");
        }
    } else if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        eprintln!("[scar-init] WARN: chmod 0600 {CONTROL_SOCK_PATH}: {e}");
    }

    println!("[scar-init] Control socket listening on {CONTROL_SOCK_PATH}");
    Some(listener)
}

pub fn handle_client(mut stream: UnixStream, status_summary: &str) -> Option<ControlCommand> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(250)));
    let peer_uid = get_peer_uid(&stream);
    let mut line = String::new();
    let mut reader = BufReader::new(&stream);
    if reader.read_line(&mut line).is_err() {
        return None;
    }

    match parse_command(&line) {
        Some(ControlCommand::Status) => {
            let _ = writeln!(stream, "OK {status_summary}");
            Some(ControlCommand::Status)
        }
        Some(ControlCommand::FreezeBg) => {
            match cgroups::set_bg_freeze(true) {
                Ok(()) => {
                    let _ = writeln!(stream, "OK bgbrowser.slice frozen");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::FreezeBg)
        }
        Some(ControlCommand::UnfreezeBg) => {
            match cgroups::set_bg_freeze(false) {
                Ok(()) => {
                    let _ = writeln!(stream, "OK bgbrowser.slice unfrozen");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::UnfreezeBg)
        }
        Some(ControlCommand::SyncTiers) => {
            match bpf::sync_cgroup_tier_map() {
                Ok(n) => {
                    let _ = writeln!(stream, "OK cgroup_tier_map synced ({n} slices)");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::SyncTiers)
        }
        Some(ControlCommand::SchedStatus) => {
            let json = bpf::read_status_json();
            let _ = writeln!(stream, "OK {json}");
            Some(ControlCommand::SchedStatus)
        }
        Some(ControlCommand::SchedStats) => {
            match bpf::read_stats_kv() {
                Ok(kv) => {
                    let _ = writeln!(stream, "OK {kv}");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::SchedStats)
        }
        Some(ControlCommand::SetMode(mode)) => {
            match bpf::set_mode(&mode) {
                Ok(msg) => {
                    let _ = writeln!(stream, "OK {msg}");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::SetMode(mode))
        }
        Some(ControlCommand::AttachBuild(pid)) => {
            match cgroups::attach_pid_verified("devbuild.slice", pid, peer_uid) {
                Ok(()) => {
                    let _ = writeln!(stream, "OK pid={pid} attached devbuild.slice");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::AttachBuild(pid))
        }
        Some(ControlCommand::AttachBgBrowser(pid)) => {
            match cgroups::attach_pid_verified("bgbrowser.slice", pid, peer_uid) {
                Ok(()) => {
                    let _ = writeln!(stream, "OK pid={pid} attached bgbrowser.slice");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::AttachBgBrowser(pid))
        }
        Some(ControlCommand::AttachInteractive(pid)) => {
            match cgroups::attach_pid_verified("interactive.slice", pid, peer_uid) {
                Ok(()) => {
                    let _ = writeln!(stream, "OK pid={pid} attached interactive.slice");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
            Some(ControlCommand::AttachInteractive(pid))
        }
        Some(cmd @ (ControlCommand::Poweroff | ControlCommand::Reboot | ControlCommand::Halt)) => {
            let _ = writeln!(stream, "OK");
            let _ = stream.flush();
            Some(cmd)
        }
        None => {
            let _ = writeln!(stream, "ERR unknown command");
            None
        }
    }
}

pub fn send_client_command(cmd: &str) -> i32 {
    let mut stream = match UnixStream::connect(CONTROL_SOCK_PATH) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[scar-ctl-power] ERROR: failed to connect to {CONTROL_SOCK_PATH}: {e}");
            return 1;
        }
    };

    if let Err(e) = writeln!(stream, "{cmd}") {
        eprintln!("[scar-ctl-power] ERROR: write failed: {e}");
        return 1;
    }
    let _ = stream.flush();

    let mut resp = String::new();
    let mut reader = BufReader::new(&stream);
    if let Err(e) = reader.read_line(&mut resp) {
        eprintln!("[scar-ctl-power] ERROR: read response failed: {e}");
        return 1;
    }

    if resp.starts_with("OK") {
        0
    } else {
        eprintln!(
            "[scar-ctl-power] ERROR: scar-init returned: {}",
            resp.trim()
        );
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_allowlisted_commands_only() {
        assert_eq!(parse_command("poweroff\n"), Some(ControlCommand::Poweroff));
        assert_eq!(parse_command("REBOOT"), Some(ControlCommand::Reboot));
        assert_eq!(parse_command("HALT"), Some(ControlCommand::Halt));
        assert_eq!(parse_command("status"), Some(ControlCommand::Status));
        assert_eq!(parse_command("freeze_bg"), Some(ControlCommand::FreezeBg));
        assert_eq!(
            parse_command("UNFREEZE_BG"),
            Some(ControlCommand::UnfreezeBg)
        );
        assert_eq!(parse_command("SYNC_TIERS"), Some(ControlCommand::SyncTiers));
        assert_eq!(
            parse_command("SCHED_STATUS"),
            Some(ControlCommand::SchedStatus)
        );
        assert_eq!(
            parse_command("SCHED_STATS"),
            Some(ControlCommand::SchedStats)
        );
        assert_eq!(
            parse_command("set_mode build-max"),
            Some(ControlCommand::SetMode("build-max".into()))
        );
        assert_eq!(
            parse_command("attach_build 1234"),
            Some(ControlCommand::AttachBuild(1234))
        );
        assert_eq!(
            parse_command("ATTACH_BGBROWSER 5678"),
            Some(ControlCommand::AttachBgBrowser(5678))
        );
        assert_eq!(
            parse_command("ATTACH_INTERACTIVE 99"),
            Some(ControlCommand::AttachInteractive(99))
        );
        assert_eq!(parse_command("attach_build 1"), None);
        assert_eq!(parse_command("attach_build abc"), None);
        assert_eq!(parse_command("set_mode invalid"), None);
        assert_eq!(parse_command("EXEC /bin/sh"), None);
    }
}
