use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::bpf::{mode_name, parse_stats_kv, read_cfg, read_stats, ScarStats};

pub const SCAR_INIT_SOCK: &str = "/run/scar-init.sock";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeBackend {
    ScarInit,
    SystemdCgroup,
    CgroupFs,
}

impl RuntimeBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScarInit => "scar-init",
            Self::SystemdCgroup => "systemd-cgroup",
            Self::CgroupFs => "cgroupfs",
        }
    }
}

pub fn select_backend(init_sock_present: bool, systemd_present: bool) -> RuntimeBackend {
    if init_sock_present {
        RuntimeBackend::ScarInit
    } else if systemd_present {
        RuntimeBackend::SystemdCgroup
    } else {
        RuntimeBackend::CgroupFs
    }
}

pub fn is_init_sock_present() -> bool {
    Path::new(SCAR_INIT_SOCK).exists()
}

pub fn is_systemd_present() -> bool {
    Path::new("/run/systemd/system").exists()
}

pub fn runtime_backend() -> RuntimeBackend {
    select_backend(is_init_sock_present(), is_systemd_present())
}

pub fn runtime_backend_name() -> &'static str {
    runtime_backend().as_str()
}

/// Send an allowlisted control command over `/run/scar-init.sock`.
pub fn send_init_ipc(cmd: &str) -> Result<String, String> {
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

pub fn read_stats_any() -> Result<(String, ScarStats), String> {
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

pub fn extract_json_str<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let Some(start) = json.find(&needle) else {
        return "unknown";
    };
    let rest = &json[start + needle.len()..];
    rest.split('"').next().unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_ipc_before_systemd_fallback() {
        assert_eq!(select_backend(true, false), RuntimeBackend::ScarInit);
        assert_eq!(select_backend(true, true), RuntimeBackend::ScarInit);
        assert_eq!(select_backend(false, true), RuntimeBackend::SystemdCgroup);
        assert_eq!(select_backend(false, false), RuntimeBackend::CgroupFs);

        assert_eq!(RuntimeBackend::ScarInit.as_str(), "scar-init");
        assert_eq!(RuntimeBackend::SystemdCgroup.as_str(), "systemd-cgroup");
        assert_eq!(RuntimeBackend::CgroupFs.as_str(), "cgroupfs");
    }

    #[test]
    fn extracts_json_string_fields() {
        let payload = r#"{"state":"enabled","ops":"scar","mode":"build-max"}"#;
        assert_eq!(extract_json_str(payload, "mode"), "build-max");
        assert_eq!(extract_json_str(payload, "ops"), "scar");
        assert_eq!(extract_json_str(payload, "missing"), "unknown");
    }
}
