use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process;

use crate::bpf::{json_escape, read_trimmed};
use crate::ipc::{is_init_sock_present, is_systemd_present, SCAR_INIT_SOCK};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditCheck {
    pub id: &'static str,
    pub passed: bool,
    pub detail: String,
}

pub fn is_disallowed_disk_mount(src: &str, target: &str) -> bool {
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

pub fn has_unprivileged_dev_user(passwd: &str) -> bool {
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

pub fn format_audit_json(checks: &[AuditCheck]) -> String {
    let passed_count = checks.iter().filter(|c| c.passed).count();
    let total_count = checks.len();
    let all_ok = passed_count == total_count;

    let mut out =
        format!("{{\"passed\":{all_ok},\"score\":\"{passed_count}/{total_count}\",\"checks\":[");
    for (idx, c) in checks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"passed\":{},\"detail\":\"{}\"}}",
            c.id,
            c.passed,
            json_escape(&c.detail)
        ));
    }
    out.push_str("]}");
    out
}

pub fn cmd_audit(json: bool) -> i32 {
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
        println!("{}", format_audit_json(&checks));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_disallowed_host_disk_mounts_and_users() {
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
    }

    #[test]
    fn formats_audit_json_and_escapes_quotes() {
        let checks = vec![AuditCheck {
            id: "test_check",
            passed: true,
            detail: "ok \"quoted\"".into(),
        }];
        let json = format_audit_json(&checks);
        assert!(json.contains("\"passed\":true"));
        assert!(json.contains("\"score\":\"1/1\""));
        assert!(json.contains("ok \\\"quoted\\\""));
    }
}
