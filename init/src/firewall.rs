use std::fs;
use std::path::Path;
use std::process::Command;

fn resolve_bin(name: &str) -> String {
    for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
        let candidate = format!("{dir}/{name}");
        if Path::new(&candidate).exists() {
            return candidate;
        }
    }
    name.to_string()
}

pub fn setup_hostname_and_loopback() {
    let hostname = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "scar-os".to_string());

    if let Err(e) = fs::write("/proc/sys/kernel/hostname", format!("{hostname}\n")) {
        eprintln!("[scar-init] WARN: setting hostname={hostname} failed: {e}");
    }

    let ip_bin = resolve_bin("ip");
    match Command::new(&ip_bin)
        .args(["link", "set", "lo", "up"])
        .status()
    {
        Ok(st) if st.success() => {}
        Ok(st) => eprintln!("[scar-init] WARN: {ip_bin} link set lo up exited {st}"),
        Err(e) => eprintln!("[scar-init] WARN: failed running {ip_bin}: {e}"),
    }
}

pub fn load_nftables() {
    let conf = Path::new("/etc/nftables.conf");
    if !conf.exists() {
        eprintln!("[scar-init] WARN: /etc/nftables.conf missing; firewall not loaded");
        return;
    }

    let nft_bin = resolve_bin("nft");
    match Command::new(&nft_bin)
        .args(["-f", "/etc/nftables.conf"])
        .status()
    {
        Ok(st) if st.success() => {
            println!("[scar-init] nftables default-deny firewall active");
        }
        Ok(st) => eprintln!("[scar-init] ERROR: {nft_bin} -f /etc/nftables.conf exited {st}"),
        Err(e) => eprintln!("[scar-init] ERROR: failed running {nft_bin}: {e}"),
    }
}
