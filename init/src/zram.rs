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

pub fn read_mem_total_bytes() -> u64 {
    let Ok(meminfo) = fs::read_to_string("/proc/meminfo") else {
        return 512 * 1024 * 1024;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(512 * 1024);
            return kb * 1024;
        }
    }
    512 * 1024 * 1024
}

pub fn compute_zram_disksize(mem_total_bytes: u64) -> u64 {
    let min_bytes = 64 * 1024 * 1024;
    let max_bytes = 4 * 1024 * 1024 * 1024;
    ((mem_total_bytes * 3) / 4).clamp(min_bytes, max_bytes)
}

pub fn setup_zram() {
    let zram_sys = Path::new("/sys/block/zram0");
    if !zram_sys.exists() {
        eprintln!("[scar-init] WARN: /sys/block/zram0 not found; skipping zram swap");
        return;
    }

    let mem_bytes = read_mem_total_bytes();
    let zram_bytes = compute_zram_disksize(mem_bytes);

    if let Err(e) = fs::write(zram_sys.join("comp_algorithm"), "zstd") {
        eprintln!("[scar-init] NOTE: zram0 comp_algorithm write: {e}");
    }

    if let Err(e) = fs::write(zram_sys.join("disksize"), zram_bytes.to_string()) {
        eprintln!("[scar-init] ERROR: failed setting zram0 disksize={zram_bytes}: {e}");
        return;
    }

    let mkswap_bin = resolve_bin("mkswap");
    match Command::new(&mkswap_bin).arg("/dev/zram0").status() {
        Ok(st) if st.success() => {}
        Ok(st) => {
            eprintln!("[scar-init] ERROR: {mkswap_bin} /dev/zram0 exited {st}");
            return;
        }
        Err(e) => {
            eprintln!("[scar-init] ERROR: failed running {mkswap_bin}: {e}");
            return;
        }
    }

    let swapon_bin = resolve_bin("swapon");
    match Command::new(&swapon_bin)
        .args(["-p", "100", "/dev/zram0"])
        .status()
    {
        Ok(st) if st.success() => {
            let mib = zram_bytes / (1024 * 1024);
            println!("[scar-init] zram0 swap active ({mib} MiB, zstd, prio=100)");
        }
        Ok(st) => eprintln!("[scar-init] ERROR: {swapon_bin} /dev/zram0 exited {st}"),
        Err(e) => eprintln!("[scar-init] ERROR: failed running {swapon_bin}: {e}"),
    }
}

pub fn teardown_swap() {
    let swapoff_bin = resolve_bin("swapoff");
    let _ = Command::new(&swapoff_bin).arg("/dev/zram0").status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_bounded_zram_disksize() {
        assert_eq!(compute_zram_disksize(512 * 1024 * 1024), 384 * 1024 * 1024);
        assert_eq!(
            compute_zram_disksize(2 * 1024 * 1024 * 1024),
            1536 * 1024 * 1024
        );
        assert_eq!(
            compute_zram_disksize(16 * 1024 * 1024 * 1024),
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(compute_zram_disksize(32 * 1024 * 1024), 64 * 1024 * 1024);
    }
}
