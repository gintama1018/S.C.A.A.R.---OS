use std::fs;
use std::path::{Path, PathBuf};

fn parse_sysctl_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
        return None;
    }
    let (key, val) = trimmed.split_once('=')?;
    let k = key.trim();
    let v = val.trim();
    if k.is_empty() || v.is_empty() {
        return None;
    }
    Some((k.to_string(), v.to_string()))
}

fn sysctl_key_to_path(key: &str) -> PathBuf {
    let rel = key.replace('.', "/");
    Path::new("/proc/sys").join(rel)
}

pub fn apply_sysctl_dir(dir_path: &str) {
    let dir = Path::new(dir_path);
    if !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
        .collect();
    files.sort();

    let mut applied = 0usize;
    for path in files {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            if let Some((key, val)) = parse_sysctl_line(line) {
                let proc_path = sysctl_key_to_path(&key);
                match fs::write(&proc_path, format!("{val}\n")) {
                    Ok(()) => applied += 1,
                    Err(e) => eprintln!(
                        "[scar-init] WARN: sysctl {key}={val} ({}) failed: {e}",
                        proc_path.display()
                    ),
                }
            }
        }
    }
    println!("[scar-init] Applied {applied} sysctl parameters from {dir_path}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_comment_lines() {
        assert_eq!(parse_sysctl_line("# comment"), None);
        assert_eq!(parse_sysctl_line("   "), None);
        assert_eq!(
            parse_sysctl_line("  vm.swappiness = 100  "),
            Some(("vm.swappiness".into(), "100".into()))
        );
    }

    #[test]
    fn maps_key_to_proc_sys() {
        assert_eq!(
            sysctl_key_to_path("kernel.unprivileged_bpf_disabled"),
            PathBuf::from("/proc/sys/kernel/unprivileged_bpf_disabled")
        );
    }
}
