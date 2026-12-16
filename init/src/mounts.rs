use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::ptr;

fn ensure_mountpoint(path: &str) -> bool {
    let p = Path::new(path);
    if !p.exists() {
        if let Err(e) = fs::create_dir_all(p) {
            eprintln!("[scar-init] WARN: mkdir {path}: {e}");
            return false;
        }
    }
    true
}

fn ensure_dir(path: &str, mode: u32) {
    if !ensure_mountpoint(path) {
        return;
    }
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        if e.raw_os_error() != Some(libc::EPERM) {
            eprintln!("[scar-init] WARN: chmod {mode:#o} {path}: {e}");
        }
    }
}

fn is_mounted(target: &str) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    let needle = format!(" {target} ");
    mounts.lines().any(|line| line.contains(&needle))
}

fn mount_fs(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: Option<&str>) {
    if target != "/proc" && is_mounted(target) {
        return;
    }
    let _ = ensure_mountpoint(target);

    let c_src = CString::new(source).expect("valid CString source");
    let c_tgt = CString::new(target).expect("valid CString target");
    let c_fs = CString::new(fstype).expect("valid CString fstype");
    let c_data = data.map(|d| CString::new(d).expect("valid CString mount data"));
    let data_ptr = c_data
        .as_ref()
        .map_or(ptr::null(), |c| c.as_ptr() as *const libc::c_void);

    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        // EBUSY can occur if /proc or /dev was already mounted by initramfs/kernel
        if err.raw_os_error() != Some(libc::EBUSY) {
            eprintln!("[scar-init] WARN: mount {fstype} on {target} failed: {err}");
        }
    }
}

pub fn mount_early_filesystems() {
    let nosuid_nodev_noexec = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let nosuid_nodev = libc::MS_NOSUID | libc::MS_NODEV;

    mount_fs("proc", "/proc", "proc", nosuid_nodev_noexec, None);
    mount_fs("sysfs", "/sys", "sysfs", nosuid_nodev_noexec, None);
    mount_fs(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        libc::MS_NOSUID,
        Some("mode=0755"),
    );
    mount_fs(
        "devpts",
        "/dev/pts",
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("gid=5,mode=0620,ptmxmode=0666"),
    );
    mount_fs(
        "tmpfs",
        "/dev/shm",
        "tmpfs",
        nosuid_nodev,
        Some("mode=1777"),
    );
    mount_fs("tmpfs", "/run", "tmpfs", nosuid_nodev, Some("mode=0755"));
    mount_fs(
        "tmpfs",
        "/tmp",
        "tmpfs",
        nosuid_nodev,
        Some("mode=1777,size=25%"),
    );
    mount_fs(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        nosuid_nodev_noexec,
        Some("nsdelegate"),
    );
    mount_fs("bpf", "/sys/fs/bpf", "bpf", nosuid_nodev_noexec, None);

    ensure_dir("/run/scar", 0o755);
    ensure_dir("/tmp/chrome-cache", 0o1777);
    ensure_dir("/tmp/build-cache", 0o1777);
}
