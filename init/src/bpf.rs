use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

const PIN_CGROUP_TIER_MAP: &str = "/sys/fs/bpf/scar/cgroup_tier_map";
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_OBJ_GET: libc::c_long = 7;

const TIER_INTERACTIVE: u8 = 1;
const TIER_DEVBUILD: u8 = 2;
const TIER_BACKGROUND: u8 = 3;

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
        return Err(format!("BPF_OBJ_GET({path}): {err}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

fn bpf_map_update_u64_u8(fd: &OwnedFd, key: u64, value: u8) -> Result<(), String> {
    let mut attr: BpfAttrElem = unsafe { std::mem::zeroed() };
    attr.map_fd = fd.as_raw_fd() as u32;
    attr.key = (&key as *const u64) as usize as u64;
    attr.value = (&value as *const u8) as usize as u64;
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
        return Err(format!(
            "BPF_MAP_UPDATE_ELEM(cgid={key}, tier={value}): {err}"
        ));
    }
    Ok(())
}

pub fn sync_cgroup_tier_map() -> Result<usize, String> {
    let fd = bpf_obj_get(PIN_CGROUP_TIER_MAP)?;
    let slices = [
        ("/sys/fs/cgroup/system.slice", TIER_INTERACTIVE),
        ("/sys/fs/cgroup/interactive.slice", TIER_INTERACTIVE),
        ("/sys/fs/cgroup/devbuild.slice", TIER_DEVBUILD),
        ("/sys/fs/cgroup/bgbrowser.slice", TIER_BACKGROUND),
    ];

    let mut updated = 0usize;
    for (path, tier) in slices {
        let meta = fs::metadata(path).map_err(|e| format!("stat {path}: {e}"))?;
        let cgid = meta.ino();
        bpf_map_update_u64_u8(&fd, cgid, tier)?;
        updated += 1;
    }
    Ok(updated)
}
