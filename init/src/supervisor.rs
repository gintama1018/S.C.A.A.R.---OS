use std::ffi::CString;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use crate::cgroups;

struct ServiceSpec {
    name: &'static str,
    program: &'static str,
    args: &'static [&'static str],
    cgroup_slice: &'static str,
    condition_dev: Option<&'static str>,
}

struct ManagedService {
    spec: ServiceSpec,
    pid: Option<u32>,
    backoff_secs: u64,
    next_start: Option<Instant>,
}

pub struct Supervisor {
    services: Vec<ManagedService>,
}

fn has_active_serial_console() -> bool {
    let consoles = std::fs::read_to_string("/proc/consoles").unwrap_or_default();
    consoles.lines().any(|line| line.starts_with("ttyS0"))
}

impl Supervisor {
    pub fn new() -> Self {
        let agetty_bin = if Path::new("/sbin/agetty").exists() {
            "/sbin/agetty"
        } else {
            "/usr/sbin/agetty"
        };
        let udevd_bin = if Path::new("/lib/systemd/systemd-udevd").exists() {
            "/lib/systemd/systemd-udevd"
        } else {
            "/usr/lib/systemd/systemd-udevd"
        };
        let nm_bin = if Path::new("/usr/sbin/NetworkManager").exists() {
            "/usr/sbin/NetworkManager"
        } else {
            "/sbin/NetworkManager"
        };
        let seatd_bin = if Path::new("/usr/sbin/seatd").exists() {
            "/usr/sbin/seatd"
        } else {
            "/usr/bin/seatd"
        };
        let tty1_args: &'static [&'static str] = if std::fs::read_to_string("/etc/passwd")
            .map(|p| p.lines().any(|l| l.starts_with("dev:")))
            .unwrap_or(false)
        {
            &["--autologin", "dev", "--noclear", "tty1", "38400", "linux"]
        } else {
            &["--autologin", "root", "--noclear", "tty1", "38400", "linux"]
        };

        let specs = [
            ServiceSpec {
                name: "udevd",
                program: udevd_bin,
                args: &[],
                cgroup_slice: "system.slice",
                condition_dev: Some(udevd_bin),
            },
            ServiceSpec {
                name: "scx_scar",
                program: "/sbin/scx_scar",
                args: &[],
                cgroup_slice: "system.slice",
                condition_dev: Some("/sbin/scx_scar"),
            },
            ServiceSpec {
                name: "dbus",
                program: "/usr/bin/dbus-daemon",
                args: &["--system", "--nofork", "--nopidfile"],
                cgroup_slice: "system.slice",
                condition_dev: Some("/usr/bin/dbus-daemon"),
            },
            ServiceSpec {
                name: "seatd",
                program: seatd_bin,
                args: &["-g", "seat"],
                cgroup_slice: "system.slice",
                condition_dev: Some(seatd_bin),
            },
            ServiceSpec {
                name: "NetworkManager",
                program: nm_bin,
                args: &["--no-daemon"],
                cgroup_slice: "system.slice",
                condition_dev: Some(nm_bin),
            },
            ServiceSpec {
                name: "chronyd",
                program: "/usr/sbin/chronyd",
                args: &["-d"],
                cgroup_slice: "system.slice",
                condition_dev: Some("/usr/sbin/chronyd"),
            },
            ServiceSpec {
                name: "getty-ttyS0",
                program: agetty_bin,
                args: &[
                    "--autologin",
                    "root",
                    "--local-line",
                    "--noclear",
                    "ttyS0",
                    "115200",
                    "vt100",
                ],
                cgroup_slice: "interactive.slice",
                condition_dev: Some("/dev/ttyS0"),
            },
            ServiceSpec {
                name: "getty-tty1",
                program: agetty_bin,
                args: tty1_args,
                cgroup_slice: "interactive.slice",
                condition_dev: Some("/dev/tty1"),
            },
        ];

        let serial_active = has_active_serial_console();
        let services = specs
            .into_iter()
            .filter(|s| {
                if s.name == "getty-ttyS0" && !serial_active {
                    return false;
                }
                s.condition_dev.is_none_or(|d| Path::new(d).exists())
            })
            .map(|spec| ManagedService {
                spec,
                pid: None,
                backoff_secs: 1,
                next_start: Some(Instant::now()),
            })
            .collect();

        Self { services }
    }

    pub fn spawn_due_services(&mut self) {
        self.spawn_matching(|_| true);
    }

    pub fn spawn_named(&mut self, target: &str) {
        self.spawn_matching(|name| name == target);
    }

    fn spawn_matching<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&str) -> bool,
    {
        let now = Instant::now();
        for svc in &mut self.services {
            if !predicate(svc.spec.name) {
                continue;
            }
            if svc.pid.is_some() {
                continue;
            }
            if let Some(due) = svc.next_start {
                if now < due {
                    continue;
                }
            }
            match spawn_in_new_session(svc.spec.program, svc.spec.args) {
                Ok(pid) => {
                    cgroups::attach_pid_to_slice(svc.spec.cgroup_slice, pid);
                    svc.pid = Some(pid);
                    svc.next_start = None;
                }
                Err(e) => {
                    eprintln!("[scar-init] ERROR: spawning {} failed: {e}", svc.spec.name);
                    let wait = svc.backoff_secs;
                    svc.backoff_secs = (svc.backoff_secs * 2).min(30);
                    svc.next_start = Some(Instant::now() + Duration::from_secs(wait));
                }
            }
        }
    }

    pub fn is_service_running(&self, name: &str) -> bool {
        self.services
            .iter()
            .any(|svc| svc.spec.name == name && svc.pid.is_some())
    }

    pub fn on_child_exit(&mut self, pid: u32, status: i32) -> Option<&'static str> {
        for svc in &mut self.services {
            if svc.pid == Some(pid) {
                svc.pid = None;
                #[allow(unused_unsafe)]
                let exited_clean =
                    unsafe { libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 };
                if exited_clean {
                    svc.backoff_secs = 1;
                    svc.next_start = Some(Instant::now());
                } else {
                    let wait = svc.backoff_secs;
                    svc.backoff_secs = (svc.backoff_secs * 2).min(30);
                    svc.next_start = Some(Instant::now() + Duration::from_secs(wait));
                }
                return Some(svc.spec.name);
            }
        }
        None
    }

    pub fn next_backoff_ms(&self) -> i32 {
        let now = Instant::now();
        let mut min_ms: Option<i32> = None;
        for svc in &self.services {
            if svc.pid.is_none() {
                if let Some(due) = svc.next_start {
                    let ms = due.saturating_duration_since(now).as_millis().min(5000) as i32;
                    min_ms = Some(min_ms.map_or(ms, |cur| cur.min(ms)));
                }
            }
        }
        // Align idle wakeup cadence with the 3s cgroup reconciliation interval
        min_ms.unwrap_or(3000)
    }

    pub fn running_summary(&self) -> String {
        let active = self.services.iter().filter(|s| s.pid.is_some()).count();
        format!("services={active}/{}", self.services.len())
    }

    pub fn stop_all(&mut self) {
        for svc in &self.services {
            if let Some(pid) = svc.pid {
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
            }
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && self.services.iter().any(|s| s.pid.is_some()) {
            let mut status: libc::c_int = 0;
            let reaped = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if reaped > 0 {
                for svc in &mut self.services {
                    if svc.pid == Some(reaped as u32) {
                        svc.pid = None;
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        for svc in &mut self.services {
            if let Some(pid) = svc.pid.take() {
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                    libc::kill(pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
    }
}

fn spawn_in_new_session(program: &str, args: &[&str]) -> std::io::Result<u32> {
    let c_prog = CString::new(program).expect("valid program path");
    let mut c_args = Vec::with_capacity(args.len() + 1);
    c_args.push(c_prog.clone());
    for a in args {
        c_args.push(CString::new(*a).expect("valid arg"));
    }
    let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(ptr::null());

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe {
            libc::setsid();
            // Unblock inherited signals for child process
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut());
            libc::execv(c_prog.as_ptr(), ptrs.as_ptr());
            libc::_exit(127);
        }
    }
    Ok(pid as u32)
}
