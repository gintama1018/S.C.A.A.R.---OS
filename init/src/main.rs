mod bpf;
mod cgroups;
mod firewall;
mod ipc;
mod mounts;
mod supervisor;
mod sysctl;
mod zram;

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use ipc::ControlCommand;
use supervisor::Supervisor;

#[derive(Clone, Copy)]
enum ShutdownAction {
    Poweroff,
    Reboot,
    Halt,
}

fn set_process_name(name: &str) {
    if let Ok(cname) = CString::new(name) {
        unsafe {
            libc::prctl(libc::PR_SET_NAME, cname.as_ptr() as libc::c_ulong, 0, 0, 0);
        }
    }
}

fn setup_signalfd() -> libc::c_int {
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGCHLD);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGUSR1);
        libc::sigaddset(&mut mask, libc::SIGUSR2);
        libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
        libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC)
    }
}

fn reap_all_children(sup: &mut Supervisor) -> bool {
    let mut scx_exited = false;
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
        if sup.on_child_exit(pid as u32, status) == Some("scx_scar") {
            scx_exited = true;
            println!(
                "[scar-init] scx_scar exited (status={status}); queued respawn + tier re-sync"
            );
        }
    }
    scx_exited
}

fn execute_shutdown(sup: &mut Supervisor, action: ShutdownAction) -> ! {
    println!("[scar-init] Shutting down services...");
    sup.stop_all();
    let _ = reap_all_children(sup);

    zram::teardown_swap();
    unsafe {
        libc::sync();
    }

    let cmd = match action {
        ShutdownAction::Poweroff => {
            println!("[scar-init] Powering off S.C.A.A.R. OS.");
            libc::RB_POWER_OFF
        }
        ShutdownAction::Reboot => {
            println!("[scar-init] Rebooting S.C.A.A.R. OS.");
            libc::RB_AUTOBOOT
        }
        ShutdownAction::Halt => {
            println!("[scar-init] Halting S.C.A.A.R. OS.");
            libc::RB_HALT_SYSTEM
        }
    };

    unsafe {
        libc::reboot(cmd);
    }

    // Never exit PID 1 if reboot syscall somehow returns
    loop {
        unsafe { libc::pause() };
    }
}

fn ensure_owned_dir(dir: &str, uid: u32, gid: u32, mode: libc::mode_t) {
    if fs::create_dir_all(dir).is_ok() {
        let cdir = CString::new(dir).expect("valid CString runtime dir");
        unsafe {
            libc::chown(cdir.as_ptr(), uid, gid);
            libc::chmod(cdir.as_ptr(), mode);
        }
    }
}

fn lookup_passwd_ids(user: &str) -> Option<(u32, u32)> {
    let contents = fs::read_to_string("/etc/passwd").ok()?;
    for line in contents.lines() {
        let mut fields = line.split(':');
        let name = fields.next()?;
        if name == user {
            let _pw = fields.next()?;
            let uid = fields.next()?.parse::<u32>().ok()?;
            let gid = fields.next()?.parse::<u32>().ok()?;
            return Some((uid, gid));
        }
    }
    None
}

fn setup_dev_runtime_dir() {
    let (uid, gid) = lookup_passwd_ids("dev").unwrap_or((1000, 1000));
    ensure_owned_dir("/run/user/1000", uid, gid, 0o700);
}

fn setup_chrony_runtime_dir() {
    if let Some((uid, gid)) = lookup_passwd_ids("_chrony") {
        ensure_owned_dir("/run/chrony", uid, gid, 0o750);
    } else {
        let _ = fs::create_dir_all("/run/chrony");
    }
}

fn wait_for_path(path: &str, timeout_ms: u64) {
    if !Path::new(path).exists() {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline && !Path::new(path).exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn trigger_udev_coldplug() {
    let udevadm = if Path::new("/bin/udevadm").exists() {
        "/bin/udevadm"
    } else if Path::new("/usr/bin/udevadm").exists() {
        "/usr/bin/udevadm"
    } else {
        return;
    };
    wait_for_path("/run/udev/control", 500);
    let _ = std::process::Command::new(udevadm)
        .args(["trigger", "--type=subsystems", "--action=add"])
        .status();
    let _ = std::process::Command::new(udevadm)
        .args(["trigger", "--type=devices", "--action=add"])
        .status();
    // Cap settle at 1s so non-blocking virtual devices cannot stall userspace boot.
    let _ = std::process::Command::new(udevadm)
        .args(["settle", "--timeout=1"])
        .status();
}

fn emit_banner_dual(banner: &str) {
    print!("{banner}");
    if Path::new("/dev/tty1").exists() {
        if let Ok(mut tty) = OpenOptions::new().write(true).open("/dev/tty1") {
            let _ = tty.write_all(banner.as_bytes());
        }
    }
}

fn wait_for_scx_ready() -> bool {
    if !Path::new("/sbin/scx_scar").exists() {
        return false;
    }
    let mut synced = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !synced && Path::new("/sys/fs/bpf/scar/cgroup_tier_map").exists() {
            if let Ok(n) = bpf::sync_cgroup_tier_map() {
                println!("[scar-init] cgroup_tier_map synced ({n} slices)");
                synced = true;
            }
        }
        let enabled = fs::read_to_string("/sys/kernel/sched_ext/state")
            .map(|s| s.trim() == "enabled")
            .unwrap_or(false);
        if enabled && synced {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

fn run_pid1() -> ! {
    set_process_name("scar-init");
    std::env::set_var(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );

    mounts::mount_early_filesystems();
    let _ = fs::create_dir_all("/sys/fs/bpf/scar");
    let _ = fs::create_dir_all("/run/dbus");
    let _ = fs::create_dir_all("/run/udev");
    let _ = fs::create_dir_all("/run/NetworkManager");
    setup_chrony_runtime_dir();
    setup_dev_runtime_dir();
    sysctl::apply_sysctl_dir("/etc/sysctl.d");
    zram::setup_zram();
    cgroups::setup_cgroups();
    firewall::setup_hostname_and_loopback();
    firewall::load_nftables();

    let sigfd = setup_signalfd();
    let listener = ipc::bind_control_socket();
    let mut sup = Supervisor::new();

    // Overlap scx_scar BPF load/verification with udev coldplug so hardware modules and sched_ext come up concurrently.
    sup.spawn_named("udevd");
    sup.spawn_named("scx_scar");
    trigger_udev_coldplug();
    let mut tiers_synced = wait_for_scx_ready();

    sup.spawn_named("dbus");
    wait_for_path("/run/dbus/system_bus_socket", 1500);
    sup.spawn_named("seatd");
    wait_for_path("/run/seatd.sock", 1000);
    sup.spawn_named("NetworkManager");

    let scx_state = fs::read_to_string("/sys/kernel/sched_ext/state")
        .unwrap_or_else(|_| "disabled".into())
        .trim()
        .to_string();
    let scx_ops = fs::read_to_string("/sys/kernel/sched_ext/root/ops")
        .unwrap_or_else(|_| "none".into())
        .trim()
        .to_string();

    let krel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".into())
        .trim()
        .to_string();
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "?".into());

    let banner = format!(
        "\n========================================================================\n\
         \x20 S.C.A.A.R. OS - Scheduler-Controlled Adaptive Runtime (Phase 5)\n\
         \x20 Team Gintama | PID 1: scar-init | Kernel: {krel}\n\
         \x20 sched_ext: {scx_ops} ({scx_state}) | Userspace init complete in {uptime}s\n\
         ========================================================================\n\n"
    );
    emit_banner_dual(&banner);

    sup.spawn_due_services();

    let mut shutdown: Option<ShutdownAction> = None;
    let mut last_reconcile = Instant::now();

    while shutdown.is_none() {
        sup.spawn_due_services();
        if !sup.is_service_running("scx_scar") {
            tiers_synced = false;
        }
        if !tiers_synced
            && sup.is_service_running("scx_scar")
            && Path::new("/sys/fs/bpf/scar/cgroup_tier_map").exists()
            && fs::read_to_string("/sys/kernel/sched_ext/state")
                .map(|s| s.trim() == "enabled")
                .unwrap_or(false)
        {
            if let Ok(n) = bpf::sync_cgroup_tier_map() {
                println!("[scar-init] cgroup_tier_map synced ({n} slices)");
                tiers_synced = true;
            }
        }
        if last_reconcile.elapsed() >= Duration::from_secs(3) {
            cgroups::reconcile_task_cgroups();
            last_reconcile = Instant::now();
        }

        let mut fds = Vec::new();
        if sigfd >= 0 {
            fds.push(libc::pollfd {
                fd: sigfd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let sock_idx = listener.as_ref().map(|l| {
            fds.push(libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            fds.len() - 1
        });

        let timeout_ms = sup.next_backoff_ms();
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                if reap_all_children(&mut sup) {
                    tiers_synced = false;
                }
                continue;
            }
        }

        if sigfd >= 0 && (fds[0].revents & libc::POLLIN) != 0 {
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            let sz = std::mem::size_of::<libc::signalfd_siginfo>();
            loop {
                let n =
                    unsafe { libc::read(sigfd, (&mut info as *mut _) as *mut libc::c_void, sz) };
                if n != sz as isize {
                    break;
                }
                match info.ssi_signo as i32 {
                    libc::SIGCHLD => {
                        if reap_all_children(&mut sup) {
                            tiers_synced = false;
                        }
                    }
                    libc::SIGTERM | libc::SIGUSR2 => shutdown = Some(ShutdownAction::Poweroff),
                    libc::SIGINT | libc::SIGUSR1 => shutdown = Some(ShutdownAction::Reboot),
                    _ => {}
                }
            }
        }

        if let (Some(idx), Some(ref l)) = (sock_idx, &listener) {
            if (fds[idx].revents & libc::POLLIN) != 0 {
                while let Ok((stream, _)) = l.accept() {
                    match ipc::handle_client(stream, &sup.running_summary()) {
                        Some(ControlCommand::Poweroff) => {
                            shutdown = Some(ShutdownAction::Poweroff);
                            break;
                        }
                        Some(ControlCommand::Reboot) => {
                            shutdown = Some(ShutdownAction::Reboot);
                            break;
                        }
                        Some(ControlCommand::Halt) => {
                            shutdown = Some(ShutdownAction::Halt);
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Belt-and-suspenders zombie sweep
        if reap_all_children(&mut sup) {
            tiers_synced = false;
        }
    }

    execute_shutdown(&mut sup, shutdown.unwrap_or(ShutdownAction::Poweroff));
}

fn main() {
    let pid = unsafe { libc::getpid() };
    if pid == 1 {
        run_pid1();
    }

    let arg0 = std::env::args().next().unwrap_or_default();
    let invoked_as = Path::new(&arg0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("scar-init");

    let code = match invoked_as {
        "poweroff" => ipc::send_client_command("POWEROFF"),
        "reboot" => ipc::send_client_command("REBOOT"),
        "halt" => ipc::send_client_command("HALT"),
        _ => {
            eprintln!("scar-init must run as PID 1 (or via poweroff/reboot/halt symlinks).");
            1
        }
    };
    std::process::exit(code);
}
