use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::bpf::{json_escape, read_meminfo_mib, read_trimmed, ScarStats};
use crate::ipc::read_stats_any;
use crate::systemd::read_bg_frozen_flag;

static STOP_STREAM: AtomicBool = AtomicBool::new(false);
static REFRESH_STREAM: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_STREAM.store(true, Ordering::Relaxed);
}

extern "C" fn handle_refresh_signal(_sig: libc::c_int) {
    REFRESH_STREAM.store(true, Ordering::Relaxed);
}

fn install_stream_signal_handlers() {
    STOP_STREAM.store(false, Ordering::Relaxed);
    REFRESH_STREAM.store(false, Ordering::Relaxed);
    unsafe {
        let mut sa_stop: libc::sigaction = std::mem::zeroed();
        sa_stop.sa_sigaction = handle_stop_signal as *const () as usize;
        sa_stop.sa_flags = 0; // Interrupt poll immediately on SIGINT/SIGTERM
        libc::sigemptyset(&mut sa_stop.sa_mask);
        libc::sigaction(libc::SIGINT, &sa_stop, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa_stop, std::ptr::null_mut());

        let mut sa_refresh: libc::sigaction = std::mem::zeroed();
        sa_refresh.sa_sigaction = handle_refresh_signal as *const () as usize;
        sa_refresh.sa_flags = 0; // Interrupt poll immediately on SIGUSR1 without exiting
        libc::sigemptyset(&mut sa_refresh.sa_mask);
        libc::sigaction(libc::SIGUSR1, &sa_refresh, std::ptr::null_mut());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZramStat {
    pub orig_bytes: u64,
    pub comp_bytes: u64,
    pub orig_mib: u64,
}

pub fn parse_zram_mm_stat(text: &str) -> ZramStat {
    let mut cols = text.split_whitespace();
    let orig_bytes = cols.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let comp_bytes = cols.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let orig_mib = if comp_bytes > 0 {
        orig_bytes / (1024 * 1024)
    } else {
        0
    };
    ZramStat {
        orig_bytes,
        comp_bytes,
        orig_mib,
    }
}

pub fn read_zram0_stat() -> ZramStat {
    let Ok(text) = fs::read_to_string("/sys/block/zram0/mm_stat") else {
        return ZramStat::default();
    };
    parse_zram_mm_stat(&text)
}

pub fn format_compact_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{}k", n / 1_000)
    } else {
        n.to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarTelemetry<'a> {
    pub ops: &'a str,
    pub mode: &'a str,
    pub ram_used_mib: u64,
    pub ram_total_mib: u64,
    pub zram: ZramStat,
    pub dispatches: u64,
    pub kicks: u64,
    pub bg_frozen: bool,
}

pub fn format_bar_json(info: &BarTelemetry<'_>) -> String {
    let disp_short = format_compact_count(info.dispatches);
    let text = format!(
        "SCAR[{}:{}] {}M z:{}M d:{disp_short}",
        info.ops, info.mode, info.ram_used_mib, info.zram.orig_mib
    );
    let freeze_state = if info.bg_frozen { "frozen" } else { "active" };
    let ratio = if info.zram.comp_bytes > 0 {
        format!(
            "{:.1}x",
            info.zram.orig_bytes as f64 / info.zram.comp_bytes as f64
        )
    } else {
        "0.0x".to_string()
    };
    let tooltip = format!(
        "ops={} mode={} (bg={freeze_state}) | RAM={}/{} MiB | zram={} MiB ({ratio}) | dispatches={} | kicks={} | Alt+Shift+D or click",
        info.ops,
        info.mode,
        info.ram_used_mib,
        info.ram_total_mib,
        info.zram.orig_mib,
        info.dispatches,
        info.kicks
    );
    format!(
        "{{\"text\":\"{}\",\"tooltip\":\"{}\",\"class\":\"{}\"}}",
        json_escape(&text),
        json_escape(&tooltip),
        json_escape(info.mode)
    )
}

pub fn render_bar_line() -> String {
    let ops = read_trimmed("/sys/kernel/sched_ext/root/ops")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    let (ram_total_mib, mem_avail_mib) = read_meminfo_mib();
    let ram_used_mib = ram_total_mib.saturating_sub(mem_avail_mib);
    let zram = read_zram0_stat();
    let bg_frozen = read_bg_frozen_flag();
    let (mode, st) = read_stats_any().unwrap_or_else(|_| ("unloaded".into(), ScarStats::default()));

    format_bar_json(&BarTelemetry {
        ops: &ops,
        mode: &mode,
        ram_used_mib,
        ram_total_mib,
        zram,
        dispatches: st.dispatch_total,
        kicks: st.preempt_kicks,
        bg_frozen,
    })
}

fn emit_line_flushed(out: &mut impl Write, line: &str) -> std::io::Result<()> {
    writeln!(out, "{line}")?;
    out.flush()
}

fn sleep_interruptible(interval_secs: u64) {
    let timeout_ms = interval_secs.saturating_mul(1000).min(i32::MAX as u64) as libc::c_int;
    unsafe {
        libc::poll(std::ptr::null_mut(), 0, timeout_ms);
    }
}

pub fn cmd_statusbar(stream: bool, interval_secs: u64) -> i32 {
    if !stream {
        let mut stdout = std::io::stdout().lock();
        let line = render_bar_line();
        if let Err(e) = emit_line_flushed(&mut stdout, &line) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return 0;
            }
            eprintln!("[scar-ctl] ERROR: write stdout: {e}");
            return 1;
        }
        return 0;
    }

    install_stream_signal_handlers();
    let mut stdout = std::io::stdout().lock();
    while !STOP_STREAM.load(Ordering::Relaxed) {
        REFRESH_STREAM.store(false, Ordering::Relaxed);
        let line = render_bar_line();
        if let Err(e) = emit_line_flushed(&mut stdout, &line) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return 0;
            }
            eprintln!("[scar-ctl] ERROR: write statusbar stream: {e}");
            return 1;
        }
        if STOP_STREAM.load(Ordering::Relaxed) {
            break;
        }
        if !REFRESH_STREAM.load(Ordering::Relaxed) {
            sleep_interruptible(interval_secs.max(1));
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_compact_waybar_json_and_rich_tooltip() {
        let bar = format_bar_json(&BarTelemetry {
            ops: "scar",
            mode: "auto",
            ram_used_mib: 227,
            ram_total_mib: 1975,
            zram: ZramStat {
                orig_bytes: 10_485_760,
                comp_bytes: 524_288,
                orig_mib: 10,
            },
            dispatches: 191_234,
            kicks: 37_058,
            bg_frozen: false,
        });
        assert!(bar.contains("\"text\":\"SCAR[scar:auto] 227M z:10M d:191k\""));
        assert!(bar.contains("\"class\":\"auto\""));
        assert!(bar.contains("RAM=227/1975 MiB"));
        assert!(bar.contains("zram=10 MiB (20.0x)"));
        assert!(bar.contains("dispatches=191234 | kicks=37058"));
        assert!(bar.contains("(bg=active)"));

        assert_eq!(format_compact_count(950), "950");
        assert_eq!(format_compact_count(191_234), "191k");
        assert_eq!(format_compact_count(1_450_000), "1.4M");

        assert_eq!(
            parse_zram_mm_stat("10485760 524288 0 0\n"),
            ZramStat {
                orig_bytes: 10_485_760,
                comp_bytes: 524_288,
                orig_mib: 10
            }
        );
        assert_eq!(parse_zram_mm_stat("10485760 0 0 0\n").orig_mib, 0);
        assert_eq!(parse_zram_mm_stat("").orig_mib, 0);
    }

    #[test]
    fn emits_flushed_single_line_json() {
        let mut buf = Vec::new();
        let line = format_bar_json(&BarTelemetry {
            ops: "scar",
            mode: "build-max",
            ram_used_mib: 256,
            ram_total_mib: 1975,
            zram: ZramStat {
                orig_bytes: 12_582_912,
                comp_bytes: 4_194_304,
                orig_mib: 12,
            },
            dispatches: 1_450_000,
            kicks: 42,
            bg_frozen: true,
        });
        emit_line_flushed(&mut buf, &line).unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.ends_with('\n'));
        assert_eq!(out.lines().count(), 1);
        assert!(out.contains("SCAR[scar:build-max] 256M z:12M d:1.4M"));
        assert!(out.contains("(bg=frozen)"));
    }

    #[test]
    fn sigusr1_sets_refresh_flag_without_stopping_stream() {
        install_stream_signal_handlers();
        assert!(!STOP_STREAM.load(Ordering::Relaxed));
        assert!(!REFRESH_STREAM.load(Ordering::Relaxed));

        unsafe {
            libc::raise(libc::SIGUSR1);
        }

        assert!(REFRESH_STREAM.load(Ordering::Relaxed));
        assert!(!STOP_STREAM.load(Ordering::Relaxed));
        REFRESH_STREAM.store(false, Ordering::Relaxed);
    }
}
