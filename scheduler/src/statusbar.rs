use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::bpf::{json_escape, read_meminfo_mib, read_trimmed, ScarStats};
use crate::ipc::read_stats_any;

static STOP_STREAM: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stream_signal(_sig: libc::c_int) {
    STOP_STREAM.store(true, Ordering::Relaxed);
}

fn install_stream_signal_handlers() {
    STOP_STREAM.store(false, Ordering::Relaxed);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_stream_signal as *const () as usize;
        sa.sa_flags = 0; // Interrupt nanosleep immediately on SIGINT/SIGTERM
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

pub fn parse_zram_mm_stat(text: &str) -> u64 {
    let mut cols = text.split_whitespace();
    let orig = cols.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let comp = cols.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    if comp > 0 {
        orig / (1024 * 1024)
    } else {
        0
    }
}

pub fn read_zram0_orig_mib() -> u64 {
    let Ok(text) = fs::read_to_string("/sys/block/zram0/mm_stat") else {
        return 0;
    };
    parse_zram_mm_stat(&text)
}

pub fn format_bar_json(
    ops: &str,
    mode: &str,
    ram_used_mib: u64,
    zram_mib: u64,
    dispatches: u64,
    kicks: u64,
) -> String {
    let text = format!("SCAR[{ops}:{mode}] {ram_used_mib}M z:{zram_mib}M d:{dispatches} k:{kicks}");
    let tooltip = format!(
        "ops={ops} mode={mode} | RAM={ram_used_mib}M | zram={zram_mib}M | dispatches={dispatches} | kicks={kicks} (Alt+Shift+D or click)"
    );
    format!(
        "{{\"text\":\"{}\",\"tooltip\":\"{}\",\"class\":\"{}\"}}",
        json_escape(&text),
        json_escape(&tooltip),
        json_escape(mode)
    )
}

pub fn render_bar_line() -> String {
    let ops = read_trimmed("/sys/kernel/sched_ext/root/ops")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    let (mem_total_mib, mem_avail_mib) = read_meminfo_mib();
    let ram_used_mib = mem_total_mib.saturating_sub(mem_avail_mib);
    let zram_mib = read_zram0_orig_mib();
    let (mode, st) = read_stats_any().unwrap_or_else(|_| ("unloaded".into(), ScarStats::default()));

    format_bar_json(
        &ops,
        &mode,
        ram_used_mib,
        zram_mib,
        st.dispatch_total,
        st.preempt_kicks,
    )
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
        sleep_interruptible(interval_secs.max(1));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_waybar_json_and_parses_zram_stat() {
        let bar = format_bar_json("scar", "auto", 98, 4, 1200, 15);
        assert!(bar.contains("\"text\":\"SCAR[scar:auto] 98M z:4M d:1200 k:15\""));
        assert!(bar.contains("\"class\":\"auto\""));
        assert!(bar.contains("\"tooltip\":\"ops=scar mode=auto"));

        assert_eq!(parse_zram_mm_stat("10485760 524288 0 0\n"), 10);
        assert_eq!(parse_zram_mm_stat("10485760 0 0 0\n"), 0);
        assert_eq!(parse_zram_mm_stat(""), 0);
    }

    #[test]
    fn emits_flushed_single_line_json() {
        let mut buf = Vec::new();
        let line = format_bar_json("scar", "build-max", 256, 12, 9000, 42);
        emit_line_flushed(&mut buf, &line).unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.ends_with('\n'));
        assert_eq!(out.lines().count(), 1);
        assert!(out.contains("SCAR[scar:build-max] 256M z:12M d:9000 k:42"));
    }
}
