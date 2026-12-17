use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::{Duration, Instant};

use crate::bpf::{has_tool_in_path, nr_online_cpus, read_meminfo_mib, read_trimmed};
use crate::ipc::{read_stats_any, send_init_ipc};

pub fn compute_percentile_us(sorted_us: &[u64], pct: usize) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    if pct == 0 {
        return sorted_us[0];
    }
    let rank = (sorted_us.len() * pct).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted_us.len() - 1);
    sorted_us[idx]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencySummary {
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

pub fn summarize_latencies(sorted_us: &[u64]) -> LatencySummary {
    LatencySummary {
        min_us: sorted_us.first().copied().unwrap_or(0),
        p50_us: compute_percentile_us(sorted_us, 50),
        p95_us: compute_percentile_us(sorted_us, 95),
        p99_us: compute_percentile_us(sorted_us, 99),
        max_us: sorted_us.last().copied().unwrap_or(0),
    }
}

pub fn format_comparison_table(idle: LatencySummary, saturated: LatencySummary) -> String {
    format!(
        "  metric      |   idle_us |   load_us\n\
         --------------+-----------+----------\n\
         \x20 min_us      | {:>9} | {:>9}\n\
         \x20 p50_us      | {:>9} | {:>9}\n\
         \x20 p95_us      | {:>9} | {:>9}\n\
         \x20 p99_us      | {:>9} | {:>9}\n\
         \x20 max_us      | {:>9} | {:>9}",
        idle.min_us,
        saturated.min_us,
        idle.p50_us,
        saturated.p50_us,
        idle.p95_us,
        saturated.p95_us,
        idle.p99_us,
        saturated.p99_us,
        idle.max_us,
        saturated.max_us,
    )
}

pub fn run_burn_worker(ms: u64) -> i32 {
    let clamped_ms = ms.clamp(100, 30_000);
    let workers = nr_online_cpus();
    let dur = Duration::from_millis(clamped_ms);

    let mut handles = Vec::with_capacity(workers);
    for seed in 0..workers {
        handles.push(thread::spawn(move || {
            let start = Instant::now();
            let mut acc: u64 = (seed as u64).wrapping_add(1);
            while start.elapsed() < dur {
                for _ in 0..8192 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                unsafe {
                    std::ptr::read_volatile(&acc);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    0
}

pub fn measure_wakeup_latency_us(samples: usize, sleep_ms: u64) -> LatencySummary {
    let mut overshoots = Vec::with_capacity(samples);
    let target = Duration::from_millis(sleep_ms);
    for _ in 0..samples {
        let t0 = Instant::now();
        thread::sleep(target);
        let elapsed = t0.elapsed();
        let overshoot_us = elapsed.saturating_sub(target).as_micros() as u64;
        overshoots.push(overshoot_us);
    }
    overshoots.sort_unstable();
    summarize_latencies(&overshoots)
}

pub fn run_c_build_microbench(exe_path: &Path, units: usize, jobs: usize) -> Result<u128, String> {
    let pid = process::id();
    let base = if Path::new("/tmp/build-cache").is_dir() {
        PathBuf::from(format!("/tmp/build-cache/scar-bench-{pid}"))
    } else {
        PathBuf::from(format!("/tmp/scar-bench-{pid}"))
    };
    if base.exists() {
        let _ = fs::remove_dir_all(&base);
    }
    fs::create_dir_all(&base).map_err(|e| format!("mkdir {}: {e}", base.display()))?;

    let mut objs = Vec::with_capacity(units);
    for idx in 0..units {
        let c_path = base.join(format!("unit_{idx}.c"));
        let code = format!(
            "#include <stdint.h>\n\
             uint64_t scar_bench_fn_{idx}(uint64_t x) {{\n\
             \x20   uint64_t v = x ^ {idx}ULL;\n\
             \x20   for (int i = 0; i < 64; i++) v = v * 6364136223846793005ULL + 1ULL;\n\
             \x20   return v;\n\
             }}\n"
        );
        fs::write(&c_path, code).map_err(|e| format!("write {}: {e}", c_path.display()))?;
        objs.push(format!("unit_{idx}.o"));
    }

    let main_path = base.join("main.c");
    let mut main_src = String::from("#include <stdint.h>\n");
    for idx in 0..units {
        main_src.push_str(&format!("uint64_t scar_bench_fn_{idx}(uint64_t x);\n"));
    }
    main_src.push_str("int main(void) {\n    uint64_t sum = 0;\n");
    for idx in 0..units {
        main_src.push_str(&format!("    sum ^= scar_bench_fn_{idx}({idx}ULL);\n"));
    }
    main_src.push_str("    return (sum == 0);\n}\n");
    fs::write(&main_path, main_src).map_err(|e| format!("write main.c: {e}"))?;
    objs.push("main.o".to_string());

    let objs_str = objs.join(" ");
    let makefile = format!(
        "CC := gcc\nCFLAGS := -O2 -Wall\nOBJS := {objs_str}\n\n\
         all: bench_app\n\n\
         bench_app: $(OBJS)\n\
         \t$(CC) $(CFLAGS) -o $@ $(OBJS)\n\n\
         %.o: %.c\n\
         \t$(CC) $(CFLAGS) -c $< -o $@\n"
    );
    fs::write(base.join("Makefile"), makefile).map_err(|e| format!("write Makefile: {e}"))?;

    let start = Instant::now();
    let status = process::Command::new(exe_path)
        .args([
            "run",
            "build",
            "make",
            "-C",
            &base.to_string_lossy(),
            "-s",
            &format!("-j{jobs}"),
        ])
        .status();
    let elapsed_ms = start.elapsed().as_millis();
    let _ = fs::remove_dir_all(&base);

    match status {
        Ok(s) if s.success() => Ok(elapsed_ms),
        Ok(s) => Err(format!("make exited with status {:?}", s.code())),
        Err(e) => Err(format!("failed launching make: {e}")),
    }
}

pub fn cmd_bench(quick: bool) -> i32 {
    let krel = read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into());
    let state = read_trimmed("/sys/kernel/sched_ext/state").unwrap_or_else(|| "unavailable".into());
    let ops = read_trimmed("/sys/kernel/sched_ext/root/ops").unwrap_or_else(|| "none".into());
    let nr_cpus = nr_online_cpus();
    let (mem_total_mib, mem_avail_mib) = read_meminfo_mib();

    // Ensure benchmark controller stays in interactive.slice while load workers run in devbuild.slice
    let _ = send_init_ipc(&format!("ATTACH_INTERACTIVE {}", process::id()));
    unsafe {
        libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0);
    }

    let before_stats = read_stats_any().ok();
    let samples = if quick { 60 } else { 200 };
    let burn_ms = if quick { 1500 } else { 4000 };
    let build_units = if quick { 6 } else { 24 };

    println!("==================================================================");
    println!(
        "  S.C.A.A.R. OS Benchmark Suite ({})",
        if quick { "quick" } else { "full" }
    );
    println!("==================================================================");
    println!("kernel            : {krel}");
    println!("sched_ext         : {ops} ({state})");
    println!("cpus_online       : {nr_cpus}");
    println!("memory_mib        : avail={mem_avail_mib} / total={mem_total_mib}");
    if let Some((mode, _)) = &before_stats {
        println!("scar.mode         : {mode}");
    }

    let idle = measure_wakeup_latency_us(samples, 2);
    println!("\n[1] Interactive 2ms wakeup latency (idle, n={samples})");
    println!("idle_min_us       : {}", idle.min_us);
    println!("idle_p50_us       : {}", idle.p50_us);
    println!("idle_p95_us       : {}", idle.p95_us);
    println!("idle_p99_us       : {}", idle.p99_us);
    println!("idle_max_us       : {}", idle.max_us);

    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/scar-ctl"));
    let exe_str = exe.to_string_lossy().to_string();
    let burn_arg = burn_ms.to_string();
    let mut burn_child = match process::Command::new(&exe)
        .args(["run", "build", &exe_str, "--_burn-worker", &burn_arg])
        .spawn()
    {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("[scar-ctl] WARN: failed spawning devbuild burn worker: {e}");
            None
        }
    };

    // Give burn threads a brief moment to saturate all CPUs before sampling wakeups
    thread::sleep(Duration::from_millis(80));
    let sat = measure_wakeup_latency_us(samples, 2);

    if let Some(ref mut child) = burn_child {
        let _ = child.wait();
    }

    println!(
        "\n[2] Interactive 2ms wakeup latency under {nr_cpus}-CPU devbuild.slice saturation (n={samples})"
    );
    println!("load_min_us       : {}", sat.min_us);
    println!("load_p50_us       : {}", sat.p50_us);
    println!("load_p95_us       : {}", sat.p95_us);
    println!("wakeup_p99_us     : {}", sat.p99_us);
    println!("load_max_us       : {}", sat.max_us);
    println!("\n{}", format_comparison_table(idle, sat));

    println!("\n[3] Parallel C build inside devbuild.slice ({build_units} units, -j{nr_cpus})");
    if has_tool_in_path("gcc") && has_tool_in_path("make") {
        match run_c_build_microbench(&exe, build_units, nr_cpus) {
            Ok(ms) => println!("build_elapsed_ms  : {ms}"),
            Err(e) => {
                eprintln!("[scar-ctl] ERROR: build microbench failed: {e}");
                return 1;
            }
        }
    } else {
        println!("build_elapsed_ms  : skipped (gcc/make unavailable)");
    }

    if let (Some((_, b)), Some((_, a))) = (before_stats, read_stats_any().ok()) {
        println!("\n[4] sched_ext telemetry deltas during benchmark");
        println!(
            "delta_dispatches  : {}",
            a.dispatch_total.saturating_sub(b.dispatch_total)
        );
        println!(
            "delta_kicks       : {}",
            a.preempt_kicks.saturating_sub(b.preempt_kicks)
        );
        println!(
            "delta_anti_starve : {}",
            a.anti_starve_dispatches
                .saturating_sub(b.anti_starve_dispatches)
        );
    }

    println!("==================================================================");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_percentiles_accurately() {
        let empty: [u64; 0] = [];
        assert_eq!(compute_percentile_us(&empty, 99), 0);

        let samples: Vec<u64> = (1..=100).collect();
        assert_eq!(compute_percentile_us(&samples, 0), 1);
        assert_eq!(compute_percentile_us(&samples, 50), 50);
        assert_eq!(compute_percentile_us(&samples, 95), 95);
        assert_eq!(compute_percentile_us(&samples, 99), 99);
        assert_eq!(compute_percentile_us(&samples, 100), 100);

        let summary = summarize_latencies(&samples);
        assert_eq!(summary.min_us, 1);
        assert_eq!(summary.p50_us, 50);
        assert_eq!(summary.p99_us, 99);
        assert_eq!(summary.max_us, 100);
    }

    #[test]
    fn formats_comparison_table_columns() {
        let idle = LatencySummary {
            min_us: 12,
            p50_us: 40,
            p95_us: 85,
            p99_us: 110,
            max_us: 145,
        };
        let sat = LatencySummary {
            min_us: 20,
            p50_us: 75,
            p95_us: 210,
            p99_us: 420,
            max_us: 890,
        };
        let table = format_comparison_table(idle, sat);
        assert!(table.contains("idle_us"));
        assert!(table.contains("load_us"));
        assert!(table.contains("p99_us"));
        assert!(table.contains("420"));
    }
}
