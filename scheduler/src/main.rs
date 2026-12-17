mod audit;
mod bench;
mod bpf;
mod cli;
mod ipc;
mod statusbar;
mod systemd;

use std::env;
use std::process;

use cli::{parse_args, print_usage, CliAction, SCAR_CTL_VERSION};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match parse_args(&args) {
        Ok(CliAction::Version) => {
            println!("scar-ctl {SCAR_CTL_VERSION}");
            0
        }
        Ok(CliAction::Help) => {
            print_usage();
            0
        }
        Ok(CliAction::Status { json }) => systemd::cmd_status(json),
        Ok(CliAction::Mode(target_mode)) => systemd::cmd_mode(&target_mode),
        Ok(CliAction::Stats {
            watch,
            interval_secs,
            count,
        }) => systemd::cmd_stats(watch, interval_secs, count),
        Ok(CliAction::Bench { quick }) => bench::cmd_bench(quick),
        Ok(CliAction::Audit { json }) => audit::cmd_audit(json),
        Ok(CliAction::Statusbar {
            stream,
            interval_secs,
        }) => statusbar::cmd_statusbar(stream, interval_secs),
        Ok(CliAction::Run { slice, command }) => systemd::cmd_run(&slice, &command),
        Ok(CliAction::BurnWorker { ms }) => bench::run_burn_worker(ms),
        Err(err) => {
            if let Some(msg) = err.message {
                eprintln!("{msg}");
            }
            if err.show_usage {
                print_usage();
            }
            err.exit_code
        }
    };
    process::exit(code);
}
