pub const SCAR_CTL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq)]
pub enum CliAction {
    Version,
    Help,
    Status {
        json: bool,
    },
    Mode(String),
    Stats {
        watch: bool,
        interval_secs: u64,
        count: Option<usize>,
    },
    Bench {
        quick: bool,
    },
    Audit {
        json: bool,
    },
    Statusbar {
        stream: bool,
        interval_secs: u64,
    },
    Run {
        slice: String,
        command: Vec<String>,
    },
    BurnWorker {
        ms: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct CliError {
    pub message: Option<String>,
    pub show_usage: bool,
    pub exit_code: i32,
}

impl CliError {
    fn usage() -> Self {
        Self {
            message: None,
            show_usage: true,
            exit_code: 2,
        }
    }

    fn msg(message: impl Into<String>) -> Self {
        Self {
            message: Some(message.into()),
            show_usage: false,
            exit_code: 2,
        }
    }
}

pub fn print_usage() {
    eprintln!("scar-ctl {SCAR_CTL_VERSION} (S.C.A.A.R. OS sched_ext & cgroup control CLI)");
    eprintln!("Usage:");
    eprintln!("  scar-ctl status [--json]");
    eprintln!("  scar-ctl mode <auto|build-max|battery>");
    eprintln!("  scar-ctl stats [--watch] [--interval <sec>] [--count <n>]");
    eprintln!("  scar-ctl bench [--quick]");
    eprintln!("  scar-ctl audit [--json]");
    eprintln!("  scar-ctl statusbar [--stream] [--interval <sec>]");
    eprintln!("  scar-ctl bar [--stream] [--interval <sec>]");
    eprintln!("  scar-ctl run <build|bg|interactive> <command> [args...]");
    eprintln!("  scar-ctl --version | --help");
}

fn parse_positive_u64_flag(
    flag: &str,
    args: &[String],
    idx: usize,
) -> Result<(u64, usize), CliError> {
    let Some(val) = args.get(idx + 1) else {
        return Err(CliError::msg(format!(
            "[scar-ctl] ERROR: {flag} requires a positive integer"
        )));
    };
    match val.parse::<u64>() {
        Ok(v) if v >= 1 => Ok((v, idx + 2)),
        _ => Err(CliError::msg(format!(
            "[scar-ctl] ERROR: invalid {flag} '{val}'"
        ))),
    }
}

fn parse_positive_usize_flag(
    flag: &str,
    args: &[String],
    idx: usize,
) -> Result<(usize, usize), CliError> {
    let Some(val) = args.get(idx + 1) else {
        return Err(CliError::msg(format!(
            "[scar-ctl] ERROR: {flag} requires a positive integer"
        )));
    };
    match val.parse::<usize>() {
        Ok(v) if v >= 1 => Ok((v, idx + 2)),
        _ => Err(CliError::msg(format!(
            "[scar-ctl] ERROR: invalid {flag} '{val}'"
        ))),
    }
}

fn parse_stats_args(args: &[String]) -> Result<CliAction, CliError> {
    let mut watch = false;
    let mut interval_secs: u64 = 1;
    let mut count: Option<usize> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--watch" => {
                watch = true;
                i += 1;
            }
            "--interval" => {
                let (v, next) = parse_positive_u64_flag("--interval", args, i)?;
                interval_secs = v;
                i = next;
            }
            "--count" => {
                let (v, next) = parse_positive_usize_flag("--count", args, i)?;
                count = Some(v);
                i = next;
            }
            other => {
                return Err(CliError::msg(format!(
                    "[scar-ctl] ERROR: unknown stats option '{other}'"
                )));
            }
        }
    }

    Ok(CliAction::Stats {
        watch,
        interval_secs,
        count,
    })
}

fn parse_statusbar_args(args: &[String]) -> Result<CliAction, CliError> {
    let mut stream = false;
    let mut interval_secs: u64 = 2;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--stream" => {
                stream = true;
                i += 1;
            }
            "--interval" => {
                let (v, next) = parse_positive_u64_flag("--interval", args, i)?;
                interval_secs = v;
                i = next;
            }
            other => {
                return Err(CliError::msg(format!(
                    "[scar-ctl] ERROR: unknown statusbar option '{other}'"
                )));
            }
        }
    }

    Ok(CliAction::Statusbar {
        stream,
        interval_secs,
    })
}

/// Parse command-line arguments (excluding argv[0]).
pub fn parse_args(args: &[String]) -> Result<CliAction, CliError> {
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => Ok(CliAction::Version),
        Some("--help") | Some("-h") => Ok(CliAction::Help),
        Some("status") => {
            let json = args.get(1).map(String::as_str) == Some("--json");
            Ok(CliAction::Status { json })
        }
        Some("mode") => match args.get(1) {
            Some(m) => Ok(CliAction::Mode(m.clone())),
            None => Err(CliError::usage()),
        },
        Some("stats") => parse_stats_args(&args[1..]),
        Some("bench") => {
            let mut quick = false;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--quick" => quick = true,
                    other => {
                        return Err(CliError::msg(format!(
                            "[scar-ctl] ERROR: unknown bench option '{other}'"
                        )));
                    }
                }
            }
            Ok(CliAction::Bench { quick })
        }
        Some("audit") => {
            let mut json = false;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--json" => json = true,
                    other => {
                        return Err(CliError::msg(format!(
                            "[scar-ctl] ERROR: unknown audit option '{other}'"
                        )));
                    }
                }
            }
            Ok(CliAction::Audit { json })
        }
        Some("bar") | Some("statusbar") => parse_statusbar_args(&args[1..]),
        Some("run") => {
            if args.len() < 3 {
                return Err(CliError::msg(
                    "Usage: scar-ctl run <build|bg|interactive> <command> [args...]",
                ));
            }
            Ok(CliAction::Run {
                slice: args[1].clone(),
                command: args[2..].to_vec(),
            })
        }
        Some("--_burn-worker") => {
            let ms = args
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(2000)
                .clamp(100, 30_000);
            Ok(CliAction::BurnWorker { ms })
        }
        _ => Err(CliError::usage()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_all_subcommands_and_flags() {
        assert_eq!(
            parse_args(&vec_args(&["--version"])),
            Ok(CliAction::Version)
        );
        assert_eq!(parse_args(&vec_args(&["-h"])), Ok(CliAction::Help));
        assert_eq!(
            parse_args(&vec_args(&["status"])),
            Ok(CliAction::Status { json: false })
        );
        assert_eq!(
            parse_args(&vec_args(&["status", "--json"])),
            Ok(CliAction::Status { json: true })
        );
        assert_eq!(
            parse_args(&vec_args(&["mode", "build-max"])),
            Ok(CliAction::Mode("build-max".into()))
        );
        assert_eq!(
            parse_args(&vec_args(&[
                "stats",
                "--watch",
                "--interval",
                "3",
                "--count",
                "5"
            ])),
            Ok(CliAction::Stats {
                watch: true,
                interval_secs: 3,
                count: Some(5)
            })
        );
        assert_eq!(
            parse_args(&vec_args(&["bench", "--quick"])),
            Ok(CliAction::Bench { quick: true })
        );
        assert_eq!(
            parse_args(&vec_args(&["audit", "--json"])),
            Ok(CliAction::Audit { json: true })
        );
        assert_eq!(
            parse_args(&vec_args(&["bar"])),
            Ok(CliAction::Statusbar {
                stream: false,
                interval_secs: 2
            })
        );
        assert_eq!(
            parse_args(&vec_args(&["statusbar", "--stream"])),
            Ok(CliAction::Statusbar {
                stream: true,
                interval_secs: 2
            })
        );
        assert_eq!(
            parse_args(&vec_args(&["statusbar", "--stream", "--interval", "1"])),
            Ok(CliAction::Statusbar {
                stream: true,
                interval_secs: 1
            })
        );
        assert_eq!(
            parse_args(&vec_args(&["run", "build", "make", "-j4"])),
            Ok(CliAction::Run {
                slice: "build".into(),
                command: vec_args(&["make", "-j4"]),
            })
        );
        assert_eq!(
            parse_args(&vec_args(&["--_burn-worker", "50"])),
            Ok(CliAction::BurnWorker { ms: 100 })
        );
    }

    #[test]
    fn rejects_invalid_arguments_with_exit_code_2() {
        assert_eq!(parse_args(&[]).unwrap_err().exit_code, 2);
        assert_eq!(parse_args(&vec_args(&["mode"])).unwrap_err().exit_code, 2);
        assert_eq!(
            parse_args(&vec_args(&["stats", "--interval", "0"]))
                .unwrap_err()
                .exit_code,
            2
        );
        assert_eq!(
            parse_args(&vec_args(&["statusbar", "--bad"]))
                .unwrap_err()
                .exit_code,
            2
        );
        assert_eq!(
            parse_args(&vec_args(&["run", "build"]))
                .unwrap_err()
                .exit_code,
            2
        );
    }
}
