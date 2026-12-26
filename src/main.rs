use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "veil-amnesia",
    version,
    about = "Ephemeral encrypted Linux FUSE workspace with deterministic key erasure on exit"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Read-only environment preflight check (never mounts or modifies host state)
    Doctor {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Run a foreground command inside an ephemeral encrypted FUSE mount
    Run {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        max_ciphertext_bytes: u64,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        /// Explicit override for synthetic lab testing when host swap/core_pattern is active.
        /// Never modifies host settings and marks `strict_host_eligible=false` in result.json.
        #[arg(long, default_value_t = false)]
        allow_host_swap_for_synthetic_lab: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let raw_args: Vec<String> = std::env::args().collect();
        if raw_args.get(1).map(String::as_str) == Some("--internal-worker") {
            if raw_args.len() != 7 {
                return ExitCode::from(2);
            }
            let mount = PathBuf::from(&raw_args[2]);
            let ct = PathBuf::from(&raw_args[3]);
            let sid = &raw_args[4];
            let Ok(max_bytes) = raw_args[5].parse::<u64>() else {
                return ExitCode::from(2);
            };
            let Ok(ppid) = raw_args[6].parse::<u32>() else {
                return ExitCode::from(2);
            };
            let code =
                veil_amnesia::supervisor::run_internal_worker(&mount, &ct, sid, max_bytes, ppid);
            return ExitCode::from(code as u8);
        }
    }

    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { state_dir } => {
            let report = veil_amnesia::doctor::inspect(&state_dir);
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            if report.strict_eligible {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Commands::Run {
            state_dir,
            max_ciphertext_bytes,
            timeout_secs,
            allow_host_swap_for_synthetic_lab,
            command,
        } => {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (
                    state_dir,
                    max_ciphertext_bytes,
                    timeout_secs,
                    allow_host_swap_for_synthetic_lab,
                    command,
                );
                eprintln!("veil-amnesia run requires Linux with /dev/fuse");
                ExitCode::from(3)
            }
            #[cfg(target_os = "linux")]
            {
                let Some((prog, args)) = command.split_first() else {
                    eprintln!("missing workload command");
                    return ExitCode::from(2);
                };
                match veil_amnesia::supervisor::run_supervisor(
                    &state_dir,
                    max_ciphertext_bytes,
                    timeout_secs,
                    allow_host_swap_for_synthetic_lab,
                    prog,
                    args,
                ) {
                    Ok(res) => {
                        if let Ok(json) = serde_json::to_string_pretty(&res) {
                            println!("{json}");
                        }
                        if res.revoked_confirmed && res.mount_absent_after_stop {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(1)
                        }
                    }
                    Err(e) => {
                        eprintln!("veil-amnesia error: {e}");
                        ExitCode::from(1)
                    }
                }
            }
        }
    }
}
