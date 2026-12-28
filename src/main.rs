use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("VEIL_BUILD_GIT_SHA"),
    ")"
);

#[derive(Parser)]
#[command(
    name = "veil-amnesia",
    version = VERSION,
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
        #[arg(long)]
        hygiene_report: Option<PathBuf>,
        #[arg(long)]
        presign_envelope: Option<PathBuf>,
        #[arg(long)]
        presign_key: Vec<PathBuf>,
        #[arg(long)]
        presign_bin: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_epoch: u64,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long, default_value_t = false)]
        require_hw_attestation: bool,
    },
    /// Inspect or protect a local macOS workspace directory (SIP, Gatekeeper, FileVault, Spotlight, Time Machine, iCloud)
    MacosHygiene {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value_t = false)]
        protect_dir: bool,
        #[arg(long)]
        emit_hygiene_report: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(long, default_value_t = 86400)]
        ttl_secs: u64,
    },
    /// Run L-04 4-path real /dev/fuse verification suite (normal, kill-switch, timeout, veil-tell COW)
    BenchLv10 {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        veil_tell_bin: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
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
        if raw_args.get(1).map(String::as_str) == Some("--internal-bench-workload") {
            let mode = raw_args.get(2).map(String::as_str).unwrap_or("");
            let Ok(amnesia_dir) = std::env::var("VEIL_AMNESIA_DIR") else {
                return ExitCode::from(2);
            };
            match mode {
                "write-exit" => {
                    let p = PathBuf::from(&amnesia_dir).join("secret.txt");
                    if std::fs::write(&p, b"SYNTHETIC-AMNESIA-LV10-SECRET-BLOCK\n").is_err() {
                        return ExitCode::from(3);
                    }
                    let ok = std::fs::read(&p)
                        .map(|b| b == b"SYNTHETIC-AMNESIA-LV10-SECRET-BLOCK\n")
                        .unwrap_or(false);
                    return if ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(4)
                    };
                }
                "write-sleep" => {
                    let p = PathBuf::from(&amnesia_dir).join("secret.txt");
                    let _ = std::fs::write(&p, b"SYNTHETIC-AMNESIA-LV10-SECRET-BLOCK\n");
                    std::thread::sleep(std::time::Duration::from_secs(10));
                    return ExitCode::SUCCESS;
                }
                "tell-cow" => {
                    let Some(tell_bin) = raw_args.get(3) else {
                        return ExitCode::from(2);
                    };
                    let Some(ws) = raw_args.get(4) else {
                        return ExitCode::from(2);
                    };
                    let self_exe = std::env::current_exe().unwrap_or_default();
                    let status = std::process::Command::new(tell_bin)
                        .args([
                            "sandlock",
                            "run",
                            "--cwd",
                            ws,
                            "--cow-mode",
                            "abort",
                            "--cow-backing",
                            &amnesia_dir,
                            "--ro-path",
                            self_exe
                                .parent()
                                .unwrap_or(std::path::Path::new("/"))
                                .to_str()
                                .unwrap_or("/"),
                            "--",
                            self_exe.to_str().unwrap_or(""),
                            "--internal-bench-workload",
                            "mutate-ws",
                            ws,
                        ])
                        .status();
                    return match status {
                        Ok(s) if s.success() => ExitCode::SUCCESS,
                        _ => ExitCode::from(5),
                    };
                }
                "mutate-ws" => {
                    let Some(ws) = raw_args.get(3) else {
                        return ExitCode::from(2);
                    };
                    let target = PathBuf::from(ws).join("source.txt");
                    if std::fs::write(&target, b"COW-STAGED-SECRET-OVERWRITE\n").is_err() {
                        return ExitCode::from(6);
                    }
                    let read_back = std::fs::read(&target).unwrap_or_default();
                    return if read_back == b"COW-STAGED-SECRET-OVERWRITE\n" {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(7)
                    };
                }
                _ => return ExitCode::from(2),
            }
        }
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
        Commands::Doctor {
            state_dir,
            hygiene_report,
            presign_envelope,
            presign_key,
            presign_bin,
            min_epoch,
            now_unix,
            require_hw_attestation,
        } => {
            let hygiene_opts = match hygiene_report {
                None => {
                    if presign_envelope.is_some()
                        || !presign_key.is_empty()
                        || require_hw_attestation
                    {
                        eprintln!(
                            "error: --presign-envelope, --presign-key, and --require-hw-attestation require --hygiene-report"
                        );
                        return ExitCode::from(2);
                    }
                    None
                }
                Some(report_path) => {
                    let now = now_unix.unwrap_or_else(|| {
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0)
                    });
                    Some(veil_amnesia::hygiene::HygieneVerifyOptions {
                        report_path,
                        presign_envelope,
                        presign_public_keys: presign_key,
                        presign_bin: presign_bin.unwrap_or_else(|| PathBuf::from("veil-presign")),
                        min_epoch,
                        now_unix: now,
                        require_hw_attestation,
                    })
                }
            };
            let report =
                veil_amnesia::doctor::inspect_with_hygiene(&state_dir, hygiene_opts.as_ref());
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            if report.strict_eligible {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Commands::MacosHygiene {
            dir,
            protect_dir,
            emit_hygiene_report,
            epoch,
            ttl_secs,
        } => {
            if protect_dir
                && let Err(e) = veil_amnesia::macos_hygiene::protect_local_macos_dir(&dir)
            {
                eprintln!("veil-amnesia macos-hygiene protect error: {e}");
                return ExitCode::from(1);
            }
            let probe = veil_amnesia::macos_hygiene::inspect_macos_hygiene(&dir);
            if let Some(out_path) = emit_hygiene_report {
                match veil_amnesia::macos_hygiene::build_macos_hygiene_report(
                    &probe,
                    epoch,
                    ttl_secs,
                    veil_amnesia::hygiene::HygieneAttestationTier::OsVerified,
                    None,
                ) {
                    Ok(rep) => match serde_json::to_string_pretty(&rep) {
                        Ok(json) => {
                            if let Err(e) = std::fs::write(&out_path, format!("{json}\n")) {
                                eprintln!("failed writing hygiene report: {e}");
                                return ExitCode::from(1);
                            }
                        }
                        Err(e) => {
                            eprintln!("failed serializing hygiene report: {e}");
                            return ExitCode::from(1);
                        }
                    },
                    Err(e) => {
                        eprintln!("veil-amnesia macos-hygiene report error: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            if let Ok(json) = serde_json::to_string_pretty(&probe) {
                println!("{json}");
            }
            if probe.macos_hygiene_eligible {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Commands::BenchLv10 {
            state_dir,
            veil_tell_bin,
            out,
        } => {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (state_dir, veil_tell_bin, out);
                eprintln!("veil-amnesia bench-lv10 requires Linux with /dev/fuse");
                ExitCode::from(3)
            }
            #[cfg(target_os = "linux")]
            {
                match veil_amnesia::supervisor::run_lv10_l04_bench(
                    &state_dir,
                    veil_tell_bin.as_deref(),
                ) {
                    Ok(rep) => {
                        if let Ok(json) = serde_json::to_string_pretty(&rep) {
                            if let Some(p) = out {
                                if let Some(parent) = p.parent()
                                    && !parent.as_os_str().is_empty()
                                {
                                    let _ = std::fs::create_dir_all(parent);
                                }
                                let _ = std::fs::write(&p, format!("{json}\n"));
                            }
                            println!("{json}");
                        }
                        if rep.all_passed {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(1)
                        }
                    }
                    Err(e) => {
                        eprintln!("veil-amnesia bench-lv10 error: {e}");
                        ExitCode::from(1)
                    }
                }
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
