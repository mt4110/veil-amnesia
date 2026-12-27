//! Supervisor + worker process lifecycle & JSONL v1 control protocol (`DESIGN.md` §5-§7).

#![cfg(target_os = "linux")]

use crate::crypto::{CiphertextStore, KeyOwner, SessionId};
use crate::doctor;
use crate::fuse_fs::AmnesiaFsHandle;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ControlMsg {
    Mounted,
    Ready,
    Revoke {
        reason: String,
    },
    Revoked {
        confirmed: bool,
        records_written: u64,
    },
    Stopped,
    Failed {
        code: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunResult {
    pub schema_version: u32,
    pub session_id: String,
    pub status: String,
    pub strict_host_eligible: bool,
    pub host_swap_active: bool,
    pub core_pattern_pipe: bool,
    pub mount_verified_before_workload: bool,
    pub workload_exit_code: Option<i32>,
    pub workload_timed_out: bool,
    pub revoked_confirmed: bool,
    pub mount_absent_after_stop: bool,
    pub ciphertext_bytes: u64,
    pub records_written: u64,
}

fn send_msg(stream: &mut UnixStream, msg: &ControlMsg) -> Result<(), String> {
    let mut line = serde_json::to_string(msg).map_err(|_| "ctrl_encode_failed".to_owned())?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|_| "ctrl_write_failed".to_owned())
}

fn recv_msg(reader: &mut BufReader<UnixStream>) -> Result<ControlMsg, String> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|_| "ctrl_read_failed".to_owned())?;
    if n == 0 || line.len() > 4096 {
        return Err("ctrl_eof_or_oversize".to_owned());
    }
    serde_json::from_str::<ControlMsg>(line.trim()).map_err(|_| "ctrl_decode_failed".to_owned())
}

fn mountinfo_contains(mount_path: &Path) -> bool {
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let needle = mount_path.to_string_lossy();
    text.lines()
        .any(|line| line.contains("veil_amnesia") && line.contains(needle.as_ref()))
}

fn disable_core_and_dumpable() {
    // SAFETY: standard Linux process hardening syscalls.
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Internal worker entrypoint: holds exclusive `KeyOwner`, mounts FUSE, waits for `revoke`.
pub fn run_internal_worker(
    mount_dir: &Path,
    ciphertext_path: &Path,
    session_hex: &str,
    max_ciphertext_bytes: u64,
    expected_ppid: u32,
) -> i32 {
    disable_core_and_dumpable();
    // SAFETY: PR_SET_PDEATHSIG + getppid check against race.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
        if libc::getppid() as u32 != expected_ppid {
            return 1;
        }
    }

    // Control socketpair was dup2'd to FD 3 by supervisor.
    // SAFETY: FD 3 is exclusively owned by worker from supervisor pre_exec.
    let mut ctrl = unsafe { UnixStream::from_raw_fd(3) };
    let Ok(ctrl_read_clone) = ctrl.try_clone() else {
        return 1;
    };
    let mut reader = BufReader::new(ctrl_read_clone);

    let mut sid_bytes = [0u8; 16];
    if session_hex.len() != 32 {
        let _ = send_msg(
            &mut ctrl,
            &ControlMsg::Failed {
                code: "invalid_session_id".to_owned(),
            },
        );
        return 1;
    }
    for (i, slot) in sid_bytes.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&session_hex[i * 2..i * 2 + 2], 16) else {
            let _ = send_msg(
                &mut ctrl,
                &ControlMsg::Failed {
                    code: "invalid_session_hex".to_owned(),
                },
            );
            return 1;
        };
        *slot = v;
    }
    let session_id = SessionId(sid_bytes);

    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .open(ciphertext_path)
    {
        Ok(f) => f,
        Err(_) => {
            let _ = send_msg(
                &mut ctrl,
                &ControlMsg::Failed {
                    code: "ciphertext_open_failed".to_owned(),
                },
            );
            return 1;
        }
    };

    let store = match CiphertextStore::new(file, session_id, max_ciphertext_bytes) {
        Ok(s) => s,
        Err(code) => {
            let _ = send_msg(&mut ctrl, &ControlMsg::Failed { code });
            return 1;
        }
    };

    let key = match KeyOwner::generate() {
        Ok(k) => k,
        Err(code) => {
            let _ = send_msg(&mut ctrl, &ControlMsg::Failed { code });
            return 1;
        }
    };

    // SAFETY: geteuid / getegid have no preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let handle = AmnesiaFsHandle::new(key, store, uid, gid);
    let opts = AmnesiaFsHandle::mount_options(session_hex);

    let bg_session = match fuser::spawn_mount2(handle.clone_fs(), mount_dir, &opts) {
        Ok(s) => s,
        Err(_) => {
            let _ = handle.revoke();
            let _ = send_msg(
                &mut ctrl,
                &ControlMsg::Failed {
                    code: "fuse_mount_failed".to_owned(),
                },
            );
            return 1;
        }
    };

    if send_msg(&mut ctrl, &ControlMsg::Mounted).is_err() {
        let _ = handle.revoke();
        drop(bg_session);
        return 1;
    }
    if send_msg(&mut ctrl, &ControlMsg::Ready).is_err() {
        let _ = handle.revoke();
        drop(bg_session);
        return 1;
    }

    // Block until supervisor sends `revoke` or control socket closes (EOF).
    loop {
        match recv_msg(&mut reader) {
            Ok(ControlMsg::Revoke { .. }) | Err(_) => {
                let (confirmed, records_written) = handle.revoke();
                let _ = send_msg(
                    &mut ctrl,
                    &ControlMsg::Revoked {
                        confirmed,
                        records_written,
                    },
                );
                // Dropping BackgroundSession unmounts cleanly via fusermount3 & joins FUSE thread.
                drop(bg_session);
                let _ = send_msg(&mut ctrl, &ControlMsg::Stopped);
                return if confirmed { 0 } else { 1 };
            }
            Ok(_) => {}
        }
    }
}

/// Supervisor entrypoint (`veil-amnesia run`). Never holds key material (R02).
pub fn run_supervisor(
    state_dir: &Path,
    max_ciphertext_bytes: u64,
    timeout_secs: u64,
    allow_host_swap_for_synthetic_lab: bool,
    program: &str,
    program_args: &[String],
) -> Result<RunResult, String> {
    run_supervisor_with_kill(
        state_dir,
        max_ciphertext_bytes,
        timeout_secs,
        allow_host_swap_for_synthetic_lab,
        program,
        program_args,
        None,
    )
}

pub fn run_supervisor_with_kill(
    state_dir: &Path,
    max_ciphertext_bytes: u64,
    timeout_secs: u64,
    allow_host_swap_for_synthetic_lab: bool,
    program: &str,
    program_args: &[String],
    kill_flag: Option<Arc<AtomicBool>>,
) -> Result<RunResult, String> {
    let doc = doctor::inspect(state_dir);
    if !doc.strict_eligible {
        let only_host_swap_or_core = doc.synthetic_lab_fuse_eligible;
        if !(allow_host_swap_for_synthetic_lab && only_host_swap_or_core) {
            return Err(format!("preflight_blocked:{}", doc.blockers.join(",")));
        }
    }

    let session_id = SessionId::generate()?;
    let sid_hex = session_id.to_hex();
    let session_dir = state_dir.join(format!("session-{sid_hex}"));
    let mount_dir = session_dir.join("mount");
    let ciphertext_path = session_dir.join("ciphertext.bin");
    let result_path = session_dir.join("result.json");

    fs::DirBuilder::new()
        .mode(0o700)
        .create(&session_dir)
        .map_err(|_| "session_dir_create_failed".to_owned())?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&mount_dir)
        .map_err(|_| "mount_dir_create_failed".to_owned())?;
    {
        let _f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&ciphertext_path)
            .map_err(|_| "ciphertext_create_failed".to_owned())?;
    }

    let (mut parent_sock, child_sock) =
        UnixStream::pair().map_err(|_| "socketpair_failed".to_owned())?;
    let _ = parent_sock.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = parent_sock.set_write_timeout(Some(Duration::from_secs(5)));
    let parent_read = parent_sock
        .try_clone()
        .map_err(|_| "socket_clone_failed".to_owned())?;
    let mut reader = BufReader::new(parent_read);

    let self_exe = std::env::current_exe().map_err(|_| "current_exe_failed".to_owned())?;
    let child_fd = child_sock.as_raw_fd();
    let my_pid = std::process::id();

    let mut worker_cmd = Command::new(&self_exe);
    worker_cmd
        .arg("--internal-worker")
        .arg(&mount_dir)
        .arg(&ciphertext_path)
        .arg(&sid_hex)
        .arg(max_ciphertext_bytes.to_string())
        .arg(my_pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // SAFETY: dup2 + clear CLOEXEC on FD 3 are async-signal-safe.
    unsafe {
        worker_cmd.pre_exec(move || {
            if child_fd != 3 {
                if libc::dup2(child_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else {
                let flags = libc::fcntl(3, libc::F_GETFD);
                if flags >= 0 {
                    let _ = libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
            }
            Ok(())
        });
    }
    let mut worker = worker_cmd
        .spawn()
        .map_err(|_| "worker_spawn_failed".to_owned())?;
    drop(child_sock);

    // Expect Mounted -> Ready from worker BEFORE starting workload (R06)
    match recv_msg(&mut reader) {
        Ok(ControlMsg::Mounted) => {}
        Ok(ControlMsg::Failed { code }) => {
            let _ = worker.kill();
            let _ = worker.wait();
            return Err(format!("worker_init_failed:{code}"));
        }
        _ => {
            let _ = worker.kill();
            let _ = worker.wait();
            return Err("worker_protocol_error_before_mount".to_owned());
        }
    }
    // Trigger FUSE init via stat on mount root
    let _ = fs::metadata(&mount_dir);
    match recv_msg(&mut reader) {
        Ok(ControlMsg::Ready) => {}
        Ok(ControlMsg::Failed { code }) => {
            let _ = worker.kill();
            let _ = worker.wait();
            return Err(format!("worker_ready_failed:{code}"));
        }
        _ => {
            let _ = worker.kill();
            let _ = worker.wait();
            return Err("worker_protocol_error_before_ready".to_owned());
        }
    }

    let mount_verified = mountinfo_contains(&mount_dir);
    if !mount_verified {
        let _ = send_msg(
            &mut parent_sock,
            &ControlMsg::Revoke {
                reason: "mountinfo_mismatch".to_owned(),
            },
        );
        let _ = worker.wait();
        return Err("mountinfo_verification_failed".to_owned());
    }

    // Launch foreground workload inside mount_dir without shell (R06)
    let mut wl_cmd = Command::new(program);
    wl_cmd
        .args(program_args)
        .current_dir(&mount_dir)
        .env("VEIL_AMNESIA_DIR", &mount_dir);
    // SAFETY: setpgid + RLIMIT_CORE=0 are async-signal-safe.
    unsafe {
        wl_cmd.pre_exec(|| {
            let _ = libc::setpgid(0, 0);
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
            Ok(())
        });
    }
    let mut workload = wl_cmd
        .spawn()
        .map_err(|_| "workload_spawn_failed".to_owned())?;
    let wl_pid = workload.id() as libc::pid_t;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut workload_exit_code: Option<i32> = None;
    let mut workload_timed_out = false;
    let mut workload_killed = false;
    loop {
        if let Some(ref kf) = kill_flag
            && kf.load(Ordering::SeqCst)
        {
            workload_killed = true;
            break;
        }
        match workload.try_wait() {
            Ok(Some(st)) => {
                workload_exit_code = st.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    workload_timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }

    // Immediately trigger cryptographic revocation BEFORE reaping/terminating group (R07)
    let revoke_reason = if workload_killed {
        "kill_switch_revoked"
    } else if workload_timed_out {
        "workload_timeout"
    } else {
        "workload_exited"
    };
    let _ = send_msg(
        &mut parent_sock,
        &ControlMsg::Revoke {
            reason: revoke_reason.to_owned(),
        },
    );

    let mut revoked_confirmed = false;
    let mut records_written = 0u64;
    let mut worker_stopped = false;
    if let Ok(ControlMsg::Revoked {
        confirmed,
        records_written: rw,
    }) = recv_msg(&mut reader)
    {
        revoked_confirmed = confirmed;
        records_written = rw;
    }

    // Terminate remaining workload process group if timed out or lingering
    // SAFETY: killing owned process group created via setpgid(0, 0).
    unsafe {
        let _ = libc::kill(-wl_pid, libc::SIGTERM);
    }
    if workload_timed_out || workload_killed {
        std::thread::sleep(Duration::from_millis(200));
        unsafe {
            let _ = libc::kill(-wl_pid, libc::SIGKILL);
        }
        let _ = workload.wait();
    }

    if let Ok(ControlMsg::Stopped) = recv_msg(&mut reader) {
        worker_stopped = true;
    }
    let _ = worker.wait();

    // Give kernel a brief moment to remove mount entry, then verify absence
    let mut mount_absent = !mountinfo_contains(&mount_dir);
    for _ in 0..20 {
        if mount_absent {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        mount_absent = !mountinfo_contains(&mount_dir);
    }

    let ciphertext_bytes = fs::metadata(&ciphertext_path).map(|m| m.len()).unwrap_or(0);
    let status = if revoked_confirmed && worker_stopped && mount_absent {
        "revoked_and_unmounted".to_owned()
    } else {
        "unconfirmed_revocation".to_owned()
    };

    let result = RunResult {
        schema_version: 1,
        session_id: sid_hex,
        status,
        strict_host_eligible: doc.strict_eligible,
        host_swap_active: !doc.swap_disabled,
        core_pattern_pipe: !doc.core_pattern_non_pipe,
        mount_verified_before_workload: mount_verified,
        workload_exit_code,
        workload_timed_out,
        revoked_confirmed,
        mount_absent_after_stop: mount_absent,
        ciphertext_bytes,
        records_written,
    };

    let json =
        serde_json::to_string_pretty(&result).map_err(|_| "result_encode_failed".to_owned())?;
    let _ = fs::write(&result_path, format!("{json}\n"));
    Ok(result)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct L04PathOutcome {
    pub path_name: String,
    pub revoked_confirmed: bool,
    pub mount_absent_after_stop: bool,
    pub ciphertext_bytes: u64,
    pub records_written: u64,
    pub plaintext_bytes_found_in_ciphertext: usize,
    pub passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv10L04Report {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    pub mountinfo_amnesia_before: usize,
    pub mountinfo_amnesia_after: usize,
    pub paths: Vec<L04PathOutcome>,
    pub tell_cow_integration_host_unchanged: bool,
    pub all_passed: bool,
}

fn count_amnesia_mounts() -> usize {
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("veil_amnesia"))
        .count()
}

fn check_plaintext_absent(state_dir: &Path, session_id: &str, needle: &[u8]) -> usize {
    let ct = state_dir
        .join(format!("session-{session_id}"))
        .join("ciphertext.bin");
    let Ok(bytes) = fs::read(ct) else {
        return 0;
    };
    if bytes.windows(needle.len()).any(|w| w == needle) {
        needle.len()
    } else {
        0
    }
}

/// Execute `L-04`: 4-path real `/dev/fuse` verification (normal, kill-switch, timeout, veil-tell COW).
pub fn run_lv10_l04_bench(
    state_dir: &Path,
    veil_tell_bin: Option<&Path>,
) -> Result<Lv10L04Report, String> {
    let _ = fs::remove_dir_all(state_dir);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state_dir)
        .map_err(|e| format!("create state_dir: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let exe_str = exe.to_string_lossy().into_owned();
    let mount_before = count_amnesia_mounts();
    let needle = b"SYNTHETIC-AMNESIA-LV10-SECRET-BLOCK";

    let mut paths = Vec::new();

    // 1. Normal exit path
    let r1 = run_supervisor_with_kill(
        state_dir,
        4 * 1024 * 1024,
        15,
        true,
        &exe_str,
        &["--internal-bench-workload".into(), "write-exit".into()],
        None,
    )?;
    let p1 = check_plaintext_absent(state_dir, &r1.session_id, needle);
    paths.push(L04PathOutcome {
        path_name: "normal_exit".into(),
        revoked_confirmed: r1.revoked_confirmed,
        mount_absent_after_stop: r1.mount_absent_after_stop,
        ciphertext_bytes: r1.ciphertext_bytes,
        records_written: r1.records_written,
        plaintext_bytes_found_in_ciphertext: p1,
        passed: r1.revoked_confirmed
            && r1.mount_absent_after_stop
            && r1.records_written > 0
            && p1 == 0,
    });

    // 2. Kill-Switch / SIGTERM path
    let kf = Arc::new(AtomicBool::new(false));
    let kf_trigger = kf.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        kf_trigger.store(true, Ordering::SeqCst);
    });
    let r2 = run_supervisor_with_kill(
        state_dir,
        4 * 1024 * 1024,
        15,
        true,
        &exe_str,
        &["--internal-bench-workload".into(), "write-sleep".into()],
        Some(kf),
    )?;
    let p2 = check_plaintext_absent(state_dir, &r2.session_id, needle);
    paths.push(L04PathOutcome {
        path_name: "kill_switch_revocation".into(),
        revoked_confirmed: r2.revoked_confirmed,
        mount_absent_after_stop: r2.mount_absent_after_stop,
        ciphertext_bytes: r2.ciphertext_bytes,
        records_written: r2.records_written,
        plaintext_bytes_found_in_ciphertext: p2,
        passed: r2.revoked_confirmed
            && r2.mount_absent_after_stop
            && r2.records_written > 0
            && p2 == 0,
    });

    // 3. Timeout path
    let r3 = run_supervisor_with_kill(
        state_dir,
        4 * 1024 * 1024,
        1,
        true,
        &exe_str,
        &["--internal-bench-workload".into(), "write-sleep".into()],
        None,
    )?;
    let p3 = check_plaintext_absent(state_dir, &r3.session_id, needle);
    paths.push(L04PathOutcome {
        path_name: "timeout_revocation".into(),
        revoked_confirmed: r3.revoked_confirmed,
        mount_absent_after_stop: r3.mount_absent_after_stop,
        ciphertext_bytes: r3.ciphertext_bytes,
        records_written: r3.records_written,
        plaintext_bytes_found_in_ciphertext: p3,
        passed: r3.workload_timed_out
            && r3.revoked_confirmed
            && r3.mount_absent_after_stop
            && r3.records_written > 0
            && p3 == 0,
    });

    // 4. veil-tell Sandlock COW backing integration on live veil-amnesia FUSE mount
    let mut tell_cow_ok = false;
    if let Some(tell_bin) = veil_tell_bin {
        let cow_ws = state_dir.join("tell-cow-ws");
        fs::create_dir_all(&cow_ws).map_err(|e| format!("create cow_ws: {e}"))?;
        let orig_file = cow_ws.join("source.txt");
        fs::write(&orig_file, b"immutable-host-source\n").map_err(|e| format!("seed: {e}"))?;
        let r4 = run_supervisor_with_kill(
            state_dir,
            8 * 1024 * 1024,
            15,
            true,
            &exe_str,
            &[
                "--internal-bench-workload".into(),
                "tell-cow".into(),
                tell_bin.to_string_lossy().into_owned(),
                cow_ws.to_string_lossy().into_owned(),
            ],
            None,
        )?;
        let host_unchanged =
            fs::read(&orig_file).ok().as_deref() == Some(b"immutable-host-source\n");
        let p4 = check_plaintext_absent(state_dir, &r4.session_id, b"COW-STAGED-SECRET");
        tell_cow_ok = host_unchanged
            && r4.workload_exit_code == Some(0)
            && r4.revoked_confirmed
            && r4.mount_absent_after_stop
            && p4 == 0;
        paths.push(L04PathOutcome {
            path_name: "veil_tell_sandlock_cow_backing".into(),
            revoked_confirmed: r4.revoked_confirmed,
            mount_absent_after_stop: r4.mount_absent_after_stop,
            ciphertext_bytes: r4.ciphertext_bytes,
            records_written: r4.records_written,
            plaintext_bytes_found_in_ciphertext: p4,
            passed: tell_cow_ok,
        });
    }

    let mount_after = count_amnesia_mounts();
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let all_passed = paths.iter().all(|p| p.passed)
        && mount_before == mount_after
        && (veil_tell_bin.is_none() || tell_cow_ok);
    let _ = fs::remove_dir_all(state_dir);

    Ok(Lv10L04Report {
        schema_version: "lv10-m3-l04-amnesia-v1".into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        kernel_release,
        mountinfo_amnesia_before: mount_before,
        mountinfo_amnesia_after: mount_after,
        paths,
        tell_cow_integration_host_unchanged: tell_cow_ok,
        all_passed,
    })
}
