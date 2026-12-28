//! Host Hygiene Attestation v1 (`veil-host-hygiene-v1`) verification.
//!
//! Evaluates a signed host hygiene attestation report against live kernel
//! probe facts from [`crate::doctor::DoctorReport`]. Attestation reports may
//! only tighten or confirm strict eligibility and never override a failing
//! live host probe.

use crate::doctor::DoctorReport;
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub const HYGIENE_SCHEMA_V1: &str = "veil-host-hygiene-v1";
pub const HYGIENE_SCHEMA_VERSION_V1: u32 = 1;
pub const MAX_HYGIENE_REPORT_BYTES: usize = 64 * 1024;
pub const MAX_PRESIGN_ENVELOPE_BYTES: usize = 64 * 1024;
pub const MIN_RECOMMENDED_MEMLOCK_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HygieneAttestationTier {
    HwTpm2,
    HwSecureEnclave,
    OsVerified,
    SwSelfAsserted,
}

impl HygieneAttestationTier {
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::HwTpm2 | Self::HwSecureEnclave)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskEncryptionBackend {
    Luks2,
    ApfsFilevault,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHygieneReport {
    pub schema: String,
    pub schema_version: u32,
    pub host_os: String,
    pub host_arch: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub monotonic_epoch: u64,
    pub attestation_tier: HygieneAttestationTier,
    pub swap_disabled: bool,
    pub core_pattern_non_pipe: bool,
    pub disk_encrypted: bool,
    pub disk_encryption_backend: DiskEncryptionBackend,
    pub memlock_limit_bytes: u64,
    pub memlock_sufficient: bool,
    pub hibernation_disabled: bool,
    #[serde(default)]
    pub evidence_notes: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct HygieneVerifyOptions {
    pub report_path: PathBuf,
    pub presign_envelope: Option<PathBuf>,
    pub presign_public_keys: Vec<PathBuf>,
    pub presign_bin: PathBuf,
    pub min_epoch: u64,
    pub now_unix: u64,
    pub require_hw_attestation: bool,
}

impl Default for HygieneVerifyOptions {
    fn default() -> Self {
        Self {
            report_path: PathBuf::new(),
            presign_envelope: None,
            presign_public_keys: Vec::new(),
            presign_bin: PathBuf::from("veil-presign"),
            min_epoch: 1,
            now_unix: 0,
            require_hw_attestation: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneEvaluation {
    pub report_loaded: bool,
    pub signature_verified: bool,
    pub presign_signer_key_id: Option<String>,
    pub attestation_tier: Option<HygieneAttestationTier>,
    pub disk_encrypted: bool,
    pub disk_encryption_backend: Option<DiskEncryptionBackend>,
    pub memlock_limit_bytes: Option<u64>,
    pub memlock_sufficient: bool,
    pub hibernation_disabled: bool,
    pub monotonic_epoch: Option<u64>,
    pub conflicts_with_live_probe: bool,
    pub hygiene_eligible: bool,
    pub hygiene_blockers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PresignVerifyOutput {
    verified: bool,
    monotonic_epoch: u64,
    signer_key_id: String,
}

/// Inspects the calling process's soft `RLIMIT_MEMLOCK` limit in bytes.
///
/// Returns `Some(u64::MAX)` when `RLIM_INFINITY` is set, `Some(bytes)` for a
/// finite limit, or `None` if `getrlimit` fails.
pub fn inspect_local_memlock_bytes() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, properly aligned mutable pointer to `libc::rlimit`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) };
    if rc != 0 {
        return None;
    }
    if lim.rlim_cur == libc::RLIM_INFINITY {
        Some(u64::MAX)
    } else {
        #[allow(clippy::unnecessary_cast)]
        Some(lim.rlim_cur as u64)
    }
}

fn empty_failed_evaluation(blocker: &str) -> HygieneEvaluation {
    HygieneEvaluation {
        report_loaded: false,
        signature_verified: false,
        presign_signer_key_id: None,
        attestation_tier: None,
        disk_encrypted: false,
        disk_encryption_backend: None,
        memlock_limit_bytes: None,
        memlock_sufficient: false,
        hibernation_disabled: false,
        monotonic_epoch: None,
        conflicts_with_live_probe: false,
        hygiene_eligible: false,
        hygiene_blockers: vec![blocker.to_owned()],
    }
}

static SNAPSHOT_COUNTER: AtomicU64 = AtomicU64::new(0);

struct PrivateSnapshotDir {
    path: PathBuf,
}

impl PrivateSnapshotDir {
    fn create() -> Option<Self> {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).ok()?;
        let rand_u64 = u64::from_le_bytes(rand_bytes);
        let seq = SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!(
            "veil-amnesia-hygiene-{}-{seq}-{rand_u64:016x}",
            std::process::id()
        );
        let path = std::env::temp_dir().join(dir_name);
        DirBuilder::new().mode(0o700).create(&path).ok()?;
        Some(Self { path })
    }

    fn write_private_file(&self, name: &str, bytes: &[u8]) -> Option<PathBuf> {
        let file_path = self.path.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file_path)
            .ok()?;
        file.write_all(bytes).ok()?;
        file.flush().ok()?;
        Some(file_path)
    }
}

impl Drop for PrivateSnapshotDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let meta = fs::symlink_metadata(path).map_err(|_| "hygiene_report_unreadable")?;
    if meta.file_type().is_symlink() {
        return Err("hygiene_report_is_symlink");
    }
    if !meta.file_type().is_file() {
        return Err("hygiene_report_not_regular_file");
    }
    if meta.len() > max_bytes as u64 {
        return Err("hygiene_report_too_large");
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "hygiene_report_unreadable")?;

    let opened_meta = file.metadata().map_err(|_| "hygiene_report_unreadable")?;
    if !opened_meta.file_type().is_file() {
        return Err("hygiene_report_not_regular_file");
    }

    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "hygiene_report_unreadable")?;
    if buf.len() > max_bytes {
        return Err("hygiene_report_too_large");
    }
    Ok(buf)
}

fn verify_presign_signature(
    opts: &HygieneVerifyOptions,
    report_bytes: &[u8],
    envelope_path: &Path,
    expected_epoch: u64,
) -> Option<String> {
    let envelope_bytes = read_regular_bounded(envelope_path, MAX_PRESIGN_ENVELOPE_BYTES).ok()?;
    let snapshot_dir = PrivateSnapshotDir::create()?;
    let subject_snapshot =
        snapshot_dir.write_private_file("hygiene-snapshot.json", report_bytes)?;
    let envelope_snapshot =
        snapshot_dir.write_private_file("hygiene-envelope.json", &envelope_bytes)?;

    let mut cmd = Command::new(&opts.presign_bin);
    cmd.arg("verify")
        .arg("--envelope")
        .arg(&envelope_snapshot)
        .arg("--subject")
        .arg(&subject_snapshot);
    for key in &opts.presign_public_keys {
        cmd.arg("--public-key").arg(key);
    }
    cmd.arg("--kind")
        .arg("policy")
        .arg("--require-layer")
        .arg("L2")
        .arg("--min-epoch")
        .arg(opts.min_epoch.to_string())
        .arg("--now-unix")
        .arg(opts.now_unix.to_string())
        .arg("--json");

    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let parsed: PresignVerifyOutput = serde_json::from_slice(&output.stdout).ok()?;
    if !parsed.verified {
        return None;
    }
    if parsed.monotonic_epoch != expected_epoch {
        return None;
    }
    if parsed.signer_key_id.is_empty() {
        return None;
    }
    Some(parsed.signer_key_id)
}

pub fn evaluate_hygiene_report(
    opts: &HygieneVerifyOptions,
    live: &DoctorReport,
) -> HygieneEvaluation {
    let bytes = match read_regular_bounded(&opts.report_path, MAX_HYGIENE_REPORT_BYTES) {
        Ok(b) => b,
        Err(blocker) => return empty_failed_evaluation(blocker),
    };

    let report: HostHygieneReport = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => return empty_failed_evaluation("hygiene_report_invalid_json"),
    };

    let mut hygiene_blockers = Vec::new();
    let mut conflicts_with_live_probe = false;

    if report.schema != HYGIENE_SCHEMA_V1 {
        hygiene_blockers.push("hygiene_schema_mismatch".to_owned());
    }
    if report.schema_version != HYGIENE_SCHEMA_VERSION_V1 {
        hygiene_blockers.push("hygiene_schema_version_unsupported".to_owned());
    }

    if report.host_os != live.os || report.host_arch != std::env::consts::ARCH {
        hygiene_blockers.push("hygiene_host_binding_mismatch".to_owned());
    }

    if report.monotonic_epoch < 1 || report.monotonic_epoch < opts.min_epoch {
        hygiene_blockers.push("hygiene_epoch_rollback".to_owned());
    }
    if report.expires_at_unix <= report.issued_at_unix {
        hygiene_blockers.push("hygiene_invalid_temporal_window".to_owned());
    }
    if opts.now_unix < report.issued_at_unix {
        hygiene_blockers.push("hygiene_not_yet_valid".to_owned());
    }
    if opts.now_unix >= report.expires_at_unix {
        hygiene_blockers.push("hygiene_report_expired".to_owned());
    }

    if !report.disk_encrypted {
        hygiene_blockers.push("hygiene_disk_not_encrypted".to_owned());
    } else if report.disk_encryption_backend == DiskEncryptionBackend::None {
        hygiene_blockers.push("hygiene_disk_backend_mismatch".to_owned());
    }

    if !report.hibernation_disabled {
        hygiene_blockers.push("hygiene_hibernation_not_disabled".to_owned());
    }

    let report_memlock_ok =
        report.memlock_sufficient && report.memlock_limit_bytes >= MIN_RECOMMENDED_MEMLOCK_BYTES;
    if !report_memlock_ok {
        hygiene_blockers.push("hygiene_memlock_insufficient".to_owned());
    }

    let live_memlock_ok = match live.memlock_limit_bytes {
        None => {
            hygiene_blockers.push("live_memlock_limit_unavailable".to_owned());
            if report.memlock_sufficient {
                conflicts_with_live_probe = true;
            }
            false
        }
        Some(live_limit) => {
            if live_limit < MIN_RECOMMENDED_MEMLOCK_BYTES {
                hygiene_blockers.push("live_memlock_insufficient".to_owned());
                if report.memlock_sufficient || report.memlock_limit_bytes > live_limit {
                    conflicts_with_live_probe = true;
                    hygiene_blockers.push("hygiene_conflicts_with_live_memlock".to_owned());
                }
                false
            } else {
                true
            }
        }
    };
    let effective_memlock_sufficient = report_memlock_ok && live_memlock_ok;

    if opts.require_hw_attestation && !report.attestation_tier.is_hardware() {
        hygiene_blockers.push("hygiene_requires_hw_attestation".to_owned());
    }

    if live.is_linux {
        if !live.swap_disabled && report.swap_disabled {
            conflicts_with_live_probe = true;
            hygiene_blockers.push("hygiene_conflicts_with_live_host_swap".to_owned());
        }
        if !live.core_pattern_non_pipe && report.core_pattern_non_pipe {
            conflicts_with_live_probe = true;
            hygiene_blockers.push("hygiene_conflicts_with_live_core_pattern".to_owned());
        }
    }

    if !report.swap_disabled {
        hygiene_blockers.push("hygiene_reports_swap_active".to_owned());
    }
    if !report.core_pattern_non_pipe {
        hygiene_blockers.push("hygiene_reports_pipe_core_pattern".to_owned());
    }

    let (signature_verified, presign_signer_key_id) = match &opts.presign_envelope {
        None => {
            hygiene_blockers.push("hygiene_report_unsigned".to_owned());
            (false, None)
        }
        Some(envelope_path) => {
            if opts.presign_public_keys.is_empty() {
                hygiene_blockers.push("hygiene_missing_presign_public_key".to_owned());
                (false, None)
            } else {
                match verify_presign_signature(opts, &bytes, envelope_path, report.monotonic_epoch)
                {
                    Some(signer_key_id) => (true, Some(signer_key_id)),
                    None => {
                        hygiene_blockers.push("hygiene_presign_verification_failed".to_owned());
                        (false, None)
                    }
                }
            }
        }
    };

    let effective_disk_encrypted =
        report.disk_encrypted && report.disk_encryption_backend != DiskEncryptionBackend::None;
    let report_loaded = true;
    let hygiene_eligible = report_loaded
        && signature_verified
        && !conflicts_with_live_probe
        && hygiene_blockers.is_empty();

    HygieneEvaluation {
        report_loaded,
        signature_verified,
        presign_signer_key_id,
        attestation_tier: Some(report.attestation_tier),
        disk_encrypted: effective_disk_encrypted,
        disk_encryption_backend: Some(report.disk_encryption_backend),
        memlock_limit_bytes: Some(report.memlock_limit_bytes),
        memlock_sufficient: effective_memlock_sufficient,
        hibernation_disabled: report.hibernation_disabled,
        monotonic_epoch: Some(report.monotonic_epoch),
        conflicts_with_live_probe,
        hygiene_eligible,
        hygiene_blockers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    fn sample_live_doctor(
        is_linux: bool,
        swap_disabled: bool,
        core_non_pipe: bool,
    ) -> DoctorReport {
        DoctorReport {
            schema_version: 1,
            os: if is_linux {
                "linux".to_owned()
            } else {
                std::env::consts::OS.to_owned()
            },
            is_linux,
            non_root_uid: true,
            dev_fuse_present: is_linux,
            fusermount3_present: is_linux,
            swap_disabled,
            core_pattern_non_pipe: core_non_pipe,
            state_dir_valid_0700: true,
            state_dir_not_symlink: true,
            strict_eligible: is_linux && swap_disabled && core_non_pipe,
            synthetic_lab_fuse_eligible: is_linux,
            blockers: Vec::new(),
            memlock_limit_bytes: Some(64 * 1024 * 1024),
            hygiene_attestation: None,
            macos_hygiene: None,
        }
    }

    fn sample_report(os: &str) -> HostHygieneReport {
        HostHygieneReport {
            schema: HYGIENE_SCHEMA_V1.to_owned(),
            schema_version: HYGIENE_SCHEMA_VERSION_V1,
            host_os: os.to_owned(),
            host_arch: std::env::consts::ARCH.to_owned(),
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            monotonic_epoch: 5,
            attestation_tier: HygieneAttestationTier::HwTpm2,
            swap_disabled: true,
            core_pattern_non_pipe: true,
            disk_encrypted: true,
            disk_encryption_backend: DiskEncryptionBackend::Luks2,
            memlock_limit_bytes: 64 * 1024 * 1024,
            memlock_sufficient: true,
            hibernation_disabled: true,
            evidence_notes: vec!["tpm2 quote verified".to_owned()],
        }
    }

    fn write_mock_presign(dir: &TempDir, name: &str, body: &str) -> PathBuf {
        let p = dir.path().join(name);
        fs::write(&p, body).expect("write mock presign");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod mock presign");
        p
    }

    fn write_valid_presign(dir: &TempDir, epoch: u64, signer: &str) -> PathBuf {
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             printf '{{\"verified\":true,\"monotonic_epoch\":{epoch},\"signer_key_id\":\"{signer}\"}}\\n'\n"
        );
        write_mock_presign(dir, "mock-veil-presign.sh", &script)
    }

    fn write_fixture_files(
        dir: &TempDir,
        report: &HostHygieneReport,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let report_path = dir.path().join("hygiene.json");
        let envelope_path = dir.path().join("hygiene.presign.json");
        let key_path = dir.path().join("l2.pub");
        fs::write(
            &report_path,
            serde_json::to_vec_pretty(report).expect("serialize report"),
        )
        .expect("write report");
        fs::write(&envelope_path, b"{\"envelope\":\"stub\"}").expect("write envelope");
        fs::write(&key_path, b"pub-key-stub").expect("write key");
        (report_path, envelope_path, key_path)
    }

    #[test]
    fn positive_valid_signed_report_passes() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let report = sample_report("linux");
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2-tpm2");

        let opts = HygieneVerifyOptions {
            report_path,
            presign_envelope: Some(envelope_path),
            presign_public_keys: vec![key_path],
            presign_bin,
            min_epoch: 5,
            now_unix: 1_700_000_100,
            require_hw_attestation: true,
        };

        let eval = evaluate_hygiene_report(&opts, &live);
        assert!(eval.report_loaded);
        assert!(eval.signature_verified);
        assert_eq!(eval.presign_signer_key_id.as_deref(), Some("key-l2-tpm2"));
        assert_eq!(eval.attestation_tier, Some(HygieneAttestationTier::HwTpm2));
        assert!(eval.disk_encrypted);
        assert_eq!(
            eval.disk_encryption_backend,
            Some(DiskEncryptionBackend::Luks2)
        );
        assert_eq!(eval.memlock_limit_bytes, Some(64 * 1024 * 1024));
        assert!(eval.memlock_sufficient);
        assert!(eval.hibernation_disabled);
        assert_eq!(eval.monotonic_epoch, Some(5));
        assert!(!eval.conflicts_with_live_probe);
        assert!(
            eval.hygiene_blockers.is_empty(),
            "{:?}",
            eval.hygiene_blockers
        );
        assert!(eval.hygiene_eligible);
    }

    #[test]
    fn nc_c3_1_unsigned_report_rejected() {
        let dir = TempDir::new().expect("tempdir");
        let state_dir = dir.path().join("state");
        fs::create_dir(&state_dir).expect("mkdir state");
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod state");

        let live = sample_live_doctor(true, true, true);
        let report = sample_report(&live.os);
        let (report_path, _, _) = write_fixture_files(&dir, &report);

        let opts = HygieneVerifyOptions {
            report_path: report_path.clone(),
            presign_envelope: None,
            presign_public_keys: Vec::new(),
            presign_bin: PathBuf::from("veil-presign"),
            min_epoch: 1,
            now_unix: 1_700_000_100,
            require_hw_attestation: false,
        };

        let eval = evaluate_hygiene_report(&opts, &live);
        assert!(eval.report_loaded);
        assert!(!eval.signature_verified);
        assert!(!eval.hygiene_eligible);
        assert!(
            eval.hygiene_blockers
                .contains(&"hygiene_report_unsigned".to_owned())
        );

        let host_report = sample_report(std::env::consts::OS);
        let host_report_path = dir.path().join("host-hygiene.json");
        fs::write(
            &host_report_path,
            serde_json::to_vec(&host_report).expect("serialize"),
        )
        .expect("write");
        let host_opts = HygieneVerifyOptions {
            report_path: host_report_path,
            ..opts
        };
        let doc = crate::doctor::inspect_with_hygiene(&state_dir, Some(&host_opts));
        assert!(!doc.strict_eligible);
        assert!(doc.blockers.contains(&"hygiene_report_unsigned".to_owned()));
        assert!(doc.hygiene_attestation.is_some());
    }

    #[test]
    fn nc_c3_2_expired_and_rollback_rejected() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let report = sample_report("linux");
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");

        let expired_opts = HygieneVerifyOptions {
            report_path: report_path.clone(),
            presign_envelope: Some(envelope_path.clone()),
            presign_public_keys: vec![key_path.clone()],
            presign_bin: presign_bin.clone(),
            min_epoch: 1,
            now_unix: 1_700_003_600,
            require_hw_attestation: false,
        };
        let expired_eval = evaluate_hygiene_report(&expired_opts, &live);
        assert!(!expired_eval.hygiene_eligible);
        assert!(
            expired_eval
                .hygiene_blockers
                .contains(&"hygiene_report_expired".to_owned())
        );

        let rollback_opts = HygieneVerifyOptions {
            report_path: report_path.clone(),
            presign_envelope: Some(envelope_path.clone()),
            presign_public_keys: vec![key_path.clone()],
            presign_bin: presign_bin.clone(),
            min_epoch: 6,
            now_unix: 1_700_000_100,
            require_hw_attestation: false,
        };
        let rollback_eval = evaluate_hygiene_report(&rollback_opts, &live);
        assert!(!rollback_eval.hygiene_eligible);
        assert!(
            rollback_eval
                .hygiene_blockers
                .contains(&"hygiene_epoch_rollback".to_owned())
        );

        let not_yet_opts = HygieneVerifyOptions {
            report_path,
            presign_envelope: Some(envelope_path),
            presign_public_keys: vec![key_path],
            presign_bin,
            min_epoch: 1,
            now_unix: 1_699_999_999,
            require_hw_attestation: false,
        };
        let not_yet_eval = evaluate_hygiene_report(&not_yet_opts, &live);
        assert!(!not_yet_eval.hygiene_eligible);
        assert!(
            not_yet_eval
                .hygiene_blockers
                .contains(&"hygiene_not_yet_valid".to_owned())
        );
    }

    #[test]
    fn nc_c3_3_host_binding_mismatch_rejected() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");

        let mut wrong_os = sample_report("linux");
        wrong_os.host_os = "macos".to_owned();
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &wrong_os);
        let opts = HygieneVerifyOptions {
            report_path,
            presign_envelope: Some(envelope_path.clone()),
            presign_public_keys: vec![key_path.clone()],
            presign_bin: presign_bin.clone(),
            min_epoch: 1,
            now_unix: 1_700_000_100,
            require_hw_attestation: false,
        };
        let eval_os = evaluate_hygiene_report(&opts, &live);
        assert!(!eval_os.hygiene_eligible);
        assert!(
            eval_os
                .hygiene_blockers
                .contains(&"hygiene_host_binding_mismatch".to_owned())
        );

        let mut wrong_arch = sample_report("linux");
        wrong_arch.host_arch = "riscv64".to_owned();
        let wrong_arch_path = dir.path().join("wrong-arch.json");
        fs::write(
            &wrong_arch_path,
            serde_json::to_vec(&wrong_arch).expect("serialize"),
        )
        .expect("write");
        let opts_arch = HygieneVerifyOptions {
            report_path: wrong_arch_path,
            presign_envelope: Some(envelope_path),
            presign_public_keys: vec![key_path],
            presign_bin,
            min_epoch: 1,
            now_unix: 1_700_000_100,
            require_hw_attestation: false,
        };
        let eval_arch = evaluate_hygiene_report(&opts_arch, &live);
        assert!(!eval_arch.hygiene_eligible);
        assert!(
            eval_arch
                .hygiene_blockers
                .contains(&"hygiene_host_binding_mismatch".to_owned())
        );
    }

    #[test]
    fn nc_c3_4_live_probe_conflict_never_overridden() {
        let dir = TempDir::new().expect("tempdir");
        let report = sample_report("linux");
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");

        let opts = HygieneVerifyOptions {
            report_path,
            presign_envelope: Some(envelope_path),
            presign_public_keys: vec![key_path],
            presign_bin,
            min_epoch: 1,
            now_unix: 1_700_000_100,
            require_hw_attestation: false,
        };

        let live_swap_active = sample_live_doctor(true, false, true);
        let eval_swap = evaluate_hygiene_report(&opts, &live_swap_active);
        assert!(eval_swap.conflicts_with_live_probe);
        assert!(!eval_swap.hygiene_eligible);
        assert!(
            eval_swap
                .hygiene_blockers
                .contains(&"hygiene_conflicts_with_live_host_swap".to_owned())
        );

        let live_pipe_core = sample_live_doctor(true, true, false);
        let eval_core = evaluate_hygiene_report(&opts, &live_pipe_core);
        assert!(eval_core.conflicts_with_live_probe);
        assert!(!eval_core.hygiene_eligible);
        assert!(
            eval_core
                .hygiene_blockers
                .contains(&"hygiene_conflicts_with_live_core_pattern".to_owned())
        );
    }

    #[test]
    fn nc_c3_5_require_hw_attestation_rejects_software_tiers() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");

        assert!(HygieneAttestationTier::HwTpm2.is_hardware());
        assert!(HygieneAttestationTier::HwSecureEnclave.is_hardware());
        assert!(!HygieneAttestationTier::OsVerified.is_hardware());
        assert!(!HygieneAttestationTier::SwSelfAsserted.is_hardware());

        for tier in [
            HygieneAttestationTier::OsVerified,
            HygieneAttestationTier::SwSelfAsserted,
        ] {
            let mut report = sample_report("linux");
            report.attestation_tier = tier;
            let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);
            let opts = HygieneVerifyOptions {
                report_path,
                presign_envelope: Some(envelope_path),
                presign_public_keys: vec![key_path],
                presign_bin: presign_bin.clone(),
                min_epoch: 1,
                now_unix: 1_700_000_100,
                require_hw_attestation: true,
            };
            let eval = evaluate_hygiene_report(&opts, &live);
            assert!(!eval.hygiene_eligible);
            assert!(
                eval.hygiene_blockers
                    .contains(&"hygiene_requires_hw_attestation".to_owned())
            );
        }
    }

    #[test]
    fn nc_c3_6_symlink_unknown_field_failing_presign_and_epoch_desync_rejected() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let report = sample_report("linux");
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);

        // 1. Symlinked hygiene report
        let symlink_path = dir.path().join("hygiene-link.json");
        symlink(&report_path, &symlink_path).expect("create symlink");
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");
        let sym_eval = evaluate_hygiene_report(
            &HygieneVerifyOptions {
                report_path: symlink_path,
                presign_envelope: Some(envelope_path.clone()),
                presign_public_keys: vec![key_path.clone()],
                presign_bin: presign_bin.clone(),
                min_epoch: 1,
                now_unix: 1_700_000_100,
                require_hw_attestation: false,
            },
            &live,
        );
        assert!(!sym_eval.report_loaded);
        assert!(!sym_eval.hygiene_eligible);
        assert!(
            sym_eval
                .hygiene_blockers
                .contains(&"hygiene_report_is_symlink".to_owned())
        );

        // 2. Unknown JSON field
        let unknown_field_path = dir.path().join("unknown-field.json");
        let mut val = serde_json::to_value(&report).expect("to_value");
        val.as_object_mut()
            .expect("object")
            .insert("unexpected_extra".to_owned(), serde_json::json!(true));
        fs::write(
            &unknown_field_path,
            serde_json::to_vec(&val).expect("serialize"),
        )
        .expect("write");
        let unknown_eval = evaluate_hygiene_report(
            &HygieneVerifyOptions {
                report_path: unknown_field_path,
                presign_envelope: Some(envelope_path.clone()),
                presign_public_keys: vec![key_path.clone()],
                presign_bin: presign_bin.clone(),
                min_epoch: 1,
                now_unix: 1_700_000_100,
                require_hw_attestation: false,
            },
            &live,
        );
        assert!(!unknown_eval.report_loaded);
        assert!(!unknown_eval.hygiene_eligible);
        assert!(
            unknown_eval
                .hygiene_blockers
                .contains(&"hygiene_report_invalid_json".to_owned())
        );

        // 3. Failing presign binary
        let failing_bin = write_mock_presign(&dir, "fail-presign.sh", "#!/bin/sh\nexit 1\n");
        let fail_eval = evaluate_hygiene_report(
            &HygieneVerifyOptions {
                report_path: report_path.clone(),
                presign_envelope: Some(envelope_path.clone()),
                presign_public_keys: vec![key_path.clone()],
                presign_bin: failing_bin,
                min_epoch: 1,
                now_unix: 1_700_000_100,
                require_hw_attestation: false,
            },
            &live,
        );
        assert!(!fail_eval.signature_verified);
        assert!(!fail_eval.hygiene_eligible);
        assert!(
            fail_eval
                .hygiene_blockers
                .contains(&"hygiene_presign_verification_failed".to_owned())
        );

        // 4. Presign monotonic_epoch != report.monotonic_epoch
        let desync_bin = write_mock_presign(
            &dir,
            "desync-presign.sh",
            "#!/bin/sh\nprintf '{\"verified\":true,\"monotonic_epoch\":99,\"signer_key_id\":\"key-l2\"}\\n'\n",
        );
        let desync_eval = evaluate_hygiene_report(
            &HygieneVerifyOptions {
                report_path,
                presign_envelope: Some(envelope_path),
                presign_public_keys: vec![key_path],
                presign_bin: desync_bin,
                min_epoch: 1,
                now_unix: 1_700_000_100,
                require_hw_attestation: false,
            },
            &live,
        );
        assert!(!desync_eval.signature_verified);
        assert!(!desync_eval.hygiene_eligible);
        assert!(
            desync_eval
                .hygiene_blockers
                .contains(&"hygiene_presign_verification_failed".to_owned())
        );
    }

    #[test]
    fn posture_and_backward_compat_checks() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");

        let mut bad_posture = sample_report("linux");
        bad_posture.disk_encrypted = true;
        bad_posture.disk_encryption_backend = DiskEncryptionBackend::None;
        bad_posture.hibernation_disabled = false;
        bad_posture.memlock_limit_bytes = 1024;
        bad_posture.memlock_sufficient = true;
        bad_posture.swap_disabled = false;
        bad_posture.core_pattern_non_pipe = false;
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &bad_posture);

        let eval = evaluate_hygiene_report(
            &HygieneVerifyOptions {
                report_path,
                presign_envelope: Some(envelope_path),
                presign_public_keys: vec![key_path],
                presign_bin,
                min_epoch: 1,
                now_unix: 1_700_000_100,
                require_hw_attestation: false,
            },
            &live,
        );
        assert!(!eval.hygiene_eligible);
        assert!(
            eval.hygiene_blockers
                .contains(&"hygiene_disk_backend_mismatch".to_owned())
        );
        assert!(
            eval.hygiene_blockers
                .contains(&"hygiene_hibernation_not_disabled".to_owned())
        );
        assert!(
            eval.hygiene_blockers
                .contains(&"hygiene_memlock_insufficient".to_owned())
        );
        assert!(
            eval.hygiene_blockers
                .contains(&"hygiene_reports_swap_active".to_owned())
        );
        assert!(
            eval.hygiene_blockers
                .contains(&"hygiene_reports_pipe_core_pattern".to_owned())
        );

        assert!(inspect_local_memlock_bytes().is_some());

        // Legacy DoctorReport JSON without memlock_limit_bytes / hygiene_attestation must still deserialize.
        let legacy_json = r#"{
            "schema_version": 1,
            "os": "linux",
            "is_linux": true,
            "non_root_uid": true,
            "dev_fuse_present": true,
            "fusermount3_present": true,
            "swap_disabled": true,
            "core_pattern_non_pipe": true,
            "state_dir_valid_0700": true,
            "state_dir_not_symlink": true,
            "strict_eligible": true,
            "synthetic_lab_fuse_eligible": true,
            "blockers": []
        }"#;
        let parsed: DoctorReport =
            serde_json::from_str(legacy_json).expect("legacy DoctorReport deserialize");
        assert!(parsed.memlock_limit_bytes.is_none());
        assert!(parsed.hygiene_attestation.is_none());
    }

    #[test]
    fn snapshot_verifier_uses_private_copy_and_cleans_up() {
        let dir = TempDir::new().expect("tempdir");
        let live = sample_live_doctor(true, true, true);
        let report = sample_report("linux");
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);

        let recorded_subject = dir.path().join("recorded-subject.txt");
        let recorded_envelope = dir.path().join("recorded-envelope.txt");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             SUBJECT=\"\"\n\
             ENVELOPE=\"\"\n\
             while [ \"$#\" -gt 0 ]; do\n\
               case \"$1\" in\n\
                 --subject) SUBJECT=\"$2\"; shift 2 ;;\n\
                 --envelope) ENVELOPE=\"$2\"; shift 2 ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             printf '%s' \"$SUBJECT\" > '{}'\n\
             printf '%s' \"$ENVELOPE\" > '{}'\n\
             cmp -s \"$SUBJECT\" '{}'\n\
             cmp -s \"$ENVELOPE\" '{}'\n\
             printf '{{\"verified\":true,\"monotonic_epoch\":5,\"signer_key_id\":\"key-l2-snap\"}}\\n'\n",
            recorded_subject.display(),
            recorded_envelope.display(),
            report_path.display(),
            envelope_path.display(),
        );
        let presign_bin = write_mock_presign(&dir, "check-snapshot.sh", &script);

        let opts = HygieneVerifyOptions {
            report_path: report_path.clone(),
            presign_envelope: Some(envelope_path.clone()),
            presign_public_keys: vec![key_path],
            presign_bin,
            min_epoch: 5,
            now_unix: 1_700_000_100,
            require_hw_attestation: true,
        };

        let eval = evaluate_hygiene_report(&opts, &live);
        assert!(eval.hygiene_eligible, "{:?}", eval.hygiene_blockers);
        assert!(eval.signature_verified);
        assert_eq!(eval.presign_signer_key_id.as_deref(), Some("key-l2-snap"));

        let snap_subject = PathBuf::from(
            fs::read_to_string(&recorded_subject).expect("read recorded subject path"),
        );
        let snap_envelope = PathBuf::from(
            fs::read_to_string(&recorded_envelope).expect("read recorded envelope path"),
        );
        assert_ne!(snap_subject, report_path);
        assert_ne!(snap_envelope, envelope_path);
        assert!(
            !snap_subject.exists(),
            "snapshot subject should be cleaned up"
        );
        assert!(
            !snap_envelope.exists(),
            "snapshot envelope should be cleaned up"
        );
        assert!(
            !snap_subject.parent().expect("snapshot parent").exists(),
            "snapshot directory should be cleaned up"
        );
    }

    #[test]
    fn live_memlock_insufficient_and_unavailable_override_report() {
        let dir = TempDir::new().expect("tempdir");
        let report = sample_report("linux");
        let (report_path, envelope_path, key_path) = write_fixture_files(&dir, &report);
        let presign_bin = write_valid_presign(&dir, 5, "key-l2");

        let opts = HygieneVerifyOptions {
            report_path,
            presign_envelope: Some(envelope_path),
            presign_public_keys: vec![key_path],
            presign_bin,
            min_epoch: 1,
            now_unix: 1_700_000_100,
            require_hw_attestation: false,
        };

        // Case 1: live RLIMIT_MEMLOCK is 0 (< 16 MiB) while report claims 64 MiB sufficient.
        let mut live_zero = sample_live_doctor(true, true, true);
        live_zero.memlock_limit_bytes = Some(0);
        let eval_zero = evaluate_hygiene_report(&opts, &live_zero);
        assert!(eval_zero.report_loaded);
        assert!(eval_zero.signature_verified);
        assert!(!eval_zero.memlock_sufficient);
        assert!(eval_zero.conflicts_with_live_probe);
        assert!(!eval_zero.hygiene_eligible);
        assert!(
            eval_zero
                .hygiene_blockers
                .contains(&"live_memlock_insufficient".to_owned())
        );
        assert!(
            eval_zero
                .hygiene_blockers
                .contains(&"hygiene_conflicts_with_live_memlock".to_owned())
        );

        // Case 2: live RLIMIT_MEMLOCK is unavailable (None) while report claims sufficient.
        let mut live_none = sample_live_doctor(true, true, true);
        live_none.memlock_limit_bytes = None;
        let eval_none = evaluate_hygiene_report(&opts, &live_none);
        assert!(eval_none.report_loaded);
        assert!(eval_none.signature_verified);
        assert!(!eval_none.memlock_sufficient);
        assert!(eval_none.conflicts_with_live_probe);
        assert!(!eval_none.hygiene_eligible);
        assert!(
            eval_none
                .hygiene_blockers
                .contains(&"live_memlock_limit_unavailable".to_owned())
        );
    }
}
