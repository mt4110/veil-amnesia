use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;
use veil_amnesia::doctor::DoctorReport;
use veil_amnesia::hygiene::{
    DiskEncryptionBackend, HYGIENE_SCHEMA_V1, HYGIENE_SCHEMA_VERSION_V1, HostHygieneReport,
    HygieneAttestationTier, MIN_RECOMMENDED_MEMLOCK_BYTES,
};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_veil-amnesia")
}

fn make_state_dir(dir: &TempDir) -> PathBuf {
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir).expect("mkdir state");
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod state");
    state_dir
}

#[test]
fn doctor_rejects_hygiene_flags_without_hygiene_report() {
    let dir = TempDir::new().expect("tempdir");
    let state_dir = make_state_dir(&dir);
    let dummy = dir.path().join("dummy");
    fs::write(&dummy, b"x").expect("write dummy");

    for extra_args in [
        vec!["--presign-envelope", dummy.to_str().unwrap()],
        vec!["--presign-key", dummy.to_str().unwrap()],
        vec!["--require-hw-attestation"],
    ] {
        let mut cmd = Command::new(bin_path());
        cmd.arg("doctor").arg("--state-dir").arg(&state_dir);
        for a in extra_args {
            cmd.arg(a);
        }
        let out = cmd.output().expect("run doctor");
        assert_eq!(out.status.code(), Some(2));
    }
}

#[test]
fn doctor_without_hygiene_report_omits_hygiene_field() {
    let dir = TempDir::new().expect("tempdir");
    let state_dir = make_state_dir(&dir);

    let out = Command::new(bin_path())
        .args(["doctor", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("run doctor");

    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse doctor json");
    assert!(json.get("hygiene_attestation").is_none());
}

#[test]
fn doctor_with_signed_and_unsigned_hygiene_report_cli() {
    let dir = TempDir::new().expect("tempdir");
    let state_dir = make_state_dir(&dir);

    let report = HostHygieneReport {
        schema: HYGIENE_SCHEMA_V1.to_owned(),
        schema_version: HYGIENE_SCHEMA_VERSION_V1,
        host_os: std::env::consts::OS.to_owned(),
        host_arch: std::env::consts::ARCH.to_owned(),
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        monotonic_epoch: 7,
        attestation_tier: HygieneAttestationTier::HwSecureEnclave,
        swap_disabled: true,
        core_pattern_non_pipe: true,
        disk_encrypted: true,
        disk_encryption_backend: DiskEncryptionBackend::ApfsFilevault,
        memlock_limit_bytes: 32 * 1024 * 1024,
        memlock_sufficient: true,
        hibernation_disabled: true,
        evidence_notes: Vec::new(),
    };

    let report_path = dir.path().join("hygiene.json");
    let envelope_path = dir.path().join("hygiene.env");
    let key_path = dir.path().join("l2.pub");
    let mock_bin = dir.path().join("mock-presign.sh");

    fs::write(
        &report_path,
        serde_json::to_vec_pretty(&report).expect("serialize"),
    )
    .expect("write report");
    fs::write(&envelope_path, b"{}").expect("write envelope");
    fs::write(&key_path, b"key").expect("write key");
    fs::write(
        &mock_bin,
        "#!/bin/sh\nprintf '{\"verified\":true,\"monotonic_epoch\":7,\"signer_key_id\":\"key-l2-cli\"}\\n'\n",
    )
    .expect("write mock bin");
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod mock bin");

    // Unsigned report must fail closed with exit 1
    let unsigned_out = Command::new(bin_path())
        .args(["doctor", "--state-dir"])
        .arg(&state_dir)
        .args(["--hygiene-report"])
        .arg(&report_path)
        .args(["--now-unix", "1700000100"])
        .output()
        .expect("run unsigned doctor");
    assert_eq!(unsigned_out.status.code(), Some(1));
    let unsigned_doc: DoctorReport =
        serde_json::from_slice(&unsigned_out.stdout).expect("parse unsigned");
    assert!(!unsigned_doc.strict_eligible);
    let unsigned_eval = unsigned_doc
        .hygiene_attestation
        .expect("hygiene_attestation present");
    assert!(!unsigned_eval.signature_verified);
    assert!(!unsigned_eval.hygiene_eligible);
    assert!(
        unsigned_eval
            .hygiene_blockers
            .contains(&"hygiene_report_unsigned".to_owned())
    );

    // Signed report with mock presign verifier
    let signed_out = Command::new(bin_path())
        .args(["doctor", "--state-dir"])
        .arg(&state_dir)
        .args(["--hygiene-report"])
        .arg(&report_path)
        .args(["--presign-envelope"])
        .arg(&envelope_path)
        .args(["--presign-key"])
        .arg(&key_path)
        .args(["--presign-bin"])
        .arg(&mock_bin)
        .args([
            "--min-epoch",
            "7",
            "--now-unix",
            "1700000100",
            "--require-hw-attestation",
        ])
        .output()
        .expect("run signed doctor");

    let signed_doc: DoctorReport =
        serde_json::from_slice(&signed_out.stdout).expect("parse signed");
    let signed_eval = signed_doc
        .hygiene_attestation
        .expect("hygiene_attestation present");
    assert!(signed_eval.report_loaded);
    assert!(signed_eval.signature_verified);
    assert_eq!(
        signed_eval.presign_signer_key_id.as_deref(),
        Some("key-l2-cli")
    );
    if !signed_doc.is_linux {
        // Non-Linux live probe keeps strict_eligible=false even when hygiene report is eligible
        if signed_doc
            .memlock_limit_bytes
            .is_some_and(|b| b >= MIN_RECOMMENDED_MEMLOCK_BYTES)
        {
            assert!(signed_eval.hygiene_eligible);
        }
        assert!(!signed_doc.strict_eligible);
        assert_eq!(signed_out.status.code(), Some(1));
    }
}
