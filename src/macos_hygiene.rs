//! Read-only macOS Host Hygiene probe and opt-in local workspace directory protection (Lv 32).
//!
//! Verifies SIP, Gatekeeper, FileVault, Spotlight `.metadata_never_index`,
//! Time Machine exclusion (`tmutil isexcluded`), and iCloud Drive non-sync path isolation.
//! Never mutates OS-level security configuration; directory exclusion helpers operate strictly
//! on a caller-specified non-symlink local directory.

use crate::hygiene::{
    DiskEncryptionBackend, HYGIENE_SCHEMA_V1, HYGIENE_SCHEMA_VERSION_V1, HostHygieneReport,
    HygieneAttestationTier, MIN_RECOMMENDED_MEMLOCK_BYTES, inspect_local_memlock_bytes,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MACOS_HYGIENE_SCHEMA_V1: &str = "veil-macos-hygiene-probe-v1";
pub const SPOTLIGHT_MARKER_FILE: &str = ".metadata_never_index";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosHygieneProbe {
    pub schema: String,
    pub os: String,
    pub arch: String,
    pub target_dir: String,
    pub sip_enabled: bool,
    pub gatekeeper_enabled: bool,
    pub filevault_enabled: bool,
    pub spotlight_excluded: bool,
    pub timemachine_excluded: bool,
    pub not_in_icloud_drive: bool,
    pub macos_hygiene_eligible: bool,
    pub blockers: Vec<String>,
}

/// Pure path guard rejecting iCloud Drive / CloudDocs sync locations (case-insensitive for APFS).
pub fn is_icloud_synced_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("/library/mobile documents")
        || lower.contains("/com~apple~clouddocs")
        || lower.contains("/library/cloudstorage/")
    {
        return true;
    }
    // Check if macOS Desktop & Documents iCloud sync is enabled for this user's Desktop/Documents.
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let icloud_root = home.join("Library/Mobile Documents/com~apple~CloudDocs");
        for folder in ["Desktop", "Documents"] {
            let local_folder = home.join(folder);
            let local_lower = local_folder.to_string_lossy().to_ascii_lowercase();
            if (lower == local_lower || lower.starts_with(&format!("{local_lower}/")))
                && icloud_root.join(folder).exists()
            {
                return true;
            }
        }
    }
    false
}

/// Parse `csrutil status` output fail-closed (requires exact enabled status line).
pub fn parse_csrutil_enabled(output: &str) -> bool {
    let mut saw_enabled = false;
    for line in output.lines() {
        let trimmed = line.trim().to_ascii_lowercase();
        if trimmed.contains("disabled") || trimmed.contains("unknown") {
            return false;
        }
        if trimmed == "system integrity protection status: enabled."
            || trimmed == "system integrity protection status: enabled"
        {
            saw_enabled = true;
        }
    }
    saw_enabled
}

/// Parse `sysctl -n vm.swapusage` fail-closed (`total = 0.00M` indicates swap disabled/unused).
pub fn parse_vm_swapusage_disabled(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("total = 0.00m") && lower.contains("used = 0.00m")
}

/// Parse `sysctl -n kern.coredump` fail-closed (`0` indicates core dumps disabled).
pub fn parse_kern_coredump_disabled(output: &str) -> bool {
    output.trim() == "0"
}

/// Parse `pmset -g` output fail-closed (`hibernatemode 0` indicates hibernation disabled).
pub fn parse_pmset_hibernation_disabled(output: &str) -> bool {
    for line in output.lines() {
        let trimmed = line.trim().to_ascii_lowercase();
        if let Some(rest) = trimmed.strip_prefix("hibernatemode") {
            let val = rest.trim();
            return val == "0";
        }
    }
    false
}

/// Parse `spctl --status` output fail-closed.
pub fn parse_spctl_enabled(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("assessments enabled") && !lower.contains("disabled")
}

/// Parse `fdesetup status` output fail-closed.
pub fn parse_fdesetup_enabled(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("filevault is on") && !lower.contains("filevault is off")
}

/// Parse `tmutil isexcluded <path>` output fail-closed.
pub fn parse_tmutil_excluded(output: &str) -> bool {
    output.trim_start().starts_with("[Excluded]")
}

fn run_readonly_probe(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    Some(combined)
}

/// Inspect live macOS host hygiene properties for `target_dir` without modifying any state.
pub fn inspect_macos_hygiene(target_dir: &Path) -> MacosHygieneProbe {
    let mut blockers = Vec::new();
    let dir_valid = match fs::symlink_metadata(target_dir) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => true,
        Ok(m) if m.file_type().is_symlink() => {
            blockers.push("macos_target_dir_is_symlink".to_owned());
            false
        }
        Ok(_) => {
            blockers.push("macos_target_dir_not_directory".to_owned());
            false
        }
        Err(_) => {
            blockers.push("macos_target_dir_missing".to_owned());
            false
        }
    };
    let canonical = if dir_valid {
        fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf())
    } else {
        target_dir.to_path_buf()
    };
    let target_str = canonical.to_string_lossy().into_owned();

    if !cfg!(target_os = "macos") {
        blockers.push("not_macos_host".to_owned());
        return MacosHygieneProbe {
            schema: MACOS_HYGIENE_SCHEMA_V1.to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            target_dir: target_str,
            sip_enabled: false,
            gatekeeper_enabled: false,
            filevault_enabled: false,
            spotlight_excluded: false,
            timemachine_excluded: false,
            not_in_icloud_drive: !is_icloud_synced_path(&canonical),
            macos_hygiene_eligible: false,
            blockers,
        };
    }

    let sip_enabled = run_readonly_probe("/usr/bin/csrutil", &["status"])
        .is_some_and(|s| parse_csrutil_enabled(&s));
    if !sip_enabled {
        blockers.push("macos_sip_not_enabled".to_owned());
    }

    let gatekeeper_enabled = run_readonly_probe("/usr/sbin/spctl", &["--status"])
        .is_some_and(|s| parse_spctl_enabled(&s));
    if !gatekeeper_enabled {
        blockers.push("macos_gatekeeper_not_enabled".to_owned());
    }

    let filevault_enabled = run_readonly_probe("/usr/bin/fdesetup", &["status"])
        .is_some_and(|s| parse_fdesetup_enabled(&s));
    if !filevault_enabled {
        blockers.push("macos_filevault_not_enabled".to_owned());
    }

    let not_in_icloud_drive =
        !is_icloud_synced_path(&canonical) && !is_icloud_synced_path(target_dir);
    if !not_in_icloud_drive {
        blockers.push("macos_path_inside_icloud_or_cloudstorage".to_owned());
    }

    let spotlight_marker = canonical.join(SPOTLIGHT_MARKER_FILE);
    let spotlight_excluded = fs::symlink_metadata(&spotlight_marker)
        .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if !spotlight_excluded {
        blockers.push("macos_spotlight_not_excluded".to_owned());
    }

    let timemachine_excluded = canonical
        .to_str()
        .and_then(|p| run_readonly_probe("/usr/bin/tmutil", &["isexcluded", p]))
        .is_some_and(|s| parse_tmutil_excluded(&s));
    if !timemachine_excluded {
        blockers.push("macos_timemachine_not_excluded".to_owned());
    }

    let macos_hygiene_eligible = blockers.is_empty();
    MacosHygieneProbe {
        schema: MACOS_HYGIENE_SCHEMA_V1.to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        target_dir: target_str,
        sip_enabled,
        gatekeeper_enabled,
        filevault_enabled,
        spotlight_excluded,
        timemachine_excluded,
        not_in_icloud_drive,
        macos_hygiene_eligible,
        blockers,
    }
}

/// Protect a local non-symlink directory against Spotlight indexing and Time Machine backups.
/// Refuses symlinks and iCloud/CloudStorage synced directories fail-closed.
pub fn protect_local_macos_dir(target_dir: &Path) -> Result<PathBuf, String> {
    if !cfg!(target_os = "macos") {
        return Err("protect_local_macos_dir is only supported on macOS".to_owned());
    }
    let meta = fs::symlink_metadata(target_dir)
        .map_err(|e| format!("cannot inspect target_dir {}: {e}", target_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("target_dir must be a real non-symlink directory".to_owned());
    }
    let canonical =
        fs::canonicalize(target_dir).map_err(|e| format!("cannot canonicalize target_dir: {e}"))?;
    if is_icloud_synced_path(&canonical) || is_icloud_synced_path(target_dir) {
        return Err(
            "refusing to store sensitive Veil workspace inside iCloud/CloudStorage".to_owned(),
        );
    }

    let marker = canonical.join(SPOTLIGHT_MARKER_FILE);
    match fs::symlink_metadata(&marker) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err("refusing symlinked .metadata_never_index marker".to_owned());
        }
        Ok(m) if m.is_file() => {}
        Ok(_) => return Err(".metadata_never_index exists and is not a regular file".to_owned()),
        Err(_) => {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&marker)
                .map_err(|e| format!("failed creating .metadata_never_index: {e}"))?;
        }
    }

    let status = Command::new("/usr/bin/tmutil")
        .arg("addexclusion")
        .arg(&canonical)
        .status()
        .map_err(|e| format!("failed invoking tmutil addexclusion: {e}"))?;
    if !status.success() {
        return Err(format!("tmutil addexclusion exited with {status}"));
    }
    Ok(canonical)
}

/// Build a `HostHygieneReport` (schema `veil-host-hygiene-v1`) from a live macOS probe
/// suitable for signing with `veil-presign` (Secure Enclave) and verification by `veil-amnesia doctor`.
pub fn build_macos_hygiene_report(
    probe: &MacosHygieneProbe,
    epoch: u64,
    ttl_secs: u64,
    tier: HygieneAttestationTier,
    now_unix: Option<u64>,
) -> Result<HostHygieneReport, String> {
    if !probe.macos_hygiene_eligible {
        return Err(format!(
            "cannot build eligible macOS hygiene report while blockers exist: {}",
            probe.blockers.join(", ")
        ));
    }
    if epoch < 1 {
        return Err("monotonic_epoch must be >= 1".to_owned());
    }
    if ttl_secs == 0 {
        return Err("ttl_secs must be >= 1".to_owned());
    }
    let issued_at_unix = match now_unix {
        Some(ts) => ts,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock before UNIX_EPOCH: {e}"))?
            .as_secs(),
    };
    let expires_at_unix = issued_at_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| "expires_at_unix overflow".to_owned())?;
    let memlock_limit_bytes = inspect_local_memlock_bytes().unwrap_or(0);
    let memlock_sufficient = memlock_limit_bytes >= MIN_RECOMMENDED_MEMLOCK_BYTES;
    let swap_disabled = if cfg!(target_os = "macos") {
        run_readonly_probe("/usr/sbin/sysctl", &["-n", "vm.swapusage"])
            .is_some_and(|s| parse_vm_swapusage_disabled(&s))
    } else {
        false
    };
    let core_pattern_non_pipe = if cfg!(target_os = "macos") {
        run_readonly_probe("/usr/sbin/sysctl", &["-n", "kern.coredump"])
            .is_some_and(|s| parse_kern_coredump_disabled(&s))
    } else {
        false
    };
    let hibernation_disabled = if cfg!(target_os = "macos") {
        run_readonly_probe("/usr/bin/pmset", &["-g"])
            .is_some_and(|s| parse_pmset_hibernation_disabled(&s))
    } else {
        false
    };

    Ok(HostHygieneReport {
        schema: HYGIENE_SCHEMA_V1.to_owned(),
        schema_version: HYGIENE_SCHEMA_VERSION_V1,
        host_os: probe.os.clone(),
        host_arch: probe.arch.clone(),
        issued_at_unix,
        expires_at_unix,
        monotonic_epoch: epoch,
        attestation_tier: tier,
        swap_disabled,
        core_pattern_non_pipe,
        disk_encrypted: probe.filevault_enabled,
        disk_encryption_backend: if probe.filevault_enabled {
            DiskEncryptionBackend::ApfsFilevault
        } else {
            DiskEncryptionBackend::None
        },
        memlock_limit_bytes,
        memlock_sufficient,
        hibernation_disabled,
        evidence_notes: vec![
            format!("sip_enabled={}", probe.sip_enabled),
            format!("gatekeeper_enabled={}", probe.gatekeeper_enabled),
            format!("filevault_enabled={}", probe.filevault_enabled),
            format!("spotlight_excluded={}", probe.spotlight_excluded),
            format!("timemachine_excluded={}", probe.timemachine_excluded),
            format!("not_in_icloud_drive={}", probe.not_in_icloud_drive),
            format!("swap_disabled={swap_disabled}"),
            format!("kern_coredump_disabled={core_pattern_non_pipe}"),
            format!("hibernation_disabled={hibernation_disabled}"),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_security_tool_outputs_fail_closed() {
        assert!(parse_csrutil_enabled(
            "System Integrity Protection status: enabled.\n"
        ));
        assert!(!parse_csrutil_enabled(
            "System Integrity Protection status: disabled.\n"
        ));
        assert!(!parse_csrutil_enabled(
            "System Integrity Protection status: enabled (Apple Internal).\n"
        ));
        assert!(!parse_csrutil_enabled(""));

        assert!(parse_spctl_enabled("assessments enabled\n"));
        assert!(!parse_spctl_enabled("assessments disabled\n"));
        assert!(!parse_spctl_enabled(""));

        assert!(parse_fdesetup_enabled("FileVault is On.\n"));
        assert!(!parse_fdesetup_enabled("FileVault is Off.\n"));
        assert!(!parse_fdesetup_enabled(""));

        assert!(parse_tmutil_excluded("[Excluded]  /private/tmp/veil\n"));
        assert!(!parse_tmutil_excluded("[Included]  /private/tmp/veil\n"));
        assert!(!parse_tmutil_excluded(""));

        assert!(parse_vm_swapusage_disabled(
            "total = 0.00M  used = 0.00M  free = 0.00M  (encrypted)\n"
        ));
        assert!(!parse_vm_swapusage_disabled(
            "total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)\n"
        ));
        assert!(parse_kern_coredump_disabled("0\n"));
        assert!(!parse_kern_coredump_disabled("1\n"));
        assert!(parse_pmset_hibernation_disabled(
            "System-wide power settings:\n hibernatemode        0\n"
        ));
        assert!(!parse_pmset_hibernation_disabled(
            "System-wide power settings:\n hibernatemode        3\n"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn inspect_macos_hygiene_rejects_symlink_target_dir() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let link = tmp.path().join("ws-link");
        std::os::unix::fs::symlink(tmp.path(), &link).expect("symlink");
        let probe = inspect_macos_hygiene(&link);
        assert!(!probe.macos_hygiene_eligible);
        assert!(
            probe
                .blockers
                .iter()
                .any(|b| b == "macos_target_dir_is_symlink")
        );
    }

    #[test]
    fn detects_icloud_and_cloudstorage_paths_case_insensitively() {
        assert!(is_icloud_synced_path(Path::new(
            "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/secrets"
        )));
        assert!(is_icloud_synced_path(Path::new(
            "/users/alice/library/mobile documents/test"
        )));
        assert!(is_icloud_synced_path(Path::new(
            "/Users/alice/Library/CloudStorage/GoogleDrive-a/work"
        )));
        assert!(!is_icloud_synced_path(Path::new(
            "/Users/alice/.local/state/veil"
        )));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_protect_dir_sets_spotlight_and_timemachine_exclusions() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let before = inspect_macos_hygiene(tmp.path());
        assert!(!before.spotlight_excluded);
        assert!(before.not_in_icloud_drive);

        protect_local_macos_dir(tmp.path()).expect("protect dir");
        let after = inspect_macos_hygiene(tmp.path());
        assert!(after.spotlight_excluded);
        assert!(after.timemachine_excluded);
        assert!(after.not_in_icloud_drive);
    }
}
