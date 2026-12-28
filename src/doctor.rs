//! Read-only environment preflight (`veil-amnesia doctor`, `DESIGN.md` §3-§4, R01).

use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub os: String,
    pub is_linux: bool,
    pub non_root_uid: bool,
    pub dev_fuse_present: bool,
    pub fusermount3_present: bool,
    pub swap_disabled: bool,
    pub core_pattern_non_pipe: bool,
    pub state_dir_valid_0700: bool,
    pub state_dir_not_symlink: bool,
    pub strict_eligible: bool,
    pub synthetic_lab_fuse_eligible: bool,
    pub blockers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memlock_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hygiene_attestation: Option<crate::hygiene::HygieneEvaluation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_hygiene: Option<crate::macos_hygiene::MacosHygieneProbe>,
}

pub fn inspect(state_dir: &Path) -> DoctorReport {
    let mut blockers = Vec::new();
    let is_linux = cfg!(target_os = "linux");
    if !is_linux {
        blockers.push("unsupported_os_requires_linux".to_owned());
    }

    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let non_root_uid = euid != 0;
    if !non_root_uid {
        blockers.push("refusing_root_uid".to_owned());
    }

    let dev_fuse_present = Path::new("/dev/fuse").exists();
    if !dev_fuse_present {
        blockers.push("missing_dev_fuse".to_owned());
    }
    let fusermount3_present = Path::new("/usr/bin/fusermount3").exists();
    if !fusermount3_present {
        blockers.push("missing_fusermount3".to_owned());
    }

    let swap_disabled = if is_linux {
        match fs::read_to_string("/proc/swaps") {
            Ok(s) => s.lines().count() <= 1,
            Err(_) => false,
        }
    } else {
        false
    };
    if is_linux && !swap_disabled {
        blockers.push("host_swap_active".to_owned());
    }

    let core_pattern_non_pipe = if is_linux {
        match fs::read_to_string("/proc/sys/kernel/core_pattern") {
            Ok(s) => !s.trim_start().starts_with('|'),
            Err(_) => false,
        }
    } else {
        false
    };
    if is_linux && !core_pattern_non_pipe {
        blockers.push("core_pattern_uses_pipe_handler".to_owned());
    }

    let (state_dir_not_symlink, state_dir_valid_0700) = match fs::symlink_metadata(state_dir) {
        Ok(meta) => {
            let not_sym = !meta.file_type().is_symlink();
            let is_dir = meta.is_dir();
            let owned = meta.uid() == euid;
            let mode_ok = (meta.mode() & 0o777) == 0o700;
            if !not_sym {
                blockers.push("state_dir_is_symlink".to_owned());
            }
            if !is_dir {
                blockers.push("state_dir_not_directory".to_owned());
            }
            if !owned {
                blockers.push("state_dir_not_owned_by_euid".to_owned());
            }
            if !mode_ok {
                blockers.push("state_dir_mode_must_be_0700".to_owned());
            }
            (not_sym, not_sym && is_dir && owned && mode_ok)
        }
        Err(_) => {
            blockers.push("state_dir_missing_or_unreadable".to_owned());
            (false, false)
        }
    };

    let strict_eligible = blockers.is_empty();
    let synthetic_lab_fuse_eligible = is_linux
        && non_root_uid
        && dev_fuse_present
        && fusermount3_present
        && state_dir_valid_0700
        && state_dir_not_symlink;

    DoctorReport {
        schema_version: 1,
        os: std::env::consts::OS.to_owned(),
        is_linux,
        non_root_uid,
        dev_fuse_present,
        fusermount3_present,
        swap_disabled,
        core_pattern_non_pipe,
        state_dir_valid_0700,
        state_dir_not_symlink,
        strict_eligible,
        synthetic_lab_fuse_eligible,
        blockers,
        memlock_limit_bytes: crate::hygiene::inspect_local_memlock_bytes(),
        hygiene_attestation: None,
        macos_hygiene: if cfg!(target_os = "macos") {
            Some(crate::macos_hygiene::inspect_macos_hygiene(state_dir))
        } else {
            None
        },
    }
}

pub fn inspect_with_hygiene(
    state_dir: &Path,
    hygiene: Option<&crate::hygiene::HygieneVerifyOptions>,
) -> DoctorReport {
    let mut report = inspect(state_dir);
    if let Some(opts) = hygiene {
        let eval = crate::hygiene::evaluate_hygiene_report(opts, &report);
        if !eval.hygiene_eligible {
            for blocker in &eval.hygiene_blockers {
                if !report.blockers.contains(blocker) {
                    report.blockers.push(blocker.clone());
                }
            }
            report.strict_eligible = false;
        }
        report.hygiene_attestation = Some(eval);
    }
    report
}
