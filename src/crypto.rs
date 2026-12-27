//! Encrypted fixed-record block store and RAII key ownership (`DESIGN.md` §8).
//!
//! Record format (exact 4,120 bytes):
//!   `counter (8 B BE) || ciphertext (4,096 B) || poly1305_tag (16 B)`
//! Nonce (192-bit / 24 bytes):
//!   `session_nonce_prefix (16 B) || counter (8 B BE)`
//! AAD (36 bytes):
//!   `b"VAM1" (4 B) || session_id (16 B) || inode (8 B BE) || block_index (8 B BE)`
//!
//! Guarantees:
//! - Monotonic `RecordCounter` is never reused even across write failures (R04).
//! - Backend file contains authenticated ciphertext ONLY (R03).
//! - Tampering or rollback to an older valid record fails counter/AEAD verification (R11).
//! - `KeyOwner` never implements `Debug`, `Clone`, or `Serialize`, and zeroizes on drop (R02, R10).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use zeroize::Zeroize;

pub const PLAINTEXT_BLOCK_BYTES: usize = 4096;
pub const COUNTER_BYTES: usize = 8;
pub const TAG_BYTES: usize = 16;
pub const RECORD_BYTES: usize = COUNTER_BYTES + PLAINTEXT_BLOCK_BYTES + TAG_BYTES; // 4120
pub const AAD_MAGIC: &[u8; 4] = b"VAM1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 16]);

impl SessionId {
    pub fn generate() -> Result<Self, String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| "csprng_session_id_failed".to_owned())?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InodeId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockIndex(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordCounter(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordRef {
    pub record_offset: u64,
    pub expected_counter: RecordCounter,
}

/// Exclusive owner of the 256-bit session key and 128-bit nonce prefix.
///
/// On Linux, allocates a dedicated anonymous `mmap` page with `mlock` and `MADV_DONTDUMP`,
/// zeroizing, `munlock`ing, and `munmap`ping deterministically on `Drop` or `revoke()`.
/// Intentionally does NOT implement `Debug`, `Clone`, or `Serialize`.
pub struct KeyOwner {
    #[cfg(target_os = "linux")]
    page_ptr: *mut u8,
    #[cfg(target_os = "linux")]
    page_len: usize,
    #[cfg(not(target_os = "linux"))]
    key: [u8; 32],
    #[cfg(not(target_os = "linux"))]
    nonce_prefix: [u8; 16],
    revoked: bool,
}

// Safety: KeyOwner owns its exclusive mmap page (or inline bytes) and is only accessed behind FS Mutex.
unsafe impl Send for KeyOwner {}

impl KeyOwner {
    #[cfg(target_os = "linux")]
    pub fn generate() -> Result<Self, String> {
        let page_len = 4096usize;
        // SAFETY: anonymous private read/write mapping of 1 page with no file descriptor.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return Err("key_mmap_failed".to_owned());
        }
        // SAFETY: `ptr` is valid for `page_len` bytes.
        let madv = unsafe { libc::madvise(ptr, page_len, libc::MADV_DONTDUMP) };
        if madv != 0 {
            unsafe {
                libc::munmap(ptr, page_len);
            }
            return Err("key_madv_dontdump_failed".to_owned());
        }
        // SAFETY: `ptr` is valid for `page_len` bytes.
        let mlock_rc = unsafe { libc::mlock(ptr, page_len) };
        if mlock_rc != 0 {
            unsafe {
                libc::munmap(ptr, page_len);
            }
            return Err("key_mlock_failed".to_owned());
        }
        let mut owner = Self {
            page_ptr: ptr.cast::<u8>(),
            page_len,
            revoked: false,
        };
        // SAFETY: first 48 bytes inside owned 4096-byte page.
        let slice = unsafe { std::slice::from_raw_parts_mut(owner.page_ptr, 48) };
        if getrandom::fill(slice).is_err() {
            owner.revoke_in_place();
            return Err("csprng_key_failed".to_owned());
        }
        Ok(owner)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn generate() -> Result<Self, String> {
        let mut key = [0u8; 32];
        let mut nonce_prefix = [0u8; 16];
        getrandom::fill(&mut key).map_err(|_| "csprng_key_failed".to_owned())?;
        getrandom::fill(&mut nonce_prefix).map_err(|_| "csprng_nonce_prefix_failed".to_owned())?;
        Ok(Self {
            key,
            nonce_prefix,
            revoked: false,
        })
    }

    fn key_bytes(&self) -> Result<&[u8; 32], String> {
        if self.revoked {
            return Err("key_revoked".to_owned());
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: bytes 0..32 inside owned 4096-byte mmap page while not revoked.
            let s = unsafe { std::slice::from_raw_parts(self.page_ptr, 32) };
            s.try_into().map_err(|_| "key_slice_err".to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(&self.key)
        }
    }

    fn nonce_prefix_bytes(&self) -> Result<&[u8; 16], String> {
        if self.revoked {
            return Err("key_revoked".to_owned());
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: bytes 32..48 inside owned 4096-byte mmap page while not revoked.
            let s = unsafe { std::slice::from_raw_parts(self.page_ptr.add(32), 16) };
            s.try_into().map_err(|_| "nonce_slice_err".to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(&self.nonce_prefix)
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Deterministically zeroize key material and mark revoked.
    pub fn revoke_in_place(&mut self) {
        if self.revoked {
            return;
        }
        self.revoked = true;
        #[cfg(target_os = "linux")]
        {
            if !self.page_ptr.is_null() {
                // SAFETY: `page_ptr` is valid for `page_len` bytes until munmap below.
                unsafe {
                    let s = std::slice::from_raw_parts_mut(self.page_ptr, self.page_len);
                    s.zeroize();
                    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                    let _ = libc::munlock(self.page_ptr.cast(), self.page_len);
                    let _ = libc::munmap(self.page_ptr.cast(), self.page_len);
                }
                self.page_ptr = std::ptr::null_mut();
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.key.zeroize();
            self.nonce_prefix.zeroize();
        }
    }
}

impl Drop for KeyOwner {
    fn drop(&mut self) {
        self.revoke_in_place();
    }
}

fn build_aad(session_id: SessionId, inode: InodeId, block_idx: BlockIndex) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[0..4].copy_from_slice(AAD_MAGIC);
    aad[4..20].copy_from_slice(&session_id.0);
    aad[20..28].copy_from_slice(&inode.0.to_be_bytes());
    aad[28..36].copy_from_slice(&block_idx.0.to_be_bytes());
    aad
}

fn build_nonce(prefix: &[u8; 16], counter: RecordCounter) -> XNonce {
    let mut raw = [0u8; 24];
    raw[0..16].copy_from_slice(prefix);
    raw[16..24].copy_from_slice(&counter.0.to_be_bytes());
    XNonce::from(raw)
}

/// Append-only fixed-record ciphertext store (`ciphertext.bin`).
pub struct CiphertextStore {
    file: File,
    session_id: SessionId,
    max_records: u64,
    used_records: u64,
    next_counter: u64,
    failed: bool,
}

impl CiphertextStore {
    pub fn new(
        file: File,
        session_id: SessionId,
        max_ciphertext_bytes: u64,
    ) -> Result<Self, String> {
        let max_records = max_ciphertext_bytes / (RECORD_BYTES as u64);
        if max_records == 0 {
            return Err("max_ciphertext_bytes_smaller_than_one_record".to_owned());
        }
        let max_offset = max_records
            .checked_mul(RECORD_BYTES as u64)
            .ok_or_else(|| "offset_overflow".to_owned())?;
        if i64::try_from(max_offset).is_err() {
            return Err("max_offset_exceeds_i64".to_owned());
        }
        Ok(Self {
            file,
            session_id,
            max_records,
            used_records: 0,
            next_counter: 0,
            failed: false,
        })
    }

    pub fn max_records(&self) -> u64 {
        self.max_records
    }

    pub fn used_records(&self) -> u64 {
        self.used_records
    }

    pub fn remaining_records(&self) -> u64 {
        self.max_records.saturating_sub(self.used_records)
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    pub fn sync_data(&mut self) -> Result<(), String> {
        if self.failed {
            return Err("store_failed".to_owned());
        }
        if self.file.sync_data().is_err() {
            self.failed = true;
            return Err("backend_fsync_failed".to_owned());
        }
        Ok(())
    }

    /// Encrypt one 4,096-byte plaintext block and append it as a 4,120-byte record.
    /// Monotonic counter is reserved BEFORE encryption and NEVER rolled back on failure.
    pub fn write_block(
        &mut self,
        key: &KeyOwner,
        inode: InodeId,
        block_idx: BlockIndex,
        plaintext: &[u8; PLAINTEXT_BLOCK_BYTES],
    ) -> Result<RecordRef, String> {
        if self.failed {
            return Err("store_failed".to_owned());
        }
        if self.used_records >= self.max_records {
            return Err("enospc".to_owned());
        }
        let counter_val = self.next_counter;
        self.next_counter = self
            .next_counter
            .checked_add(1)
            .ok_or_else(|| "counter_exhausted".to_owned())?;
        let counter = RecordCounter(counter_val);

        let key_bytes = key.key_bytes()?;
        let prefix = key.nonce_prefix_bytes()?;
        let cipher = XChaCha20Poly1305::new(key_bytes.into());
        let nonce = build_nonce(prefix, counter);
        let aad = build_aad(self.session_id, inode, block_idx);

        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.failed = true;
                "aead_encrypt_failed".to_owned()
            })?;

        if ct.len() != PLAINTEXT_BLOCK_BYTES + TAG_BYTES {
            self.failed = true;
            return Err("unexpected_ciphertext_len".to_owned());
        }

        let offset = self
            .used_records
            .checked_mul(RECORD_BYTES as u64)
            .ok_or_else(|| "offset_overflow".to_owned())?;
        self.used_records += 1;

        let mut record = [0u8; RECORD_BYTES];
        record[0..COUNTER_BYTES].copy_from_slice(&counter.0.to_be_bytes());
        record[COUNTER_BYTES..].copy_from_slice(&ct);

        if self
            .file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| self.file.write_all(&record))
            .is_err()
        {
            self.failed = true;
            return Err("backend_write_failed".to_owned());
        }

        Ok(RecordRef {
            record_offset: offset,
            expected_counter: counter,
        })
    }

    /// Read and authenticate a single 4,120-byte record, verifying both expected counter
    /// (anti-rollback) and XChaCha20-Poly1305 AAD/tag (anti-tamper).
    pub fn read_block(
        &mut self,
        key: &KeyOwner,
        inode: InodeId,
        block_idx: BlockIndex,
        rec_ref: RecordRef,
    ) -> Result<[u8; PLAINTEXT_BLOCK_BYTES], String> {
        if self.failed {
            return Err("store_failed".to_owned());
        }
        let mut record = [0u8; RECORD_BYTES];
        if self
            .file
            .seek(SeekFrom::Start(rec_ref.record_offset))
            .and_then(|_| self.file.read_exact(&mut record))
            .is_err()
        {
            self.failed = true;
            return Err("backend_read_failed".to_owned());
        }

        let stored_counter = u64::from_be_bytes(
            record[0..COUNTER_BYTES]
                .try_into()
                .map_err(|_| "counter_decode_failed".to_owned())?,
        );
        if stored_counter != rec_ref.expected_counter.0 {
            self.failed = true;
            return Err("rollback_or_counter_mismatch".to_owned());
        }

        let key_bytes = key.key_bytes()?;
        let prefix = key.nonce_prefix_bytes()?;
        let cipher = XChaCha20Poly1305::new(key_bytes.into());
        let nonce = build_nonce(prefix, rec_ref.expected_counter);
        let aad = build_aad(self.session_id, inode, block_idx);

        let mut pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &record[COUNTER_BYTES..],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.failed = true;
                "aead_auth_failed".to_owned()
            })?;

        if pt.len() != PLAINTEXT_BLOCK_BYTES {
            pt.zeroize();
            self.failed = true;
            return Err("unexpected_plaintext_len".to_owned());
        }
        let mut out = [0u8; PLAINTEXT_BLOCK_BYTES];
        out.copy_from_slice(&pt);
        pt.zeroize();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use tempfile::tempdir;

    #[test]
    fn roundtrip_tamper_rollback_and_revocation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ciphertext.bin");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let sid = SessionId::generate().unwrap();
        let mut key = KeyOwner::generate().unwrap();
        let mut store = CiphertextStore::new(file, sid, (RECORD_BYTES * 4) as u64).unwrap();

        let mut pt1 = [0u8; PLAINTEXT_BLOCK_BYTES];
        let secret = b"SYNTH_AMNESIA_SECRET_BLOCK_ALPHA_001";
        pt1[..secret.len()].copy_from_slice(secret);
        let r1 = store
            .write_block(&key, InodeId(2), BlockIndex(0), &pt1)
            .unwrap();

        // Ciphertext on disk must NOT contain plaintext
        let disk = std::fs::read(&path).unwrap();
        assert_eq!(disk.len(), RECORD_BYTES);
        assert!(!disk.windows(secret.len()).any(|w| w == secret));

        // Normal decrypt matches exactly
        let dec = store
            .read_block(&key, InodeId(2), BlockIndex(0), r1)
            .unwrap();
        assert_eq!(&dec[..secret.len()], secret);

        // Overwrite produces a new record with strictly higher counter
        let mut pt2 = [0u8; PLAINTEXT_BLOCK_BYTES];
        pt2[..8].copy_from_slice(b"UPDATED!");
        let r2 = store
            .write_block(&key, InodeId(2), BlockIndex(0), &pt2)
            .unwrap();
        assert_eq!(r2.expected_counter.0, r1.expected_counter.0 + 1);

        // Rollback check: pointing expected_counter of r2 at r1 offset fails
        let forged = RecordRef {
            record_offset: r1.record_offset,
            expected_counter: r2.expected_counter,
        };
        assert!(
            store
                .read_block(&key, InodeId(2), BlockIndex(0), forged)
                .is_err()
        );

        // Revocation permanently prevents decryption
        key.revoke_in_place();
        assert!(key.is_revoked());
        let file2 = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut store2 = CiphertextStore::new(file2, sid, (RECORD_BYTES * 4) as u64).unwrap();
        assert!(
            store2
                .read_block(&key, InodeId(2), BlockIndex(0), r2)
                .is_err()
        );
    }
}
