//! Synchronous Linux FUSE encrypted filesystem (`DESIGN.md` §8-§9).
//!
//! - Uses `fuser` pure-Rust `/dev/fuse` + `fusermount3` (no `libfuse` C library required).
//! - All file contents are encrypted in 4,096-byte blocks (`XChaCha20-Poly1305`) before hitting
//!   `ciphertext.bin`; all filenames and block maps live exclusively in RAM.
//! - Uses `FOPEN_DIRECT_IO` and `TTL = 0` so kernel page cache does not retain plaintext.
//! - `revoke()` acquires the single FS mutex, zeroizes `KeyOwner`, drops all RAM metadata,
//!   and rejects all subsequent I/O with `EIO`.

#![cfg(target_os = "linux")]

use crate::crypto::{
    BlockIndex, CiphertextStore, InodeId, KeyOwner, PLAINTEXT_BLOCK_BYTES, RECORD_BYTES, RecordRef,
};
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const TTL_ZERO: Duration = Duration::ZERO;
const FOPEN_DIRECT_IO: u32 = 1 << 0;
const MAX_INODES: usize = 4096;
const MAX_NAME_LEN: usize = 255;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Dir,
    File,
}

struct Node {
    ino: u64,
    kind: NodeKind,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    atime: SystemTime,
    mtime: SystemTime,
    ctime: SystemTime,
    nlink: u32,
    parent: u64,
    /// Directory entries (child name -> child inode) when `kind == Dir`.
    children: BTreeMap<Vec<u8>, u64>,
    /// Logical block index -> ciphertext record reference when `kind == File`.
    blocks: BTreeMap<u64, RecordRef>,
}

impl Node {
    fn to_attr(&self) -> FileAttr {
        let kind = match self.kind {
            NodeKind::Dir => FileType::Directory,
            NodeKind::File => FileType::RegularFile,
        };
        let blocks = self.size.div_ceil(512);
        FileAttr {
            ino: self.ino,
            size: self.size,
            blocks,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            crtime: self.ctime,
            kind,
            perm: self.mode,
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: PLAINTEXT_BLOCK_BYTES as u32,
            flags: 0,
        }
    }
}

struct ReadyState {
    key: KeyOwner,
    store: CiphertextStore,
    nodes: BTreeMap<u64, Node>,
    next_ino: u64,
    next_fh: u64,
    uid: u32,
    gid: u32,
}

enum FsLifecycle {
    Ready(Box<ReadyState>),
    Revoked,
    Failed,
}

pub struct AmnesiaFsHandle {
    state: Arc<Mutex<FsLifecycle>>,
}

impl AmnesiaFsHandle {
    pub fn new(key: KeyOwner, store: CiphertextStore, uid: u32, gid: u32) -> Self {
        let now = SystemTime::now();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            1,
            Node {
                ino: 1,
                kind: NodeKind::Dir,
                mode: 0o700,
                uid,
                gid,
                size: 0,
                atime: now,
                mtime: now,
                ctime: now,
                nlink: 2,
                parent: 1,
                children: BTreeMap::new(),
                blocks: BTreeMap::new(),
            },
        );
        let ready = ReadyState {
            key,
            store,
            nodes,
            next_ino: 2,
            next_fh: 1,
            uid,
            gid,
        };
        Self {
            state: Arc::new(Mutex::new(FsLifecycle::Ready(Box::new(ready)))),
        }
    }

    pub fn clone_fs(&self) -> AmnesiaFuseFs {
        AmnesiaFuseFs {
            state: self.state.clone(),
        }
    }

    /// Deterministically revoke key, zeroize secrets, and drop all RAM metadata.
    /// Returns `(revoked_confirmed, records_written)`.
    pub fn revoke(&self) -> (bool, u64) {
        let Ok(mut guard) = self.state.lock() else {
            return (false, 0);
        };
        let prev = std::mem::replace(&mut *guard, FsLifecycle::Revoked);
        match prev {
            FsLifecycle::Ready(mut ready) => {
                let used = ready.store.used_records();
                ready.key.revoke_in_place();
                let confirmed = ready.key.is_revoked();
                // Zeroize all RAM filenames before drop.
                for node in ready.nodes.values_mut() {
                    let keys: Vec<Vec<u8>> = node.children.keys().cloned().collect();
                    node.children.clear();
                    for mut k in keys {
                        k.zeroize();
                    }
                    node.blocks.clear();
                }
                ready.nodes.clear();
                drop(ready);
                (confirmed, used)
            }
            FsLifecycle::Revoked => (true, 0),
            FsLifecycle::Failed => (true, 0),
        }
    }

    pub fn mount_options(session_hex: &str) -> Vec<MountOption> {
        vec![
            MountOption::FSName(format!("veil_amnesia_{}", &session_hex[..12])),
            MountOption::Subtype("veil_amnesia".to_owned()),
            MountOption::DefaultPermissions,
            MountOption::NoExec,
            MountOption::NoDev,
            MountOption::NoSuid,
        ]
    }
}

pub struct AmnesiaFuseFs {
    state: Arc<Mutex<FsLifecycle>>,
}

fn validate_name(name: &OsStr) -> Result<Vec<u8>, libc::c_int> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(libc::EINVAL);
    }
    if bytes == b"." || bytes == b".." || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(libc::EINVAL);
    }
    Ok(bytes.to_vec())
}

impl ReadyState {
    fn truncate_file(&mut self, ino: u64, new_size: u64) -> Result<(), libc::c_int> {
        let (old_size, existing_ref) = {
            let node = self.nodes.get(&ino).ok_or(libc::ENOENT)?;
            if node.kind != NodeKind::File {
                return Err(libc::EISDIR);
            }
            let partial_blk = new_size / (PLAINTEXT_BLOCK_BYTES as u64);
            let partial_off = (new_size % (PLAINTEXT_BLOCK_BYTES as u64)) as usize;
            let rec_ref = if new_size < node.size && partial_off > 0 {
                node.blocks.get(&partial_blk).copied()
            } else {
                None
            };
            (node.size, rec_ref)
        };

        if new_size < old_size {
            let partial_blk = new_size / (PLAINTEXT_BLOCK_BYTES as u64);
            let partial_off = (new_size % (PLAINTEXT_BLOCK_BYTES as u64)) as usize;
            let mut updated_partial: Option<(u64, RecordRef)> = None;
            if partial_off > 0
                && let Some(r) = existing_ref
            {
                let mut pt = self
                    .store
                    .read_block(&self.key, InodeId(ino), BlockIndex(partial_blk), r)
                    .map_err(|_| libc::EIO)?;
                pt[partial_off..].fill(0);
                let new_ref = self
                    .store
                    .write_block(&self.key, InodeId(ino), BlockIndex(partial_blk), &pt)
                    .map_err(|e| {
                        if e == "enospc" {
                            libc::ENOSPC
                        } else {
                            libc::EIO
                        }
                    })?;
                pt.zeroize();
                updated_partial = Some((partial_blk, new_ref));
            }
            if let Some(node) = self.nodes.get_mut(&ino) {
                let keep_end = if partial_off > 0 {
                    partial_blk + 1
                } else {
                    partial_blk
                };
                node.blocks.retain(|&bidx, _| bidx < keep_end);
                if let Some((bidx, rref)) = updated_partial {
                    node.blocks.insert(bidx, rref);
                }
                node.size = new_size;
                let now = SystemTime::now();
                node.mtime = now;
                node.ctime = now;
            }
        } else if let Some(node) = self.nodes.get_mut(&ino) {
            // Expanding creates logical zero-filled hole without leaking prior bytes
            node.size = new_size;
            let now = SystemTime::now();
            node.mtime = now;
            node.ctime = now;
        }
        Ok(())
    }
}

impl Filesystem for AmnesiaFuseFs {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Ok(guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &*guard else {
            reply.error(libc::EIO);
            return;
        };
        let Some(pnode) = ready.nodes.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if pnode.kind != NodeKind::Dir {
            reply.error(libc::ENOTDIR);
            return;
        }
        let Some(&child_ino) = pnode.children.get(name.as_bytes()) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(child) = ready.nodes.get(&child_ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        reply.entry(&TTL_ZERO, &child.to_attr(), 0);
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        let Ok(guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &*guard else {
            reply.error(libc::EIO);
            return;
        };
        match ready.nodes.get(&ino) {
            Some(node) => reply.attr(&TTL_ZERO, &node.to_attr()),
            None => reply.error(libc::ENOENT),
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let Ok(name_bytes) = validate_name(name) else {
            reply.error(libc::EINVAL);
            return;
        };
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        if ready.nodes.len() >= MAX_INODES {
            reply.error(libc::ENOSPC);
            return;
        }
        let Some(pnode) = ready.nodes.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if pnode.kind != NodeKind::Dir {
            reply.error(libc::ENOTDIR);
            return;
        }
        if pnode.children.contains_key(&name_bytes) {
            reply.error(libc::EEXIST);
            return;
        }

        let ino = ready.next_ino;
        ready.next_ino += 1;
        let now = SystemTime::now();
        let node = Node {
            ino,
            kind: NodeKind::Dir,
            mode: (mode as u16) & 0o700,
            uid: ready.uid,
            gid: ready.gid,
            size: 0,
            atime: now,
            mtime: now,
            ctime: now,
            nlink: 2,
            parent,
            children: BTreeMap::new(),
            blocks: BTreeMap::new(),
        };
        let attr = node.to_attr();
        ready.nodes.insert(ino, node);
        if let Some(p) = ready.nodes.get_mut(&parent) {
            p.children.insert(name_bytes, ino);
            p.nlink += 1;
            p.mtime = now;
            p.ctime = now;
        }
        reply.entry(&TTL_ZERO, &attr, 0);
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Ok(name_bytes) = validate_name(name) else {
            reply.error(libc::EINVAL);
            return;
        };
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        if ready.nodes.len() >= MAX_INODES {
            reply.error(libc::ENOSPC);
            return;
        }
        let Some(pnode) = ready.nodes.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if pnode.kind != NodeKind::Dir {
            reply.error(libc::ENOTDIR);
            return;
        }
        if pnode.children.contains_key(&name_bytes) {
            reply.error(libc::EEXIST);
            return;
        }

        let ino = ready.next_ino;
        ready.next_ino += 1;
        let fh = ready.next_fh;
        ready.next_fh += 1;
        let now = SystemTime::now();
        let node = Node {
            ino,
            kind: NodeKind::File,
            mode: (mode as u16) & 0o600,
            uid: ready.uid,
            gid: ready.gid,
            size: 0,
            atime: now,
            mtime: now,
            ctime: now,
            nlink: 1,
            parent,
            children: BTreeMap::new(),
            blocks: BTreeMap::new(),
        };
        let attr = node.to_attr();
        ready.nodes.insert(ino, node);
        if let Some(p) = ready.nodes.get_mut(&parent) {
            p.children.insert(name_bytes, ino);
            p.mtime = now;
            p.ctime = now;
        }
        reply.created(&TTL_ZERO, &attr, 0, fh, FOPEN_DIRECT_IO);
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        let Some(node) = ready.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if node.kind == NodeKind::Dir {
            reply.error(libc::EISDIR);
            return;
        }
        if (flags & libc::O_TRUNC) != 0
            && let Err(errno) = ready.truncate_file(ino, 0)
        {
            reply.error(errno);
            return;
        }
        let fh = ready.next_fh;
        ready.next_fh += 1;
        reply.opened(fh, FOPEN_DIRECT_IO);
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        let (file_size, block_refs) = match ready.nodes.get(&ino) {
            Some(n) if n.kind == NodeKind::File => (n.size, n.blocks.clone()),
            Some(_) => {
                reply.error(libc::EISDIR);
                return;
            }
            None => {
                reply.error(libc::ENOENT);
                return;
            }
        };

        let off = offset as u64;
        if off >= file_size || size == 0 {
            reply.data(&[]);
            return;
        }
        let to_read = (size as u64).min(file_size - off) as usize;
        let mut out = vec![0u8; to_read];
        let mut pos = 0usize;
        while pos < to_read {
            let cur_off = off + (pos as u64);
            let bidx = cur_off / (PLAINTEXT_BLOCK_BYTES as u64);
            let in_blk = (cur_off % (PLAINTEXT_BLOCK_BYTES as u64)) as usize;
            let take = (PLAINTEXT_BLOCK_BYTES - in_blk).min(to_read - pos);
            if let Some(&rref) = block_refs.get(&bidx) {
                match ready
                    .store
                    .read_block(&ready.key, InodeId(ino), BlockIndex(bidx), rref)
                {
                    Ok(mut pt) => {
                        out[pos..pos + take].copy_from_slice(&pt[in_blk..in_blk + take]);
                        pt.zeroize();
                    }
                    Err(_) => {
                        out.zeroize();
                        *guard = FsLifecycle::Failed;
                        reply.error(libc::EIO);
                        return;
                    }
                }
            }
            pos += take;
        }
        reply.data(&out);
        out.zeroize();
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        let (old_size, existing_blocks) = match ready.nodes.get(&ino) {
            Some(n) if n.kind == NodeKind::File => (n.size, n.blocks.clone()),
            Some(_) => {
                reply.error(libc::EISDIR);
                return;
            }
            None => {
                reply.error(libc::ENOENT);
                return;
            }
        };

        if data.is_empty() {
            reply.written(0);
            return;
        }
        let off = offset as u64;
        let Some(end) = off.checked_add(data.len() as u64) else {
            reply.error(libc::EFBIG);
            return;
        };
        let first_blk = off / (PLAINTEXT_BLOCK_BYTES as u64);
        let last_blk = (end - 1) / (PLAINTEXT_BLOCK_BYTES as u64);
        let needed_records = last_blk - first_blk + 1;
        if needed_records > ready.store.remaining_records() {
            reply.error(libc::ENOSPC);
            return;
        }

        let mut staged: Vec<(u64, RecordRef)> = Vec::with_capacity(needed_records as usize);
        let mut data_pos = 0usize;
        for bidx in first_blk..=last_blk {
            let blk_start = bidx * (PLAINTEXT_BLOCK_BYTES as u64);
            let in_blk_start = off.saturating_sub(blk_start) as usize;
            let take = (PLAINTEXT_BLOCK_BYTES - in_blk_start).min(data.len() - data_pos);

            let mut pt = if (in_blk_start > 0 || take < PLAINTEXT_BLOCK_BYTES)
                && let Some(&rref) = existing_blocks.get(&bidx)
            {
                match ready
                    .store
                    .read_block(&ready.key, InodeId(ino), BlockIndex(bidx), rref)
                {
                    Ok(b) => b,
                    Err(_) => {
                        *guard = FsLifecycle::Failed;
                        reply.error(libc::EIO);
                        return;
                    }
                }
            } else {
                [0u8; PLAINTEXT_BLOCK_BYTES]
            };

            pt[in_blk_start..in_blk_start + take].copy_from_slice(&data[data_pos..data_pos + take]);
            let write_res =
                ready
                    .store
                    .write_block(&ready.key, InodeId(ino), BlockIndex(bidx), &pt);
            pt.zeroize();
            match write_res {
                Ok(new_ref) => staged.push((bidx, new_ref)),
                Err(e) if e == "enospc" => {
                    reply.error(libc::ENOSPC);
                    return;
                }
                Err(_) => {
                    *guard = FsLifecycle::Failed;
                    reply.error(libc::EIO);
                    return;
                }
            }
            data_pos += take;
        }

        if let Some(node) = ready.nodes.get_mut(&ino) {
            for (bidx, rref) in staged {
                node.blocks.insert(bidx, rref);
            }
            if end > old_size {
                node.size = end;
            }
            let now = SystemTime::now();
            node.mtime = now;
            node.ctime = now;
        }
        reply.written(data.len() as u32);
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        if let Some(u) = uid
            && u != ready.uid
        {
            reply.error(libc::EPERM);
            return;
        }
        if let Some(g) = gid
            && g != ready.gid
        {
            reply.error(libc::EPERM);
            return;
        }
        if let Some(sz) = size
            && let Err(errno) = ready.truncate_file(ino, sz)
        {
            reply.error(errno);
            return;
        }
        let Some(node) = ready.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if let Some(m) = mode {
            let mask = if node.kind == NodeKind::Dir {
                0o700
            } else {
                0o600
            };
            node.mode = (m as u16) & mask;
        }
        if let Some(a) = atime {
            node.atime = match a {
                TimeOrNow::SpecificTime(t) => t,
                TimeOrNow::Now => SystemTime::now(),
            };
        }
        if let Some(m) = mtime {
            node.mtime = match m {
                TimeOrNow::SpecificTime(t) => t,
                TimeOrNow::Now => SystemTime::now(),
            };
        }
        node.ctime = SystemTime::now();
        reply.attr(&TTL_ZERO, &node.to_attr());
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        let child_ino = match ready.nodes.get(&parent) {
            Some(p) if p.kind == NodeKind::Dir => match p.children.get(name.as_bytes()) {
                Some(&i) => i,
                None => {
                    reply.error(libc::ENOENT);
                    return;
                }
            },
            _ => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        if matches!(ready.nodes.get(&child_ino), Some(n) if n.kind == NodeKind::Dir) {
            reply.error(libc::EISDIR);
            return;
        }
        if let Some(p) = ready.nodes.get_mut(&parent) {
            p.children.remove(name.as_bytes());
            p.mtime = SystemTime::now();
        }
        if let Some(c) = ready.nodes.get_mut(&child_ino) {
            c.nlink = c.nlink.saturating_sub(1);
        }
        reply.ok();
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        let child_ino = match ready.nodes.get(&parent) {
            Some(p) if p.kind == NodeKind::Dir => match p.children.get(name.as_bytes()) {
                Some(&i) => i,
                None => {
                    reply.error(libc::ENOENT);
                    return;
                }
            },
            _ => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        match ready.nodes.get(&child_ino) {
            Some(n) if n.kind != NodeKind::Dir => {
                reply.error(libc::ENOTDIR);
                return;
            }
            Some(n) if !n.children.is_empty() => {
                reply.error(libc::ENOTEMPTY);
                return;
            }
            None => {
                reply.error(libc::ENOENT);
                return;
            }
            _ => {}
        }
        if let Some(p) = ready.nodes.get_mut(&parent) {
            p.children.remove(name.as_bytes());
            p.nlink = p.nlink.saturating_sub(1);
        }
        ready.nodes.remove(&child_ino);
        reply.ok();
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        if (flags & !(libc::RENAME_NOREPLACE)) != 0 {
            reply.error(libc::EOPNOTSUPP);
            return;
        }
        let Ok(new_bytes) = validate_name(newname) else {
            reply.error(libc::EINVAL);
            return;
        };
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        let src_ino = match ready.nodes.get(&parent) {
            Some(p) if p.kind == NodeKind::Dir => match p.children.get(name.as_bytes()) {
                Some(&i) => i,
                None => {
                    reply.error(libc::ENOENT);
                    return;
                }
            },
            _ => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        let dst_existing = match ready.nodes.get(&newparent) {
            Some(np) if np.kind == NodeKind::Dir => np.children.get(&new_bytes).copied(),
            _ => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        if dst_existing.is_some() && (flags & libc::RENAME_NOREPLACE) != 0 {
            reply.error(libc::EEXIST);
            return;
        }
        if let Some(p) = ready.nodes.get_mut(&parent) {
            p.children.remove(name.as_bytes());
        }
        if let Some(np) = ready.nodes.get_mut(&newparent) {
            np.children.insert(new_bytes, src_ino);
        }
        if let Some(n) = ready.nodes.get_mut(&src_ino) {
            n.parent = newparent;
            n.ctime = SystemTime::now();
        }
        reply.ok();
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let Ok(guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &*guard else {
            reply.error(libc::EIO);
            return;
        };
        let Some(dir) = ready.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if dir.kind != NodeKind::Dir {
            reply.error(libc::ENOTDIR);
            return;
        }
        let mut entries: Vec<(u64, FileType, Vec<u8>)> = Vec::new();
        entries.push((ino, FileType::Directory, b".".to_vec()));
        entries.push((dir.parent, FileType::Directory, b"..".to_vec()));
        for (cname, &cino) in &dir.children {
            if let Some(cnode) = ready.nodes.get(&cino) {
                let ft = match cnode.kind {
                    NodeKind::Dir => FileType::Directory,
                    NodeKind::File => FileType::RegularFile,
                };
                entries.push((cino, ft, cname.clone()));
            }
        }
        for (idx, (eino, ft, ename)) in entries.into_iter().enumerate().skip(offset as usize) {
            let full = reply.add(eino, (idx + 1) as i64, ft, OsStr::from_bytes(&ename));
            if full {
                break;
            }
        }
        reply.ok();
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let Ok(mut guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &mut *guard else {
            reply.error(libc::EIO);
            return;
        };
        if ready.store.sync_data().is_err() {
            *guard = FsLifecycle::Failed;
            reply.error(libc::EIO);
            return;
        }
        reply.ok();
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let Ok(guard) = self.state.lock() else {
            reply.error(libc::EIO);
            return;
        };
        let FsLifecycle::Ready(ready) = &*guard else {
            reply.error(libc::EIO);
            return;
        };
        let total = ready.store.max_records();
        let avail = ready.store.remaining_records();
        let _ = UNIX_EPOCH;
        reply.statfs(
            total,
            avail,
            avail,
            MAX_INODES as u64,
            (MAX_INODES.saturating_sub(ready.nodes.len())) as u64,
            RECORD_BYTES as u32,
            MAX_NAME_LEN as u32,
            PLAINTEXT_BLOCK_BYTES as u32,
        );
    }

    fn symlink(
        &mut self,
        _req: &Request<'_>,
        _parent: u64,
        _link_name: &OsStr,
        _target: &std::path::Path,
        reply: ReplyEntry,
    ) {
        reply.error(libc::EOPNOTSUPP);
    }

    fn link(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _newparent: u64,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        reply.error(libc::EOPNOTSUPP);
    }
}
