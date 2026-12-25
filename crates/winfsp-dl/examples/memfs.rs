// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure in-memory Windows filesystem built on top of `winfsp-dl` with `#![forbid(unsafe_code)]`.
//!
//! Usage:
//!   cargo run -p winfsp-dl --example memfs                 # Auto-assign drive letter (WinFsp.Net)
//!   cargo run -p winfsp-dl --example memfs -- X:           # Mount on X: (WinFsp.Net)
//!   cargo run -p winfsp-dl --example memfs -- --disk X:    # Mount on X: as local disk (WinFsp.Disk)
//!   cargo run -p winfsp-dl --example memfs -- --self-test  # Mount, run full E2E OS file tests, unmount

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::RwLock;

use winfsp_dl::{
    now_filetime, BasicInfoUpdate, CleanupFlags, CreateRequest, DirBuffer, DirEntry,
    DirReadRequest, FileInfo, FileSystem, FileSystemHost, FspPath, FspResult, MountOptions,
    NtStatus, SecurityByName, VolumeInfo, WriteMode, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_DIRECTORY_FILE,
    FILE_NON_DIRECTORY_FILE,
};

const ROOT_ID: u64 = 1;
const ALLOC_UNIT: u64 = 4096;
const DEFAULT_CAPACITY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB virtual capacity

#[inline]
fn round_up_alloc(size: u64) -> u64 {
    if size == 0 {
        0
    } else {
        size.div_ceil(ALLOC_UNIT) * ALLOC_UNIT
    }
}

/// Case-insensitive key for NTFS-compatible directory child maps.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CaseFoldKey(String);

impl CaseFoldKey {
    fn new(name: &str) -> Self {
        Self(name.to_uppercase())
    }
}

enum NodeKind {
    File { data: Vec<u8> },
    Directory {
        /// Maps uppercase folded key -> `(case_preserved_name, child_node_id)`.
        children: BTreeMap<CaseFoldKey, (String, u64)>,
    },
}

struct Node {
    id: u64,
    parent_id: u64,
    attributes: u32,
    allocation_size: u64,
    creation_time: u64,
    last_access_time: u64,
    last_write_time: u64,
    change_time: u64,
    kind: NodeKind,
}

impl Node {
    fn is_dir(&self) -> bool {
        matches!(self.kind, NodeKind::Directory { .. })
    }

    fn file_size(&self) -> u64 {
        match &self.kind {
            NodeKind::File { data } => data.len() as u64,
            NodeKind::Directory { .. } => 0,
        }
    }

    fn to_file_info(&self) -> FileInfo {
        FileInfo {
            file_attributes: self.attributes,
            reparse_tag: 0,
            allocation_size: if self.is_dir() {
                0
            } else {
                self.allocation_size
            },
            file_size: self.file_size(),
            creation_time: self.creation_time,
            last_access_time: self.last_access_time,
            last_write_time: self.last_write_time,
            change_time: self.change_time,
            index_number: self.id,
            hard_links: 0,
            ea_size: 0,
        }
    }
}

struct MemStore {
    next_id: u64,
    total_bytes: u64,
    used_bytes: u64,
    volume_label: String,
    nodes: HashMap<u64, Node>,
}

impl MemStore {
    fn new(capacity_bytes: u64, label: &str) -> Self {
        let now = now_filetime();
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT_ID,
            Node {
                id: ROOT_ID,
                parent_id: ROOT_ID,
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                allocation_size: 0,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                change_time: now,
                kind: NodeKind::Directory {
                    children: BTreeMap::new(),
                },
            },
        );

        let mut store = Self {
            next_id: ROOT_ID + 1,
            total_bytes: capacity_bytes,
            used_bytes: 0,
            volume_label: label.to_string(),
            nodes,
        };

        // Seed a welcome file so opening the drive in Explorer shows immediate content.
        let welcome = b"Welcome to VeloMount MemFS (powered by winfsp-dl, Apache-2.0).\r\n";
        let _ = store.seed_file("README.txt", welcome);
        store
    }

    fn seed_file(&mut self, name: &str, content: &[u8]) -> u64 {
        let now = now_filetime();
        let id = self.next_id;
        self.next_id += 1;
        let alloc = round_up_alloc(content.len() as u64);
        self.used_bytes = self.used_bytes.saturating_add(content.len() as u64);

        self.nodes.insert(
            id,
            Node {
                id,
                parent_id: ROOT_ID,
                attributes: FILE_ATTRIBUTE_ARCHIVE,
                allocation_size: alloc,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                change_time: now,
                kind: NodeKind::File {
                    data: content.to_vec(),
                },
            },
        );
        if let Some(root) = self.nodes.get_mut(&ROOT_ID) {
            if let NodeKind::Directory { children } = &mut root.kind {
                children.insert(CaseFoldKey::new(name), (name.to_string(), id));
            }
        }
        id
    }

    /// Resolves an `FspPath` down to its `node_id`.
    fn resolve_path(&self, path: &FspPath<'_>) -> FspResult<u64> {
        if path.is_root() {
            return Ok(ROOT_ID);
        }

        let mut current = ROOT_ID;
        for comp_u16 in path.components() {
            let seg = String::from_utf16(comp_u16).map_err(|_| NtStatus::OBJECT_NAME_INVALID)?;
            let node = self.nodes.get(&current).ok_or(NtStatus::OBJECT_PATH_NOT_FOUND)?;
            match &node.kind {
                NodeKind::Directory { children } => {
                    let (_, next_id) = children
                        .get(&CaseFoldKey::new(&seg))
                        .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
                    current = *next_id;
                }
                NodeKind::File { .. } => return Err(NtStatus::OBJECT_PATH_NOT_FOUND),
            }
        }
        Ok(current)
    }

    /// Resolves `\parent\leaf` into `(parent_dir_id, leaf_name_utf8)`.
    fn resolve_parent_and_leaf(&self, path: &FspPath<'_>) -> FspResult<(u64, String)> {
        let (parent_path, leaf_u16) = path
            .parent_and_name()
            .ok_or(NtStatus::OBJECT_NAME_INVALID)?;
        let leaf = String::from_utf16(leaf_u16).map_err(|_| NtStatus::OBJECT_NAME_INVALID)?;
        if leaf.is_empty() {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }

        let parent_id = if parent_path.is_root() {
            ROOT_ID
        } else {
            self.resolve_path(&parent_path).map_err(|e| match e {
                NtStatus::OBJECT_NAME_NOT_FOUND => NtStatus::OBJECT_PATH_NOT_FOUND,
                other => other,
            })?
        };

        let parent = self
            .nodes
            .get(&parent_id)
            .ok_or(NtStatus::OBJECT_PATH_NOT_FOUND)?;
        if !parent.is_dir() {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }
        Ok((parent_id, leaf))
    }

    /// Checks if `candidate_ancestor` is `node_id` or an ancestor of `node_id`
    /// (prevents directory rename cycles like moving `\a` into `\a\b\c`).
    fn is_ancestor(&self, candidate_ancestor: u64, mut node_id: u64) -> bool {
        loop {
            if node_id == candidate_ancestor {
                return true;
            }
            if node_id == ROOT_ID {
                return false;
            }
            match self.nodes.get(&node_id) {
                Some(n) if n.parent_id != node_id => node_id = n.parent_id,
                _ => return false,
            }
        }
    }
}

/// Handle-level context created on `create` / `open` and dropped automatically on `close`.
pub struct MemHandle {
    node_id: u64,
    dir_buffer: DirBuffer,
}

/// Thread-safe in-memory filesystem implementing `winfsp_dl::FileSystem`.
pub struct MemFs {
    store: RwLock<MemStore>,
}

impl MemFs {
    pub fn new(capacity_bytes: u64, label: &str) -> Self {
        Self {
            store: RwLock::new(MemStore::new(capacity_bytes, label)),
        }
    }
}

impl FileSystem for MemFs {
    type FileContext = MemHandle;

    /// Enable WinFsp's single-entry `GetDirInfoByName` fast-path alongside `PassQueryDirectoryFileName`.
    const SUPPORTS_GET_DIR_INFO_BY_NAME: bool = true;

    fn get_volume_info(&self) -> FspResult<VolumeInfo> {
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        Ok(VolumeInfo {
            total_size: store.total_bytes,
            free_size: store.total_bytes.saturating_sub(store.used_bytes),
            volume_label: store.volume_label.clone(),
        })
    }

    fn set_volume_label(&self, label: &FspPath<'_>) -> FspResult<VolumeInfo> {
        let new_label = label.to_utf8()?;
        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        store.volume_label = new_label;
        Ok(VolumeInfo {
            total_size: store.total_bytes,
            free_size: store.total_bytes.saturating_sub(store.used_bytes),
            volume_label: store.volume_label.clone(),
        })
    }

    fn get_security_by_name(&self, path: &FspPath<'_>) -> FspResult<SecurityByName<'_>> {
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let node_id = store.resolve_path(path)?;
        let node = store.nodes.get(&node_id).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        Ok(SecurityByName::permissive(node.attributes))
    }

    fn create(
        &self,
        path: &FspPath<'_>,
        req: CreateRequest<'_>,
    ) -> FspResult<(Self::FileContext, FileInfo)> {
        if path.is_root() {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }

        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let (parent_id, leaf_name) = store.resolve_parent_and_leaf(path)?;
        let fold_key = CaseFoldKey::new(&leaf_name);

        if let Some(parent) = store.nodes.get(&parent_id) {
            if let NodeKind::Directory { children } = &parent.kind {
                if children.contains_key(&fold_key) {
                    return Err(NtStatus::OBJECT_NAME_COLLISION);
                }
            }
        }

        let now = now_filetime();
        let id = store.next_id;
        store.next_id += 1;

        let is_dir = req.is_directory();
        let attrs = if is_dir {
            (req.file_attributes & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_DIRECTORY
        } else if req.file_attributes == 0 {
            FILE_ATTRIBUTE_ARCHIVE
        } else {
            req.file_attributes & !FILE_ATTRIBUTE_DIRECTORY
        };

        let node = if is_dir {
            Node {
                id,
                parent_id,
                attributes: attrs,
                allocation_size: 0,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                change_time: now,
                kind: NodeKind::Directory {
                    children: BTreeMap::new(),
                },
            }
        } else {
            let init_alloc = round_up_alloc(req.allocation_size);
            Node {
                id,
                parent_id,
                attributes: attrs,
                allocation_size: init_alloc,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                change_time: now,
                kind: NodeKind::File {
                    data: Vec::with_capacity(init_alloc.min(64 * 1024) as usize),
                },
            }
        };

        let info = node.to_file_info();
        store.nodes.insert(id, node);

        if let Some(parent) = store.nodes.get_mut(&parent_id) {
            if let NodeKind::Directory { children } = &mut parent.kind {
                children.insert(fold_key, (leaf_name, id));
            }
            parent.last_write_time = now;
            parent.change_time = now;
        }

        Ok((
            MemHandle {
                node_id: id,
                dir_buffer: DirBuffer::new(),
            },
            info,
        ))
    }

    fn open(
        &self,
        path: &FspPath<'_>,
        create_options: u32,
        _granted_access: u32,
    ) -> FspResult<(Self::FileContext, FileInfo)> {
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let id = store.resolve_path(path)?;
        let node = store.nodes.get(&id).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;

        if (create_options & FILE_DIRECTORY_FILE) != 0 && !node.is_dir() {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }
        if (create_options & FILE_NON_DIRECTORY_FILE) != 0 && node.is_dir() {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }

        Ok((
            MemHandle {
                node_id: id,
                dir_buffer: DirBuffer::new(),
            },
            node.to_file_info(),
        ))
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        file_attributes: u32,
        replace_file_attributes: bool,
        allocation_size: u64,
    ) -> FspResult<FileInfo> {
        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let old_len = {
            let node = store
                .nodes
                .get(&context.node_id)
                .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            if node.is_dir() {
                return Err(NtStatus::FILE_IS_A_DIRECTORY);
            }
            if (node.attributes & FILE_ATTRIBUTE_READONLY) != 0 {
                return Err(NtStatus::ACCESS_DENIED);
            }
            node.file_size()
        };

        store.used_bytes = store.used_bytes.saturating_sub(old_len);
        let now = now_filetime();
        let node = store
            .nodes
            .get_mut(&context.node_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;

        if let NodeKind::File { data } = &mut node.kind {
            data.clear();
        }
        node.allocation_size = round_up_alloc(allocation_size);
        let clean_new = file_attributes & !FILE_ATTRIBUTE_DIRECTORY;
        node.attributes = if replace_file_attributes {
            if clean_new == 0 {
                FILE_ATTRIBUTE_ARCHIVE
            } else {
                clean_new
            }
        } else {
            node.attributes | clean_new | FILE_ATTRIBUTE_ARCHIVE
        };
        node.last_access_time = now;
        node.last_write_time = now;
        node.change_time = now;
        Ok(node.to_file_info())
    }

    fn cleanup(
        &self,
        context: &Self::FileContext,
        _file_name: Option<&FspPath<'_>>,
        flags: CleanupFlags,
    ) {
        if flags.is_empty() {
            return;
        }
        let Ok(mut store) = self.store.write() else {
            return;
        };
        let now = now_filetime();

        if flags.contains(CleanupFlags::DELETE) {
            if context.node_id == ROOT_ID {
                return;
            }
            // Verify directories are empty before final removal
            let can_remove = match store.nodes.get(&context.node_id) {
                Some(Node {
                    kind: NodeKind::Directory { children },
                    ..
                }) => children.is_empty(),
                Some(_) => true,
                None => false,
            };
            if !can_remove {
                return;
            }

            if let Some(removed) = store.nodes.remove(&context.node_id) {
                if let NodeKind::File { data } = &removed.kind {
                    store.used_bytes = store.used_bytes.saturating_sub(data.len() as u64);
                }
                if let Some(parent) = store.nodes.get_mut(&removed.parent_id) {
                    if let NodeKind::Directory { children } = &mut parent.kind {
                        children.retain(|_, (_, cid)| *cid != removed.id);
                    }
                    parent.last_write_time = now;
                    parent.change_time = now;
                }
            }
            return;
        }

        if let Some(node) = store.nodes.get_mut(&context.node_id) {
            if flags.contains(CleanupFlags::SET_ALLOCATION_SIZE) && !node.is_dir() {
                node.allocation_size = round_up_alloc(node.file_size());
            }
            if flags.contains(CleanupFlags::SET_ARCHIVE_BIT) && !node.is_dir() {
                node.attributes |= FILE_ATTRIBUTE_ARCHIVE;
            }
            if flags.contains(CleanupFlags::SET_LAST_ACCESS_TIME) {
                node.last_access_time = now;
            }
            if flags.contains(CleanupFlags::SET_LAST_WRITE_TIME) {
                node.last_write_time = now;
            }
            if flags.contains(CleanupFlags::SET_CHANGE_TIME) {
                node.change_time = now;
            }
        }
    }

    fn read(&self, context: &Self::FileContext, offset: u64, buf: &mut [u8]) -> FspResult<usize> {
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let node = store
            .nodes
            .get(&context.node_id)
            .ok_or(NtStatus::FILE_DELETED)?;
        let NodeKind::File { data } = &node.kind else {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        };

        if offset >= data.len() as u64 {
            return Ok(0); // Bridge converts Ok(0) on non-empty buffer to STATUS_END_OF_FILE
        }
        let start = offset as usize;
        let count = (data.len() - start).min(buf.len());
        buf[..count].copy_from_slice(&data[start..start + count]);
        Ok(count)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        mode: WriteMode,
        buf: &[u8],
    ) -> FspResult<(usize, FileInfo)> {
        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;

        let (cur_len, total_cap, used_cap) = {
            let node = store
                .nodes
                .get(&context.node_id)
                .ok_or(NtStatus::FILE_DELETED)?;
            if node.is_dir() {
                return Err(NtStatus::FILE_IS_A_DIRECTORY);
            }
            (node.file_size(), store.total_bytes, store.used_bytes)
        };

        let start_offset = if mode.write_to_eof {
            cur_len
        } else {
            mode.offset
        };

        let write_len = if mode.constrained_io {
            if start_offset >= cur_len {
                return Ok((
                    0,
                    store.nodes[&context.node_id].to_file_info(),
                ));
            }
            buf.len().min((cur_len - start_offset) as usize)
        } else {
            buf.len()
        };

        let end_offset = start_offset
            .checked_add(write_len as u64)
            .ok_or(NtStatus::DISK_FULL)?;
        let growth = end_offset.saturating_sub(cur_len);
        if used_cap.saturating_add(growth) > total_cap {
            return Err(NtStatus::DISK_FULL);
        }

        let now = now_filetime();
        store.used_bytes = used_cap.saturating_add(growth);

        let node = store
            .nodes
            .get_mut(&context.node_id)
            .ok_or(NtStatus::FILE_DELETED)?;
        if let NodeKind::File { data } = &mut node.kind {
            let end_usize = end_offset as usize;
            if end_usize > data.len() {
                data.resize(end_usize, 0);
            }
            let start_usize = start_offset as usize;
            data[start_usize..start_usize + write_len].copy_from_slice(&buf[..write_len]);
        }

        if end_offset > node.allocation_size {
            node.allocation_size = round_up_alloc(end_offset);
        }
        node.attributes |= FILE_ATTRIBUTE_ARCHIVE;
        node.last_write_time = now;
        node.change_time = now;

        Ok((write_len, node.to_file_info()))
    }

    fn get_file_info(&self, context: &Self::FileContext) -> FspResult<FileInfo> {
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let node = store
            .nodes
            .get(&context.node_id)
            .ok_or(NtStatus::FILE_DELETED)?;
        Ok(node.to_file_info())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        update: BasicInfoUpdate,
    ) -> FspResult<FileInfo> {
        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let node = store
            .nodes
            .get_mut(&context.node_id)
            .ok_or(NtStatus::FILE_DELETED)?;

        if let Some(attrs) = update.file_attributes {
            if node.is_dir() {
                node.attributes = (attrs & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_DIRECTORY;
            } else {
                node.attributes = attrs & !FILE_ATTRIBUTE_DIRECTORY;
            }
        }
        if let Some(t) = update.creation_time {
            node.creation_time = t;
        }
        if let Some(t) = update.last_access_time {
            node.last_access_time = t;
        }
        if let Some(t) = update.last_write_time {
            node.last_write_time = t;
        }
        if let Some(t) = update.change_time {
            node.change_time = t;
        } else {
            node.change_time = now_filetime();
        }

        Ok(node.to_file_info())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
    ) -> FspResult<FileInfo> {
        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let (cur_len, total_cap, used_cap) = {
            let node = store
                .nodes
                .get(&context.node_id)
                .ok_or(NtStatus::FILE_DELETED)?;
            if node.is_dir() {
                return Err(NtStatus::FILE_IS_A_DIRECTORY);
            }
            (node.file_size(), store.total_bytes, store.used_bytes)
        };

        if set_allocation_size {
            let new_alloc = round_up_alloc(new_size);
            if new_size < cur_len {
                let shrink = cur_len - new_size;
                store.used_bytes = used_cap.saturating_sub(shrink);
            }
            let node = store
                .nodes
                .get_mut(&context.node_id)
                .ok_or(NtStatus::FILE_DELETED)?;
            node.allocation_size = new_alloc;
            if let NodeKind::File { data } = &mut node.kind {
                if (new_size as usize) < data.len() {
                    data.truncate(new_size as usize);
                }
            }
            node.change_time = now_filetime();
            return Ok(node.to_file_info());
        }

        if new_size > cur_len {
            let growth = new_size - cur_len;
            if used_cap.saturating_add(growth) > total_cap {
                return Err(NtStatus::DISK_FULL);
            }
            store.used_bytes = used_cap.saturating_add(growth);
        } else {
            store.used_bytes = used_cap.saturating_sub(cur_len - new_size);
        }

        let now = now_filetime();
        let node = store
            .nodes
            .get_mut(&context.node_id)
            .ok_or(NtStatus::FILE_DELETED)?;
        if let NodeKind::File { data } = &mut node.kind {
            data.resize(new_size as usize, 0);
        }
        if new_size > node.allocation_size {
            node.allocation_size = round_up_alloc(new_size);
        }
        node.last_write_time = now;
        node.change_time = now;
        Ok(node.to_file_info())
    }

    fn can_delete(&self, context: &Self::FileContext, _path: &FspPath<'_>) -> FspResult<()> {
        if context.node_id == ROOT_ID {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let node = store
            .nodes
            .get(&context.node_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;

        if (node.attributes & FILE_ATTRIBUTE_READONLY) != 0 {
            return Err(NtStatus::CANNOT_DELETE);
        }
        if let NodeKind::Directory { children } = &node.kind {
            if !children.is_empty() {
                return Err(NtStatus::DIRECTORY_NOT_EMPTY);
            }
        }
        Ok(())
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        old_path: &FspPath<'_>,
        new_path: &FspPath<'_>,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        if context.node_id == ROOT_ID || old_path.is_root() || new_path.is_root() {
            return Err(NtStatus::ACCESS_DENIED);
        }

        let mut store = self.store.write().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let src_id = store.resolve_path(old_path)?;
        let src_is_dir = store
            .nodes
            .get(&src_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?
            .is_dir();
        let old_parent_id = store.nodes[&src_id].parent_id;

        let (new_parent_id, new_leaf) = store.resolve_parent_and_leaf(new_path)?;
        if src_is_dir && store.is_ancestor(src_id, new_parent_id) {
            return Err(NtStatus::INVALID_PARAMETER);
        }

        let new_key = CaseFoldKey::new(&new_leaf);
        let existing_dst = match &store.nodes[&new_parent_id].kind {
            NodeKind::Directory { children } => children.get(&new_key).map(|(_, id)| *id),
            NodeKind::File { .. } => return Err(NtStatus::NOT_A_DIRECTORY),
        };

        let now = now_filetime();

        // Case-only rename onto the exact same node (e.g., `notes.txt` -> `NOTES.TXT`)
        if existing_dst == Some(src_id) {
            if let Some(parent) = store.nodes.get_mut(&new_parent_id) {
                if let NodeKind::Directory { children } = &mut parent.kind {
                    children.insert(new_key, (new_leaf, src_id));
                }
                parent.last_write_time = now;
                parent.change_time = now;
            }
            if let Some(src) = store.nodes.get_mut(&src_id) {
                src.change_time = now;
            }
            return Ok(());
        }

        // Destination collision with another node
        if let Some(dst_id) = existing_dst {
            if !replace_if_exists {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            let dst_node = store
                .nodes
                .get(&dst_id)
                .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            if src_is_dir || dst_node.is_dir() || (dst_node.attributes & FILE_ATTRIBUTE_READONLY) != 0
            {
                return Err(NtStatus::ACCESS_DENIED);
            }
            if let Some(removed_dst) = store.nodes.remove(&dst_id) {
                if let NodeKind::File { data } = &removed_dst.kind {
                    store.used_bytes = store.used_bytes.saturating_sub(data.len() as u64);
                }
            }
        }

        // Detach from old parent
        if let Some(old_parent) = store.nodes.get_mut(&old_parent_id) {
            if let NodeKind::Directory { children } = &mut old_parent.kind {
                children.retain(|_, (_, cid)| *cid != src_id);
            }
            old_parent.last_write_time = now;
            old_parent.change_time = now;
        }

        // Attach to new parent
        if let Some(new_parent) = store.nodes.get_mut(&new_parent_id) {
            if let NodeKind::Directory { children } = &mut new_parent.kind {
                children.insert(new_key, (new_leaf, src_id));
            }
            new_parent.last_write_time = now;
            new_parent.change_time = now;
        }

        if let Some(src) = store.nodes.get_mut(&src_id) {
            src.parent_id = new_parent_id;
            src.change_time = now;
        }

        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        req: &mut DirReadRequest<'_>,
    ) -> FspResult<u32> {
        context.dir_buffer.serve(req, |writer| {
            let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
            let dir_node = store
                .nodes
                .get(&context.node_id)
                .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            let NodeKind::Directory { children } = &dir_node.kind else {
                return Err(NtStatus::NOT_A_DIRECTORY);
            };

            if context.node_id != ROOT_ID {
                let self_info = dir_node.to_file_info();
                if !writer.push_str(".", &self_info)? {
                    return Ok(());
                }
                let parent_info = store
                    .nodes
                    .get(&dir_node.parent_id)
                    .map_or(self_info, Node::to_file_info);
                if !writer.push_str("..", &parent_info)? {
                    return Ok(());
                }
            }

            for (display_name, child_id) in children.values() {
                if let Some(child_node) = store.nodes.get(child_id) {
                    if !writer.push_str(display_name, &child_node.to_file_info())? {
                        break;
                    }
                }
            }
            Ok(())
        })
    }

    fn get_dir_info_by_name(
        &self,
        parent_context: &Self::FileContext,
        child_name: &FspPath<'_>,
    ) -> FspResult<DirEntry> {
        let query = child_name.to_utf8()?;
        let store = self.store.read().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let dir_node = store
            .nodes
            .get(&parent_context.node_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let NodeKind::Directory { children } = &dir_node.kind else {
            return Err(NtStatus::NOT_A_DIRECTORY);
        };

        let (preserved_name, child_id) = children
            .get(&CaseFoldKey::new(&query))
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let child_node = store
            .nodes
            .get(child_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        Ok(DirEntry::new(preserved_name, child_node.to_file_info()))
    }
}

/// Runs a full end-to-end OS filesystem verification suite against a live mounted drive letter.
fn run_self_test() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== VeloMount / winfsp-dl Live Mount Self-Test ===");
    let api = winfsp_dl::winfsp_api()?;
    let (maj, min) = api.runtime_version()?;
    println!(
        "[1/8] Loaded WinFsp runtime v{maj}.{min} from {}",
        api.dll_path().display()
    );

    let options = MountOptions::network("velomount", "memfs").with_file_system_name("VeloMemFS");
    let mut host = FileSystemHost::new(MemFs::new(DEFAULT_CAPACITY_BYTES, "VeloMem"), options)?;
    let mp = host.mount(None)?; // Auto-select available drive letter (e.g. Z:)
    let root = PathBuf::from(format!("{mp}\\"));
    println!("[2/8] Mounted WinFsp.Net (\\\\velomount\\memfs) at {}", root.display());

    // 1. Verify seeded README.txt and root enumeration
    let readme_path = root.join("README.txt");
    let seeded_text = fs::read_to_string(&readme_path)?;
    assert!(seeded_text.contains("VeloMount MemFS"));
    let root_entries: Vec<String> = fs::read_dir(&root)?
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(root_entries, vec!["README.txt"]);
    println!("[3/8] Verified root listing & seeded README.txt read");

    // 2. Directory creation (nested)
    let work_dir = root.join("Projects").join("Alpha");
    fs::create_dir_all(&work_dir)?;
    assert!(work_dir.is_dir());
    println!("[4/8] Verified nested folder creation: {}", work_dir.display());

    // 3. File copy, random write, append, and truncation
    let copied_path = work_dir.join("CopiedReadme.txt");
    let copied_bytes = fs::copy(&readme_path, &copied_path)?;
    assert_eq!(copied_bytes as usize, seeded_text.len());

    let data_path = work_dir.join("Payload.bin");
    {
        let mut f = File::create(&data_path)?;
        let pattern: Vec<u8> = (0u32..16_384).map(|i| (i % 251) as u8).collect();
        f.write_all(&pattern)?;
        f.seek(SeekFrom::Start(100))?;
        f.write_all(b"PATCHED_AT_100")?;
        f.flush()?;
    }
    {
        // Case-insensitive lookup test (`payload.BIN` vs `Payload.bin`)
        let ci_path = work_dir.join("payload.BIN");
        let mut buf = Vec::new();
        File::open(&ci_path)?.read_to_end(&mut buf)?;
        assert_eq!(buf.len(), 16_384);
        assert_eq!(&buf[100..114], b"PATCHED_AT_100");
    }
    {
        // Truncation / resize via set_len
        let f = OpenOptions::new().write(true).open(&data_path)?;
        f.set_len(512)?;
    }
    assert_eq!(fs::metadata(&data_path)?.len(), 512);
    println!("[5/8] Verified file copy, 16 KiB random read/write, case-insensitive open, and resize");

    // 4. Case-only rename, cross-folder atomic rename, and replace-if-exists rename
    let case_renamed = work_dir.join("PAYLOAD.bin");
    fs::rename(&data_path, &case_renamed)?;
    let dir_names: Vec<String> = fs::read_dir(&work_dir)?
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        dir_names.contains(&"PAYLOAD.bin".to_string()),
        "case-preserved rename missing in {dir_names:?}"
    );

    let archive_dir = root.join("Archive");
    fs::create_dir(&archive_dir)?;
    let moved_target = archive_dir.join("FinalPayload.bin");
    fs::rename(&case_renamed, &moved_target)?;
    assert!(!case_renamed.exists());
    assert_eq!(fs::metadata(&moved_target)?.len(), 512);

    // Overwrite existing file via rename (`MoveFileExW(MOVEFILE_REPLACE_EXISTING)`)
    fs::rename(&copied_path, &moved_target)?;
    assert!(!copied_path.exists());
    assert_eq!(fs::metadata(&moved_target)?.len(), seeded_text.len() as u64);
    println!("[6/8] Verified case-only rename, cross-folder move, and atomic overwrite rename");

    // 5. Korean/Unicode filenames, 350-file DirBuffer Marker pagination, and Read-Only guard
    let unicode_dir = root.join("한글 폴더 테스트");
    fs::create_dir(&unicode_dir)?;
    let unicode_file = unicode_dir.join("보고서_초안_2026.txt");
    fs::write(&unicode_file, "UTF-16 네이티브 직결 한글 입출력 정상 동작 확인!")?;
    assert_eq!(
        fs::read_to_string(&unicode_file)?,
        "UTF-16 네이티브 직결 한글 입출력 정상 동작 확인!"
    );

    // Read-only attribute -> STATUS_CANNOT_DELETE guard -> clear read-only -> delete
    let mut perms = fs::metadata(&unicode_file)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&unicode_file, perms.clone())?;
    assert!(
        fs::remove_file(&unicode_file).is_err(),
        "read-only file deletion must be blocked by can_delete"
    );
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&unicode_file, perms)?;
    fs::remove_file(&unicode_file)?;
    fs::remove_dir(&unicode_dir)?;

    // Multi-page directory enumeration (350 entries forcing non-NULL Marker pagination)
    let bulk_dir = root.join("BulkPagination");
    fs::create_dir(&bulk_dir)?;
    for idx in 0..350u32 {
        let p = bulk_dir.join(format!("entry_{idx:04}_테스트.dat"));
        fs::write(&p, format!("item-{idx}"))?;
    }
    let enumerated_count = fs::read_dir(&bulk_dir)?.count();
    assert_eq!(enumerated_count, 350, "DirBuffer pagination must return all 350 files");
    // Single-file GetDirInfoByName probe inside 350-file directory + negative desktop.ini probe
    assert!(bulk_dir.join("entry_0199_테스트.dat").is_file());
    assert!(!bulk_dir.join("desktop.ini").exists());
    fs::remove_dir_all(&bulk_dir)?;

    // 6. Non-empty directory deletion rejection + 2-phase file & folder deletion
    assert!(
        fs::remove_dir(&archive_dir).is_err(),
        "deleting a non-empty directory must fail"
    );
    fs::remove_file(&moved_target)?;
    assert!(!moved_target.exists());
    fs::remove_dir(&archive_dir)?;
    assert!(!archive_dir.exists());
    fs::remove_dir_all(root.join("Projects"))?;
    assert!(!root.join("Projects").exists());
    println!("[7/8] Verified Korean UTF-16, 350-file pagination, ReadOnly guard, and 2-phase deletion");

    // 7. Clean unmount of WinFsp.Net + quick WinFsp.Disk mount/unmount smoke check
    host.unmount();
    assert!(!root.exists(), "mount point should disappear after unmount");

    let mut disk_host = FileSystemHost::new(
        MemFs::new(DEFAULT_CAPACITY_BYTES, "VeloDisk"),
        MountOptions::disk().with_file_system_name("VeloMemFS"),
    )?;
    let disk_mp = disk_host.mount(None)?;
    let disk_root = PathBuf::from(format!("{disk_mp}\\"));
    assert!(disk_root.join("README.txt").is_file());
    disk_host.unmount();
    assert!(!disk_root.exists());
    println!("[8/8] Cleanly unmounted {mp} (Net) & {disk_mp} (Disk) — ALL SELF-TESTS PASSED!");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-test") {
        return run_self_test();
    }

    let mut disk_mode = false;
    let mut mount_point: Option<String> = None;
    let mut hold_seconds: Option<u64> = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--disk" => disk_mode = true,
            "--hold-seconds" => {
                if let Some(val) = iter.next() {
                    hold_seconds = Some(val.parse()?);
                }
            }
            other => mount_point = Some(other.to_string()),
        }
    }

    let options = if disk_mode {
        MountOptions::disk().with_file_system_name("VeloMemFS")
    } else {
        MountOptions::network("velomount", "memfs").with_file_system_name("VeloMemFS")
    };

    let mut host = FileSystemHost::new(MemFs::new(DEFAULT_CAPACITY_BYTES, "VeloMem"), options)?;
    let actual_mp = host.mount(mount_point.as_deref())?;

    println!("Mounted VeloMount MemFS at {actual_mp}\\");
    if let Some(secs) = hold_seconds {
        println!("Holding mount open for {secs} seconds...");
        std::thread::sleep(std::time::Duration::from_secs(secs));
    } else {
        println!("Press ENTER to unmount and exit...");
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }

    host.unmount();
    println!("Unmounted {actual_mp}\\ cleanly.");
    Ok(())
}
