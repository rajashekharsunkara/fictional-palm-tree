//! Linux disposable prototype. One fixed-size external record per canonical workspace.
//! This detects disagreement, not a hostile owner or restoration of every copy.
use super::{unavailable, FileLockGuard, StorageError};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) struct Anchor {
    locked: FileLockGuard,
    workspace: PathBuf,
    directory: PathBuf,
    name: PathBuf,
    identity: [u8; 32],
}

fn root_id(root: &Path) -> io::Result<[u8; 32]> {
    let meta = root.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(io::Error::other("workspace identity unavailable"));
    }
    let mut identity = Sha256::new();
    identity.update(b"cc-head-v1\0");
    identity.update(meta.dev().to_le_bytes());
    identity.update(meta.ino().to_le_bytes());
    identity.update(root.as_os_str().as_encoded_bytes());
    Ok(identity.finalize().into())
}

fn check_dir(path: &Path, private: bool) -> Result<(), StorageError> {
    let meta = path.symlink_metadata()?;
    // SAFETY: geteuid takes no arguments and cannot fail.
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & (if private { 0o077 } else { 0o022 }) != 0
    {
        return Err(unavailable());
    }
    Ok(())
}

impl Anchor {
    pub(super) fn acquire(root: &Path, exclusive: bool) -> Result<Self, StorageError> {
        let workspace = root.canonicalize()?;
        let config = cc_core::default_config_dir().map_err(|_| unavailable())?;
        // Reject ambiguous paths before creating anything, including symlink ancestors.
        if !config.is_absolute()
            || config.starts_with(&workspace)
            || config
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(unavailable());
        }
        for parent in config.ancestors().skip(1) {
            match parent.symlink_metadata() {
                Ok(m) if m.is_dir() => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                _ => return Err(unavailable()),
            }
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config)?;
        check_dir(&config, false)?;
        let directory = config.join("cc-heads-v1");
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => File::open(&config)?.sync_all()?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        check_dir(&directory, true)?;
        let identity = root_id(&workspace)?;
        let path_hash = Sha256::digest(workspace.as_os_str().as_encoded_bytes());
        let name = directory.join(format!("{path_hash:x}"));
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&name)?;
        let meta = file.metadata()?;
        // SAFETY: geteuid takes no arguments and cannot fail.
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
        {
            return Err(unavailable());
        }
        crate::lock_file(&file, exclusive)?;
        let head = Self {
            locked: FileLockGuard { file },
            workspace,
            directory,
            name,
            identity,
        };
        head.check_binding()?;
        Ok(head)
    }

    fn check_binding(&self) -> Result<(), StorageError> {
        let held = self.locked.file.metadata()?;
        let named = self.name.symlink_metadata()?;
        check_dir(&self.directory, true)?;
        if !named.is_file()
            || held.dev() != named.dev()
            || held.ino() != named.ino()
            || held.nlink() != 1
            || held.mode() & 0o077 != 0
            || root_id(&self.workspace)? != self.identity
        {
            return Err(unavailable());
        }
        Ok(())
    }

    fn value(&self, local: &[u8]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(self.identity);
        digest.update(local);
        digest.finalize().into()
    }

    pub(super) fn verify(&self, local: Option<&[u8]>) -> Result<(), StorageError> {
        self.check_binding()?;
        let file = &self.locked.file;
        let size = file.metadata()?.len();
        match local {
            None if size == 0 => Ok(()),
            Some(local) if size == 32 => {
                let mut bytes = [0; 32];
                file.read_exact_at(&mut bytes, 0)?;
                if bytes != self.value(local) {
                    return Err(unavailable());
                }
                Ok(())
            }
            _ => Err(unavailable()),
        }
    }

    pub(super) fn publish(&self, local: &[u8]) -> Result<(), StorageError> {
        self.check_binding()?;
        let file = &self.locked.file;
        file.write_all_at(&self.value(local), 0)?;
        file.sync_all()?;
        File::open(&self.directory)?.sync_all()?;
        self.verify(Some(local))
    }
}

pub(super) struct Locks {
    pub(super) local: FileLockGuard,
    pub(super) anchor: Anchor,
}
