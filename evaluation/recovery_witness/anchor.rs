//! Only for the offline Linux guest. The supervisor provisions the only endpoint.
use super::{unavailable, FileLockGuard, StorageError};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::MetadataExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) struct Anchor {
    peer: UnixStream,
    root: PathBuf,
    identity: [u8; 32],
    previous: [u8; 40],
    exclusive: bool,
}

fn binding(root: &Path) -> Result<[u8; 32], StorageError> {
    let m = root.symlink_metadata()?;
    if !m.is_dir() {
        return Err(unavailable());
    }
    let mut h = Sha256::new();
    h.update(b"cc-witness-v1\0");
    h.update(m.dev().to_le_bytes());
    h.update(m.ino().to_le_bytes());
    h.update(root.as_os_str().as_encoded_bytes());
    Ok(h.finalize().into())
}

fn authenticate(peer: &UnixStream) -> Result<(), StorageError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let mut len = size;
    // SAFETY: the live socket, initialized credentials and size are valid for this call.
    let status = unsafe {
        libc::getsockopt(
            peer.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if status != 0 || len != size || cred.uid != 1 {
        return Err(unavailable());
    }
    Ok(())
}

impl Anchor {
    pub(super) fn acquire(root: &Path, exclusive: bool) -> Result<Self, StorageError> {
        let root = root.canonicalize()?;
        let identity = binding(&root)?;
        let mut peer =
            UnixStream::connect("/run/cc-service/head.sock").map_err(|_| unavailable())?;
        authenticate(&peer)?;
        let bound = Some(Duration::from_secs(5));
        peer.set_read_timeout(bound)?;
        peer.set_write_timeout(bound)?;
        peer.write_all(&identity).map_err(|_| unavailable())?;
        let mut previous = [0; 40];
        peer.read_exact(&mut previous).map_err(|_| unavailable())?;
        Ok(Self {
            peer,
            root,
            identity,
            previous,
            exclusive,
        })
    }

    pub(super) fn verify(&self, local: Option<&[u8]>) -> Result<(), StorageError> {
        if binding(&self.root)? != self.identity {
            return Err(unavailable());
        }
        match local {
            None if self.previous == [0; 40] => Ok(()),
            Some(d) if self.previous[..8] != [0; 8] && self.previous[8..] == *d => Ok(()),
            _ => Err(unavailable()),
        }
    }

    pub(super) fn publish(&self, local: &[u8]) -> Result<(), StorageError> {
        if !self.exclusive || local.len() != 32 || binding(&self.root)? != self.identity {
            return Err(unavailable());
        }
        let mut socket = &self.peer;
        let mut packet = [0u8; 72];
        packet[..40].copy_from_slice(&self.previous);
        packet[40..].copy_from_slice(local);
        socket.write_all(&packet).map_err(|_| unavailable())?;
        let mut ack = [0; 40];
        socket.read_exact(&mut ack).map_err(|_| unavailable())?;
        let n = u64::from_be_bytes(self.previous[..8].try_into().map_err(|_| unavailable())?);
        if n.checked_add(1).map(u64::to_be_bytes)
            != Some(ack[..8].try_into().map_err(|_| unavailable())?)
            || ack[8..] != *local
            || binding(&self.root)? != self.identity
        {
            return Err(unavailable());
        }
        Ok(())
    }
}

pub(super) struct Locks {
    pub(super) local: FileLockGuard,
    pub(super) anchor: Anchor,
}
