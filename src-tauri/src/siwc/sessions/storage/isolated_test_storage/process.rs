//! Cooperative process exclusion for disposable synthetic fixtures. No production path importer.
use super::*;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct StorageTicket {
    directory: PathBuf,
    root: Identity,
    lock: Identity,
}
pub(in super::super) struct ProcessLease {
    file: File,
    identity: Identity,
}
impl Drop for ProcessLease {
    fn drop(&mut self) {
        // Release explicitly before closing: another test thread may briefly fork with the
        // descriptor before exec closes it. No authority survives this provider's lifetime.
        let _ = self.file.unlock();
    }
}
fn private_file(meta: &fs::Metadata) -> bool {
    meta.is_file() && meta.mode() & 0o777 == 0o600 && meta.nlink() == 1
}
impl TestStorage {
    pub(in super::super) fn lock_process(&self) -> Result<ProcessLease, SessionError> {
        self.check_root()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.directory.join("process-lease"))
            .map_err(|_| SessionError::StorageUnavailable)?;
        let lease = ProcessLease {
            identity: identity(
                &file
                    .metadata()
                    .map_err(|_| SessionError::StorageUnavailable)?,
            ),
            file,
        };
        lease
            .file
            .try_lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        lease.validate(self)?;
        Ok(lease)
    }
    // Only a trusted test-owner capability may supply these identities; never use a disk receipt.
    pub(in super::super) fn reopen(
        ticket: &StorageTicket,
    ) -> Result<(Self, ProcessLease), SessionError> {
        if ticket.directory.parent() != Some(std::env::temp_dir().as_path())
            || !ticket
                .directory
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("siwc-synthetic-recovery-"))
        {
            return Err(SessionError::StorageUnavailable);
        }
        let storage = Self {
            directory: ticket.directory.clone(),
            root: ticket.root,
            owned: Mutex::new(None),
            retain_on_drop: AtomicBool::new(true),
            fail_before_rename: AtomicBool::new(false),
            fail_after_rename: AtomicBool::new(false),
        };
        storage.check_root()?;
        let path = storage.directory.join("process-lease");
        let meta = fs::symlink_metadata(&path).map_err(|_| SessionError::StorageUnavailable)?;
        if !private_file(&meta) || identity(&meta) != ticket.lock || meta.uid() != ticket.root.uid {
            return Err(SessionError::StorageUnavailable);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| SessionError::StorageUnavailable)?;
        let lease = ProcessLease {
            file,
            identity: ticket.lock,
        };
        lease.validate(&storage)?;
        lease
            .file
            .try_lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        lease.validate(&storage)?;
        let meta =
            fs::symlink_metadata(storage.path()).map_err(|_| SessionError::StorageUnavailable)?;
        if !private_file(&meta) || meta.uid() != ticket.root.uid {
            return Err(SessionError::StorageUnavailable);
        }
        *storage
            .owned
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)? = Some(identity(&meta));
        // The caller must authenticate the image before interpreting or changing any ownership.
        Ok((storage, lease))
    }
}
impl ProcessLease {
    pub(in super::super) fn validate(&self, storage: &TestStorage) -> Result<(), SessionError> {
        storage.check_root()?;
        let meta = fs::symlink_metadata(storage.directory.join("process-lease"))
            .map_err(|_| SessionError::StorageUnavailable)?;
        let opened = self
            .file
            .metadata()
            .map_err(|_| SessionError::StorageUnavailable)?;
        if !private_file(&meta)
            || !private_file(&opened)
            || identity(&meta) != self.identity
            || identity(&opened) != self.identity
            || meta.uid() != storage.root.uid
        {
            return Err(SessionError::StorageUnavailable);
        }
        Ok(())
    }
    pub(in super::super) fn ticket(
        &self,
        storage: &TestStorage,
    ) -> Result<StorageTicket, SessionError> {
        self.validate(storage)?;
        Ok(StorageTicket {
            directory: storage.directory.clone(),
            root: storage.root,
            lock: self.identity,
        })
    }
    pub(in super::super) fn finalize(&self, storage: &TestStorage) -> Result<(), SessionError> {
        self.validate(storage)?;
        // Explicit test-owner hygiene only, after authenticated completion. Never enumerate.
        fs::remove_file(storage.directory.join("process-lease"))
            .map_err(|_| SessionError::StorageUnavailable)
    }
}
