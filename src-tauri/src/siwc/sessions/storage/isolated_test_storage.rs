//! Filesystem storage confined to a newly created private temporary directory. Synthetic metadata only.
use super::*;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
const MAX_IMAGE: usize = 32 * 1024;
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Identity {
    dev: u64,
    ino: u64,
    uid: u32,
}
fn identity(meta: &std::fs::Metadata) -> Identity {
    Identity {
        dev: meta.dev(),
        ino: meta.ino(),
        uid: meta.uid(),
    }
}
pub(super) struct TestStorage {
    directory: PathBuf,
    root: Identity,
    owned: Mutex<Option<Identity>>,
    pub(super) retain_on_drop: AtomicBool,
    pub(super) fail_before_rename: AtomicBool,
    pub(super) fail_after_rename: AtomicBool,
}
impl TestStorage {
    pub(super) fn new() -> Result<Self, SessionError> {
        let directory = std::env::temp_dir().join(format!(
            "siwc-synthetic-recovery-{}",
            random_value().map_err(|_| SessionError::Unavailable)?
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| SessionError::StorageUnavailable)?;
        let root = identity(
            &fs::symlink_metadata(&directory).map_err(|_| SessionError::StorageUnavailable)?,
        );
        Ok(Self {
            directory,
            root,
            owned: Mutex::new(None),
            retain_on_drop: AtomicBool::new(false),
            fail_before_rename: AtomicBool::new(false),
            fail_after_rename: AtomicBool::new(false),
        })
    }
    fn path(&self) -> PathBuf {
        self.directory.join("ownership-journal.json")
    }
    fn check_root(&self) -> Result<(), SessionError> {
        let meta =
            fs::symlink_metadata(&self.directory).map_err(|_| SessionError::StorageUnavailable)?;
        if !meta.is_dir() || identity(&meta) != self.root || meta.mode() & 0o777 != 0o700 {
            return Err(SessionError::StorageUnavailable);
        }
        Ok(())
    }
    pub(super) fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SessionError> {
        self.check_root()?;
        let owned = *self
            .owned
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let meta = match fs::symlink_metadata(self.path()) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && owned.is_none() => {
                return Ok(None)
            }
            Err(_) => return Err(SessionError::StorageUnavailable),
        };
        if !meta.is_file()
            || Some(identity(&meta)) != owned
            || meta.uid() != self.root.uid
            || meta.mode() & 0o777 != 0o600
            || meta.nlink() != 1
            || meta.len() > MAX_IMAGE as u64
        {
            return Err(SessionError::StorageUnavailable);
        }
        let file = File::open(self.path()).map_err(|_| SessionError::StorageUnavailable)?;
        if identity(
            &file
                .metadata()
                .map_err(|_| SessionError::StorageUnavailable)?,
        ) != identity(&meta)
        {
            return Err(SessionError::StorageUnavailable);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        file.take((MAX_IMAGE + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| SessionError::StorageUnavailable)?;
        if bytes.len() > MAX_IMAGE {
            return Err(SessionError::InvalidSession);
        }
        Ok(Some(bytes))
    }
    pub(super) fn write(&self, bytes: &[u8]) -> Result<(), SessionError> {
        if bytes.len() > MAX_IMAGE {
            return Err(SessionError::InvalidSession);
        }
        self.read()?; // Refuse missing/replaced/weakly protected existing records before replacement.
        let scratch = self.directory.join(format!(
            "checkpoint-{}",
            random_value().map_err(|_| SessionError::Unavailable)?
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&scratch)
            .map_err(|_| SessionError::StorageUnavailable)?;
        let created = identity(
            &file
                .metadata()
                .map_err(|_| SessionError::StorageUnavailable)?,
        );
        let result = (|| {
            file.write_all(bytes)
                .map_err(|_| SessionError::StorageUnavailable)?;
            file.sync_all()
                .map_err(|_| SessionError::StorageUnavailable)?;
            if self.fail_before_rename.load(Ordering::Acquire) {
                return Err(SessionError::StorageUnavailable);
            }
            self.check_root()?;
            fs::rename(&scratch, self.path()).map_err(|_| SessionError::StorageUnavailable)?;
            *self
                .owned
                .lock()
                .map_err(|_| SessionError::StorageUnavailable)? = Some(created);
            if self.fail_after_rename.load(Ordering::Acquire) {
                return Err(SessionError::StorageUnavailable);
            }
            File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| SessionError::StorageUnavailable)
        })();
        // Only this invocation's exact newly-created scratch inode is eligible for removal.
        if fs::symlink_metadata(&scratch)
            .is_ok_and(|meta| identity(&meta) == created && meta.is_file())
        {
            let _ = fs::remove_file(&scratch);
        }
        result
    }
    pub(super) fn teardown(&self) -> Result<(), SessionError> {
        self.check_root()?;
        let owned = *self
            .owned
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        match fs::symlink_metadata(self.path()) {
            Ok(meta) if meta.is_file() && Some(identity(&meta)) == owned => {
                fs::remove_file(self.path()).map_err(|_| SessionError::StorageUnavailable)?;
            }
            Ok(_) => return Err(SessionError::StorageUnavailable),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SessionError::StorageUnavailable),
        }
        // No recursive deletion or directory enumeration; unrelated contents prevent removal.
        fs::remove_dir(&self.directory).map_err(|_| SessionError::StorageUnavailable)
    }
    #[cfg(test)]
    pub(super) fn overwrite_fixture(&self, bytes: &[u8]) {
        fs::write(self.path(), bytes).unwrap();
    }
    #[cfg(test)]
    pub(super) fn journal_path(&self) -> PathBuf {
        self.path()
    }
}
impl Drop for TestStorage {
    fn drop(&mut self) {
        if !self.retain_on_drop.load(Ordering::Acquire) {
            let _ = self.teardown();
        }
    }
}

mod process;
pub(super) use process::{ProcessLease, StorageTicket};
