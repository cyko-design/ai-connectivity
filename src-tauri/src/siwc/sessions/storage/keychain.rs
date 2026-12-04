//! Inactive native adapter. No Security.framework entry point is reachable or implemented here.
//! Explicit exclusive-create/owned-reference contracts are exercised only by injected test transports.
use super::*;
mod owned;
#[cfg(test)]
mod tests;
const OPERATIONS_ENABLED: bool = false;
pub(super) struct MacKeychain;
impl MacKeychain {
    fn guard(&self) -> Result<(), SessionError> {
        if !OPERATIONS_ENABLED {
            return Err(SessionError::StorageUnavailable);
        }
        // Owner approval and a reviewed OS transport are still absent. A flag alone cannot enable this adapter.
        Err(SessionError::StorageUnavailable)
    }
}
impl CredentialBackend for MacKeychain {
    fn read(&self, _: &'static str) -> Result<Option<Zeroizing<Vec<u8>>>, SessionError> {
        self.guard()?;
        Err(SessionError::StorageUnavailable)
    }
    fn replace(&self, _: &'static str, _: Zeroizing<Vec<u8>>) -> Result<(), SessionError> {
        // This legacy key-only interface cannot prove exclusive creation or owned replacement. Never upsert.
        self.guard()?;
        Err(SessionError::InvalidSession)
    }
    fn delete(&self, _: &'static str) -> Result<(), SessionError> {
        self.guard()?;
        Err(SessionError::StorageUnavailable)
    }
}
