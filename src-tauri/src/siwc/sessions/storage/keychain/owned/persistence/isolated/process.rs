//! Test-owner supplied authority crosses stdin, never recovered from a journal or exposed by IPC.
use super::*;
use crate::siwc::sessions::storage::isolated_test_storage::StorageTicket;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super::super) struct Transfer {
    storage: StorageTicket,
    binding: Binding,
    key: Zeroizing<Vec<u8>>,
    minimum_epoch: u64,
}
impl IsolatedOwnership {
    pub(in super::super::super) fn coordinated(
        binding: Binding,
    ) -> Result<(Self, Transfer), Error> {
        let mut provider = Self::new(binding)?;
        provider.lease = Some(
            provider
                .storage
                .lock_process()
                .map_err(|_| Error::Unavailable)?,
        );
        // Replace the newly generated synthetic key with one explicitly transferable by the test owner.
        let mut key = Zeroizing::new(vec![0u8; 32]);
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| Error::Unavailable)?;
        provider.key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        provider.commit(0, &BTreeMap::new())?;
        let transfer = Transfer {
            storage: provider
                .lease
                .as_ref()
                .unwrap()
                .ticket(&provider.storage)
                .map_err(|_| Error::Unavailable)?,
            binding: provider.binding.clone(),
            key,
            minimum_epoch: 1,
        };
        Ok((provider, transfer))
    }
    pub(in super::super::super) fn resume(transfer: &Transfer) -> Result<Self, Error> {
        Self::validate_binding(&transfer.binding)?;
        if transfer.key.len() != 32 || transfer.minimum_epoch == 0 {
            return Err(Error::Quarantined);
        }
        let (storage, lease) =
            TestStorage::reopen(&transfer.storage).map_err(|_| Error::Unavailable)?;
        let storage = Arc::new(storage);
        // Read only inside the exclusive process lease. No authority is derived from these bytes.
        let bytes = storage
            .read()
            .map_err(|_| Error::Quarantined)?
            .ok_or(Error::Quarantined)?;
        let image: Image = serde_json::from_slice(&bytes).map_err(|_| Error::Quarantined)?;
        if image.epoch < transfer.minimum_epoch {
            return Err(Error::Conflict);
        }
        let provider = Self {
            binding: transfer.binding.clone(),
            lease: Some(lease),
            process_recovery: true,
            gate: Mutex::new(()),
            commit_lock: Mutex::new(()),
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &transfer.key),
            epoch: std::sync::atomic::AtomicU64::new(image.epoch),
            storage,
            fail_at_epoch: Mutex::new(None),
        };
        let evidence = provider.load(true)?; // MAC, schema, account/policy and scope validation.
        let mut entries = evidence.entries;
        for entry in entries.values_mut() {
            if entry.state == State::Owned {
                entry.state = State::CleanupOnly;
            }
        }
        provider.commit(evidence.epoch, &entries)?; // Claim a fresh epoch before returning any authority.
        Ok(provider)
    }
}

#[cfg(test)]
mod tests;
