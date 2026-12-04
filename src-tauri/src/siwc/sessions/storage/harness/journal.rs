//! Test-only authenticated journals. Optional isolated filesystem checkpoints; no Keychain operations.
use super::*;
use crate::siwc::sessions::storage::isolated_test_storage::TestStorage;
const MAX_JOURNAL: usize = 16 * 1024;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    addresses: [Address; 2],
    policy: AccessPolicy,
    ownership: Ownership,
}
#[derive(Clone)]
struct Checkpoint {
    generation: u64,
    bytes: Zeroizing<Vec<u8>>,
    tag: Vec<u8>,
}
pub(super) struct MockJournal {
    pub(super) gate: Arc<Mutex<()>>,
    pub(super) addresses: [Address; 2],
    pub(super) api_identity: String,
    key: ring::hmac::Key,
    recovery: Option<Arc<RecoveryRoot>>,
    checkpoint: Mutex<Option<Checkpoint>>,
    // Tests simulate failed durable commits at precise interruption windows.
    pub(super) fail_save: AtomicBool,
    pub(super) fail_on_generation: Mutex<Option<u64>>,
}
// This authority is injected/retained by tests. No key or trust root is written to disk.
pub(super) struct RecoveryRoot {
    key: ring::hmac::Key,
    addresses: [Address; 2],
    api_identity: String,
    gate: Arc<Mutex<()>>,
    generation: std::sync::atomic::AtomicU64,
    pub(super) storage: TestStorage,
}
impl RecoveryRoot {
    #[cfg(test)]
    pub(super) fn rewrite_fixture(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        let bytes = self.storage.read().unwrap().unwrap();
        let mut image: StoredImage = serde_json::from_slice(&bytes).unwrap();
        let payload = Zeroizing::new(URL_SAFE_NO_PAD.decode(image.payload.as_bytes()).unwrap());
        let mut value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        edit(&mut value);
        let payload = Zeroizing::new(serde_json::to_vec(&value).unwrap());
        image.tag = URL_SAFE_NO_PAD.encode(ring::hmac::sign(&self.key, &payload).as_ref());
        image.payload = Zeroizing::new(URL_SAFE_NO_PAD.encode(&payload));
        self.storage
            .write(&Zeroizing::new(serde_json::to_vec(&image).unwrap()))
            .unwrap();
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredImage {
    generation: u64,
    payload: Zeroizing<String>,
    tag: String,
}
impl MockJournal {
    pub(super) fn new(addresses: [Address; 2], api_identity: String) -> Result<Self, SessionError> {
        let mut key = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *key)
            .map_err(|_| SessionError::Unavailable)?;
        Ok(Self {
            gate: Arc::new(Mutex::new(())),
            addresses,
            api_identity,
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*key),
            recovery: None,
            checkpoint: Mutex::new(None),
            fail_save: AtomicBool::new(false),
            fail_on_generation: Mutex::new(None),
        })
    }
    pub(super) fn new_isolated(
        addresses: [Address; 2],
        api_identity: String,
    ) -> Result<Self, SessionError> {
        let mut journal = Self::new(addresses, api_identity)?;
        journal.recovery = Some(Arc::new(RecoveryRoot {
            key: journal.key.clone(),
            addresses: journal.addresses.clone(),
            api_identity: journal.api_identity.clone(),
            gate: Arc::clone(&journal.gate),
            generation: std::sync::atomic::AtomicU64::new(0),
            storage: TestStorage::new()?,
        }));
        Ok(journal)
    }
    pub(super) fn recovery_root(&self) -> Result<Arc<RecoveryRoot>, SessionError> {
        self.recovery
            .as_ref()
            .cloned()
            .ok_or(SessionError::StorageUnavailable)
    }
    pub(super) fn from_root(root: Arc<RecoveryRoot>) -> Result<Self, SessionError> {
        let journal = Self {
            gate: Arc::clone(&root.gate),
            addresses: root.addresses.clone(),
            api_identity: root.api_identity.clone(),
            key: root.key.clone(),
            recovery: Some(root),
            checkpoint: Mutex::new(None),
            fail_save: AtomicBool::new(false),
            fail_on_generation: Mutex::new(None),
        };
        let lease = journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        journal.load_recovery()?;
        drop(lease);
        Ok(journal)
    }
    fn stored(&self) -> Result<Option<Checkpoint>, SessionError> {
        if let Some(root) = &self.recovery {
            let Some(bytes) = root.storage.read()? else {
                if root.generation.load(Ordering::Acquire) != 0 {
                    return Err(SessionError::StorageUnavailable);
                }
                return Ok(None);
            };
            let image: StoredImage =
                serde_json::from_slice(&bytes).map_err(|_| SessionError::InvalidSession)?;
            if image.generation != root.generation.load(Ordering::Acquire) {
                return Err(SessionError::StaleOperation);
            }
            let payload = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(image.payload.as_bytes())
                    .map_err(|_| SessionError::InvalidSession)?,
            );
            let tag = URL_SAFE_NO_PAD
                .decode(image.tag)
                .map_err(|_| SessionError::InvalidSession)?;
            Ok(Some(Checkpoint {
                generation: image.generation,
                bytes: payload,
                tag,
            }))
        } else {
            Ok(self
                .checkpoint
                .lock()
                .map_err(|_| SessionError::StorageUnavailable)?
                .clone())
        }
    }
    pub(super) fn validate(&self, ownership: &Ownership) -> Result<(), SessionError> {
        if !valid_address(&self.addresses[0])
            || !valid_address(&self.addresses[1])
            || self.addresses[0].service != self.addresses[1].service
            || self.addresses[0].account == self.addresses[1].account
        {
            return Err(SessionError::InvalidSession);
        }
        for (account, item) in &ownership.items {
            let address = &self.addresses[if *account == Account::Alpha { 0 } else { 1 }];
            if !valid_owned(item, address) || ownership.uncertain.contains_key(account) {
                return Err(SessionError::InvalidSession);
            }
        }
        if let (Some(a), Some(b)) = (
            ownership.items.get(&Account::Alpha),
            ownership.items.get(&Account::Beta),
        ) {
            if a.receipt == b.receipt {
                return Err(SessionError::InvalidSession);
            }
        }
        Ok(())
    }
    pub(super) fn save(&self, ownership: &mut Ownership) -> Result<(), SessionError> {
        self.validate(ownership)?;
        let next = ownership
            .generation
            .checked_add(1)
            .ok_or(SessionError::StorageUnavailable)?;
        if self.fail_save.load(Ordering::Acquire)
            || *self
                .fail_on_generation
                .lock()
                .map_err(|_| SessionError::StorageUnavailable)?
                == Some(next)
        {
            return Err(SessionError::StorageUnavailable);
        }
        let saved = self.stored()?;
        if let Some(existing) = saved.as_ref() {
            if existing.bytes.len() > MAX_JOURNAL
                || ring::hmac::verify(&self.key, &existing.bytes, &existing.tag).is_err()
            {
                return Err(SessionError::InvalidSession);
            }
        }
        if saved.as_ref().map_or(0, |s| s.generation) != ownership.generation {
            return Err(SessionError::StaleOperation);
        }
        let mut candidate = ownership.clone();
        candidate.generation = next;
        let snapshot = Snapshot {
            version: 1,
            addresses: self.addresses.clone(),
            policy: AccessPolicy::required(),
            ownership: candidate,
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&snapshot).map_err(|_| SessionError::InvalidSession)?,
        );
        if bytes.len() > MAX_JOURNAL {
            return Err(SessionError::InvalidSession);
        }
        let tag = ring::hmac::sign(&self.key, &bytes).as_ref().to_vec();
        let candidate = Checkpoint {
            generation: next,
            bytes,
            tag,
        };
        if let Some(root) = &self.recovery {
            let image = StoredImage {
                generation: next,
                payload: Zeroizing::new(URL_SAFE_NO_PAD.encode(&candidate.bytes)),
                tag: URL_SAFE_NO_PAD.encode(&candidate.tag),
            };
            let encoded = Zeroizing::new(
                serde_json::to_vec(&image).map_err(|_| SessionError::InvalidSession)?,
            );
            root.storage.write(&encoded)?;
            root.generation.store(next, Ordering::Release);
        }
        *self
            .checkpoint
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)? = Some(candidate);
        ownership.generation = next;
        Ok(())
    }
    pub(super) fn current(&self, state: &Ownership) -> Result<(), SessionError> {
        let restored = self.load()?;
        if restored != *state {
            return Err(SessionError::StaleOperation);
        }
        Ok(())
    }
    pub(super) fn load(&self) -> Result<Ownership, SessionError> {
        self.decode(false)
    }
    pub(super) fn load_recovery(&self) -> Result<Ownership, SessionError> {
        self.decode(true)
    }
    fn decode(&self, recovery: bool) -> Result<Ownership, SessionError> {
        let saved = self.stored()?.ok_or(SessionError::StorageUnavailable)?;
        if saved.bytes.len() > MAX_JOURNAL
            || ring::hmac::verify(&self.key, &saved.bytes, &saved.tag).is_err()
        {
            return Err(SessionError::InvalidSession);
        }
        let mut snapshot: Snapshot =
            serde_json::from_slice(&saved.bytes).map_err(|_| SessionError::InvalidSession)?;
        if snapshot.version != 1
            || snapshot.addresses != self.addresses
            || snapshot.policy != AccessPolicy::required()
            || snapshot.ownership.generation != saved.generation
        {
            return Err(SessionError::InvalidSession);
        }
        if recovery {
            for account in [Account::Alpha, Account::Beta] {
                if let Some(item) = snapshot.ownership.items.get(&account) {
                    let address = &self.addresses[if account == Account::Alpha { 0 } else { 1 }];
                    if item.address != *address || item.policy != AccessPolicy::required() {
                        return Err(SessionError::InvalidSession);
                    }
                    if !valid_receipt(&item.receipt) {
                        snapshot.ownership.items.remove(&account);
                        snapshot.ownership.uncertain.insert(account, ());
                    }
                }
            }
        }
        self.validate(&snapshot.ownership)?;
        Ok(snapshot.ownership)
    }
    #[cfg(test)]
    pub(super) fn corrupt(&self) {
        self.checkpoint.lock().unwrap().as_mut().unwrap().bytes[0] ^= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Harness<MockApi> {
        Harness::isolated(Arc::new(MockApi::default())).unwrap()
    }
    fn rewrite(journal: &MockJournal, edit: impl FnOnce(&mut Snapshot)) {
        let mut guard = journal.checkpoint.lock().unwrap();
        let saved = guard.as_mut().unwrap();
        let mut snapshot: Snapshot = serde_json::from_slice(&saved.bytes).unwrap();
        edit(&mut snapshot);
        saved.bytes = Zeroizing::new(serde_json::to_vec(&snapshot).unwrap());
        saved.tag = ring::hmac::sign(&journal.key, &saved.bytes)
            .as_ref()
            .to_vec();
    }
    #[test]
    fn even_authenticated_foreign_scope_policy_and_duplicate_references_fail_semantic_validation() {
        for case in 0..4 {
            let h = fixture();
            h.replace(
                item_key(Account::Alpha),
                Zeroizing::new(b"synthetic-alpha".to_vec()),
            )
            .unwrap();
            h.replace(
                item_key(Account::Beta),
                Zeroizing::new(b"synthetic-beta".to_vec()),
            )
            .unwrap();
            let foreign = fixture();
            foreign
                .replace(
                    item_key(Account::Alpha),
                    Zeroizing::new(b"synthetic-foreign".to_vec()),
                )
                .unwrap();
            let foreign_reference =
                foreign.ownership.lock().unwrap().items[&Account::Alpha].clone();
            rewrite(&h.journal, |snapshot| match case {
                0 => snapshot
                    .ownership
                    .items
                    .insert(Account::Alpha, foreign_reference)
                    .map(|_| ())
                    .unwrap(),
                1 => snapshot.policy.device_only = false,
                2 => {
                    let a = snapshot.ownership.items[&Account::Alpha].receipt.clone();
                    snapshot
                        .ownership
                        .items
                        .get_mut(&Account::Beta)
                        .unwrap()
                        .receipt = a;
                }
                _ => snapshot.version = 99,
            });
            let calls = h.api.state.lock().unwrap().calls.len();
            assert!(Harness::recover(Arc::clone(&h.api), Arc::clone(&h.journal)).is_err());
            assert_eq!(h.api.state.lock().unwrap().calls.len(), calls);
            assert_eq!(foreign.cleanup().unwrap().remaining, 0);
        }
    }
    #[test]
    fn replay_of_old_authenticated_bytes_does_not_match_trusted_generation() {
        let h = fixture();
        let (old_bytes, old_tag) = {
            let guard = h.journal.checkpoint.lock().unwrap();
            let old = guard.as_ref().unwrap();
            (old.bytes.clone(), old.tag.clone())
        };
        h.replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic".to_vec()),
        )
        .unwrap();
        {
            let mut guard = h.journal.checkpoint.lock().unwrap();
            let current = guard.as_mut().unwrap();
            current.bytes = old_bytes;
            current.tag = old_tag;
        }
        assert!(h.journal.load().is_err());
        assert!(Harness::recover(Arc::clone(&h.api), Arc::clone(&h.journal)).is_err());
    }
    #[test]
    fn oversized_truncated_and_invalid_schema_checkpoints_never_recover() {
        for bytes in [
            vec![b'x'; MAX_JOURNAL + 1],
            b"{".to_vec(),
            b"{\"version\":1,\"unknown\":true}".to_vec(),
        ] {
            let h = fixture();
            {
                let mut guard = h.journal.checkpoint.lock().unwrap();
                let saved = guard.as_mut().unwrap();
                saved.bytes = Zeroizing::new(bytes);
                saved.tag = ring::hmac::sign(&h.journal.key, &saved.bytes)
                    .as_ref()
                    .to_vec();
            }
            assert!(h.journal.load().is_err());
            assert!(h.api.state.lock().unwrap().calls.is_empty());
        }
    }
    #[test]
    fn corrupted_checkpoint_cannot_be_silently_overwritten_by_later_save() {
        let h = fixture();
        let mut state = h.journal.load().unwrap();
        h.journal.corrupt();
        assert_eq!(
            h.journal.save(&mut state).err(),
            Some(SessionError::InvalidSession)
        );
        assert!(h.journal.load().is_err());
    }
}
