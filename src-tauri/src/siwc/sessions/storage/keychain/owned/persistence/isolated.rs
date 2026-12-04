//! Isolated synthetic provider: files persist metadata; injected authority/key/counter remain memory-only.
use super::*;
use crate::siwc::sessions::storage::isolated_test_storage::TestStorage;
const MAX_EVIDENCE: usize = 16 * 1024;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    account: Account,
    #[serde(default)]
    reference: Option<Zeroizing<String>>,
    generation: u64,
    state: State,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u8,
    binding: Binding,
    epoch: u64,
    entries: BTreeMap<Account, StoredEntry>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Image {
    epoch: u64,
    payload: Zeroizing<String>,
    tag: String,
}
pub(in super::super) struct IsolatedOwnership {
    binding: Binding,
    process_recovery: bool,
    lease: Option<crate::siwc::sessions::storage::isolated_test_storage::ProcessLease>,
    gate: Mutex<()>,
    commit_lock: Mutex<()>,
    key: ring::hmac::Key,
    epoch: std::sync::atomic::AtomicU64,
    pub(in super::super) storage: Arc<TestStorage>,
    pub(in super::super) fail_at_epoch: Mutex<Option<u64>>,
}
impl IsolatedOwnership {
    pub(in super::super) fn new(binding: Binding) -> Result<Self, Error> {
        Self::validate_binding(&binding)?;
        let mut key = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *key)
            .map_err(|_| Error::Unavailable)?;
        let storage = Arc::new(TestStorage::new().map_err(|_| Error::Unavailable)?);
        storage.retain_on_drop.store(true, Ordering::Release); // Never erase pending ownership evidence on Drop.
        Ok(Self {
            binding,
            lease: None,
            process_recovery: false,
            gate: Mutex::new(()),
            commit_lock: Mutex::new(()),
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*key),
            epoch: std::sync::atomic::AtomicU64::new(0),
            storage,
            fail_at_epoch: Mutex::new(None),
        })
    }
    fn validate_binding(binding: &Binding) -> Result<(), Error> {
        let Some(run) = binding.addresses[0].service.strip_prefix(PREFIX) else {
            return Err(Error::ForeignReference);
        };
        if run.len() != 43
            || !run
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || binding.owner.len() != 43
            || binding.api_identity.is_empty()
            || binding.api_identity.len() > 128
            || binding.policy != Policy::fixture()
        {
            return Err(Error::ForeignReference);
        }
        for (i, suffix) in ["alpha", "beta"].iter().enumerate() {
            if binding.addresses[i].service != binding.addresses[0].service
                || binding.addresses[i].account != format!("synthetic-{run}-{suffix}")
            {
                return Err(Error::ForeignReference);
            }
        }
        Ok(())
    }
    fn body(&self) -> Result<Option<Body>, Error> {
        if let Some(lease) = &self.lease {
            lease
                .validate(&self.storage)
                .map_err(|_| Error::Quarantined)?;
        }
        let Some(bytes) = self.storage.read().map_err(|_| Error::Unavailable)? else {
            if self.epoch.load(Ordering::Acquire) == 0 {
                return Ok(None);
            }
            return Err(Error::Quarantined);
        };
        let image: Image = serde_json::from_slice(&bytes).map_err(|_| Error::Quarantined)?;
        if image.epoch != self.epoch.load(Ordering::Acquire) {
            return Err(Error::Conflict);
        }
        let payload = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(image.payload.as_bytes())
                .map_err(|_| Error::Quarantined)?,
        );
        let tag = URL_SAFE_NO_PAD
            .decode(image.tag)
            .map_err(|_| Error::Quarantined)?;
        if payload.len() > MAX_EVIDENCE || ring::hmac::verify(&self.key, &payload, &tag).is_err() {
            return Err(Error::Quarantined);
        }
        let body: Body = serde_json::from_slice(&payload).map_err(|_| Error::Quarantined)?;
        if body.version != 1 || body.epoch != image.epoch || body.binding != self.binding {
            return Err(Error::ForeignReference);
        }
        Self::validate_binding(&body.binding)?;
        Ok(Some(body))
    }
    fn entries(body: Body, recovery: bool) -> Result<BTreeMap<Account, Entry>, Error> {
        let mut entries = BTreeMap::new();
        for (account, stored) in body.entries {
            if stored.account != account {
                return Err(Error::ForeignReference);
            }
            let reference = stored
                .reference
                .as_ref()
                .and_then(|value| URL_SAFE_NO_PAD.decode(value.as_bytes()).ok())
                .map(|bytes| PersistentReference(Zeroizing::new(bytes)));
            let valid = reference
                .as_ref()
                .is_some_and(|r| !r.0.is_empty() && r.0.len() <= MAX_REFERENCE)
                && stored.generation > 0;
            let (reference, state) = if valid {
                (reference, stored.state)
            } else if recovery || (stored.reference.is_none() && stored.state == State::Uncertain) {
                (None, State::Uncertain)
            } else {
                return Err(Error::Quarantined);
            };
            if state == State::Uncertain && reference.is_some() {
                return Err(Error::Quarantined);
            }
            entries.insert(
                account,
                Entry {
                    reference,
                    generation: stored.generation,
                    state,
                },
            );
        }
        let accounts: Vec<_> = entries.keys().copied().collect();
        let mut conflicting = Vec::new();
        for (i, a) in accounts.iter().enumerate() {
            for b in &accounts[i + 1..] {
                if entries[a].reference.is_some() && entries[a].reference == entries[b].reference {
                    conflicting.extend([*a, *b]);
                }
            }
        }
        if !conflicting.is_empty()
            && !recovery
            && conflicting
                .iter()
                .any(|a| entries[a].state != State::Blocked)
        {
            return Err(Error::Quarantined);
        }
        for account in conflicting {
            let e = entries.get_mut(&account).unwrap();
            e.state = State::Blocked;
        }
        Ok(entries)
    }
    fn validate_entries(entries: &BTreeMap<Account, Entry>) -> Result<(), Error> {
        for entry in entries.values() {
            match &entry.reference {
                Some(reference)
                    if entry.generation > 0
                        && !reference.0.is_empty()
                        && reference.0.len() <= MAX_REFERENCE
                        && entry.state != State::Uncertain => {}
                None if entry.state == State::Uncertain => {}
                _ => return Err(Error::Quarantined),
            }
        }
        if let (Some(a), Some(b)) = (entries.get(&Account::Alpha), entries.get(&Account::Beta)) {
            if a.reference.is_some()
                && a.reference == b.reference
                && !(a.state == State::Blocked && b.state == State::Blocked)
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
    fn transitions(
        old: &BTreeMap<Account, Entry>,
        next: &BTreeMap<Account, Entry>,
    ) -> Result<(), Error> {
        for (account, previous) in old {
            let new = next.get(account).ok_or(Error::Quarantined)?; // Never drop unresolved obligations or historical tombstones.
            if previous.reference.is_some() && previous.reference != new.reference {
                return Err(Error::ForeignReference);
            }
            let valid = match previous.state {
                State::Uncertain => matches!(new.state, State::Uncertain | State::Owned),
                State::Owned => matches!(
                    new.state,
                    State::Owned | State::CleanupOnly | State::Blocked
                ),
                State::CleanupOnly => {
                    matches!(
                        new.state,
                        State::CleanupOnly | State::Blocked | State::Deleted
                    ) || (new.state == State::Owned
                        && new.generation
                            == previous
                                .generation
                                .checked_add(1)
                                .ok_or(Error::Unavailable)?)
                }
                State::Blocked => new.state == State::Blocked,
                State::Deleted => new.state == State::Deleted,
            };
            if !valid
                || new.generation < previous.generation
                || (new.generation != previous.generation
                    && !(previous.state == State::CleanupOnly && new.state == State::Owned))
            {
                return Err(Error::Quarantined);
            }
        }
        Ok(())
    }
    pub(in super::super) fn rewrite_fixture(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        let bytes = self.storage.read().unwrap().unwrap();
        let mut image: Image = serde_json::from_slice(&bytes).unwrap();
        let payload = Zeroizing::new(URL_SAFE_NO_PAD.decode(image.payload.as_bytes()).unwrap());
        let mut value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        edit(&mut value);
        let payload = Zeroizing::new(serde_json::to_vec(&value).unwrap());
        image.payload = Zeroizing::new(URL_SAFE_NO_PAD.encode(&payload));
        image.tag = URL_SAFE_NO_PAD.encode(ring::hmac::sign(&self.key, &payload).as_ref());
        self.storage
            .write(&Zeroizing::new(serde_json::to_vec(&image).unwrap()))
            .unwrap();
    }
}
impl OwnershipPersistence for IsolatedOwnership {
    fn gate(&self) -> &Mutex<()> {
        &self.gate
    }
    fn binding(&self) -> &Binding {
        &self.binding
    }
    fn load(&self, recovery: bool) -> Result<Evidence, Error> {
        let body = self.body()?.ok_or(Error::Quarantined)?;
        let epoch = body.epoch;
        Ok(Evidence {
            epoch,
            entries: Self::entries(body, recovery)?,
        })
    }
    fn finalize(&self) -> Result<(), Error> {
        let _gate = self.gate.lock().map_err(|_| Error::Unavailable)?;
        let _commit = self.commit_lock.lock().map_err(|_| Error::Unavailable)?;
        let evidence = self.load(false)?;
        if evidence
            .entries
            .values()
            .any(|entry| entry.state != State::Deleted)
        {
            return Err(Error::Quarantined);
        }
        if let Some(lease) = &self.lease {
            lease
                .finalize(&self.storage)
                .map_err(|_| Error::Unavailable)?;
        }
        self.storage.teardown().map_err(|_| Error::Unavailable)
    }
    fn commit(
        &self,
        expected_epoch: u64,
        entries: &BTreeMap<Account, Entry>,
    ) -> Result<u64, Error> {
        let _commit = self.commit_lock.lock().map_err(|_| Error::Unavailable)?;
        let current = self.epoch.load(Ordering::Acquire);
        if current != expected_epoch {
            return Err(Error::Conflict);
        }
        let old = match self.body()? {
            Some(body) => Self::entries(body, true)?,
            None => BTreeMap::new(),
        };
        if self.process_recovery
            && (entries.values().any(|e| e.state == State::Owned)
                || entries.keys().any(|a| !old.contains_key(a)))
        {
            return Err(Error::Quarantined);
        }
        Self::validate_entries(entries)?;
        Self::transitions(&old, entries)?;
        let next = current.checked_add(1).ok_or(Error::Unavailable)?;
        if *self.fail_at_epoch.lock().map_err(|_| Error::Unavailable)? == Some(next) {
            return Err(Error::Unavailable);
        }
        let stored = entries
            .iter()
            .map(|(account, entry)| {
                (
                    *account,
                    StoredEntry {
                        account: *account,
                        reference: entry
                            .reference
                            .as_ref()
                            .map(|r| Zeroizing::new(URL_SAFE_NO_PAD.encode(&r.0))),
                        generation: entry.generation,
                        state: entry.state,
                    },
                )
            })
            .collect();
        let body = Body {
            version: 1,
            binding: self.binding.clone(),
            epoch: next,
            entries: stored,
        };
        let payload = Zeroizing::new(serde_json::to_vec(&body).map_err(|_| Error::Quarantined)?);
        if payload.len() > MAX_EVIDENCE {
            return Err(Error::Quarantined);
        }
        let image = Image {
            epoch: next,
            payload: Zeroizing::new(URL_SAFE_NO_PAD.encode(&payload)),
            tag: URL_SAFE_NO_PAD.encode(ring::hmac::sign(&self.key, &payload).as_ref()),
        };
        self.storage
            .write(&Zeroizing::new(
                serde_json::to_vec(&image).map_err(|_| Error::Quarantined)?,
            ))
            .map_err(|_| Error::Unavailable)?;
        self.epoch.store(next, Ordering::Release);
        Ok(next)
    }
}

mod process;
