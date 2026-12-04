use super::*;
mod broker;
mod persistence;
use persistence::{Binding, Evidence, OwnershipPersistence};
const PREFIX: &str = "design.cyko.quantcrew.ai-connectivity-poc.integration-test.v1.";
const MAX_REFERENCE: usize = 1024; // Local bounded transport contract, not an asserted Apple reference size.
#[derive(Clone, PartialEq, Eq)]
struct PersistentReference(Zeroizing<Vec<u8>>); // Opaque native bytes: no Debug/Serialize or caller import.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
enum Store {
    DataProtection,
    Legacy,
}
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
enum Accessibility {
    WhenUnlockedDeviceOnly,
    Unrestricted,
}
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    store: Store,
    group: String,
    application: String,
    accessibility: Accessibility,
    synchronizable: bool,
    interaction_allowed: bool,
}
impl Policy {
    fn fixture() -> Self {
        Self {
            store: Store::DataProtection,
            group: "synthetic-poc-test-group-v1".into(),
            application: "synthetic-poc-test-host-v1".into(),
            accessibility: Accessibility::WhenUnlockedDeviceOnly,
            synchronizable: false,
            interaction_allowed: false,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Address {
    service: String,
    account: String,
}
#[derive(Clone, PartialEq, Eq)]
struct Selector {
    address: Address,
    reference: PersistentReference,
    policy: Policy,
}
#[derive(Clone)]
struct Handle {
    owner: String,
    account: Account,
    reference: PersistentReference,
    generation: u64,
}
struct Attributes {
    selector: Selector,
    generic_password: bool,
    matches: usize,
}
struct Created {
    reference: Option<PersistentReference>,
    attributes: Attributes,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OsError {
    Disabled,
    Duplicate,
    Denied,
    NotFound,
    Unavailable,
    Ambiguous,
}
// Keep the reviewed pinned binding at a type-only boundary. Never format its Error: that can
// invoke native message lookup. Unclassified status is unavailable, not absence or ownership proof.
#[cfg(target_os = "macos")]
impl From<security_framework::base::Error> for OsError {
    fn from(_: security_framework::base::Error) -> Self {
        Self::Unavailable
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    Disabled,
    InvalidInput,
    Conflict,
    ForeignReference,
    Policy,
    Unconfirmed,
    Unavailable,
    Quarantined,
}
trait NativeApi: Send + Sync {
    fn identity(&self) -> &str;
    fn create_exclusive(
        &self,
        address: &Address,
        policy: &Policy,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Created, OsError>;
    fn attributes(&self, selector: &Selector) -> Result<Attributes, OsError>;
    fn read_owned(&self, selector: &Selector) -> Result<Zeroizing<Vec<u8>>, OsError>;
    // The acknowledgement is a transport-contract proof of one scoped mutation, not an Apple affected-count return value.
    fn replace_owned(
        &self,
        selector: &Selector,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<usize, OsError>;
    fn delete_owned(&self, selector: &Selector) -> Result<usize, OsError>;
}
// No OS implementation and no fallback to broad password helpers, default stores or search lists.
struct DisabledOs;
impl NativeApi for DisabledOs {
    fn identity(&self) -> &str {
        "disabled-native-keychain"
    }
    fn create_exclusive(
        &self,
        _: &Address,
        _: &Policy,
        _: Zeroizing<Vec<u8>>,
    ) -> Result<Created, OsError> {
        Err(OsError::Disabled)
    }
    fn attributes(&self, _: &Selector) -> Result<Attributes, OsError> {
        Err(OsError::Disabled)
    }
    fn read_owned(&self, _: &Selector) -> Result<Zeroizing<Vec<u8>>, OsError> {
        Err(OsError::Disabled)
    }
    fn replace_owned(&self, _: &Selector, _: Zeroizing<Vec<u8>>) -> Result<usize, OsError> {
        Err(OsError::Disabled)
    }
    fn delete_owned(&self, _: &Selector) -> Result<usize, OsError> {
        Err(OsError::Disabled)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Owned,
    CleanupOnly,
    Blocked,
    Deleted,
    Uncertain,
}
#[derive(Clone, PartialEq, Eq)]
struct Entry {
    reference: Option<PersistentReference>,
    generation: u64,
    state: State,
}
struct Adapter<A: NativeApi> {
    api: Arc<A>,
    api_identity: String,
    owner: String,
    addresses: [Address; 2],
    policy: Policy,
    entries: Mutex<BTreeMap<Account, Entry>>,
    persistence: Option<Arc<dyn OwnershipPersistence>>,
    epoch: std::sync::atomic::AtomicU64,
    faulted: AtomicBool,
    cleanup_recovery: bool,
}
impl<A: NativeApi> Adapter<A> {
    // Test-only construction, fixed synthetic accounts/policy; no runtime activation or credential import.
    #[cfg(test)]
    fn fixture(api: Arc<A>) -> Result<Self, Error> {
        let run = random_value().map_err(|_| Error::Unavailable)?;
        let service = format!("{PREFIX}{run}");
        Ok(Self {
            api_identity: api.identity().into(),
            api,
            owner: random_value().map_err(|_| Error::Unavailable)?,
            addresses: [
                Address {
                    service: service.clone(),
                    account: format!("synthetic-{run}-alpha"),
                },
                Address {
                    service,
                    account: format!("synthetic-{run}-beta"),
                },
            ],
            policy: Policy::fixture(),
            entries: Mutex::new(BTreeMap::new()),
            persistence: None,
            epoch: std::sync::atomic::AtomicU64::new(0),
            faulted: AtomicBool::new(false),
            cleanup_recovery: false,
        })
    }
    fn binding(&self) -> Binding {
        Binding {
            owner: self.owner.clone(),
            api_identity: self.api_identity.clone(),
            addresses: self.addresses.clone(),
            policy: self.policy.clone(),
        }
    }
    #[cfg(test)]
    fn persistent_fixture(
        api: Arc<A>,
    ) -> Result<(Self, Arc<persistence::IsolatedOwnership>), Error> {
        let mut adapter = Self::fixture(api)?;
        let root = Arc::new(persistence::IsolatedOwnership::new(adapter.binding())?);
        let epoch = root.commit(0, &BTreeMap::new())?;
        adapter.epoch.store(epoch, Ordering::Release);
        adapter.persistence = Some(root.clone());
        Ok((adapter, root))
    }
    fn recover(api: Arc<A>, persistence: Arc<dyn OwnershipPersistence>) -> Result<Self, Error> {
        let lease = persistence.gate().lock().map_err(|_| Error::Unavailable)?;
        let binding = persistence.binding();
        if binding.api_identity != api.identity() || binding.policy != Policy::fixture() {
            return Err(Error::ForeignReference);
        }
        let Evidence { epoch, mut entries } = persistence.load(true)?;
        for entry in entries.values_mut() {
            if entry.state == State::Owned {
                entry.state = State::CleanupOnly;
            }
        }
        let epoch = persistence.commit(epoch, &entries)?;
        let adapter = Self {
            api,
            api_identity: binding.api_identity.clone(),
            owner: binding.owner.clone(),
            addresses: binding.addresses.clone(),
            policy: binding.policy.clone(),
            entries: Mutex::new(entries),
            persistence: Some(Arc::clone(&persistence)),
            epoch: std::sync::atomic::AtomicU64::new(epoch),
            faulted: AtomicBool::new(false),
            cleanup_recovery: true,
        };
        drop(lease);
        Ok(adapter)
    }
    fn lease(&self) -> Result<Option<std::sync::MutexGuard<'_, ()>>, Error> {
        self.persistence
            .as_ref()
            .map(|p| p.gate().lock().map_err(|_| Error::Unavailable))
            .transpose()
    }
    fn current(&self, entries: &BTreeMap<Account, Entry>) -> Result<(), Error> {
        self.gate()?;
        if let Some(p) = &self.persistence {
            let evidence = p.load(false)?;
            if evidence.epoch != self.epoch.load(Ordering::Acquire) || evidence.entries != *entries
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
    fn checkpoint(&self, entries: &BTreeMap<Account, Entry>) -> Result<(), Error> {
        if let Some(p) = &self.persistence {
            match p.commit(self.epoch.load(Ordering::Acquire), entries) {
                Ok(epoch) => self.epoch.store(epoch, Ordering::Release),
                Err(error) => {
                    self.faulted.store(true, Ordering::Release);
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    fn recovery_handle(&self, account: Account) -> Result<Handle, Error> {
        if !self.cleanup_recovery {
            return Err(Error::Quarantined);
        }
        let _lease = self.lease()?;
        let entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        self.current(&entries)?;
        let entry = entries.get(&account).ok_or(Error::ForeignReference)?;
        if !matches!(entry.state, State::CleanupOnly | State::Deleted) {
            return Err(Error::Quarantined);
        }
        let reference = entry
            .reference
            .as_ref()
            .filter(|r| Self::reference(r))
            .ok_or(Error::Quarantined)?;
        Ok(Handle {
            owner: self.owner.clone(),
            account,
            reference: reference.clone(),
            generation: entry.generation,
        })
    }
    fn unresolved(&self) -> Result<usize, Error> {
        let _lease = self.lease()?;
        let entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        self.current(&entries)?;
        Ok(entries
            .values()
            .filter(|e| e.state != State::Deleted)
            .count())
    }
    fn address(&self, account: Account) -> &Address {
        &self.addresses[if account == Account::Alpha { 0 } else { 1 }]
    }
    fn gate(&self) -> Result<(), Error> {
        if self.faulted.load(Ordering::Acquire) {
            return Err(Error::Quarantined);
        }
        if self.policy != Policy::fixture() {
            return Err(Error::Policy);
        }
        if self.api.identity() != self.api_identity {
            return Err(Error::ForeignReference);
        }
        Ok(())
    }
    fn payload(account: Account, bytes: &[u8]) -> Result<(), Error> {
        decode(account, bytes)
            .map(|_| ())
            .map_err(|_| Error::InvalidInput)
    }
    fn reference(reference: &PersistentReference) -> bool {
        !reference.0.is_empty() && reference.0.len() <= MAX_REFERENCE
    }
    fn selector(&self, handle: &Handle, entry: &Entry) -> Result<Selector, Error> {
        self.gate()?;
        if handle.owner != self.owner
            || entry.generation != handle.generation
            || !Self::reference(&handle.reference)
            || entry.reference.as_ref() != Some(&handle.reference)
        {
            return Err(Error::ForeignReference);
        }
        Ok(Selector {
            address: self.address(handle.account).clone(),
            reference: handle.reference.clone(),
            policy: self.policy.clone(),
        })
    }
    fn matches(attributes: &Attributes, selector: &Selector) -> bool {
        attributes.matches == 1 && attributes.generic_password && attributes.selector == *selector
    }
    fn verify(&self, selector: &Selector, entry: &mut Entry) -> Result<(), Error> {
        match self.api.attributes(selector) {
            Ok(attributes) if Self::matches(&attributes, selector) => Ok(()),
            Ok(_) => {
                entry.state = State::Blocked;
                Err(Error::Policy)
            }
            Err(_) => {
                entry.state = State::CleanupOnly;
                Err(Error::Unavailable)
            }
        }
    }
    fn create(&self, account: Account, bytes: Zeroizing<Vec<u8>>) -> Result<Handle, Error> {
        self.gate()?;
        if self.cleanup_recovery {
            return Err(Error::Quarantined);
        }
        Self::payload(account, &bytes)?;
        let _lease = self.lease()?;
        let mut entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        self.current(&entries)?;
        if entries.contains_key(&account) {
            return Err(Error::Conflict);
        }
        // Commit uncertain intent before dispatch when an ownership persistence provider is supplied.
        entries.insert(
            account,
            Entry {
                reference: None,
                generation: 1,
                state: State::Uncertain,
            },
        );
        self.checkpoint(&entries)?;
        let created = match self
            .api
            .create_exclusive(self.address(account), &self.policy, bytes)
        {
            Ok(created) => created,
            Err(OsError::Disabled) => return Err(Error::Disabled),
            Err(OsError::Duplicate) => return Err(Error::Conflict),
            Err(_) => return Err(Error::Unconfirmed),
        };
        let Some(reference) = created.reference else {
            return Err(Error::Unconfirmed);
        };
        let selector = Selector {
            address: self.address(account).clone(),
            reference: reference.clone(),
            policy: self.policy.clone(),
        };
        if !Self::reference(&reference)
            || !Self::matches(&created.attributes, &selector)
            || entries
                .iter()
                .any(|(a, entry)| *a != account && entry.reference.as_ref() == Some(&reference))
        {
            return Err(Error::Unconfirmed);
        }
        entries.insert(
            account,
            Entry {
                reference: Some(reference.clone()),
                generation: 1,
                state: State::Owned,
            },
        );
        self.checkpoint(&entries)?;
        Ok(Handle {
            owner: self.owner.clone(),
            account,
            reference,
            generation: 1,
        })
    }
    fn read(&self, handle: &Handle) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.cleanup_recovery {
            return Err(Error::Quarantined);
        }
        let _lease = self.lease()?;
        let mut entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        self.current(&entries)?;
        let mut entry = entries
            .get(&handle.account)
            .cloned()
            .ok_or(Error::ForeignReference)?;
        let selector = self.selector(handle, &entry)?;
        if entry.state != State::Owned {
            return Err(Error::Quarantined);
        }
        if let Err(error) = self.verify(&selector, &mut entry) {
            entries.insert(handle.account, entry);
            self.checkpoint(&entries)?;
            return Err(error);
        }
        let bytes = match self.api.read_owned(&selector) {
            Ok(bytes) => bytes,
            Err(_) => {
                entry.state = State::CleanupOnly;
                entries.insert(handle.account, entry);
                self.checkpoint(&entries)?;
                return Err(Error::Unavailable);
            }
        };
        if Self::payload(handle.account, &bytes).is_err() {
            entry.state = State::CleanupOnly;
            entries.insert(handle.account, entry);
            self.checkpoint(&entries)?;
            return Err(Error::InvalidInput);
        }
        Ok(bytes)
    }
    fn rotate(&self, handle: &Handle, bytes: Zeroizing<Vec<u8>>) -> Result<Handle, Error> {
        if self.cleanup_recovery {
            return Err(Error::Quarantined);
        }
        Self::payload(handle.account, &bytes)?;
        let _lease = self.lease()?;
        let mut entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        self.current(&entries)?;
        let mut entry = entries
            .get(&handle.account)
            .cloned()
            .ok_or(Error::ForeignReference)?;
        let selector = self.selector(handle, &entry)?;
        if entry.state != State::Owned {
            return Err(Error::Quarantined);
        }
        let next = entry.generation.checked_add(1).ok_or(Error::Unavailable)?;
        if let Err(error) = self.verify(&selector, &mut entry) {
            entries.insert(handle.account, entry);
            self.checkpoint(&entries)?;
            return Err(error);
        }
        entry.state = State::CleanupOnly;
        entries.insert(handle.account, entry.clone());
        self.checkpoint(&entries)?;
        match self.api.replace_owned(&selector, bytes) {
            Ok(1) => {
                entry.generation = next;
                entry.state = State::Owned;
                entries.insert(handle.account, entry);
                self.checkpoint(&entries)?;
                Ok(Handle {
                    generation: next,
                    ..handle.clone()
                })
            }
            _ => Err(Error::Unconfirmed),
        }
    }
    fn delete(&self, handle: &Handle) -> Result<(), Error> {
        let _lease = self.lease()?;
        let mut entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        self.current(&entries)?;
        let mut entry = entries
            .get(&handle.account)
            .cloned()
            .ok_or(Error::ForeignReference)?;
        let selector = self.selector(handle, &entry)?;
        if entry.state == State::Deleted {
            return Ok(());
        }
        if !matches!(entry.state, State::Owned | State::CleanupOnly) {
            return Err(Error::Quarantined);
        }
        if let Err(error) = self.verify(&selector, &mut entry) {
            entries.insert(handle.account, entry);
            self.checkpoint(&entries)?;
            return Err(error);
        }
        entry.state = State::CleanupOnly;
        entries.insert(handle.account, entry.clone());
        self.checkpoint(&entries)?;
        match self.api.delete_owned(&selector) {
            Ok(1) => {
                entry.state = State::Deleted;
                entries.insert(handle.account, entry);
                self.checkpoint(&entries)
            }
            _ => Err(Error::Unconfirmed),
        }
    }
}

#[cfg(test)]
mod tests;
