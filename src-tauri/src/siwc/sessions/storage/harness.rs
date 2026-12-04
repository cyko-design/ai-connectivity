//! Opt-in preparation harness. Compiled only for tests with the explicit Cargo feature.
//! Only mocks can run; this module contains no Security.framework calls or OS activation switch.
use super::*;
mod hardening_tests;
mod journal;
mod recovery_tests;
mod tests;
use journal::MockJournal;
const TEST_SERVICE_PREFIX: &str = "design.cyko.quantcrew.ai-connectivity-poc.integration-test.v1.";
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Address {
    service: String,
    account: String,
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OwnedItem {
    address: Address,
    #[serde(default)]
    receipt: String,
    policy: AccessPolicy,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApiError {
    Disabled,
    Collision,
    Unavailable,
    OwnershipLost,
    CreationUncertain,
    AccessDenied,
}
// No enumeration, upsert, prefix search, arbitrary delete, or credential-bearing diagnostics.
trait ScopedApi: Send + Sync {
    fn identity(&self) -> &str;
    fn create_exclusive(
        &self,
        address: &Address,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<OwnedItem, ApiError>;
    fn read_owned(&self, owned: &OwnedItem) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError>;
    fn replace_owned(&self, owned: &OwnedItem, bytes: Zeroizing<Vec<u8>>) -> Result<(), ApiError>;
    fn delete_owned(&self, owned: &OwnedItem) -> Result<(), ApiError>;
}
// An explicit test target for the closed OS route. It cannot delegate to the Batch 5 adapter.
struct DisabledOsApi;
impl ScopedApi for DisabledOsApi {
    fn identity(&self) -> &str {
        "disabled-os-route"
    }
    fn create_exclusive(&self, _: &Address, _: Zeroizing<Vec<u8>>) -> Result<OwnedItem, ApiError> {
        Err(ApiError::Disabled)
    }
    fn read_owned(&self, _: &OwnedItem) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        Err(ApiError::Disabled)
    }
    fn replace_owned(&self, _: &OwnedItem, _: Zeroizing<Vec<u8>>) -> Result<(), ApiError> {
        Err(ApiError::Disabled)
    }
    fn delete_owned(&self, _: &OwnedItem) -> Result<(), ApiError> {
        Err(ApiError::Disabled)
    }
}
#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Ownership {
    items: BTreeMap<Account, OwnedItem>,
    closed: bool,
    uncertain: BTreeMap<Account, ()>,
    generation: u64,
}
#[must_use]
struct Harness<A: ScopedApi> {
    api: Arc<A>,
    addresses: [Address; 2],
    ownership: Mutex<Ownership>,
    journal: Arc<MockJournal>,
}
#[derive(Debug, PartialEq)]
#[must_use]
struct CleanupReport {
    deleted: usize,
    remaining: usize,
}
impl<A: ScopedApi> Harness<A> {
    // No caller-provided service/account IDs, reusable namespace, environment settings, or paths.
    fn isolated(api: Arc<A>) -> Result<Self, SessionError> {
        Self::isolated_with_storage(api, false)
    }
    fn isolated_in_test_storage(api: Arc<A>) -> Result<Self, SessionError> {
        Self::isolated_with_storage(api, true)
    }
    fn isolated_with_storage(api: Arc<A>, persisted: bool) -> Result<Self, SessionError> {
        let run = random_value().map_err(|_| SessionError::Unavailable)?;
        let service = format!("{TEST_SERVICE_PREFIX}{run}");
        let addresses = [
            Address {
                service: service.clone(),
                account: format!("synthetic-{run}-alpha"),
            },
            Address {
                service,
                account: format!("synthetic-{run}-beta"),
            },
        ];
        let journal = Arc::new(if persisted {
            MockJournal::new_isolated(addresses.clone(), api.identity().to_owned())?
        } else {
            MockJournal::new(addresses.clone(), api.identity().to_owned())?
        });
        let mut ownership = Ownership::default();
        journal.save(&mut ownership)?;
        Ok(Self {
            api,
            addresses,
            ownership: Mutex::new(ownership),
            journal,
        })
    }
    fn account(key: &str) -> Result<Account, SessionError> {
        match key {
            "synthetic-v1-alpha" => Ok(Account::Alpha),
            "synthetic-v1-beta" => Ok(Account::Beta),
            _ => Err(SessionError::InvalidSession),
        }
    }
    fn address(&self, account: Account) -> &Address {
        &self.addresses[if account == Account::Alpha { 0 } else { 1 }]
    }
    fn recover(api: Arc<A>, journal: Arc<MockJournal>) -> Result<Self, SessionError> {
        let _lease = journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        if journal.api_identity != api.identity() {
            return Err(SessionError::InvalidSession);
        }
        let mut ownership = journal.load_recovery()?;
        ownership.closed = true; // Recovery is cleanup-only; never restore credential eligibility.
        journal.save(&mut ownership)?; // Invalidate every pre-interruption handle before API access.
        Ok(Self {
            api,
            addresses: journal.addresses.clone(),
            ownership: Mutex::new(ownership),
            journal: Arc::clone(&journal),
        })
    }
    fn current(&self, state: &Ownership) -> Result<(), SessionError> {
        self.journal.current(state)?;
        self.journal.validate(state)
    }
    fn checkpoint(&self, state: &mut Ownership) -> Result<(), SessionError> {
        if let Err(error) = self.journal.save(state) {
            state.closed = true;
            return Err(error);
        }
        Ok(())
    }
    fn cancel(&self) -> Result<(), SessionError> {
        let _lease = self
            .journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let mut state = self
            .ownership
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        self.current(&state)?;
        state.closed = true;
        self.checkpoint(&mut state)
    }
    fn remove(&self, account: Account, state: &mut Ownership) -> Result<(), SessionError> {
        if state.uncertain.contains_key(&account) {
            return Err(SessionError::StorageUnavailable);
        }
        if let Some(item) = state.items.get(&account).cloned() {
            self.checkpoint(state)?; // Persist ownership before deletion; retry is safe if acknowledgement is lost.
            self.api
                .delete_owned(&item)
                .map_err(|_| SessionError::StorageUnavailable)?;
            state.items.remove(&account);
            self.checkpoint(state)?;
        }
        Ok(())
    }
    fn cleanup(&self) -> Result<CleanupReport, SessionError> {
        let _lease = self
            .journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let mut state = self
            .ownership
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        self.current(&state)?;
        state.closed = true;
        self.checkpoint(&mut state)?;
        let mut deleted = 0;
        for account in [Account::Alpha, Account::Beta] {
            let present = state.items.contains_key(&account);
            if self.remove(account, &mut state).is_ok() && present {
                deleted += 1;
            }
            // A failed post-delete checkpoint must not be reported as durable successful cleanup.
            self.current(&state)?;
        }
        Ok(CleanupReport {
            deleted,
            remaining: state.items.len() + state.uncertain.len(),
        })
    }
    // Mock journal survives harness reconstruction; it is not a production disk durability adapter.
    // Never search a Keychain to recover ownership.
    fn run_case<T>(&self, case: impl FnOnce() -> T) -> Result<T, SessionError> {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(case));
        let report = self.cleanup();
        match outcome {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(value) => match report {
                Ok(report) if report.remaining == 0 => Ok(value),
                _ => Err(SessionError::StorageUnavailable),
            },
        }
    }
}
impl<A: ScopedApi> CredentialBackend for Harness<A> {
    fn read(&self, key: &'static str) -> Result<Option<Zeroizing<Vec<u8>>>, SessionError> {
        let account = Self::account(key)?;
        let _lease = self
            .journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let state = self
            .ownership
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        self.current(&state)?;
        if state.closed || state.uncertain.contains_key(&account) {
            return Err(SessionError::StorageUnavailable);
        }
        match state.items.get(&account) {
            None => Ok(None),
            Some(item) => self
                .api
                .read_owned(item)
                .map_err(|_| SessionError::StorageUnavailable),
        }
    }
    fn replace(&self, key: &'static str, bytes: Zeroizing<Vec<u8>>) -> Result<(), SessionError> {
        let account = Self::account(key)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(SessionError::InvalidSession);
        }
        let _lease = self
            .journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let mut state = self
            .ownership
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        self.current(&state)?;
        if state.closed || state.uncertain.contains_key(&account) {
            return Err(SessionError::StorageUnavailable);
        }
        self.checkpoint(&mut state)?;
        if let Some(item) = state.items.get(&account) {
            return self
                .api
                .replace_owned(item, bytes)
                .map_err(|_| SessionError::StorageUnavailable);
        }
        state.uncertain.insert(account, ());
        self.checkpoint(&mut state)?; // Write-ahead marker before exclusive creation.
        match self.api.create_exclusive(self.address(account), bytes) {
            Ok(item) => {
                if !valid_owned(&item, self.address(account)) {
                    return Err(SessionError::InvalidSession);
                }
                state.items.insert(account, item);
                state.uncertain.remove(&account);
                self.checkpoint(&mut state)
            }
            Err(ApiError::CreationUncertain) => Err(SessionError::StorageUnavailable),
            Err(_) => {
                state.uncertain.remove(&account);
                self.checkpoint(&mut state)?;
                Err(SessionError::StorageUnavailable)
            }
        }
    }
    fn delete(&self, key: &'static str) -> Result<(), SessionError> {
        let account = Self::account(key)?;
        let _lease = self
            .journal
            .gate
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let mut state = self
            .ownership
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        self.current(&state)?;
        self.remove(account, &mut state)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AccessPolicy {
    local_only: bool,
    device_only: bool,
    unlocked_only: bool,
    interaction_allowed: bool,
    application: String,
}
impl AccessPolicy {
    fn required() -> Self {
        Self {
            local_only: true,
            device_only: true,
            unlocked_only: true,
            interaction_allowed: false,
            application: "synthetic-poc-test-host-v1".into(),
        }
    }
}
fn valid_address(address: &Address) -> bool {
    let Some(run) = address.service.strip_prefix(TEST_SERVICE_PREFIX) else {
        return false;
    };
    valid_receipt(run)
        && ["alpha", "beta"]
            .iter()
            .any(|account| address.account == format!("synthetic-{run}-{account}"))
}
fn valid_receipt(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn valid_owned(item: &OwnedItem, address: &Address) -> bool {
    item.address == *address
        && valid_address(address)
        && valid_receipt(&item.receipt)
        && item.policy == AccessPolicy::required()
}
#[derive(Clone)]
struct AccessContext {
    unlocked: bool,
    application_matches: bool,
    device_matches: bool,
}
impl Default for AccessContext {
    fn default() -> Self {
        Self {
            unlocked: true,
            application_matches: true,
            device_matches: true,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Create,
    Read,
    Replace,
    Delete,
}
struct MockItem {
    receipt: String,
    policy: AccessPolicy,
    bytes: Zeroizing<Vec<u8>>,
}
#[derive(Default)]
struct MockState {
    items: BTreeMap<Address, MockItem>,
    issued: BTreeMap<String, Address>, // Mock capability authority, including deleted owned-item tombstones.
    calls: Vec<(Action, Address)>, // Identifiers only; no payload, token or receipt diagnostics.
}
struct MockApi {
    identity: String,
    state: Mutex<MockState>,
    fail_read: AtomicBool,
    fail_write: AtomicBool,
    fail_delete: AtomicBool,
    uncertain_create: AtomicBool,
    context: Mutex<AccessContext>,
}
impl Default for MockApi {
    fn default() -> Self {
        Self {
            identity: random_value().expect("synthetic backend identity unavailable"),
            state: Mutex::new(MockState::default()),
            fail_read: AtomicBool::new(false),
            fail_write: AtomicBool::new(false),
            fail_delete: AtomicBool::new(false),
            uncertain_create: AtomicBool::new(false),
            context: Mutex::new(AccessContext::default()),
        }
    }
}
impl MockApi {
    fn access(&self) -> Result<(), ApiError> {
        let context = self.context.lock().map_err(|_| ApiError::AccessDenied)?;
        if !context.unlocked || !context.application_matches || !context.device_matches {
            return Err(ApiError::AccessDenied);
        }
        Ok(())
    }
    fn owns(item: &MockItem, owned: &OwnedItem) -> bool {
        item.receipt == owned.receipt
            && item.policy == AccessPolicy::required()
            && valid_owned(owned, &owned.address)
            && owned.policy == item.policy
    }
}
impl ScopedApi for MockApi {
    fn identity(&self) -> &str {
        &self.identity
    }
    fn create_exclusive(
        &self,
        address: &Address,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<OwnedItem, ApiError> {
        self.access()?;
        let mut state = self.state.lock().map_err(|_| ApiError::Unavailable)?;
        if !valid_address(address) {
            return Err(ApiError::OwnershipLost);
        }
        state.calls.push((Action::Create, address.clone()));
        if self.fail_write.load(Ordering::Acquire) {
            return Err(ApiError::Unavailable);
        }
        if state.items.contains_key(address) {
            return Err(ApiError::Collision);
        }
        let receipt = random_value().map_err(|_| ApiError::Unavailable)?;
        state.items.insert(
            address.clone(),
            MockItem {
                receipt: receipt.clone(),
                policy: AccessPolicy::required(),
                bytes,
            },
        );
        state.issued.insert(receipt.clone(), address.clone());
        if self.uncertain_create.load(Ordering::Acquire) {
            return Err(ApiError::CreationUncertain);
        }
        Ok(OwnedItem {
            address: address.clone(),
            receipt,
            policy: AccessPolicy::required(),
        })
    }
    fn read_owned(&self, owned: &OwnedItem) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        self.access()?;
        if !valid_owned(owned, &owned.address) {
            return Err(ApiError::OwnershipLost);
        }
        let mut state = self.state.lock().map_err(|_| ApiError::Unavailable)?;
        if state.issued.get(&owned.receipt) != Some(&owned.address) {
            return Err(ApiError::OwnershipLost);
        }
        state.calls.push((Action::Read, owned.address.clone()));
        if self.fail_read.load(Ordering::Acquire) {
            return Err(ApiError::Unavailable);
        }
        match state.items.get(&owned.address) {
            None => Ok(None),
            Some(item) if Self::owns(item, owned) => Ok(Some(item.bytes.clone())),
            _ => Err(ApiError::OwnershipLost),
        }
    }
    fn replace_owned(&self, owned: &OwnedItem, bytes: Zeroizing<Vec<u8>>) -> Result<(), ApiError> {
        self.access()?;
        if !valid_owned(owned, &owned.address) {
            return Err(ApiError::OwnershipLost);
        }
        let mut state = self.state.lock().map_err(|_| ApiError::Unavailable)?;
        if state.issued.get(&owned.receipt) != Some(&owned.address) {
            return Err(ApiError::OwnershipLost);
        }
        state.calls.push((Action::Replace, owned.address.clone()));
        if self.fail_write.load(Ordering::Acquire) {
            return Err(ApiError::Unavailable);
        }
        let item = state
            .items
            .get_mut(&owned.address)
            .ok_or(ApiError::OwnershipLost)?;
        if !Self::owns(item, owned) {
            return Err(ApiError::OwnershipLost);
        }
        item.bytes = bytes; // Atomic whole-blob replacement under the mock's mutex.
        Ok(())
    }
    fn delete_owned(&self, owned: &OwnedItem) -> Result<(), ApiError> {
        self.access()?;
        if !valid_owned(owned, &owned.address) {
            return Err(ApiError::OwnershipLost);
        }
        let mut state = self.state.lock().map_err(|_| ApiError::Unavailable)?;
        if state.issued.get(&owned.receipt) != Some(&owned.address) {
            return Err(ApiError::OwnershipLost);
        }
        state.calls.push((Action::Delete, owned.address.clone()));
        if self.fail_delete.load(Ordering::Acquire) {
            return Err(ApiError::Unavailable);
        }
        match state.items.get(&owned.address) {
            None => Ok(()),
            Some(item) if Self::owns(item, owned) => {
                state.items.remove(&owned.address);
                Ok(())
            }
            _ => Err(ApiError::OwnershipLost),
        }
    }
}
