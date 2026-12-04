//! Inert native prototype. Synthetic identity is NOT macOS peer/code-signing verification.
//! No IPC, caller-defined queries, credential export, real transport or production constructor.
use super::*;
pub(super) mod transport;
#[cfg(test)]
pub(super) trait SyntheticTransport: NativeApi {
    fn rotation_fixture(account: Account) -> Zeroizing<Vec<u8>>;
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SyntheticPeer {
    Alpha,
    Beta,
    Unknown,
    Obsolete,
}
// Private native capability, issued by the synthetic broker, never serialized or Debug formatted.
pub(super) struct Connection {
    broker: String,
    id: String,
}
struct Grant {
    account: Account,
    session: u64,
}
#[derive(Clone, Copy)]
pub(super) enum Operation {
    Status,
    RotateFixture,
    SignOut,
    Unsupported,
}
pub(super) struct Request {
    pub(super) account: Account,
    pub(super) session: u64,
    pub(super) ownership: u64,
    pub(super) operation: Operation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BrokerError {
    Disabled,
    Denied,
    Stale,
    Interrupted,
    Quarantined,
    Storage,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccountState {
    Owned,
    CleanupOnly,
    Quarantined,
    SignedOut,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reply {
    pub(super) state: AccountState,
    pub(super) ownership: u64,
    pub(super) synthetic_identity_only: bool,
    pub(super) macos_peer_verified: bool,
    pub(super) inference_enabled: bool,
}
struct OwnedAccount {
    handle: Option<Handle>,
    revision: u64,
    session: u64,
    state: AccountState,
}
struct Inner<A: NativeApi> {
    adapter: Option<Adapter<A>>,
    fixture_payload: Option<fn(Account) -> Zeroizing<Vec<u8>>>,
    accounts: BTreeMap<Account, OwnedAccount>,
    grants: BTreeMap<String, Grant>,
    enabled: bool,
    interrupted: bool,
    recovery_only: bool,
}
pub(super) struct Broker<A: NativeApi> {
    instance: String,
    inner: Mutex<Inner<A>>,
}
impl<A: NativeApi> Broker<A> {
    pub(super) fn disabled() -> Self {
        Self {
            instance: "disabled-broker".into(),
            inner: Mutex::new(Inner {
                adapter: None,
                fixture_payload: None,
                accounts: BTreeMap::new(),
                grants: BTreeMap::new(),
                enabled: false,
                interrupted: false,
                recovery_only: true,
            }),
        }
    }
    fn available(inner: &Inner<A>) -> Result<(), BrokerError> {
        if !inner.enabled {
            return Err(BrokerError::Disabled);
        }
        if inner.interrupted {
            return Err(BrokerError::Interrupted);
        }
        Ok(())
    }
    // This input is a fixture transport assertion, never a PID/path, signed claim or IPC input.
    pub(super) fn connect(&self, peer: SyntheticPeer) -> Result<Connection, BrokerError> {
        let mut inner = self.inner.lock().map_err(|_| BrokerError::Interrupted)?;
        Self::available(&inner)?;
        let account = match peer {
            SyntheticPeer::Alpha => Account::Alpha,
            SyntheticPeer::Beta => Account::Beta,
            _ => return Err(BrokerError::Denied),
        };
        let owned = inner.accounts.get(&account).ok_or(BrokerError::Denied)?;
        if owned.state == AccountState::SignedOut {
            return Err(BrokerError::Denied);
        }
        // Bound synthetic grants cannot grow without limit or evict another active grant.
        if inner
            .grants
            .values()
            .filter(|grant| grant.account == account)
            .count()
            >= 8
        {
            return Err(BrokerError::Denied);
        }
        let session = owned.session;
        let id = random_value().map_err(|_| BrokerError::Storage)?;
        inner.grants.insert(id.clone(), Grant { account, session });
        Ok(Connection {
            broker: self.instance.clone(),
            id,
        })
    }
    pub(super) fn request(
        &self,
        connection: &Connection,
        request: Request,
    ) -> Result<Reply, BrokerError> {
        // One admission lock covers authorization, native completion and reply construction.
        let mut inner = self.inner.lock().map_err(|_| BrokerError::Interrupted)?;
        Self::available(&inner)?;
        if connection.broker != self.instance {
            return Err(BrokerError::Denied);
        }
        let grant = inner
            .grants
            .get(&connection.id)
            .ok_or(BrokerError::Denied)?;
        if grant.account != request.account {
            return Err(BrokerError::Denied);
        }
        let owned = inner
            .accounts
            .get(&request.account)
            .ok_or(BrokerError::Denied)?;
        if grant.session != owned.session
            || request.session != owned.session
            || request.ownership != owned.revision
        {
            return Err(BrokerError::Stale);
        }
        if matches!(request.operation, Operation::Unsupported) {
            return Err(BrokerError::Denied);
        }
        if inner.recovery_only && matches!(request.operation, Operation::RotateFixture) {
            return Err(BrokerError::Quarantined);
        }
        let adapter = inner.adapter.as_ref().ok_or(BrokerError::Disabled)?;
        // Even a status reply must not present stale/unverifiable ownership as current.
        if adapter.unresolved().is_err() {
            inner.interrupted = true;
            inner.grants.clear();
            return Err(BrokerError::Storage);
        }
        let next_revision = owned.revision.checked_add(1).ok_or(BrokerError::Stale)?;
        let next_session = owned.session.checked_add(1).ok_or(BrokerError::Stale)?;
        let result = match request.operation {
            Operation::Status => Ok(None),
            Operation::RotateFixture => {
                if owned.state != AccountState::Owned {
                    return Err(BrokerError::Quarantined);
                }
                let handle = owned.handle.as_ref().ok_or(BrokerError::Quarantined)?;
                // Manufacture a fixture bundle natively; requests cannot import token bytes.
                let bytes = inner.fixture_payload.ok_or(BrokerError::Denied)?(request.account);
                adapter.rotate(handle, bytes).map(Some)
            }
            Operation::SignOut => {
                if !matches!(owned.state, AccountState::Owned | AccountState::CleanupOnly) {
                    return Err(BrokerError::Quarantined);
                }
                let handle = owned.handle.as_ref().ok_or(BrokerError::Quarantined)?;
                adapter.delete(handle).map(|_| None)
            }
            Operation::Unsupported => return Err(BrokerError::Denied),
        };
        let updated = match result {
            Ok(handle) => handle,
            Err(_) => {
                // The adapter retains uncertain intent/evidence. No retry or in-memory reset.
                inner.interrupted = true;
                inner.grants.clear();
                return Err(BrokerError::Storage);
            }
        };
        let owned = inner
            .accounts
            .get_mut(&request.account)
            .ok_or(BrokerError::Denied)?;
        match request.operation {
            Operation::RotateFixture => {
                owned.handle = updated;
                owned.revision = next_revision;
            }
            Operation::SignOut => {
                owned.state = AccountState::SignedOut;
                owned.session = next_session;
                owned.revision = next_revision;
            }
            _ => {}
        }
        let reply = Reply {
            state: owned.state,
            ownership: owned.revision,
            synthetic_identity_only: true,
            macos_peer_verified: false,
            inference_enabled: false,
        };
        if matches!(request.operation, Operation::SignOut) {
            inner
                .grants
                .retain(|_, grant| grant.account != request.account);
        }
        Ok(reply)
    }
    pub(super) fn interrupt(&self) -> Result<(), BrokerError> {
        let mut inner = self.inner.lock().map_err(|_| BrokerError::Interrupted)?;
        Self::available(&inner)?;
        inner.interrupted = true;
        inner.grants.clear();
        Ok(())
    }
    // Connection lifecycle only: revoke one native grant without touching account credentials.
    fn disconnect(&self, connection: &Connection) -> Result<(), BrokerError> {
        let mut inner = self.inner.lock().map_err(|_| BrokerError::Interrupted)?;
        if connection.broker != self.instance {
            return Err(BrokerError::Denied);
        }
        inner.grants.remove(&connection.id);
        Ok(())
    }
}
#[cfg(test)]
impl<A: SyntheticTransport> Broker<A> {
    pub(super) fn synthetic(
        adapter: Adapter<A>,
        handles: [Handle; 2],
    ) -> Result<Self, BrokerError> {
        if adapter.persistence.is_none() || adapter.cleanup_recovery {
            return Err(BrokerError::Denied);
        }
        let mut accounts = BTreeMap::new();
        for handle in handles {
            if accounts.contains_key(&handle.account) {
                return Err(BrokerError::Denied);
            }
            let entries = adapter.entries.lock().map_err(|_| BrokerError::Storage)?;
            let entry = entries.get(&handle.account).ok_or(BrokerError::Denied)?;
            adapter
                .selector(&handle, entry)
                .map_err(|_| BrokerError::Denied)?;
            if entry.state != State::Owned {
                return Err(BrokerError::Denied);
            }
            accounts.insert(
                handle.account,
                OwnedAccount {
                    revision: handle.generation,
                    session: 1,
                    handle: Some(handle),
                    state: AccountState::Owned,
                },
            );
        }
        Self::start(adapter, accounts, false)
    }
    pub(super) fn recover(
        api: Arc<A>,
        root: Arc<dyn OwnershipPersistence>,
    ) -> Result<Self, BrokerError> {
        let adapter = Adapter::recover(api, root).map_err(|_| BrokerError::Storage)?;
        let mut accounts = BTreeMap::new();
        for account in [Account::Alpha, Account::Beta] {
            let handle = adapter.recovery_handle(account).ok();
            let deleted = adapter
                .entries
                .lock()
                .map_err(|_| BrokerError::Storage)?
                .get(&account)
                .is_some_and(|e| e.state == State::Deleted);
            let state = if deleted {
                AccountState::SignedOut
            } else if handle.is_some() {
                AccountState::CleanupOnly
            } else {
                AccountState::Quarantined
            };
            accounts.insert(
                account,
                OwnedAccount {
                    revision: handle.as_ref().map_or(1, |h| h.generation),
                    session: 1,
                    handle,
                    state,
                },
            );
        }
        Self::start(adapter, accounts, true)
    }
    fn start(
        adapter: Adapter<A>,
        accounts: BTreeMap<Account, OwnedAccount>,
        recovery_only: bool,
    ) -> Result<Self, BrokerError> {
        adapter.unresolved().map_err(|_| BrokerError::Storage)?;
        Ok(Self {
            instance: random_value().map_err(|_| BrokerError::Storage)?,
            inner: Mutex::new(Inner {
                adapter: Some(adapter),
                fixture_payload: Some(A::rotation_fixture),
                accounts,
                grants: BTreeMap::new(),
                enabled: true,
                interrupted: false,
                recovery_only,
            }),
        })
    }
}
