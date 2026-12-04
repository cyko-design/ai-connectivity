//! Synthetic session laboratory. Volatile test storage only; never a real credential provider.
use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
mod storage;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Account {
    Alpha,
    Beta,
}
impl Account {
    fn client(self) -> &'static str {
        match self {
            Self::Alpha => "oaiapp_fixture_session_alpha",
            Self::Beta => "oaiapp_fixture_session_beta",
        }
    }
    fn subject(self) -> &'static str {
        match self {
            Self::Alpha => "synthetic-session-subject-alpha",
            Self::Beta => "synthetic-session-subject-beta",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Alpha => "Synthetic account A",
            Self::Beta => "Synthetic account B",
        }
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Alpha => "synthetic-session-alpha-",
            Self::Beta => "synthetic-session-beta-",
        }
    }
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seed {
    Active,
    ExpiredAccess,
    ExpiredRefresh,
    MissingPlan,
    Revoked,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshResult {
    Success,
    MissingPlan,
    TransientFailure,
    InvalidGrant,
    WrongAccount,
    StorageFailure,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeResult {
    Confirmed,
    Unavailable,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SessionError {
    UnknownAccount,
    InactiveAccount,
    Busy,
    StaleOperation,
    InvalidSession,
    StorageUnavailable,
    Unavailable,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Active,
    Expired,
    RefreshExpired,
    Refreshing,
    SignedOut,
    Revoked,
    Invalid,
    RecoveryRequired,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Revocation {
    NotRequested,
    SimulatedConfirmed,
    SimulatedUnconfirmed,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Seeded,
    RefreshStarted,
    Refreshed,
    TransientFailure,
    InvalidGrant,
    InvalidRotation,
    StorageFailure,
    Cancelled,
    SignedOut,
    RevocationUnconfirmed,
    Interrupted,
}

// Deliberately no Debug/Serialize. Every token is native-only and explicitly synthetic.
#[derive(Clone)]
struct Credentials {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    id_token: Zeroizing<String>,
    nonce: Zeroizing<String>,
    verified_at: u64,
    access_expires: u64,
    refresh_expires: u64,
    plan: bool,
}
#[derive(Clone)]
struct Record {
    account: Account,
    binding: id_token::VerifiedIdentity,
    credentials: Option<Credentials>,
    revision: u64,
    state: Status,
    revocation: Revocation,
    outcome: Outcome,
}
trait SessionStorage: Send + Sync {
    fn simulate_write_failure(&self) -> Result<(), SessionError>;
    fn load(&self, account: Account) -> Result<Record, SessionError>;
    fn list(&self) -> Result<Vec<Record>, SessionError>;
    fn compare_exchange(&self, record: Record, expected: Option<u64>) -> Result<(), SessionError>;
    fn clear(
        &self,
        account: Account,
        expected: Option<u64>,
        state: Status,
        outcome: Outcome,
        revocation: Revocation,
    ) -> Result<(), SessionError>;
}
// Original typed memory test double retained only for regression coverage.
// The native laboratory now injects the versioned synthetic credential backend.
#[cfg(test)]
#[derive(Default)]
struct FixtureMemoryStore {
    records: Mutex<BTreeMap<Account, Record>>,
    fail_next_write: AtomicBool,
}
#[cfg(test)]
impl SessionStorage for FixtureMemoryStore {
    fn simulate_write_failure(&self) -> Result<(), SessionError> {
        self.fail_next_write.store(true, Ordering::Release);
        Ok(())
    }
    fn load(&self, account: Account) -> Result<Record, SessionError> {
        self.records
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?
            .get(&account)
            .cloned()
            .ok_or(SessionError::UnknownAccount)
    }
    fn list(&self) -> Result<Vec<Record>, SessionError> {
        Ok(self
            .records
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?
            .values()
            .cloned()
            .collect())
    }
    fn compare_exchange(&self, record: Record, expected: Option<u64>) -> Result<(), SessionError> {
        if self.fail_next_write.swap(false, Ordering::AcqRel) {
            return Err(SessionError::StorageUnavailable);
        }
        let mut records = self
            .records
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let current = records.get(&record.account).map(|r| r.revision);
        if current != expected {
            return Err(SessionError::StaleOperation);
        }
        if record.revision
            != expected
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(SessionError::Unavailable)?
        {
            return Err(SessionError::InvalidSession);
        }
        records.insert(record.account, record);
        Ok(())
    }
    fn clear(
        &self,
        account: Account,
        expected: Option<u64>,
        state: Status,
        outcome: Outcome,
        revocation: Revocation,
    ) -> Result<(), SessionError> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let record = records
            .get_mut(&account)
            .ok_or(SessionError::UnknownAccount)?;
        if expected.is_some_and(|revision| revision != record.revision) {
            return Err(SessionError::StaleOperation);
        }
        let revision = record
            .revision
            .checked_add(1)
            .ok_or(SessionError::Unavailable)?;
        record.credentials = None;
        record.revision = revision;
        record.state = state;
        record.outcome = outcome;
        record.revocation = revocation;
        Ok(())
    }
}
struct Ticket {
    id: String,
    revision: u64,
    binding: id_token::VerifiedIdentity,
}
struct Manager<S: SessionStorage> {
    storage: Arc<S>,
    verifier: id_token::OfflineVerifier,
    active: Option<Account>,
    in_flight: BTreeMap<Account, Ticket>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicSession {
    account: Account,
    label: &'static str,
    active: bool,
    identity_verified: bool,
    plan_permission: PlanPermission,
    credential_status: Status,
    refresh_ticket_id: Option<String>,
    revocation: Revocation,
    last_outcome: Outcome,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    schema_version: u8,
    provenance: &'static str,
    storage_kind: &'static str,
    active_account: Option<Account>,
    sessions: Vec<PublicSession>,
    real_authentication_enabled: bool,
    inference_enabled: bool,
}
pub struct SessionState(Mutex<Option<Manager<storage::SyntheticStore>>>);
impl Default for SessionState {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}
impl<S: SessionStorage> Manager<S> {
    fn new(storage: Arc<S>, now: u64) -> Result<Self, SessionError> {
        let mut manager = Self {
            storage,
            verifier: id_token::OfflineVerifier::fixture()
                .map_err(|_| SessionError::InvalidSession)?,
            active: None,
            in_flight: BTreeMap::new(),
        };
        manager.restore(now)?;
        Ok(manager)
    }
    fn verify_record(&self, record: &Record, now: u64) -> bool {
        let Some(c) = record.credentials.as_ref() else {
            return false;
        };
        if record.binding.issuer != id_token::FIXTURE_ISSUER
            || record.binding.client_id != record.account.client()
            || record.binding.subject != record.account.subject()
            || c.verified_at > now
            || c.access_expires <= c.verified_at
            || c.refresh_expires <= c.access_expires
            || !c.access.starts_with(record.account.prefix())
            || !c.refresh.starts_with(record.account.prefix())
            || c.access == c.refresh
        {
            return false;
        }
        self.verifier
            .verify(
                &c.id_token,
                id_token::Context {
                    issued_client: record.account.client(),
                    nonce: &c.nonce,
                    selected: Some(&record.binding),
                    now: c.verified_at,
                },
            )
            .is_ok()
    }
    fn status(&self, record: &Record, now: u64) -> Status {
        if matches!(
            record.state,
            Status::SignedOut | Status::Revoked | Status::Invalid | Status::RecoveryRequired
        ) {
            return record.state;
        }
        if !self.verify_record(record, now) {
            return Status::Invalid;
        }
        let c = record
            .credentials
            .as_ref()
            .expect("verified fixture credentials");
        if c.refresh_expires <= now {
            Status::RefreshExpired
        } else if record.state == Status::Refreshing {
            Status::Refreshing
        } else if c.access_expires <= now {
            Status::Expired
        } else {
            Status::Active
        }
    }
    fn snapshot(&self, now: u64) -> Result<SessionSnapshot, SessionError> {
        let sessions = self
            .storage
            .list()?
            .iter()
            .map(|record| {
                let state = self.status(record, now);
                let valid = self.verify_record(record, now)
                    && !matches!(
                        state,
                        Status::SignedOut
                            | Status::Revoked
                            | Status::Invalid
                            | Status::RecoveryRequired
                            | Status::RefreshExpired
                    );
                PublicSession {
                    account: record.account,
                    label: record.account.label(),
                    active: self.active == Some(record.account),
                    identity_verified: valid,
                    plan_permission: if valid {
                        if record.credentials.as_ref().is_some_and(|c| c.plan) {
                            PlanPermission::Granted
                        } else {
                            PlanPermission::NotGranted
                        }
                    } else {
                        PlanPermission::Unknown
                    },
                    credential_status: state,
                    refresh_ticket_id: self.in_flight.get(&record.account).map(|t| t.id.clone()),
                    revocation: record.revocation,
                    last_outcome: record.outcome,
                }
            })
            .collect();
        Ok(SessionSnapshot {
            schema_version: 1,
            provenance: "synthetic_fixture",
            storage_kind: "volatile_test_adapter",
            active_account: self.active,
            sessions,
            real_authentication_enabled: false,
            inference_enabled: false,
        })
    }
    fn restore(&mut self, now: u64) -> Result<(), SessionError> {
        self.active = None;
        self.in_flight.clear();
        for record in self.storage.list()? {
            if record.state == Status::Refreshing {
                self.storage.clear(
                    record.account,
                    Some(record.revision),
                    Status::RecoveryRequired,
                    Outcome::Interrupted,
                    record.revocation,
                )?;
            } else if record.credentials.is_some() && !self.verify_record(&record, now) {
                self.storage.clear(
                    record.account,
                    Some(record.revision),
                    Status::Invalid,
                    Outcome::InvalidRotation,
                    record.revocation,
                )?;
            }
        }
        Ok(())
    }
    fn seed(&mut self, account: Account, kind: Seed, now: u64) -> Result<(), SessionError> {
        self.in_flight.remove(&account);
        let expected = match self.storage.load(account) {
            Ok(record) => Some(record.revision),
            Err(SessionError::UnknownAccount) => None,
            Err(e) => return Err(e),
        };
        let issued_at = now.checked_sub(600).ok_or(SessionError::Unavailable)?;
        let access_expires = if matches!(kind, Seed::ExpiredAccess | Seed::ExpiredRefresh) {
            now - 10
        } else {
            now.checked_add(3600).ok_or(SessionError::Unavailable)?
        };
        let refresh_expires = if matches!(kind, Seed::ExpiredRefresh) {
            now - 1
        } else {
            now.checked_add(9000).ok_or(SessionError::Unavailable)?
        };
        let (binding, credentials) = self.manufacture(
            account,
            issued_at,
            access_expires,
            refresh_expires,
            !matches!(kind, Seed::MissingPlan),
        )?;
        let record = Record {
            account,
            binding,
            credentials: if matches!(kind, Seed::Revoked) {
                None
            } else {
                Some(credentials)
            },
            revision: expected
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(SessionError::Unavailable)?,
            state: if matches!(kind, Seed::Revoked) {
                Status::Revoked
            } else {
                Status::Active
            },
            revocation: Revocation::NotRequested,
            outcome: Outcome::Seeded,
        };
        self.storage.compare_exchange(record, expected)
    }
    fn manufacture(
        &self,
        account: Account,
        issued_at: u64,
        access_expires: u64,
        refresh_expires: u64,
        plan: bool,
    ) -> Result<(id_token::VerifiedIdentity, Credentials), SessionError> {
        let nonce = Zeroizing::new(random_value().map_err(|_| SessionError::Unavailable)?);
        let id_token =
            synthetic::session_identity(account.client(), account.subject(), &nonce, issued_at)
                .map_err(|_| SessionError::InvalidSession)?;
        let binding = self
            .verifier
            .verify(
                &id_token,
                id_token::Context {
                    issued_client: account.client(),
                    nonce: &nonce,
                    selected: None,
                    now: issued_at,
                },
            )
            .map_err(|_| SessionError::InvalidSession)?;
        let token = || {
            random_value()
                .map(|random| Zeroizing::new(format!("{}{random}", account.prefix())))
                .map_err(|_| SessionError::Unavailable)
        };
        Ok((
            binding,
            Credentials {
                access: token()?,
                refresh: token()?,
                id_token,
                nonce,
                verified_at: issued_at,
                access_expires,
                refresh_expires,
                plan,
            },
        ))
    }
    fn switch(&mut self, account: Account, now: u64) -> Result<(), SessionError> {
        let record = self.storage.load(account)?;
        if !matches!(self.status(&record, now), Status::Active | Status::Expired) {
            return Err(SessionError::InvalidSession);
        }
        if let Some(previous) = self.active.filter(|previous| previous != &account) {
            if let Some(ticket) = self.in_flight.get(&previous) {
                let id = ticket.id.clone();
                self.cancel(previous, &id)?;
            }
        }
        self.active = Some(account);
        Ok(())
    }
    fn begin_refresh(&mut self, account: Account, now: u64) -> Result<(), SessionError> {
        if self.active != Some(account) {
            return Err(SessionError::InactiveAccount);
        }
        if self.in_flight.contains_key(&account) {
            return Err(SessionError::Busy);
        }
        let mut record = self.storage.load(account)?;
        if record.state == Status::Refreshing {
            return Err(SessionError::Busy);
        }
        if !matches!(self.status(&record, now), Status::Active | Status::Expired) {
            return Err(SessionError::InvalidSession);
        }
        let base = record.revision;
        let id = random_value().map_err(|_| SessionError::Unavailable)?;
        record.revision = base.checked_add(1).ok_or(SessionError::Unavailable)?;
        record.state = Status::Refreshing;
        record.outcome = Outcome::RefreshStarted;
        let ticket = Ticket {
            id,
            revision: record.revision,
            binding: record.binding.clone(),
        };
        self.storage.compare_exchange(record, Some(base))?;
        self.in_flight.insert(account, ticket);
        Ok(())
    }
    fn cancel(&mut self, account: Account, id: &str) -> Result<(), SessionError> {
        let ticket = self
            .in_flight
            .get(&account)
            .filter(|t| t.id == id)
            .ok_or(SessionError::StaleOperation)?;
        self.storage.clear(
            account,
            Some(ticket.revision),
            Status::RecoveryRequired,
            Outcome::Cancelled,
            Revocation::NotRequested,
        )?;
        self.in_flight.remove(&account);
        Ok(())
    }
    fn finish_refresh(
        &mut self,
        account: Account,
        id: &str,
        result: RefreshResult,
        now: u64,
    ) -> Result<(), SessionError> {
        let ticket = self
            .in_flight
            .get(&account)
            .filter(|t| t.id == id)
            .ok_or(SessionError::StaleOperation)?;
        if self.active != Some(account) {
            return Err(SessionError::InactiveAccount);
        }
        let mut record = self.storage.load(account)?;
        if record.revision != ticket.revision
            || record.state != Status::Refreshing
            || record.binding != ticket.binding
        {
            return Err(SessionError::StaleOperation);
        }
        let base = ticket.revision;
        self.in_flight.remove(&account);
        if !self.verify_record(&record, now)
            || record
                .credentials
                .as_ref()
                .is_none_or(|c| c.refresh_expires <= now)
        {
            return self.storage.clear(
                account,
                Some(base),
                Status::Invalid,
                Outcome::InvalidGrant,
                Revocation::NotRequested,
            );
        }
        match result {
            RefreshResult::InvalidGrant => {
                return self.storage.clear(
                    account,
                    Some(base),
                    Status::Invalid,
                    Outcome::InvalidGrant,
                    Revocation::NotRequested,
                )
            }
            RefreshResult::TransientFailure => {
                record.state = Status::Active;
                record.outcome = Outcome::TransientFailure;
                record.revision = base.checked_add(1).ok_or(SessionError::Unavailable)?;
                return self.storage.compare_exchange(record, Some(base));
            }
            _ => {}
        }
        let other = if matches!(result, RefreshResult::WrongAccount) {
            match account {
                Account::Alpha => Account::Beta,
                Account::Beta => Account::Alpha,
            }
        } else {
            account
        };
        let access = now.checked_add(3600).ok_or(SessionError::Unavailable)?;
        let refresh = now.checked_add(9000).ok_or(SessionError::Unavailable)?;
        let manufactured = self.manufacture(
            other,
            now,
            access,
            refresh,
            !matches!(result, RefreshResult::MissingPlan),
        );
        let (binding, credentials) = match manufactured {
            Ok(values) => values,
            Err(_) => {
                return self.storage.clear(
                    account,
                    Some(base),
                    Status::RecoveryRequired,
                    Outcome::InvalidRotation,
                    Revocation::NotRequested,
                )
            }
        };
        if binding != record.binding {
            return self.storage.clear(
                account,
                Some(base),
                Status::Invalid,
                Outcome::InvalidRotation,
                Revocation::NotRequested,
            );
        }
        record.credentials = Some(credentials);
        record.revision = base.checked_add(1).ok_or(SessionError::Unavailable)?;
        record.state = Status::Active;
        record.outcome = Outcome::Refreshed;
        if matches!(result, RefreshResult::StorageFailure) {
            self.storage.simulate_write_failure()?;
        }
        match self.storage.compare_exchange(record, Some(base)) {
            Ok(()) => Ok(()),
            Err(SessionError::StorageUnavailable) => self.storage.clear(
                account,
                Some(base),
                Status::RecoveryRequired,
                Outcome::StorageFailure,
                Revocation::NotRequested,
            ),
            Err(e) => Err(e),
        }
    }
    fn sign_out(&mut self, account: Account, result: RevokeResult) -> Result<(), SessionError> {
        self.in_flight.remove(&account);
        if self.active == Some(account) {
            self.active = None;
        }
        let (revocation, outcome) = match result {
            RevokeResult::Confirmed => (Revocation::SimulatedConfirmed, Outcome::SignedOut),
            RevokeResult::Unavailable => (
                Revocation::SimulatedUnconfirmed,
                Outcome::RevocationUnconfirmed,
            ),
        };
        // The fixture revoker has no transport. Always clear local credentials, including failed revocation.
        self.storage
            .clear(account, None, Status::SignedOut, outcome, revocation)
    }
    #[cfg(test)]
    fn eligible(&self, account: Account, now: u64) -> bool {
        self.active == Some(account)
            && self.storage.load(account).is_ok_and(|r| {
                self.status(&r, now) == Status::Active
                    && r.credentials.as_ref().is_some_and(|c| c.plan)
            })
    }
}
fn session_now() -> Result<u64, SessionError> {
    now().map_err(|_| SessionError::Unavailable)
}
fn operate(
    state: &SessionState,
    f: impl FnOnce(&mut Manager<storage::SyntheticStore>, u64) -> Result<(), SessionError>,
) -> Result<SessionSnapshot, SessionError> {
    let now = session_now()?;
    let mut guard = state.0.lock().map_err(|_| SessionError::Unavailable)?;
    if guard.is_none() {
        *guard = Some(Manager::new(
            Arc::new(storage::SyntheticStore::default()),
            now,
        )?);
    }
    let manager = guard.as_mut().ok_or(SessionError::Unavailable)?;
    f(manager, now)?;
    manager.snapshot(now)
}
#[tauri::command]
pub fn siwc_sessions_status(
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |_, _| Ok(()))
}
#[tauri::command]
pub fn siwc_sessions_seed(
    account: Account,
    kind: Seed,
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, n| m.seed(account, kind, n))
}
#[tauri::command]
pub fn siwc_sessions_switch(
    account: Account,
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, n| m.switch(account, n))
}
#[tauri::command]
pub fn siwc_sessions_refresh_begin(
    account: Account,
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, n| m.begin_refresh(account, n))
}
#[tauri::command]
pub fn siwc_sessions_refresh_finish(
    account: Account,
    ticket_id: String,
    result: RefreshResult,
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, n| {
        m.finish_refresh(account, &ticket_id, result, n)
    })
}
#[tauri::command]
pub fn siwc_sessions_refresh_cancel(
    account: Account,
    ticket_id: String,
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, _| m.cancel(account, &ticket_id))
}
#[tauri::command]
pub fn siwc_sessions_sign_out(
    account: Account,
    result: RevokeResult,
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, _| m.sign_out(account, result))
}
#[tauri::command]
pub fn siwc_sessions_restore(
    state: tauri::State<'_, SessionState>,
) -> Result<SessionSnapshot, SessionError> {
    operate(&state, |m, n| m.restore(n))
}
