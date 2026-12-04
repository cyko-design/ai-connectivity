//! Native credential boundary. The OS adapter is compile-time disabled; the running lab is synthetic.
use super::*;
#[cfg(all(test, feature = "keychain-integration-harness"))]
mod harness;
#[cfg(test)]
mod isolated_test_storage;
#[allow(dead_code)]
// Intentionally inactive OS adapter; methods remain type-checked for both macOS targets.
mod keychain;
#[cfg(test)]
mod tests;

const MAX_RECORD_BYTES: usize = 32 * 1024;
// A future real registration must derive this key from its protected stable host/client/identity mapping.
// Fixed fixture accounts deliberately cannot address any existing user credential.
fn item_key(account: Account) -> &'static str {
    match account {
        Account::Alpha => "synthetic-v1-alpha",
        Account::Beta => "synthetic-v1-beta",
    }
}
pub(super) trait CredentialBackend: Send + Sync {
    fn read(&self, key: &'static str) -> Result<Option<Zeroizing<Vec<u8>>>, SessionError>;
    // One complete item replacement; no separate access/refresh-token writes.
    fn replace(&self, key: &'static str, value: Zeroizing<Vec<u8>>) -> Result<(), SessionError>;
    fn delete(&self, key: &'static str) -> Result<(), SessionError>;
    fn simulate_write_failure(&self) -> Result<(), SessionError> {
        Err(SessionError::StorageUnavailable)
    }
}
#[derive(Default)]
pub(super) struct SyntheticBackend {
    items: Mutex<BTreeMap<&'static str, Zeroizing<Vec<u8>>>>,
    fail_write: AtomicBool,
    #[cfg(test)]
    fail_read: AtomicBool,
    #[cfg(test)]
    fail_delete: AtomicBool,
}
impl CredentialBackend for SyntheticBackend {
    fn read(&self, key: &'static str) -> Result<Option<Zeroizing<Vec<u8>>>, SessionError> {
        #[cfg(test)]
        if self.fail_read.load(Ordering::Acquire) {
            return Err(SessionError::StorageUnavailable);
        }
        Ok(self
            .items
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?
            .get(key)
            .cloned())
    }
    fn replace(&self, key: &'static str, value: Zeroizing<Vec<u8>>) -> Result<(), SessionError> {
        if self.fail_write.swap(false, Ordering::AcqRel) {
            return Err(SessionError::StorageUnavailable);
        }
        self.items
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?
            .insert(key, value);
        Ok(())
    }
    fn delete(&self, key: &'static str) -> Result<(), SessionError> {
        #[cfg(test)]
        if self.fail_delete.load(Ordering::Acquire) {
            return Err(SessionError::StorageUnavailable);
        }
        self.items
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?
            .remove(key);
        Ok(())
    }
    fn simulate_write_failure(&self) -> Result<(), SessionError> {
        self.fail_write.store(true, Ordering::Release);
        Ok(())
    }
}
// Metadata only. Raw credentials are held by the injected backend, not this journal.
#[derive(Default)]
struct Journal {
    metadata: BTreeMap<Account, Record>,
    blocked: BTreeMap<Account, ()>,
}
pub(super) struct CredentialStore<B: CredentialBackend> {
    backend: Arc<B>,
    journal: Mutex<Journal>,
}
pub(super) type SyntheticStore = CredentialStore<SyntheticBackend>;
impl Default for SyntheticStore {
    fn default() -> Self {
        Self::new(Arc::new(SyntheticBackend::default()))
    }
}
impl<B: CredentialBackend> CredentialStore<B> {
    fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            journal: Mutex::new(Journal::default()),
        }
    }
    fn read_locked(&self, account: Account, journal: &Journal) -> Result<Record, SessionError> {
        if journal.blocked.contains_key(&account) {
            return Err(SessionError::StorageUnavailable);
        }
        match self.backend.read(item_key(account))? {
            Some(bytes) => decode(account, &bytes),
            None => journal
                .metadata
                .get(&account)
                .cloned()
                .ok_or(SessionError::UnknownAccount),
        }
    }
    fn metadata(record: &Record) -> Record {
        let mut metadata = record.clone();
        metadata.credentials = None;
        metadata
    }
}
impl<B: CredentialBackend> SessionStorage for CredentialStore<B> {
    fn simulate_write_failure(&self) -> Result<(), SessionError> {
        self.backend.simulate_write_failure()
    }
    fn load(&self, account: Account) -> Result<Record, SessionError> {
        let journal = self
            .journal
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        self.read_locked(account, &journal)
    }
    fn list(&self) -> Result<Vec<Record>, SessionError> {
        let journal = self
            .journal
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let mut records = Vec::new();
        for account in [Account::Alpha, Account::Beta] {
            match self.read_locked(account, &journal) {
                Ok(record) => records.push(record),
                Err(SessionError::UnknownAccount) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(records)
    }
    fn compare_exchange(&self, record: Record, expected: Option<u64>) -> Result<(), SessionError> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        let current = match self.read_locked(record.account, &journal) {
            Ok(current) => Some(current.revision),
            Err(SessionError::UnknownAccount) => None,
            Err(error) => return Err(error),
        };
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
        // The mutex covers read/CAS and complete backend replacement. It is not an OS cross-process lock.
        if record.credentials.is_some() {
            let bytes = encode(&record)?;
            if self
                .backend
                .replace(item_key(record.account), bytes)
                .is_err()
            {
                journal.blocked.insert(record.account, ());
                return Err(SessionError::StorageUnavailable);
            }
        } else {
            if !matches!(
                record.state,
                Status::Revoked | Status::SignedOut | Status::Invalid | Status::RecoveryRequired
            ) {
                return Err(SessionError::InvalidSession);
            }
            journal.blocked.insert(record.account, ());
            self.backend.delete(item_key(record.account))?;
            journal.blocked.remove(&record.account);
        }
        journal
            .metadata
            .insert(record.account, Self::metadata(&record));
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
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| SessionError::StorageUnavailable)?;
        // Sign-out is allowed even when the backend cannot be read or its record is corrupt.
        let mut record = if expected.is_some() {
            if journal.blocked.contains_key(&account) {
                journal
                    .metadata
                    .get(&account)
                    .cloned()
                    .ok_or(SessionError::StorageUnavailable)?
            } else {
                self.read_locked(account, &journal)?
            }
        } else {
            journal
                .metadata
                .get(&account)
                .cloned()
                .unwrap_or_else(|| Record {
                    account,
                    binding: id_token::VerifiedIdentity {
                        issuer: id_token::FIXTURE_ISSUER.into(),
                        client_id: account.client().into(),
                        subject: account.subject().into(),
                    },
                    credentials: None,
                    revision: 0,
                    state,
                    outcome,
                    revocation,
                })
        };
        if expected.is_some_and(|revision| revision != record.revision) {
            return Err(SessionError::StaleOperation);
        }
        let revision = record
            .revision
            .checked_add(1)
            .ok_or(SessionError::Unavailable)?;
        // Block re-use before deletion. Failure remains an error and cannot restore eligibility.
        journal.blocked.insert(account, ());
        record.credentials = None;
        record.revision = revision;
        record.state = state;
        record.outcome = outcome;
        record.revocation = revocation;
        journal.metadata.insert(account, record);
        self.backend.delete(item_key(account))?;
        journal.blocked.remove(&account);
        Ok(())
    }
}

// This private, versioned envelope is the only serializable credential representation.
// It never implements Debug, never crosses IPC and uses zeroizing secret fields/buffers.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredCredentials {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    id_token: Zeroizing<String>,
    nonce: Zeroizing<String>,
    verified_at: u64,
    access_expires: u64,
    refresh_expires: u64,
    plan: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    account: Account,
    issuer: String,
    client_id: String,
    subject: String,
    credentials: StoredCredentials,
    revision: u64,
    state: Status,
    revocation: Revocation,
    outcome: Outcome,
}
// Accidental-corruption detection only, not authentication against a malicious storage writer.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckedEnvelope {
    payload: Zeroizing<String>,
    sha256: String,
}
fn pack(envelope: &Envelope) -> Result<Zeroizing<Vec<u8>>, SessionError> {
    let payload =
        Zeroizing::new(serde_json::to_string(envelope).map_err(|_| SessionError::InvalidSession)?);
    let sha256 =
        URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, payload.as_bytes()).as_ref());
    let checked = CheckedEnvelope { payload, sha256 };
    let bytes =
        Zeroizing::new(serde_json::to_vec(&checked).map_err(|_| SessionError::InvalidSession)?);
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(SessionError::InvalidSession);
    }
    Ok(bytes)
}
fn unpack(bytes: &[u8]) -> Result<Envelope, SessionError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(SessionError::InvalidSession);
    }
    let checked: CheckedEnvelope =
        serde_json::from_slice(bytes).map_err(|_| SessionError::InvalidSession)?;
    let expected = URL_SAFE_NO_PAD
        .decode(&checked.sha256)
        .map_err(|_| SessionError::InvalidSession)?;
    let actual = digest::digest(&digest::SHA256, checked.payload.as_bytes());
    if !bool::from(actual.as_ref().ct_eq(&expected)) {
        return Err(SessionError::InvalidSession);
    }
    serde_json::from_str(&checked.payload).map_err(|_| SessionError::InvalidSession)
}
fn encode(record: &Record) -> Result<Zeroizing<Vec<u8>>, SessionError> {
    let c = record
        .credentials
        .as_ref()
        .ok_or(SessionError::InvalidSession)?;
    let envelope = Envelope {
        version: 1,
        account: record.account,
        issuer: record.binding.issuer.clone(),
        client_id: record.binding.client_id.clone(),
        subject: record.binding.subject.clone(),
        credentials: StoredCredentials {
            access: c.access.clone(),
            refresh: c.refresh.clone(),
            id_token: c.id_token.clone(),
            nonce: c.nonce.clone(),
            verified_at: c.verified_at,
            access_expires: c.access_expires,
            refresh_expires: c.refresh_expires,
            plan: c.plan,
        },
        revision: record.revision,
        state: record.state,
        revocation: record.revocation,
        outcome: record.outcome,
    };
    let bytes = pack(&envelope)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(SessionError::InvalidSession);
    }
    // Validate the exact native envelope before writing it.
    decode(record.account, &bytes)?;
    Ok(bytes)
}
fn decode(account: Account, bytes: &[u8]) -> Result<Record, SessionError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(SessionError::InvalidSession);
    }
    let envelope = unpack(bytes)?;
    if envelope.version != 1
        || envelope.account != account
        || envelope.revision == 0
        || envelope.issuer != id_token::FIXTURE_ISSUER
        || envelope.client_id != account.client()
        || envelope.subject != account.subject()
        || !matches!(envelope.state, Status::Active | Status::Refreshing)
    {
        return Err(SessionError::InvalidSession);
    }
    let c = envelope.credentials;
    if !c.access.starts_with(account.prefix())
        || !c.refresh.starts_with(account.prefix())
        || c.access == c.refresh
        || c.access_expires <= c.verified_at
        || c.refresh_expires <= c.access_expires
    {
        return Err(SessionError::InvalidSession);
    }
    Ok(Record {
        account,
        binding: id_token::VerifiedIdentity {
            issuer: envelope.issuer,
            client_id: envelope.client_id,
            subject: envelope.subject,
        },
        credentials: Some(Credentials {
            access: c.access,
            refresh: c.refresh,
            id_token: c.id_token,
            nonce: c.nonce,
            verified_at: c.verified_at,
            access_expires: c.access_expires,
            refresh_expires: c.refresh_expires,
            plan: c.plan,
        }),
        revision: envelope.revision,
        state: envelope.state,
        revocation: envelope.revocation,
        outcome: envelope.outcome,
    })
}
