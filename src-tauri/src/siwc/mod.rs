//! Synthetic-only SIWC protocol foundation. Loopback fixtures only; no external HTTP, browser, Keychain or live verifier.
mod id_token;
#[allow(dead_code)]
pub(crate) mod live;
mod loopback;
pub mod sessions;
mod synthetic;
#[cfg(test)]
mod tests;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

const AUTHORIZE: &str = "https://auth.openai.com/api/accounts/authorize";
const RESOURCE: &str = "https://api.openai.com/v1";
const DYNAMIC_CLIENT: &str = "dynamic_agent_client";
const PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
const ATTEMPT_TTL: u64 = 300; // Local fixture deadline, not a provider token/client lifetime.
#[cfg(test)]
const CALLBACK: &str = "http://127.0.0.1:1455/auth/callback"; // Pure protocol tests; runtime uses the bound port.

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    Success,
    DeclinedConsent,
    InvalidState,
    InvalidNonce,
    ExpiredRegistration,
    MissingPlanPermission,
    ExpiredCode,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    AwaitingCallback,
    Exchanging,
    IdentityOnly,
    PlanAuthorized,
    Declined,
    Failed,
    Cancelled,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    InvalidCallback,
    InvalidState,
    InvalidNonce,
    InvalidIdentity,
    IncompleteRegistration,
    RegistrationMismatch,
    RegistrationExpired,
    CodeExpired,
    AttemptExpired,
    StaleAttempt,
    Busy,
    EntropyUnavailable,
    Unavailable,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PlanPermission {
    Unknown,
    NotGranted,
    Granted,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicIdentity {
    display_name: &'static str,
    verification: &'static str,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    schema_version: u8,
    provenance: &'static str,
    connection_state: ConnectionState,
    attempt_id: Option<String>,
    identity: Option<PublicIdentity>,
    plan_permission: PlanPermission,
    failure: Option<Failure>,
    real_authentication_enabled: bool,
    inference_enabled: bool,
}
// Values in these types are never serialized or Debug-formatted.
struct Pending {
    id: String,
    scenario: Scenario,
    state: Zeroizing<String>,
    nonce: Zeroizing<String>,
    verifier: Zeroizing<String>,
    redirect: String,
    expected_client: Option<String>,
    code: Option<Zeroizing<String>>,
    expires_at: u64,
    deadline: Option<Instant>,
    listener: Option<loopback::Service>,
}
#[derive(Clone)]
struct FixtureStore {
    host_id: String,
    issued_client: Option<String>,
    // Provisional ID survives an expired code, but it never establishes account identity.
    selected_identity: Option<id_token::VerifiedIdentity>,
    registration_rejected: bool,
}
pub struct FixtureEngine {
    store: FixtureStore,
    verifier: id_token::OfflineVerifier,
    pending: Option<Pending>,
    state: ConnectionState,
    identity: Option<PublicIdentity>,
    permission: PlanPermission,
    failure: Option<Failure>,
}
pub struct NativeState(pub Arc<Mutex<Option<FixtureEngine>>>);
impl Default for NativeState {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }
}

fn random_value() -> Result<String, Failure> {
    let mut bytes = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Failure::EntropyUnavailable)?;
    let result = URL_SAFE_NO_PAD.encode(bytes);
    bytes.fill(0);
    Ok(result)
}
fn host_id() -> Result<String, Failure> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Failure::EntropyUnavailable)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()))
}
// This URL stays native and is never opened. It models only documented parameters.
fn authorization_request(pending: &Pending, host: &str) -> Result<Url, Failure> {
    let mut url = Url::parse(AUTHORIZE).map_err(|_| Failure::Unavailable)?;
    let mut query = url.query_pairs_mut();
    query.append_pair(
        "client_id",
        pending.expected_client.as_deref().unwrap_or(DYNAMIC_CLIENT),
    );
    if pending.expected_client.is_none() {
        query.append_pair("agent_name_hint", "QuantCrew AI Connectivity POC");
    }
    query
        .append_pair("ext_agent_host_id", host)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &pending.redirect)
        .append_pair("scope", SCOPES)
        .append_pair("resource", RESOURCE)
        .append_pair("state", &pending.state)
        .append_pair("nonce", &pending.nonce)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", &challenge(&pending.verifier));
    drop(query);
    Ok(url)
}

struct Callback {
    uri: String,
    state: String,
    client_id: Option<String>,
    code: Option<Zeroizing<String>>,
    denied: bool,
}
impl FixtureEngine {
    fn new() -> Result<Self, Failure> {
        Self::restore(FixtureStore {
            host_id: host_id()?,
            issued_client: None,
            selected_identity: None,
            registration_rejected: false,
        })
    }
    fn restore(store: FixtureStore) -> Result<Self, Failure> {
        Ok(Self {
            store,
            verifier: id_token::OfflineVerifier::fixture()?,
            pending: None,
            state: ConnectionState::Disconnected,
            identity: None,
            permission: PlanPermission::Unknown,
            failure: None,
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            schema_version: 1,
            provenance: "synthetic_fixture",
            connection_state: self.state,
            attempt_id: self.pending.as_ref().map(|p| p.id.clone()),
            identity: self.identity.clone(),
            plan_permission: self.permission,
            failure: self.failure,
            real_authentication_enabled: false,
            inference_enabled: false,
        }
    }
    fn status_at(&mut self, now: u64) -> Snapshot {
        if self.pending.as_ref().is_some_and(|p| expired(p, now)) {
            return self.fail(Failure::AttemptExpired);
        }
        self.snapshot()
    }
    fn clear_identity(&mut self) {
        self.identity = None;
        self.permission = PlanPermission::Unknown;
    }
    fn fail(&mut self, reason: Failure) -> Snapshot {
        self.pending = None;
        self.clear_identity();
        self.state = ConnectionState::Failed;
        self.failure = Some(reason);
        self.snapshot()
    }
    #[cfg(test)]
    fn begin(&mut self, scenario: Scenario, now: u64) -> Result<Snapshot, Failure> {
        self.begin_at_redirect(scenario, now, CALLBACK.into(), None)
    }
    fn begin_at_redirect(
        &mut self,
        scenario: Scenario,
        now: u64,
        redirect: String,
        deadline: Option<Instant>,
    ) -> Result<Snapshot, Failure> {
        if self.pending.is_some() {
            return Err(Failure::Busy);
        }
        self.clear_identity();
        self.failure = None;
        self.state = ConnectionState::Disconnected;
        if self.store.registration_rejected {
            return Ok(self.fail(Failure::RegistrationExpired));
        }
        let pending = Pending {
            id: random_value()?,
            scenario,
            state: Zeroizing::new(random_value()?),
            nonce: Zeroizing::new(random_value()?),
            verifier: Zeroizing::new(random_value()?),
            redirect,
            expected_client: self.store.issued_client.clone(),
            code: None,
            expires_at: now.checked_add(ATTEMPT_TTL).ok_or(Failure::Unavailable)?,
            deadline,
            listener: None,
        };
        let _request = authorization_request(&pending, &self.store.host_id)?;
        self.pending = Some(pending);
        self.state = ConnectionState::AwaitingCallback;
        Ok(self.snapshot())
    }
    fn cancel(&mut self, id: &str) -> Result<Snapshot, Failure> {
        self.ensure_attempt(id)?;
        self.pending = None;
        self.clear_identity();
        self.failure = None;
        self.state = ConnectionState::Cancelled;
        Ok(self.snapshot())
    }
    fn ensure_attempt(&self, id: &str) -> Result<(), Failure> {
        if self.pending.as_ref().is_some_and(|p| p.id == id) {
            Ok(())
        } else {
            Err(Failure::StaleAttempt)
        }
    }
    fn callback(&mut self, id: &str, callback: Callback, now: u64) -> Result<Snapshot, Failure> {
        self.ensure_attempt(id)?;
        let p = self.pending.as_ref().ok_or(Failure::StaleAttempt)?;
        if self.state != ConnectionState::AwaitingCallback {
            return Err(Failure::StaleAttempt);
        }
        if expired(p, now) {
            return Ok(self.fail(Failure::AttemptExpired));
        }
        if callback.uri != p.redirect
            || !bool::from(callback.state.as_bytes().ct_eq(p.state.as_bytes()))
        {
            return Ok(self.fail(Failure::InvalidState));
        }
        if callback.denied {
            self.pending = None;
            self.clear_identity();
            self.state = ConnectionState::Declined;
            return Ok(self.snapshot());
        }
        let issued = match (&p.expected_client, callback.client_id) {
            (Some(expected), Some(actual)) if expected != &actual => {
                return Ok(self.fail(Failure::RegistrationMismatch))
            }
            (Some(expected), _) => expected.clone(),
            (None, Some(actual))
                if actual.starts_with("oaiapp_fixture_") && actual.len() <= 128 =>
            {
                actual
            }
            _ => return Ok(self.fail(Failure::IncompleteRegistration)),
        };
        let Some(code) = callback.code.filter(|x| !x.is_empty() && x.len() <= 4096) else {
            return Ok(self.fail(Failure::IncompleteRegistration));
        };
        // Preserve provisional registration before exchange; never treat it as an authenticated account.
        self.store.issued_client = Some(issued);
        self.pending.as_mut().ok_or(Failure::StaleAttempt)?.code = Some(code);
        self.state = ConnectionState::Exchanging;
        Ok(self.snapshot())
    }
    fn advance(&mut self, id: &str, now: u64) -> Result<Snapshot, Failure> {
        self.ensure_attempt(id)?;
        let p = self.pending.as_ref().ok_or(Failure::StaleAttempt)?;
        if expired(p, now) {
            return Ok(self.fail(Failure::AttemptExpired));
        }
        if self.state == ConnectionState::AwaitingCallback {
            if p.listener.is_some() {
                return Err(Failure::InvalidCallback);
            }
            let callback = synthetic::callback(p);
            return self.callback(id, callback, now);
        }
        if self.state != ConnectionState::Exchanging {
            return Err(Failure::StaleAttempt);
        }
        let issued = self
            .store
            .issued_client
            .as_deref()
            .ok_or(Failure::IncompleteRegistration)?;
        let response = match synthetic::exchange(p, issued, now) {
            Ok(response) => response,
            Err(reason) => {
                if reason == Failure::RegistrationExpired {
                    self.store.registration_rejected = true;
                }
                return Ok(self.fail(reason));
            }
        };
        self.finish_response(id, response, now)
    }
    fn finish_response(
        &mut self,
        id: &str,
        response: synthetic::TokenResponse,
        now: u64,
    ) -> Result<Snapshot, Failure> {
        self.ensure_attempt(id)?;
        let p = self.pending.as_ref().ok_or(Failure::StaleAttempt)?;
        if self.state != ConnectionState::Exchanging {
            return Err(Failure::StaleAttempt);
        }
        if expired(p, now) {
            return Ok(self.fail(Failure::AttemptExpired));
        }
        let issued = self
            .store
            .issued_client
            .as_deref()
            .ok_or(Failure::IncompleteRegistration)?;
        let identity = match self.verifier.verify(
            &response.id_token,
            id_token::Context {
                issued_client: issued,
                nonce: &p.nonce,
                selected: self.store.selected_identity.as_ref(),
                now,
            },
        ) {
            Ok(identity) => identity,
            Err(reason) => return Ok(self.fail(reason)),
        };
        // Verification must not commit an identity after the monotonic deadline.
        if expired(p, now) {
            return Ok(self.fail(Failure::AttemptExpired));
        }
        self.store.selected_identity = Some(identity);
        // Callback scope is deliberately ignored; only the exchanged token response grants permission.
        let permitted = response
            .scope
            .split_whitespace()
            .any(|scope| scope == PLAN_SCOPE);
        self.identity = Some(PublicIdentity {
            display_name: "Synthetic account",
            verification: "synthetic_signature_verified",
        });
        self.permission = if permitted {
            PlanPermission::Granted
        } else {
            PlanPermission::NotGranted
        };
        self.state = if permitted {
            ConnectionState::PlanAuthorized
        } else {
            ConnectionState::IdentityOnly
        };
        // No fixture tokens retained after verification. This snapshot is never a live ProviderAdapter session.
        self.pending = None;
        Ok(self.snapshot())
    }
    fn reset(&mut self) -> Snapshot {
        // Explicit local reset: retain host but forget fixture registration and identity. Never remotely revokes.
        self.pending = None;
        self.clear_identity();
        self.failure = None;
        self.state = ConnectionState::Disconnected;
        self.store.issued_client = None;
        self.store.selected_identity = None;
        self.store.registration_rejected = false;
        self.snapshot()
    }
}
fn expired(p: &Pending, now: u64) -> bool {
    now >= p.expires_at
        || p.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
}
fn valid_redirect(redirect: &str) -> bool {
    Url::parse(redirect).is_ok_and(|url| {
        url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some_and(|port| port > 0)
            && url.path() == "/auth/callback"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}
fn begin_local(
    state: &NativeState,
    scenario: Scenario,
    lifetime: Duration,
) -> Result<Snapshot, Failure> {
    with_engine(state, |engine| {
        if engine.pending.is_some() {
            return Err(Failure::Busy);
        }
        let bound = match loopback::Bound::bind() {
            Ok(bound) => bound,
            Err(reason) => return Ok(engine.fail(reason)),
        };
        let redirect = bound.redirect()?;
        let deadline = Instant::now()
            .checked_add(lifetime)
            .ok_or(Failure::Unavailable)?;
        engine.begin_at_redirect(scenario, now()?, redirect, Some(deadline))?;
        // A previously rejected registration never starts another worker.
        let Some(pending) = engine.pending.as_mut() else {
            return Ok(engine.snapshot());
        };
        match bound.start(Arc::downgrade(&state.0), pending.id.clone(), deadline) {
            Ok(service) => {
                pending.listener = Some(service);
                Ok(engine.snapshot())
            }
            Err(reason) => Ok(engine.fail(reason)),
        }
    })
}
fn advance_local(state: &NativeState, id: &str) -> Result<Snapshot, Failure> {
    enum Action {
        Direct(Snapshot),
        Request(std::net::SocketAddr, Zeroizing<String>),
    }
    let action = with_engine(state, |engine| {
        engine.ensure_attempt(id)?;
        let pending = engine.pending.as_ref().ok_or(Failure::StaleAttempt)?;
        if expired(pending, now()?) {
            return Ok(Action::Direct(engine.fail(Failure::AttemptExpired)));
        }
        if engine.state == ConnectionState::AwaitingCallback {
            if let Some(service) = pending.listener.as_ref() {
                return Ok(Action::Request(
                    service.addr,
                    loopback::fixture_request(pending, service.addr),
                ));
            }
        }
        Ok(Action::Direct(engine.advance(id, now()?)?))
    })?;
    match action {
        Action::Direct(snapshot) => Ok(snapshot),
        Action::Request(addr, request) => {
            // Release the engine lock before connecting to its listener.
            let sent = loopback::send_fixture(addr, &request);
            with_engine(state, |engine| {
                if sent.is_err() && engine.ensure_attempt(id).is_ok() {
                    return Ok(engine.fail(Failure::Unavailable));
                }
                Ok(engine.status_at(now()?))
            })
        }
    }
}
fn now() -> Result<u64, Failure> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Failure::Unavailable)
}
fn with_engine<T>(
    state: &NativeState,
    f: impl FnOnce(&mut FixtureEngine) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let mut guard = state.0.lock().map_err(|_| Failure::Unavailable)?;
    if guard.is_none() {
        *guard = Some(FixtureEngine::new()?);
    }
    f(guard.as_mut().ok_or(Failure::Unavailable)?)
}
#[tauri::command]
pub fn siwc_fixture_status(state: tauri::State<'_, NativeState>) -> Result<Snapshot, Failure> {
    with_engine(&state, |e| Ok(e.status_at(now()?)))
}
#[tauri::command]
pub fn siwc_fixture_begin(
    scenario: Scenario,
    state: tauri::State<'_, NativeState>,
) -> Result<Snapshot, Failure> {
    begin_local(&state, scenario, Duration::from_secs(ATTEMPT_TTL))
}
#[tauri::command]
pub async fn siwc_fixture_advance(
    attempt_id: String,
    state: tauri::State<'_, NativeState>,
) -> Result<Snapshot, Failure> {
    let native = NativeState(Arc::clone(&state.0));
    tauri::async_runtime::spawn_blocking(move || advance_local(&native, &attempt_id))
        .await
        .map_err(|_| Failure::Unavailable)?
}
#[tauri::command]
pub fn siwc_fixture_cancel(
    attempt_id: String,
    state: tauri::State<'_, NativeState>,
) -> Result<Snapshot, Failure> {
    with_engine(&state, |e| e.cancel(&attempt_id))
}
#[tauri::command]
pub fn siwc_fixture_reset(state: tauri::State<'_, NativeState>) -> Result<Snapshot, Failure> {
    with_engine(&state, |e| Ok(e.reset()))
}
