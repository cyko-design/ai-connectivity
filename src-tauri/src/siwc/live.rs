//! Native SIWC protocol implementation. Not registered with IPC or enabled by a launch flag.
//! A future activation must supply approved protected storage/ownership authority first.
use super::*;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(target_os = "macos")]
mod keychain;
#[cfg(test)]
mod tests;
mod transport;
const ISSUER: &str = "https://auth.openai.com";
const DISCOVERY: &str = "https://auth.openai.com/.well-known/openid-configuration";
const JWKS: &str = "https://auth.openai.com/.well-known/jwks.json";
const TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
const MAX_BODY: usize = 65536;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Disabled,
    SecurityGate,
    Transport,
    Metadata,
    InvalidToken,
    InvalidCallback,
    Declined,
    Cancelled,
    Expired,
    Conflict,
    Storage,
    InvalidAccount,
    Reauthorize,
}
type Result<T> = std::result::Result<T, Error>;
fn protocol(_: Failure) -> Error {
    Error::InvalidToken
}
pub(super) fn issued_client(s: &str) -> bool {
    s.starts_with("oaiapp_")
        && !s.starts_with("oaiapp_fixture_")
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
// Neither requests, responses, records nor tokens implement Debug. Errors never carry bodies/URLs.
pub(super) struct Response {
    status: u16,
    body: Zeroizing<String>,
}
pub(super) trait Http {
    fn get(&self, url: &str) -> Result<Response>;
    fn post(&self, url: &str, body: &str) -> Result<Response>;
}
pub(super) trait Browser {
    fn open(&self, url: &Url) -> Result<()>;
}
// Implementations must hold an exclusive, protected cross-process lease for their entire lifetime.
// save atomically replaces the complete vault; a failed save never permits use of candidate tokens.
pub(super) trait Storage {
    fn load(&mut self) -> Result<Option<Vault>>;
    fn save(&mut self, vault: &Vault) -> Result<()>;
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tokens {
    access: Option<Zeroizing<String>>,
    refresh: Option<Zeroizing<String>>,
    id: Zeroizing<String>,
    scopes: Vec<String>,
    expires: u64,
    nonce: Zeroizing<String>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    identity: id_token::VerifiedIdentity,
    tokens: Option<Tokens>,
    refreshing: bool,
    // Missing legacy state is unknown, never proof that credential acceptance completed.
    #[serde(default = "unconfirmed_legacy")]
    pending_acceptance: Option<String>,
}
fn unconfirmed_legacy() -> Option<String> {
    Some("legacy-unconfirmed".into())
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Vault {
    version: u8,
    host: String,
    generation: u64,
    provisional: Option<String>,
    profiles: BTreeMap<String, Profile>,
}
impl Vault {
    fn validate(&self) -> Result<()> {
        if self.version != 1
            || !self.host.starts_with("urn:uuid:")
            || self.host.len() != 45
            || self.profiles.len() > 32
            || self
                .provisional
                .as_deref()
                .is_some_and(|c| !issued_client(c))
        {
            return Err(Error::Storage);
        }
        for (key, p) in &self.profiles {
            if p.identity.issuer != ISSUER
                || !issued_client(&p.identity.client_id)
                || p.identity.subject.is_empty()
                || p.identity.subject.len() > 255
                || *key != profile_id(&p.identity)
                || p.pending_acceptance.as_ref().is_some_and(|id| {
                    id.is_empty()
                        || id.len() > 128
                        || !id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
            {
                return Err(Error::Storage);
            }
            if let Some(t) = &p.tokens {
                if t.id.is_empty()
                    || t.id.len() > 16384
                    || t.nonce.is_empty()
                    || t.nonce.len() > 128
                    || t.access
                        .as_ref()
                        .is_some_and(|x| x.is_empty() || x.len() > 16384)
                    || t.refresh
                        .as_ref()
                        .is_some_and(|x| x.is_empty() || x.len() > 16384)
                    || t.scopes.len() > 6
                    || !t
                        .scopes
                        .iter()
                        .all(|s| SCOPES.split_whitespace().any(|x| x == s))
                {
                    return Err(Error::Storage);
                }
            }
        }
        Ok(())
    }
    fn bump(&mut self) -> Result<()> {
        self.generation = self.generation.checked_add(1).ok_or(Error::Storage)?;
        Ok(())
    }
}
fn profile_id(i: &id_token::VerifiedIdentity) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(
        &digest::SHA256,
        &serde_json::to_vec(i).unwrap_or_default(),
    ))
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub id: String,
    pub identity_verified: bool,
    pub plan_permission: bool,
    pub expires_at: Option<u64>,
    pub inference_enabled: bool,
}
fn account(id: &str, p: &Profile, now: u64) -> Account {
    let active = p
        .tokens
        .as_ref()
        .filter(|t| !p.refreshing && p.pending_acceptance.is_none() && t.expires > now);
    Account {
        id: id.into(),
        identity_verified: active.is_some(),
        plan_permission: active.is_some_and(|t| {
            t.access.is_some()
                && ["resource.invoke", PLAN_SCOPE]
                    .iter()
                    .all(|s| t.scopes.iter().any(|x| x == s))
        }),
        expires_at: active.map(|t| t.expires),
        inference_enabled: false,
    }
}
struct Attempt {
    pending: Pending,
    selected: Option<id_token::VerifiedIdentity>,
    generation: u64,
    now: u64,
}
#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    revocation_endpoint: String,
    id_token_signing_alg_values_supported: Vec<String>,
}
fn auth_url(url: &str) -> bool {
    Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str() == Some("auth.openai.com")
            && u.port().is_none()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.query().is_none()
    })
}
fn metadata<H: Http>(http: &H) -> Result<Metadata> {
    let r = http.get(DISCOVERY)?;
    if r.status != 200 || r.body.len() > MAX_BODY {
        return Err(Error::Metadata);
    }
    let m: Metadata = serde_json::from_str(&r.body).map_err(|_| Error::Metadata)?;
    if m.issuer != ISSUER
        || m.authorization_endpoint != AUTHORIZE
        || m.token_endpoint != TOKEN
        || m.jwks_uri != JWKS
        || !auth_url(&m.revocation_endpoint)
        || !m
            .revocation_endpoint
            .starts_with("https://auth.openai.com/api/accounts/")
        || !m
            .id_token_signing_alg_values_supported
            .iter()
            .any(|x| x == "RS256")
    {
        return Err(Error::Metadata);
    }
    Ok(m)
}
#[derive(Deserialize)]
struct TokenReply {
    id_token: Option<Zeroizing<String>>,
    access_token: Option<Zeroizing<String>>,
    refresh_token: Option<Zeroizing<String>>,
    token_type: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
}
fn form(fields: &[(&str, &str)]) -> Zeroizing<String> {
    let mut f = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        f.append_pair(k, v);
    }
    Zeroizing::new(f.finish())
}
fn scopes(scope: Option<&str>) -> Result<Vec<String>> {
    let mut values = Vec::new();
    for s in scope.unwrap_or("").split_whitespace() {
        if !SCOPES.split_whitespace().any(|x| x == s) || values.iter().any(|x| x == s) {
            return Err(Error::InvalidToken);
        }
        values.push(s.to_string());
    }
    Ok(values)
}
fn token_reply(r: Response) -> Result<TokenReply> {
    if r.status != 200 || r.body.len() > MAX_BODY {
        return Err(Error::Reauthorize);
    }
    serde_json::from_str(&r.body).map_err(|_| Error::InvalidToken)
}
fn verify<H: Http>(
    http: &H,
    token: &str,
    client: &str,
    nonce: &str,
    selected: Option<&id_token::VerifiedIdentity>,
    clock: &dyn Clock,
    not_before: u64,
) -> Result<id_token::VerifiedIdentity> {
    // Always fetch the fixed trusted HTTPS URI. No token/header URL, TOFU key or fixture fallback.
    let r = http.get(JWKS)?;
    if r.status != 200 || r.body.len() > MAX_BODY {
        return Err(Error::InvalidToken);
    }
    let now = current_time(clock, not_before)?;
    let verifier = id_token::OfflineVerifier::openai(&r.body).map_err(protocol)?;
    verifier
        .verify(
            token,
            id_token::Context {
                issued_client: client,
                nonce,
                selected,
                now,
            },
        )
        .map_err(protocol)
}
pub(super) trait Clock {
    fn now(&self) -> Result<u64>;
}
pub(super) struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> Result<u64> {
        now().map_err(protocol)
    }
}
fn current_time(clock: &dyn Clock, not_before: u64) -> Result<u64> {
    let current = clock.now()?;
    if current < not_before {
        return Err(Error::Expired);
    }
    Ok(current)
}
fn validate_grant(granted: &[String], has_access: bool) -> Result<()> {
    if granted.iter().any(|s| s == PLAN_SCOPE)
        && (!has_access || !granted.iter().any(|s| s == "resource.invoke"))
    {
        return Err(Error::InvalidToken);
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteRevocation {
    Confirmed,
    Unconfirmed,
    NotAttempted,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignOut {
    pub local_session_removed: bool,
    pub remote_revocation: RemoteRevocation,
}
// Issued only after the final successful acceptance check. Not serializable, not
// reconstructible from a persisted marker, and never exposed through IPC.
struct CompletedAcceptance {
    host: String,
    generation: u64,
    profile: Profile,
}
pub(super) struct Client<S: Storage, H: Http, B: Browser, C: Clock = SystemClock> {
    store: S,
    http: H,
    browser: B,
    clock: C,
    quarantined: bool,
    completed: BTreeMap<String, CompletedAcceptance>,
}
impl<S: Storage, H: Http, B: Browser> Client<S, H, B> {
    pub fn new(store: S, http: H, browser: B) -> Self {
        Self {
            store,
            http,
            browser,
            clock: SystemClock,
            quarantined: false,
            completed: BTreeMap::new(),
        }
    }
}
impl<S: Storage, H: Http, B: Browser, C: Clock> Client<S, H, B, C> {
    #[cfg(test)]
    fn with_clock(store: S, http: H, browser: B, clock: C) -> Self {
        Self {
            store,
            http,
            browser,
            clock,
            quarantined: false,
            completed: BTreeMap::new(),
        }
    }
    fn load(&mut self) -> Result<Vault> {
        if self.quarantined {
            return Err(Error::Storage);
        }
        let v = match self.store.load()? {
            Some(v) => v,
            None => Vault {
                version: 1,
                host: host_id().map_err(protocol)?,
                generation: 0,
                provisional: None,
                profiles: BTreeMap::new(),
            },
        };
        v.validate()?;
        Ok(v)
    }
    fn save(&mut self, v: &Vault) -> Result<()> {
        v.validate()?;
        if self.store.save(v).is_err() {
            self.quarantined = true;
            return Err(Error::Storage);
        }
        Ok(())
    }
    fn checkpoint_completed(&mut self) -> Result<()> {
        if self.completed.is_empty() {
            return Ok(());
        }
        // This is a later native operation, after successful acceptance returned.
        // No write inside the cancellable operation can make its candidate restorable.
        let proofs = std::mem::take(&mut self.completed);
        let result = (|| {
            let mut current = self.load()?;
            let now = self.clock.now()?;
            let mut changed = false;
            for (id, proof) in proofs {
                if current.host != proof.host
                    || current.generation < proof.generation
                    || current.profiles.get(&id) != Some(&proof.profile)
                {
                    return Err(Error::Conflict);
                }
                if proof
                    .profile
                    .tokens
                    .as_ref()
                    .is_some_and(|t| t.expires > now)
                    && !proof.profile.refreshing
                {
                    current
                        .profiles
                        .get_mut(&id)
                        .ok_or(Error::Conflict)?
                        .pending_acceptance = None;
                    changed = true;
                }
            }
            if changed {
                current.bump()?;
                self.save(&current)?;
                if self.load()? != current {
                    return Err(Error::Conflict);
                }
            }
            Ok(())
        })();
        if result.is_err() {
            self.quarantined = true;
        }
        result
    }
    fn check_commit(&mut self, expected: &Vault, stop: &AtomicBool) -> Result<()> {
        if self.load()? != *expected {
            return Err(Error::Conflict);
        }
        if stop.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
    fn discard_owned(&mut self, expected: &Vault, id: &str) -> Result<()> {
        let result = (|| {
            let mut current = self.load()?;
            let owned = expected.profiles.get(id).ok_or(Error::Conflict)?;
            // Never roll back a newer account/session or replace the entire stale snapshot.
            if current.host != expected.host
                || current.generation < expected.generation
                || current.profiles.get(id) != Some(owned)
            {
                return Err(Error::Conflict);
            }
            let profile = current.profiles.get_mut(id).ok_or(Error::Conflict)?;
            profile.tokens = None;
            profile.refreshing = false;
            // Keep the persistent unconfirmed marker even when cleanup succeeds.
            current.bump()?;
            self.save(&current)?;
            if self.load()? != current {
                return Err(Error::Conflict);
            }
            Ok(())
        })();
        if result.is_err() {
            // Uncertain cleanup is not a successful revocation or a usable local session.
            self.quarantined = true;
        }
        result
    }
    fn reject_committed(&mut self, expected: &Vault, id: &str, error: Error) -> Error {
        match self.discard_owned(expected, id) {
            Ok(()) => error,
            Err(cleanup) => cleanup,
        }
    }
    fn finish_commit(
        &mut self,
        expected: &Vault,
        id: &str,
        stop: &AtomicBool,
        not_before: u64,
    ) -> Result<Account> {
        let checked = (|| {
            self.check_commit(expected, stop)?;
            let now = current_time(&self.clock, not_before)?;
            let profile = expected.profiles.get(id).ok_or(Error::Conflict)?;
            if profile.pending_acceptance.is_none() {
                return Err(Error::Conflict);
            }
            let mut accepted = profile.clone();
            accepted.pending_acceptance = None;
            let result = account(id, &accepted, now);
            if !result.identity_verified {
                return Err(Error::Expired);
            }
            // Completion linearizes at this last check, after storage and clock operations.
            if stop.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            self.completed.insert(
                id.into(),
                CompletedAcceptance {
                    host: expected.host.clone(),
                    generation: expected.generation,
                    profile: profile.clone(),
                },
            );
            Ok(result)
        })();
        checked.map_err(|error| self.reject_committed(expected, id, error))
    }
    pub fn accounts(&mut self) -> Result<Vec<Account>> {
        self.checkpoint_completed()?;
        let mut v = self.load()?;
        // An interrupted refresh has uncertain remote state; never reuse its saved refresh token.
        if v.profiles.values().any(|p| p.refreshing) {
            for p in v.profiles.values_mut().filter(|p| p.refreshing) {
                p.tokens = None;
                p.refreshing = false;
            }
            v.bump()?;
            self.save(&v)?;
        }
        let now = self.clock.now()?;
        Ok(v.profiles.iter().map(|(k, p)| account(k, p, now)).collect())
    }
    fn prepare(&mut self, selected: Option<&str>, redirect: String) -> Result<(Attempt, Url)> {
        let now = self.clock.now()?;
        if !valid_redirect(&redirect) {
            return Err(Error::InvalidCallback);
        }
        self.checkpoint_completed()?;
        let mut v = self.load()?;
        let chosen = selected
            .map(|s| v.profiles.get(s).ok_or(Error::InvalidAccount))
            .transpose()?;
        let identity = chosen.map(|p| p.identity.clone());
        let hint = chosen
            .filter(|p| p.pending_acceptance.is_none() && !p.refreshing)
            .and_then(|p| p.tokens.as_ref())
            .map(|t| t.id.clone());
        let pending = Pending {
            id: random_value().map_err(protocol)?,
            scenario: Scenario::Success,
            state: Zeroizing::new(random_value().map_err(protocol)?),
            nonce: Zeroizing::new(random_value().map_err(protocol)?),
            verifier: Zeroizing::new(random_value().map_err(protocol)?),
            redirect,
            expected_client: identity
                .as_ref()
                .map(|i| i.client_id.clone())
                .or(v.provisional.clone()),
            code: None,
            expires_at: now.checked_add(ATTEMPT_TTL).ok_or(Error::Expired)?,
            deadline: Some(Instant::now() + Duration::from_secs(ATTEMPT_TTL)),
            listener: None,
        };
        let mut url = authorization_request(&pending, &v.host).map_err(protocol)?;
        if let Some(h) = hint {
            url.query_pairs_mut().append_pair("id_token_hint", &h);
        }
        v.bump()?;
        self.save(&v)?;
        Ok((
            Attempt {
                pending,
                selected: identity,
                generation: v.generation,
                now,
            },
            url,
        ))
    }
    // Native caller only; no live IPC command or renderer activation exists in this checkpoint.
    pub fn authenticate(&mut self, selected: Option<&str>, stop: &AtomicBool) -> Result<Account> {
        if stop.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let bound = transport::broker_callback_listener()?;
        let (attempt, url) = self.prepare(selected, bound.redirect().map_err(protocol)?)?;
        self.browser.open(&url)?;
        let callback = bound
            .receive_live(attempt.pending.deadline.ok_or(Error::Expired)?, stop)
            .map_err(|_| {
                if stop.load(Ordering::Acquire) {
                    Error::Cancelled
                } else {
                    Error::InvalidCallback
                }
            })?;
        self.complete(attempt, callback, stop)
    }
    fn complete(&mut self, a: Attempt, cb: Callback, stop: &AtomicBool) -> Result<Account> {
        let now = current_time(&self.clock, a.now)?;
        if stop.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if now < a.now
            || now >= a.pending.expires_at
            || a.pending.deadline.is_some_and(|d| Instant::now() >= d)
        {
            return Err(Error::Expired);
        }
        if cb.uri != a.pending.redirect
            || !bool::from(cb.state.as_bytes().ct_eq(a.pending.state.as_bytes()))
        {
            return Err(Error::InvalidCallback);
        }
        if cb.denied {
            return Err(Error::Declined);
        }
        let client = match (
            a.pending.expected_client.as_deref(),
            cb.client_id.as_deref(),
        ) {
            (Some(c), None) => c,
            (Some(c), Some(d)) if c == d => c,
            (None, Some(c)) if issued_client(c) => c,
            _ => return Err(Error::InvalidCallback),
        };
        if !issued_client(client) {
            return Err(Error::InvalidCallback);
        }
        let code = cb
            .code
            .filter(|c| !c.is_empty() && c.len() <= 4096)
            .ok_or(Error::InvalidCallback)?;
        let mut v = self.load()?;
        if v.generation != a.generation {
            return Err(Error::Conflict);
        }
        if a.selected.is_none() {
            v.provisional = Some(client.into());
            self.save(&v)?;
        }
        metadata(&self.http)?;
        let body = form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", &code),
            ("code_verifier", &a.pending.verifier),
            ("redirect_uri", &a.pending.redirect),
            ("resource", RESOURCE),
        ]);
        let r = token_reply(self.http.post(TOKEN, &body)?)?;
        let id = r.id_token.ok_or(Error::InvalidToken)?;
        let identity = verify(
            &self.http,
            &id,
            client,
            &a.pending.nonce,
            a.selected.as_ref(),
            &self.clock,
            now,
        )?;
        let granted = scopes(r.scope.as_deref())?;
        if r.access_token
            .as_ref()
            .is_some_and(|t| t.is_empty() || t.len() > 16384)
            || r.refresh_token
                .as_ref()
                .is_some_and(|t| t.is_empty() || t.len() > 16384)
            || ((r.access_token.is_some() || r.refresh_token.is_some())
                && r.token_type.as_deref() != Some("Bearer"))
        {
            return Err(Error::InvalidToken);
        }
        let jwt_expiry = serde_json::from_slice::<serde_json::Value>(
            &URL_SAFE_NO_PAD
                .decode(id.split('.').nth(1).ok_or(Error::InvalidToken)?)
                .map_err(|_| Error::InvalidToken)?,
        )
        .map_err(|_| Error::InvalidToken)?["exp"]
            .as_u64()
            .ok_or(Error::InvalidToken)?;
        let ttl = r.expires_in.unwrap_or(3600);
        if ttl == 0 || ttl > 3600 {
            return Err(Error::InvalidToken);
        }
        validate_grant(&granted, r.access_token.is_some())?;
        if stop.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        // Check real elapsed time after bounded HTTPS/crypto work, not only the caller's preflight clock.
        if a.pending.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::Expired);
        }
        let expiry = now
            .checked_add(ttl)
            .ok_or(Error::InvalidToken)?
            .min(jwt_expiry);
        let verified_now = current_time(&self.clock, now)?;
        if expiry <= verified_now {
            return Err(Error::Expired);
        }
        let key = profile_id(&identity);
        if v.profiles
            .iter()
            .any(|(k, p)| k != &key && p.identity.client_id == client)
        {
            return Err(Error::InvalidAccount);
        }
        // Network verification must not overwrite a cancellation/newer persisted generation.
        self.check_commit(&v, stop)?;
        v.profiles.insert(
            key.clone(),
            Profile {
                identity,
                tokens: Some(Tokens {
                    access: r.access_token,
                    refresh: r.refresh_token,
                    id,
                    scopes: granted,
                    expires: expiry,
                    nonce: a.pending.nonce,
                }),
                refreshing: false,
                pending_acceptance: Some(random_value().map_err(protocol)?),
            },
        );
        v.provisional = None;
        v.bump()?;
        self.save(&v)?;
        self.finish_commit(&v, &key, stop, verified_now)
    }
    pub fn cancel_pending(&mut self) -> Result<()> {
        let mut v = self.load()?;
        v.bump()?;
        self.save(&v)
    }
    pub fn refresh(&mut self, id: &str, stop: &AtomicBool) -> Result<Account> {
        if stop.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        self.checkpoint_completed()?;
        let mut v = self.load()?;
        let p = v.profiles.get_mut(id).ok_or(Error::InvalidAccount)?;
        if p.refreshing || p.pending_acceptance.is_some() {
            return Err(Error::Reauthorize);
        }
        let now = self.clock.now()?;
        let old = p.tokens.clone().ok_or(Error::Reauthorize)?;
        let refresh = old.refresh.as_ref().ok_or(Error::Reauthorize)?;
        let identity = p.identity.clone();
        // Durable intent precedes remote rotation. Restart never guesses whether an old token survived.
        p.refreshing = true;
        p.pending_acceptance = Some(random_value().map_err(protocol)?);
        v.bump()?;
        self.save(&v)?;
        if let Err(error) = self.check_commit(&v, stop) {
            return Err(self.reject_committed(&v, id, error));
        }
        let outcome = (|| {
            metadata(&self.http)?;
            let r = token_reply(self.http.post(
                TOKEN,
                &form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", &identity.client_id),
                    ("refresh_token", refresh),
                    ("resource", RESOURCE),
                ]),
            )?)?;
            // This conservative foundation requires a reverified ID token/nonce on refresh.
            // An omitted or differently profiled ID token requires interactive reauthorization.
            let jwt = r.id_token.ok_or(Error::Reauthorize)?;
            verify(
                &self.http,
                &jwt,
                &identity.client_id,
                &old.nonce,
                Some(&identity),
                &self.clock,
                now,
            )?;
            let access = r
                .access_token
                .filter(|x| !x.is_empty() && x.len() <= 16384)
                .ok_or(Error::InvalidToken)?;
            let replacement = r
                .refresh_token
                .filter(|x| !x.is_empty() && x.len() <= 16384 && x.as_str() != refresh.as_str())
                .ok_or(Error::InvalidToken)?;
            if r.token_type.as_deref() != Some("Bearer") {
                return Err(Error::InvalidToken);
            }
            let granted = if r.scope.is_some() {
                scopes(r.scope.as_deref())?
            } else {
                old.scopes.clone()
            };
            validate_grant(&granted, true)?;
            let ttl = r
                .expires_in
                .filter(|x| *x > 0 && *x <= 3600)
                .ok_or(Error::InvalidToken)?;
            if stop.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            let expiry = now.checked_add(ttl).ok_or(Error::InvalidToken)?.min(
                serde_json::from_slice::<serde_json::Value>(
                    &URL_SAFE_NO_PAD
                        .decode(jwt.split('.').nth(1).ok_or(Error::InvalidToken)?)
                        .map_err(|_| Error::InvalidToken)?,
                )
                .map_err(|_| Error::InvalidToken)?["exp"]
                    .as_u64()
                    .ok_or(Error::InvalidToken)?,
            );
            if expiry <= current_time(&self.clock, now)? {
                return Err(Error::Expired);
            }
            Ok(Tokens {
                access: Some(access),
                refresh: Some(replacement),
                id: jwt,
                scopes: granted,
                expires: expiry,
                nonce: old.nonce.clone(),
            })
        })();
        if let Err(error) = self.check_commit(&v, stop) {
            return Err(self.reject_committed(&v, id, error));
        }
        match outcome {
            Ok(t) => {
                let p = v.profiles.get_mut(id).ok_or(Error::Storage)?;
                p.refreshing = false;
                p.tokens = Some(t);
                v.bump()?;
                self.save(&v)?;
                self.finish_commit(&v, id, stop, now)
            }
            Err(e) => Err(self.reject_committed(&v, id, e)),
        }
    }
    pub fn sign_out(&mut self, id: &str) -> Result<SignOut> {
        // Do not promote the selected candidate just to remove its credentials.
        self.completed.remove(id);
        self.checkpoint_completed()?;
        let mut v = self.load()?;
        let p = v.profiles.get_mut(id).ok_or(Error::InvalidAccount)?;
        // Persist invalidation before fallible cleanup. If cleanup is interrupted,
        // the retained credentials stay unconfirmed on every subsequent restart.
        p.pending_acceptance = Some(random_value().map_err(protocol)?);
        v.bump()?;
        self.save(&v)?;
        if let Err(error) = self.check_commit(&v, &AtomicBool::new(false)) {
            self.quarantined = true;
            return Err(error);
        }
        let p = v.profiles.get_mut(id).ok_or(Error::InvalidAccount)?;
        let tokens = p.tokens.take();
        p.refreshing = false;
        v.bump()?;
        // Persist local invalidation before a network failure can leave a usable session.
        self.save(&v)?;
        if let Err(error) = self.check_commit(&v, &AtomicBool::new(false)) {
            self.quarantined = true;
            return Err(error);
        }
        let Some(refresh) = tokens.and_then(|t| t.refresh) else {
            return Ok(SignOut {
                local_session_removed: true,
                remote_revocation: RemoteRevocation::NotAttempted,
            });
        };
        let client = &v
            .profiles
            .get(id)
            .ok_or(Error::InvalidAccount)?
            .identity
            .client_id;
        let confirmed = metadata(&self.http)
            .and_then(|m| {
                self.http.post(
                    &m.revocation_endpoint,
                    &form(&[
                        ("token", &refresh),
                        ("token_type_hint", "refresh_token"),
                        ("client_id", client),
                    ]),
                )
            })
            .is_ok_and(|r| r.status == 200 && r.body.is_empty());
        Ok(SignOut {
            local_session_removed: true,
            remote_revocation: if confirmed {
                RemoteRevocation::Confirmed
            } else {
                RemoteRevocation::Unconfirmed
            },
        })
    }
}
