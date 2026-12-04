use super::*;
use serde_json::json;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
mod recovery;
#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);
impl Default for TestClock {
    fn default() -> Self {
        Self(Arc::new(AtomicU64::new(100)))
    }
}
impl TestClock {
    fn set(&self, t: u64) {
        self.0.store(t, Ordering::Release);
    }
}
impl Clock for TestClock {
    fn now(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::Acquire))
    }
}
type TestClient = Client<Memory, MockHttp, NoBrowser, TestClock>;
type WriteHook = Box<dyn FnOnce(&mut Vault) + Send>;
type RequestHook = Box<dyn FnOnce() + Send>;
#[derive(Clone, Default)]
struct Memory {
    vault: Arc<Mutex<Option<Vault>>>,
    fail: Arc<AtomicBool>,
    after_save: Arc<Mutex<Option<(TestClock, u64)>>>,
    after_write: Arc<Mutex<Option<(u64, WriteHook)>>>,
    fail_after_generation: Arc<Mutex<Option<u64>>>,
}
impl Storage for Memory {
    fn load(&mut self) -> Result<Option<Vault>> {
        Ok(self.vault.lock().unwrap().clone())
    }
    fn save(&mut self, v: &Vault) -> Result<()> {
        if self.fail.load(Ordering::Acquire) {
            return Err(Error::Storage);
        }
        *self.vault.lock().unwrap() = Some(v.clone());
        let mut hook = self.after_write.lock().unwrap();
        if hook
            .as_ref()
            .is_some_and(|(generation, _)| *generation == v.generation)
        {
            let (_, action) = hook.take().unwrap();
            action(self.vault.lock().unwrap().as_mut().unwrap());
        }
        drop(hook);
        if v.profiles.values().all(|p| !p.refreshing) {
            if let Some((clock, t)) = self.after_save.lock().unwrap().take() {
                clock.set(t);
            }
        }
        if *self.fail_after_generation.lock().unwrap() == Some(v.generation) {
            return Err(Error::Storage);
        }
        Ok(())
    }
}
#[derive(Clone, Default)]
struct MockHttp {
    response: Arc<Mutex<String>>,
    clock: TestClock,
    advance: Arc<Mutex<Option<(String, u64)>>>,
    posts: Arc<Mutex<Vec<(String, Zeroizing<String>)>>>,
    bad_metadata: Arc<AtomicBool>,
    bad_jwks: Arc<AtomicBool>,
    revoke_fail: Arc<AtomicBool>,
    after_request: Arc<Mutex<Option<(String, RequestHook)>>>,
}
impl MockHttp {
    fn advance_at(&self, url: &str) {
        let mut hook = self.after_request.lock().unwrap();
        if hook.as_ref().is_some_and(|(endpoint, _)| endpoint == url) {
            let (_, action) = hook.take().unwrap();
            action();
        }
        drop(hook);
        let mut step = self.advance.lock().unwrap();
        if step.as_ref().is_some_and(|(u, _)| u == url) {
            let (_, t) = step.take().unwrap();
            self.clock.set(t);
        }
    }
}
impl Http for MockHttp {
    fn get(&self, url: &str) -> Result<Response> {
        let s=match url {
            DISCOVERY=>json!({"issuer":if self.bad_metadata.load(Ordering::Acquire){"https://foreign.invalid"}else{ISSUER},"authorization_endpoint":AUTHORIZE,"token_endpoint":TOKEN,"jwks_uri":JWKS,"revocation_endpoint":"https://auth.openai.com/api/accounts/oauth/revoke","id_token_signing_alg_values_supported":["RS256"]}).to_string(),
            JWKS=>if self.bad_jwks.load(Ordering::Acquire){"{\"keys\":[]}".into()}else{id_token::INITIAL_JWKS.into()},
            _=>return Err(Error::Transport),
        };
        self.advance_at(url);
        Ok(Response {
            status: 200,
            body: Zeroizing::new(s),
        })
    }
    fn post(&self, url: &str, body: &str) -> Result<Response> {
        self.posts
            .lock()
            .unwrap()
            .push((url.into(), Zeroizing::new(body.into())));
        self.advance_at(url);
        if url == TOKEN {
            Ok(Response {
                status: 200,
                body: Zeroizing::new(self.response.lock().unwrap().clone()),
            })
        } else {
            Ok(Response {
                status: if self.revoke_fail.load(Ordering::Acquire) {
                    503
                } else {
                    200
                },
                body: Zeroizing::new(String::new()),
            })
        }
    }
}
struct NoBrowser;
impl Browser for NoBrowser {
    fn open(&self, _: &Url) -> Result<()> {
        panic!("synthetic test must not open a browser")
    }
}
fn client() -> TestClient {
    restored_client(Memory::default())
}
fn restored_client(store: Memory) -> TestClient {
    let clock = TestClock::default();
    let http = MockHttp {
        clock: clock.clone(),
        ..MockHttp::default()
    };
    Client::with_clock(store, http, NoBrowser, clock)
}
fn accounts_at(c: &mut TestClient, t: u64) -> Result<Vec<Account>> {
    c.clock.set(t);
    c.accounts()
}
fn refresh_at(c: &mut TestClient, id: &str, t: u64, stop: &AtomicBool) -> Result<Account> {
    c.clock.set(t);
    c.refresh(id, stop)
}
fn begin(c: &mut TestClient, selected: Option<&str>) -> Attempt {
    c.prepare(selected, "http://127.0.0.1:12345/auth/callback".into())
        .unwrap()
        .0
}
fn response(c: &TestClient, a: &Attempt, subject: &str, grant: bool) {
    let jwt=synthetic::sign_test_bytes(&serde_json::to_vec(&json!({"alg":"RS256","typ":"JWT","kid":"synthetic-only"})).unwrap(),&serde_json::to_vec(&json!({"iss":ISSUER,"aud":a.pending.expected_client.as_deref().unwrap_or("oaiapp_live_test"),"sub":subject,"exp":1000,"iat":100,"nonce":a.pending.nonce.as_str()})).unwrap(),false);
    *c.http.response.lock().unwrap()=json!({"id_token":jwt.as_str(),"access_token":"synthetic-access","refresh_token":"synthetic-refresh","token_type":"Bearer","expires_in":3600,"scope":if grant{SCOPES}else{"openid profile email"}}).to_string();
}
fn callback(a: &Attempt) -> Callback {
    Callback {
        uri: a.pending.redirect.clone(),
        state: a.pending.state.to_string(),
        client_id: Some(
            a.pending
                .expected_client
                .clone()
                .unwrap_or("oaiapp_live_test".into()),
        ),
        code: Some(Zeroizing::new("synthetic-exchange-code".into())),
        denied: false,
    }
}
fn finish(c: &mut TestClient, a: Attempt) -> Account {
    let cb = callback(&a);
    c.clock.set(101);
    let account = c.complete(a, cb, &AtomicBool::new(false)).unwrap();
    // Established-session setup includes the later native persistence checkpoint.
    c.checkpoint_completed().unwrap();
    account
}
#[test]
fn registration_pkce_and_host_survive_restore_without_exposing_secrets() {
    let mut c = client();
    let (a, u) = c
        .prepare(None, "http://127.0.0.1:12345/auth/callback".into())
        .unwrap();
    let q: BTreeMap<_, _> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(q["client_id"], DYNAMIC_CLIENT);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"], challenge(&a.pending.verifier));
    assert_ne!(a.pending.state.as_str(), a.pending.nonce.as_str());
    let host = q["ext_agent_host_id"].clone();
    let saved = c.store.clone();
    let mut restored = restored_client(saved);
    let (_, u) = restored.prepare(None, a.pending.redirect.clone()).unwrap();
    assert!(u
        .query_pairs()
        .any(|(k, v)| k == "ext_agent_host_id" && v == host));
}
#[test]
fn signed_identity_grant_is_separate_and_no_inference_can_be_enabled() {
    for grant in [false, true] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", grant);
        let r = finish(&mut c, a);
        assert!(r.identity_verified);
        assert_eq!(r.plan_permission, grant);
        assert!(!r.inference_enabled);
        assert_eq!(r.expires_at, Some(1000));
        let public = serde_json::to_string(&r).unwrap();
        assert!(!public.contains("synthetic-access"));
        assert!(!public.contains("synthetic-refresh"));
    }
}
#[test]
fn form_uses_issued_client_and_same_redirect_verifier_resource() {
    let mut c = client();
    let a = begin(&mut c, None);
    let verifier = a.pending.verifier.clone();
    response(&c, &a, "subject-a", true);
    finish(&mut c, a);
    let p = c.http.posts.lock().unwrap();
    let fields: BTreeMap<_, _> = url::form_urlencoded::parse(p[0].1.as_bytes()).collect();
    assert_eq!(p[0].0, TOKEN);
    assert_eq!(fields["client_id"], "oaiapp_live_test");
    assert_eq!(fields["code_verifier"], verifier.as_str());
    assert_eq!(fields["resource"], RESOURCE);
    assert_eq!(
        fields["redirect_uri"],
        "http://127.0.0.1:12345/auth/callback"
    );
    assert!(!fields.contains_key("client_secret"));
}
#[test]
fn wrong_state_decline_expiry_cancel_and_stale_attempt_do_not_exchange() {
    for case in 0..5 {
        let mut c = client();
        let a = begin(&mut c, None);
        let mut cb = callback(&a);
        let stop = AtomicBool::new(case == 3);
        if case == 0 {
            cb.state = "foreign".into()
        }
        if case == 1 {
            cb.denied = true;
            cb.code = None
        }
        if case == 4 {
            c.cancel_pending().unwrap();
        }
        c.clock.set(if case == 2 { 401 } else { 101 });
        assert!(c.complete(a, cb, &stop).is_err());
        assert!(c.http.posts.lock().unwrap().is_empty());
    }
}
#[test]
fn foreign_issuer_untrusted_keys_and_tampering_reject_without_persisting_tokens() {
    for case in 0..3 {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        match case {
            0 => c.http.bad_metadata.store(true, Ordering::Release),
            1 => c.http.bad_jwks.store(true, Ordering::Release),
            _ => {
                let mut r: serde_json::Value =
                    serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
                r["id_token"] = json!("unsigned.jwt.payload");
                *c.http.response.lock().unwrap() = r.to_string();
            }
        }
        let cb = callback(&a);
        assert!(c.complete(a, cb, &AtomicBool::new(false)).is_err());
        assert!(accounts_at(&mut c, 101).unwrap().is_empty());
    }
}
#[test]
fn returning_registration_is_bound_to_subject_and_client() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let first = finish(&mut c, a);
    let (a, u) = c
        .prepare(
            Some(&first.id),
            "http://127.0.0.1:12345/auth/callback".into(),
        )
        .unwrap();
    assert!(!u.query_pairs().any(|(k, _)| k == "agent_name_hint"));
    assert!(u.query_pairs().any(|(k, _)| k == "id_token_hint"));
    response(&c, &a, "subject-b", true);
    let cb = callback(&a);
    assert!(c.complete(a, cb, &AtomicBool::new(false)).is_err());
    assert_eq!(accounts_at(&mut c, 101).unwrap().len(), 1);
    let a = begin(&mut c, Some(&first.id));
    response(&c, &a, "subject-a", true);
    let mut cb = callback(&a);
    cb.client_id = Some("oaiapp_foreign".into());
    assert!(c.complete(a, cb, &AtomicBool::new(false)).is_err());
}
#[test]
fn signout_clears_only_selected_account_despite_revocation_failure() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let first = finish(&mut c, a);
    let mut a = begin(&mut c, None);
    a.pending.expected_client = Some("oaiapp_second".into());
    response(&c, &a, "subject-b", true);
    let second = finish(&mut c, a);
    c.http.revoke_fail.store(true, Ordering::Release);
    let outcome = c.sign_out(&first.id).unwrap();
    assert!(outcome.local_session_removed);
    assert_eq!(outcome.remote_revocation, RemoteRevocation::Unconfirmed);
    let accounts = accounts_at(&mut c, 101).unwrap();
    assert!(
        !accounts
            .iter()
            .find(|a| a.id == first.id)
            .unwrap()
            .identity_verified
    );
    assert!(
        accounts
            .iter()
            .find(|a| a.id == second.id)
            .unwrap()
            .identity_verified
    );
    let store = c.store.clone();
    let mut restored = restored_client(store);
    let a = accounts_at(&mut restored, 1001).unwrap();
    assert!(a.iter().all(|x| !x.identity_verified && !x.plan_permission));
}
#[test]
fn storage_failure_quarantines_client_and_corruption_fails_closed() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    c.store.fail.store(true, Ordering::Release);
    let cb = callback(&a);
    assert!(c.complete(a, cb, &AtomicBool::new(false)).is_err());
    assert!(accounts_at(&mut c, 101).is_err());
    let mut c = client();
    let _ = begin(&mut c, None);
    c.store.vault.lock().unwrap().as_mut().unwrap().version = 99;
    assert!(accounts_at(&mut c, 101).is_err());
}
#[test]
fn interrupted_rotation_is_quarantined_after_restart() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let r = finish(&mut c, a);
    c.store
        .vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .profiles
        .get_mut(&r.id)
        .unwrap()
        .refreshing = true;
    let s = c.store.clone();
    let mut restarted = restored_client(s);
    assert!(!accounts_at(&mut restarted, 101).unwrap()[0].identity_verified);
    assert!(restarted
        .store
        .vault
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .profiles[&r.id]
        .tokens
        .is_none());
}
#[test]
fn missing_grant_and_malformed_scope_never_enable_plan_usage() {
    for scope in [
        "openid",
        "chatgpt.tokens.use.direct",
        "openid unexpected",
        "openid openid",
    ] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        let mut r: serde_json::Value =
            serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
        r["scope"] = json!(scope);
        *c.http.response.lock().unwrap() = r.to_string();
        let cb = callback(&a);
        let result = c.complete(a, cb, &AtomicBool::new(false));
        assert!(!result.is_ok_and(|r| r.plan_permission));
    }
}
#[test]
fn endpoints_and_browser_origin_cannot_be_substituted() {
    for u in [
        "http://auth.openai.com",
        "https://auth.openai.com.evil.invalid",
        "https://user@auth.openai.com",
        "https://auth.openai.com:444",
        "https://auth.openai.com/path?token=x",
    ] {
        assert!(!auth_url(u));
    }
    let b = transport::SystemBrowser;
    assert!(b
        .open(&Url::parse("https://foreign.invalid").unwrap())
        .is_err());
    let h = transport::Https;
    assert!(h.get("https://foreign.invalid").is_err());
}

#[test]
fn rotating_refresh_is_atomic_account_bound_and_omits_scope() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let r = finish(&mut c, a);
    let mut token: serde_json::Value =
        serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
    token["refresh_token"] = json!("synthetic-rotated");
    token.as_object_mut().unwrap().remove("scope");
    *c.http.response.lock().unwrap() = token.to_string();
    let refreshed = refresh_at(&mut c, &r.id, 200, &AtomicBool::new(false)).unwrap();
    assert!(refreshed.plan_permission);
    let posts = c.http.posts.lock().unwrap();
    let body: BTreeMap<_, _> =
        url::form_urlencoded::parse(posts.last().unwrap().1.as_bytes()).collect();
    assert_eq!(body["grant_type"], "refresh_token");
    assert!(!body.contains_key("scope"));
    drop(posts);
    assert_eq!(
        c.store.vault.lock().unwrap().as_ref().unwrap().profiles[&r.id]
            .tokens
            .as_ref()
            .unwrap()
            .refresh
            .as_ref()
            .unwrap()
            .as_str(),
        "synthetic-rotated"
    );
}
#[test]
fn uncertain_refresh_failure_never_reuses_old_credentials() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let r = finish(&mut c, a);
    *c.http.response.lock().unwrap() = "malformed".into();
    assert!(refresh_at(&mut c, &r.id, 200, &AtomicBool::new(false)).is_err());
    assert!(!accounts_at(&mut c, 201).unwrap()[0].identity_verified);
    assert!(
        c.store.vault.lock().unwrap().as_ref().unwrap().profiles[&r.id]
            .tokens
            .is_none()
    );
}
#[test]
fn write_failure_during_signout_never_reports_success_or_enables_a_session() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let r = finish(&mut c, a);
    c.store.fail.store(true, Ordering::Release);
    assert!(c.sign_out(&r.id).is_err());
    assert!(accounts_at(&mut c, 102).is_err());
}

#[test]
fn expired_tokens_wrong_audience_nonce_subject_and_algorithm_fail_real_crypto_policy() {
    for case in 0..6 {
        let mut c = client();
        let a = begin(&mut c, None);
        let mut claims = json!({"iss":ISSUER,"aud":"oaiapp_live_test","sub":"subject-a","exp":1000,"iat":100,"nonce":a.pending.nonce.as_str()});
        let mut header = json!({"alg":"RS256","kid":"synthetic-only","typ":"JWT"});
        match case {
            0 => claims["exp"] = json!(100),
            1 => claims["aud"] = json!("oaiapp_foreign"),
            2 => claims["nonce"] = json!("foreign"),
            3 => claims["sub"] = json!(""),
            4 => header["alg"] = json!("none"),
            _ => header["kid"] = json!("foreign"),
        };
        let jwt = synthetic::sign_test_bytes(
            &serde_json::to_vec(&header).unwrap(),
            &serde_json::to_vec(&claims).unwrap(),
            false,
        );
        *c.http.response.lock().unwrap() =
            json!({"id_token":jwt.as_str(),"scope":"openid"}).to_string();
        let cb = callback(&a);
        assert!(c.complete(a, cb, &AtomicBool::new(false)).is_err());
        assert!(accounts_at(&mut c, 101).unwrap().is_empty());
    }
}
#[test]
fn identity_only_response_requires_no_access_or_refresh_credential() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", false);
    let mut r: serde_json::Value = serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
    for k in ["access_token", "refresh_token", "token_type", "expires_in"] {
        r.as_object_mut().unwrap().remove(k);
    }
    *c.http.response.lock().unwrap() = r.to_string();
    let r = finish(&mut c, a);
    assert!(r.identity_verified && !r.plan_permission && !r.inference_enabled);
}
#[test]
fn fresh_jwks_rotation_accepts_new_key_but_not_removed_or_foreign_keys() {
    let jwt=synthetic::sign_test_bytes(&serde_json::to_vec(&json!({"alg":"RS256","kid":"synthetic-rotated","typ":"JWT"})).unwrap(),&serde_json::to_vec(&json!({"iss":ISSUER,"aud":"oaiapp_live_test","sub":"subject-a","exp":1000,"iat":100,"nonce":"nonce"})).unwrap(),true);
    let old = id_token::OfflineVerifier::openai(id_token::INITIAL_JWKS).unwrap();
    assert!(old
        .verify(
            &jwt,
            id_token::Context {
                issued_client: "oaiapp_live_test",
                nonce: "nonce",
                selected: None,
                now: 101
            }
        )
        .is_err());
    let rotated = id_token::OfflineVerifier::openai(include_str!(
        "../../../../fixtures/siwc/jwks-rotated.json"
    ))
    .unwrap();
    assert!(rotated
        .verify(
            &jwt,
            id_token::Context {
                issued_client: "oaiapp_live_test",
                nonce: "nonce",
                selected: None,
                now: 101
            }
        )
        .is_ok());
}

#[test]
fn authentication_rechecks_expiry_after_token_and_jwks_network_work() {
    for endpoint in [TOKEN, JWKS] {
        for time in [200, 1000] {
            let mut c = client();
            let a = begin(&mut c, None);
            response(&c, &a, "subject-a", true);
            *c.http.advance.lock().unwrap() = Some((endpoint.into(), time));
            let cb = callback(&a);
            let result = c.complete(a, cb, &AtomicBool::new(false));
            if time == 200 {
                assert!(result.unwrap().identity_verified);
            } else {
                assert!(result.is_err());
                assert!(c.accounts().unwrap().iter().all(|a| !a.identity_verified));
            }
        }
    }
}

#[test]
fn authentication_and_status_use_current_time_after_persistence() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    // Returning registration avoids the preliminary registration write.
    let r = finish(&mut c, a);
    let a = begin(&mut c, Some(&r.id));
    response(&c, &a, "subject-a", true);
    *c.store.after_save.lock().unwrap() = Some((c.clock.clone(), 1000));
    let cb = callback(&a);
    assert!(matches!(
        c.complete(a, cb, &AtomicBool::new(false)),
        Err(Error::Expired)
    ));
    assert!(!c.accounts().unwrap()[0].identity_verified);
    assert!(!c.accounts().unwrap()[0].plan_permission);
}

#[test]
fn refresh_rechecks_expiry_after_network_and_quarantines_expired_rotation() {
    for endpoint in [TOKEN, JWKS] {
        for time in [250, 1000] {
            let mut c = client();
            let a = begin(&mut c, None);
            response(&c, &a, "subject-a", true);
            let r = finish(&mut c, a);
            let mut reply: serde_json::Value =
                serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
            reply["refresh_token"] = json!("synthetic-new-refresh");
            *c.http.response.lock().unwrap() = reply.to_string();
            *c.http.advance.lock().unwrap() = Some((endpoint.into(), time));
            let result = refresh_at(&mut c, &r.id, 200, &AtomicBool::new(false));
            if time == 250 {
                assert!(result.unwrap().plan_permission);
            } else {
                assert!(result.is_err());
                assert!(
                    c.store.vault.lock().unwrap().as_ref().unwrap().profiles[&r.id]
                        .tokens
                        .is_none()
                );
                assert!(!c.accounts().unwrap()[0].identity_verified);
            }
        }
    }
}

#[test]
fn refresh_scope_dependencies_fail_closed_and_reduced_grants_remain_identity_only() {
    for (scope, valid, plan) in [
        (
            "openid resource.invoke chatgpt.tokens.use.direct",
            true,
            true,
        ),
        ("openid chatgpt.tokens.use.direct", false, false),
        ("chatgpt.tokens.use.direct", false, false),
        ("openid unexpected", false, false),
        ("openid openid", false, false),
        ("openid", true, false),
        ("openid resource.invoke", true, false),
        ("", true, false),
    ] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        let r = finish(&mut c, a);
        let mut reply: serde_json::Value =
            serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
        reply["refresh_token"] = json!("synthetic-new-refresh");
        reply["scope"] = json!(scope);
        *c.http.response.lock().unwrap() = reply.to_string();
        let result = refresh_at(&mut c, &r.id, 200, &AtomicBool::new(false));
        if valid {
            let account = result.unwrap();
            assert!(account.identity_verified);
            assert_eq!(account.plan_permission, plan);
            assert!(!account.inference_enabled);
        } else {
            assert!(result.is_err());
            assert!(!c.accounts().unwrap()[0].identity_verified);
        }
    }
}

#[test]
fn signout_reports_local_removal_separately_from_remote_confirmation() {
    for (has_refresh, remote_failure, expected) in [
        (true, false, RemoteRevocation::Confirmed),
        (true, true, RemoteRevocation::Unconfirmed),
        (false, false, RemoteRevocation::NotAttempted),
        (false, true, RemoteRevocation::NotAttempted),
    ] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        let r = finish(&mut c, a);
        if !has_refresh {
            c.store
                .vault
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .profiles
                .get_mut(&r.id)
                .unwrap()
                .tokens
                .as_mut()
                .unwrap()
                .refresh = None;
        }
        c.http.revoke_fail.store(remote_failure, Ordering::Release);
        let posts_before = c.http.posts.lock().unwrap().len();
        let result = c.sign_out(&r.id).unwrap();
        assert!(result.local_session_removed);
        assert_eq!(result.remote_revocation, expected);
        assert_eq!(
            c.http.posts.lock().unwrap().len() - posts_before,
            usize::from(has_refresh)
        );
        assert!(!c.accounts().unwrap()[0].identity_verified);
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("synthetic"));
        let repeated = c.sign_out(&r.id).unwrap();
        assert!(repeated.local_session_removed);
        assert_eq!(repeated.remote_revocation, RemoteRevocation::NotAttempted);
    }
}

#[test]
fn refresh_rechecks_expiry_before_returning_after_storage_write() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let r = finish(&mut c, a);
    let mut reply: serde_json::Value =
        serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
    reply["refresh_token"] = json!("synthetic-new-refresh");
    *c.http.response.lock().unwrap() = reply.to_string();
    *c.store.after_save.lock().unwrap() = Some((c.clock.clone(), 1000));
    assert!(matches!(
        refresh_at(&mut c, &r.id, 200, &AtomicBool::new(false)),
        Err(Error::Expired)
    ));
    assert!(!c.accounts().unwrap()[0].identity_verified);
}

#[test]
fn access_expiry_is_rechecked_even_while_signed_identity_is_still_valid() {
    for refresh in [false, true] {
        for expired in [false, true] {
            let mut c = client();
            let a = begin(&mut c, None);
            response(&c, &a, "subject-a", true);
            let (account, a) = if refresh {
                (Some(finish(&mut c, a)), None)
            } else {
                (None, Some(a))
            };
            let mut reply: serde_json::Value =
                serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
            reply["expires_in"] = json!(50);
            reply["refresh_token"] = json!("synthetic-new-refresh");
            *c.http.response.lock().unwrap() = reply.to_string();
            let started = if refresh { 200 } else { 100 };
            *c.http.advance.lock().unwrap() =
                Some((JWKS.into(), started + if expired { 50 } else { 49 }));
            let result = if let Some(account) = account {
                refresh_at(&mut c, &account.id, started, &AtomicBool::new(false))
            } else {
                let a = a.unwrap();
                let cb = callback(&a);
                c.complete(a, cb, &AtomicBool::new(false))
            };
            if expired {
                assert!(matches!(result, Err(Error::Expired)));
                assert!(c
                    .accounts()
                    .unwrap()
                    .iter()
                    .all(|a| !a.identity_verified && !a.plan_permission));
            } else {
                assert!(result.unwrap().plan_permission);
            }
        }
    }
}

#[test]
fn broker_callback_policy_rejects_before_listener_browser_http_or_storage() {
    let mut c = client();
    assert!(matches!(
        c.authenticate(None, &AtomicBool::new(false)),
        Err(Error::SecurityGate)
    ));
    assert!(c.store.vault.lock().unwrap().is_none());
    assert!(c.http.posts.lock().unwrap().is_empty());
    assert!(matches!(
        c.authenticate(None, &AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    // NoBrowser panics on any launch. No socket is required to prove the policy denial.
}

#[test]
fn callback_redirects_cannot_escape_the_official_ipv4_loopback_path() {
    for redirect in [
        "http://0.0.0.0:12345/auth/callback",
        "http://localhost:12345/auth/callback",
        "http://[::1]:12345/auth/callback",
        "https://127.0.0.1:12345/auth/callback",
        "http://127.0.0.1:12345/callback",
        "http://127.0.0.1:12345/auth/callback?state=x",
        "http://user@127.0.0.1:12345/auth/callback",
    ] {
        let mut c = client();
        assert!(matches!(
            c.prepare(None, redirect.into()),
            Err(Error::InvalidCallback)
        ));
        assert!(c.store.vault.lock().unwrap().is_none());
    }
}

fn rotation_response(c: &TestClient) {
    let mut value: serde_json::Value =
        serde_json::from_str(&c.http.response.lock().unwrap()).unwrap();
    value["refresh_token"] = json!("synthetic-rotated-for-commit");
    *c.http.response.lock().unwrap() = value.to_string();
}

#[test]
fn cancellation_after_authentication_and_refresh_writes_removes_only_owned_credentials() {
    for refresh in [false, true] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "other-account", true);
        let other = finish(&mut c, a);
        let mut a = begin(&mut c, None);
        a.pending.expected_client = Some("oaiapp_second".into());
        response(&c, &a, "selected-account", true);
        let id = profile_id(&id_token::VerifiedIdentity {
            issuer: ISSUER.into(),
            subject: "selected-account".into(),
            client_id: "oaiapp_second".into(),
        });
        let mut attempt = Some(a);
        if refresh {
            let result = finish(&mut c, attempt.take().unwrap());
            assert_eq!(result.id, id);
            rotation_response(&c);
        }
        let before = c.store.vault.lock().unwrap().clone().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = stop.clone();
        let generation = before.generation + if refresh { 2 } else { 1 };
        *c.store.after_write.lock().unwrap() = Some((
            generation,
            Box::new(move |_| {
                cancelled.store(true, Ordering::Release);
            }),
        ));
        let result = if refresh {
            refresh_at(&mut c, &id, 200, &stop)
        } else {
            let a = attempt.take().unwrap();
            let cb = callback(&a);
            c.complete(a, cb, &stop)
        };
        assert!(matches!(result, Err(Error::Cancelled)));
        let after = c.store.vault.lock().unwrap().clone().unwrap();
        assert!(after.profiles[&id].tokens.is_none());
        assert!(!after.profiles[&id].refreshing);
        assert!(after.profiles[&other.id] == before.profiles[&other.id]);
        let mut restored = restored_client(c.store.clone());
        let accounts = accounts_at(&mut restored, 201).unwrap();
        assert!(
            !accounts
                .iter()
                .find(|a| a.id == id)
                .unwrap()
                .identity_verified
        );
        assert!(
            accounts
                .iter()
                .find(|a| a.id == other.id)
                .unwrap()
                .identity_verified
        );
    }
}

#[test]
fn generation_changes_after_final_writes_cannot_accept_or_restore_stale_credentials() {
    for refresh in [false, true] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        let mut attempt = Some(a);
        let id = if refresh {
            let id = finish(&mut c, attempt.take().unwrap()).id;
            rotation_response(&c);
            id
        } else {
            profile_id(&id_token::VerifiedIdentity {
                issuer: ISSUER.into(),
                subject: "subject-a".into(),
                client_id: "oaiapp_live_test".into(),
            })
        };
        let generation = c.store.vault.lock().unwrap().as_ref().unwrap().generation
            + if refresh { 2 } else { 1 };
        *c.store.after_write.lock().unwrap() = Some((
            generation,
            Box::new(|v| {
                v.bump().unwrap();
            }),
        ));
        let result = if refresh {
            refresh_at(&mut c, &id, 200, &AtomicBool::new(false))
        } else {
            let a = attempt.take().unwrap();
            let cb = callback(&a);
            c.complete(a, cb, &AtomicBool::new(false))
        };
        assert!(matches!(result, Err(Error::Conflict)));
        assert!(
            c.store.vault.lock().unwrap().as_ref().unwrap().profiles[&id]
                .tokens
                .is_none()
        );
        let mut restored = restored_client(c.store.clone());
        assert!(restored
            .accounts()
            .unwrap()
            .iter()
            .all(|a| !a.identity_verified));
    }
}

#[test]
fn newer_session_after_write_is_never_deleted_by_stale_completion_cleanup() {
    for refresh in [false, true] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        let account = finish(&mut c, a);
        let mut attempt = None;
        let expected_generation = if refresh {
            rotation_response(&c);
            c.store.vault.lock().unwrap().as_ref().unwrap().generation + 2
        } else {
            let a = begin(&mut c, Some(&account.id));
            response(&c, &a, "subject-a", true);
            let generation = a.generation + 1;
            attempt = Some(a);
            generation
        };
        let id = account.id.clone();
        *c.store.after_write.lock().unwrap() = Some((
            expected_generation,
            Box::new(move |v| {
                v.profiles
                    .get_mut(&id)
                    .unwrap()
                    .tokens
                    .as_mut()
                    .unwrap()
                    .access = Some(Zeroizing::new("synthetic-newer-session".into()));
                v.bump().unwrap();
            }),
        ));
        let result = if refresh {
            refresh_at(&mut c, &account.id, 200, &AtomicBool::new(false))
        } else {
            let a = attempt.take().unwrap();
            let cb = callback(&a);
            c.complete(a, cb, &AtomicBool::new(false))
        };
        assert!(matches!(result, Err(Error::Conflict)));
        assert!(c.accounts().is_err());
        let stored = c.store.vault.lock().unwrap().clone().unwrap();
        assert_eq!(stored.generation, expected_generation + 1);
        assert_eq!(
            stored.profiles[&account.id]
                .tokens
                .as_ref()
                .unwrap()
                .access
                .as_ref()
                .unwrap()
                .as_str(),
            "synthetic-newer-session"
        );
    }
}

#[test]
fn cancellation_after_refresh_intent_cleans_up_without_contacting_provider() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let account = finish(&mut c, a);
    let count = c.http.posts.lock().unwrap().len();
    let generation = c.store.vault.lock().unwrap().as_ref().unwrap().generation + 1;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    *c.store.after_write.lock().unwrap() = Some((
        generation,
        Box::new(move |_| signal.store(true, Ordering::Release)),
    ));
    assert!(matches!(
        refresh_at(&mut c, &account.id, 200, &stop),
        Err(Error::Cancelled)
    ));
    assert_eq!(c.http.posts.lock().unwrap().len(), count);
    assert!(
        c.store.vault.lock().unwrap().as_ref().unwrap().profiles[&account.id]
            .tokens
            .is_none()
    );
}

#[test]
fn invalidation_during_network_work_cannot_be_overwritten_by_refresh_or_authentication() {
    for refresh in [false, true] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "subject-a", true);
        let account = finish(&mut c, a);
        let mut attempt = None;
        if refresh {
            rotation_response(&c);
        } else {
            let a = begin(&mut c, Some(&account.id));
            response(&c, &a, "subject-a", true);
            attempt = Some(a);
        }
        let shared = c.store.vault.clone();
        let id = account.id.clone();
        *c.http.after_request.lock().unwrap() = Some((
            JWKS.into(),
            Box::new(move || {
                let mut vault = shared.lock().unwrap();
                let v = vault.as_mut().unwrap();
                let p = v.profiles.get_mut(&id).unwrap();
                p.tokens = None;
                p.refreshing = false;
                v.bump().unwrap();
            }),
        ));
        let result = if refresh {
            refresh_at(&mut c, &account.id, 200, &AtomicBool::new(false))
        } else {
            let a = attempt.take().unwrap();
            let cb = callback(&a);
            c.complete(a, cb, &AtomicBool::new(false))
        };
        assert!(matches!(result, Err(Error::Conflict)));
        let v = c.store.vault.lock().unwrap().clone().unwrap();
        assert!(v.profiles[&account.id].tokens.is_none());
        assert!(!v.profiles[&account.id].refreshing);
    }
}

#[test]
fn failed_cancel_cleanup_quarantines_the_client_without_claiming_durable_revocation() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let generation = a.generation + 1;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let fail = c.store.fail.clone();
    *c.store.after_write.lock().unwrap() = Some((
        generation,
        Box::new(move |_| {
            signal.store(true, Ordering::Release);
            fail.store(true, Ordering::Release);
        }),
    ));
    let cb = callback(&a);
    assert!(matches!(c.complete(a, cb, &stop), Err(Error::Storage)));
    assert!(c.accounts().is_err());
    // Storage failure prevents a durable cleanup claim; production recovery remains gated.
    assert!(c.quarantined);
}

#[test]
fn cleanup_preserves_other_accounts_newer_generation_and_rejects_rollback() {
    for rollback in [false, true] {
        let mut c = client();
        let a = begin(&mut c, None);
        response(&c, &a, "other-account", true);
        let other = finish(&mut c, a);
        let mut a = begin(&mut c, None);
        a.pending.expected_client = Some("oaiapp_second".into());
        response(&c, &a, "selected-account", true);
        let selected = profile_id(&id_token::VerifiedIdentity {
            issuer: ISSUER.into(),
            subject: "selected-account".into(),
            client_id: "oaiapp_second".into(),
        });
        let generation = a.generation + 1;
        let other_id = other.id.clone();
        *c.store.after_write.lock().unwrap() = Some((
            generation,
            Box::new(move |v| {
                if rollback {
                    v.generation -= 1;
                } else {
                    v.profiles
                        .get_mut(&other_id)
                        .unwrap()
                        .tokens
                        .as_mut()
                        .unwrap()
                        .access = Some(Zeroizing::new("synthetic-other-newer".into()));
                    v.bump().unwrap();
                }
            }),
        ));
        let cb = callback(&a);
        assert!(matches!(
            c.complete(a, cb, &AtomicBool::new(false)),
            Err(Error::Conflict)
        ));
        let stored = c.store.vault.lock().unwrap().clone().unwrap();
        if rollback {
            assert_eq!(stored.generation, generation - 1);
            assert!(c.accounts().is_err());
        } else {
            assert_eq!(stored.generation, generation + 2);
            assert!(stored.profiles[&selected].tokens.is_none());
            assert_eq!(
                stored.profiles[&other.id]
                    .tokens
                    .as_ref()
                    .unwrap()
                    .access
                    .as_ref()
                    .unwrap()
                    .as_str(),
                "synthetic-other-newer"
            );
        }
    }
}
