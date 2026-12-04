//! In-memory peer policy and message transport; no actual XPC or OS identity verification.
use super::super::super::broker::transport::*;
use super::*;
#[cfg(feature = "native-xpc-fixture")]
mod native_xpc_bridge;
struct MockVerification {
    available: AtomicBool,
    broker_allowed: AtomicBool,
    substitute_peer: AtomicBool,
}
impl Default for MockVerification {
    fn default() -> Self {
        Self {
            available: AtomicBool::new(true),
            broker_allowed: AtomicBool::new(true),
            substitute_peer: AtomicBool::new(false),
        }
    }
}
impl PeerVerification for MockVerification {
    fn broker_allowed(&self) -> Result<(), TransportError> {
        if self.broker_allowed.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(TransportError::BrokerUnverified)
        }
    }
    fn peer(&self, context: &PeerContext) -> Result<SyntheticPeer, TransportError> {
        if !self.available.load(Ordering::Acquire) {
            return Err(TransportError::PeerUnavailable);
        }
        match context.fixture_label() {
            Some("alpha") if self.substitute_peer.load(Ordering::Acquire) => {
                Ok(SyntheticPeer::Beta)
            }
            Some("alpha") => Ok(SyntheticPeer::Alpha),
            Some("beta") => Ok(SyntheticPeer::Beta),
            Some("obsolete") => Ok(SyntheticPeer::Obsolete),
            _ => Err(TransportError::PeerDenied),
        }
    }
}
type FixtureTransport = Transport<MockOs, MockVerification>;
fn transport() -> (
    FixtureTransport,
    Arc<Broker<MockOs>>,
    Arc<MockOs>,
    Arc<MockVerification>,
    Root,
) {
    let (broker, api, root) = setup();
    let broker = Arc::new(broker);
    let verification = Arc::new(MockVerification::default());
    (
        Transport::synthetic(broker.clone(), verification.clone()),
        broker,
        api,
        verification,
        root,
    )
}
fn wire(account: &str, ownership: u64, operation: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"version":1,"account":account,"session":1,"ownership":ownership,"operation":operation})).unwrap()
}
#[test]
fn default_and_unavailable_verification_cannot_issue_channel_authority() {
    let (t, b, api, _v, _root) = transport();
    let before = calls(&api);
    let disabled = Transport::disabled(b.clone());
    assert!(matches!(
        disabled.open(PeerContext::fixture("alpha")),
        Err(TransportError::Disabled)
    ));
    let unavailable = Transport::synthetic(b, Arc::new(UnavailableVerification));
    assert!(matches!(
        unavailable.open(PeerContext::fixture("alpha")),
        Err(TransportError::BrokerUnverified)
    ));
    assert!(matches!(
        t.open(PeerContext::unavailable()),
        Err(TransportError::PeerUnavailable)
    ));
    assert_eq!(calls(&api), before);
}
#[test]
fn unknown_and_obsolete_mock_peers_fail_before_keychain_access() {
    let (t, _b, api, v, _root) = transport();
    let before = calls(&api);
    assert!(matches!(
        t.open(PeerContext::fixture("unknown")),
        Err(TransportError::PeerDenied)
    ));
    assert!(matches!(
        t.open(PeerContext::fixture("obsolete")),
        Err(TransportError::Broker(BrokerError::Denied))
    ));
    v.available.store(false, Ordering::Release);
    assert!(matches!(
        t.open(PeerContext::fixture("alpha")),
        Err(TransportError::PeerUnavailable)
    ));
    assert_eq!(calls(&api), before);
}
#[test]
fn typed_allowlist_dispatches_via_broker_and_returns_only_redacted_metadata() {
    let (t, _b, api, _v, _root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    let status = t.send(&channel, &wire("alpha", 1, "status")).unwrap();
    assert_eq!(status.state, AccountState::Owned);
    assert!(
        status.synthetic_identity_only && !status.macos_peer_verified && !status.inference_enabled
    );
    assert_eq!(
        t.send(&channel, &wire("alpha", 1, "rotate_fixture"))
            .unwrap()
            .ownership,
        2
    );
    assert_eq!(
        t.send(&channel, &wire("alpha", 2, "sign_out"))
            .unwrap()
            .state,
        AccountState::SignedOut
    );
    assert_eq!(api.count(Call::Read), 0);
    assert_eq!(api.count(Call::Update), 1);
    assert_eq!(api.count(Call::Delete), 1);
}
#[test]
fn malformed_and_identity_injecting_messages_never_reach_broker_transport() {
    let (t, _b, api, _v, _root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    let before = calls(&api);
    let base = serde_json::from_slice::<serde_json::Value>(&wire("alpha", 1, "status")).unwrap();
    let mut messages = vec![
        vec![],
        vec![b'a'; 1025],
        vec![0xff],
        b"null".to_vec(),
        b"[]".to_vec(),
        b"{".to_vec(),
        wire("alpha", 1, "status")
            .into_iter()
            .chain(b" trailing".iter().copied())
            .collect(),
    ];
    for (field, value) in [
        ("version", serde_json::json!(2)),
        ("session", serde_json::json!(0)),
        ("ownership", serde_json::json!(0)),
        ("ownership", serde_json::json!(-1)),
        ("ownership", serde_json::json!(1.5)),
        ("ownership", serde_json::json!("1")),
        ("account", serde_json::json!("foreign")),
        ("peer", serde_json::json!("alpha")),
        ("credential", serde_json::json!("synthetic-forbidden-field")),
        ("reference", serde_json::json!("unowned")),
    ] {
        let mut value_object = base.clone();
        value_object[field] = value;
        messages.push(serde_json::to_vec(&value_object).unwrap());
    }
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("session");
    messages.push(serde_json::to_vec(&missing).unwrap());
    messages.push(br#"{"version":1,"account":"alpha","session":1,"session":2,"ownership":1,"operation":"status"}"#.to_vec());
    for message in messages {
        assert_eq!(t.send(&channel, &message), Err(TransportError::Malformed));
    }
    assert_eq!(calls(&api), before);
    assert!(t.send(&channel, &wire("alpha", 1, "status")).is_ok());
}
#[test]
fn unsupported_operations_cannot_become_generic_queries() {
    let (t, _b, api, _v, _root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    let before = calls(&api);
    for operation in [
        "read_credentials",
        "search",
        "enumerate",
        "delete_reference",
        "open_file",
        "Status",
    ] {
        assert_eq!(
            t.send(&channel, &wire("alpha", 1, operation)),
            Err(TransportError::Unsupported)
        );
    }
    assert_eq!(calls(&api), before);
}
#[test]
fn foreign_account_and_stale_requests_are_rejected_by_broker() {
    let (t, _b, api, _v, _root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    let before = calls(&api);
    assert_eq!(
        t.send(&channel, &wire("beta", 1, "sign_out")),
        Err(TransportError::Broker(BrokerError::Denied))
    );
    assert_eq!(
        t.send(&channel, &wire("alpha", 2, "rotate_fixture")),
        Err(TransportError::Broker(BrokerError::Stale))
    );
    let mut stale_session: serde_json::Value =
        serde_json::from_slice(&wire("alpha", 1, "sign_out")).unwrap();
    stale_session["session"] = serde_json::json!(2);
    assert_eq!(
        t.send(&channel, &serde_json::to_vec(&stale_session).unwrap()),
        Err(TransportError::Broker(BrokerError::Stale))
    );
    assert_eq!(calls(&api), before);
    t.send(&channel, &wire("alpha", 1, "rotate_fixture"))
        .unwrap();
    let before = calls(&api);
    assert_eq!(
        t.send(&channel, &wire("alpha", 1, "rotate_fixture")),
        Err(TransportError::Broker(BrokerError::Stale))
    );
    assert_eq!(calls(&api), before);
}
#[test]
fn unavailable_or_changed_peer_decision_closes_existing_channel() {
    for substitute in [false, true] {
        let (t, _b, api, v, _root) = transport();
        let channel = t.open(PeerContext::fixture("alpha")).unwrap();
        let before = calls(&api);
        if substitute {
            v.substitute_peer.store(true, Ordering::Release);
        } else {
            v.available.store(false, Ordering::Release);
        }
        let expected = if substitute {
            TransportError::PeerDenied
        } else {
            TransportError::PeerUnavailable
        };
        assert_eq!(t.send(&channel, &wire("alpha", 1, "status")), Err(expected));
        v.available.store(true, Ordering::Release);
        v.substitute_peer.store(false, Ordering::Release);
        assert_eq!(
            t.send(&channel, &wire("alpha", 1, "sign_out")),
            Err(TransportError::Closed)
        );
        assert_eq!(calls(&api), before);
    }
}
#[test]
fn interrupted_connections_are_revoked_without_signing_out_another_channel() {
    let (t, _b, api, _v, _root) = transport();
    let alpha = t.open(PeerContext::fixture("alpha")).unwrap();
    let beta = t.open(PeerContext::fixture("beta")).unwrap();
    alpha.interrupt().unwrap();
    alpha.interrupt().unwrap();
    let before = calls(&api);
    assert_eq!(
        t.send(&alpha, &wire("alpha", 1, "sign_out")),
        Err(TransportError::Closed)
    );
    assert_eq!(
        t.send(&beta, &wire("beta", 1, "status")).unwrap().state,
        AccountState::Owned
    );
    assert_eq!(calls(&api), before);
    // Closed/dropped channels release grant admission; they do not accumulate eight dead grants.
    for _ in 0..12 {
        drop(t.open(PeerContext::fixture("alpha")).unwrap());
    }
    assert_eq!(api.model.lock().unwrap().items.len(), 2);
}
#[test]
fn broker_verification_failure_or_interruption_cannot_reuse_an_open_connection() {
    let (t, b, api, v, _root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    let before = calls(&api);
    v.broker_allowed.store(false, Ordering::Release);
    assert_eq!(
        t.send(&channel, &wire("alpha", 1, "status")),
        Err(TransportError::BrokerUnverified)
    );
    v.broker_allowed.store(true, Ordering::Release);
    assert_eq!(
        t.send(&channel, &wire("alpha", 1, "status")),
        Err(TransportError::Closed)
    );
    let next = t.open(PeerContext::fixture("alpha")).unwrap();
    b.interrupt().unwrap();
    assert_eq!(
        t.send(&next, &wire("alpha", 1, "sign_out")),
        Err(TransportError::Broker(BrokerError::Interrupted))
    );
    assert_eq!(
        t.send(&next, &wire("alpha", 1, "status")),
        Err(TransportError::Closed)
    );
    assert_eq!(calls(&api), before);
}
#[test]
fn channels_cannot_be_imported_into_another_transport_instance() {
    let (t, b, api, v, _root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    let another = Transport::synthetic(b, v);
    let before = calls(&api);
    assert_eq!(
        another.send(&channel, &wire("alpha", 1, "sign_out")),
        Err(TransportError::Closed)
    );
    assert_eq!(calls(&api), before);
}

#[test]
fn uncertain_native_completion_closes_channel_and_recovery_stays_cleanup_only() {
    let (t, _b, api, v, root) = transport();
    let channel = t.open(PeerContext::fixture("alpha")).unwrap();
    api.model.lock().unwrap().update = MutationFault::Ambiguous;
    assert_eq!(
        t.send(&channel, &wire("alpha", 1, "rotate_fixture")),
        Err(TransportError::Broker(BrokerError::Storage))
    );
    assert_eq!(
        t.send(&channel, &wire("alpha", 1, "rotate_fixture")),
        Err(TransportError::Closed)
    );
    assert_eq!(api.count(Call::Update), 1);
    assert!(root.0.finalize().is_err());
    let recovered = Arc::new(Broker::recover(api.clone(), root.0.clone()).unwrap());
    let next = Transport::synthetic(recovered, v);
    assert_eq!(
        next.send(&channel, &wire("alpha", 1, "sign_out")),
        Err(TransportError::Closed)
    );
    let cleanup = next.open(PeerContext::fixture("alpha")).unwrap();
    assert_eq!(
        next.send(&cleanup, &wire("alpha", 1, "rotate_fixture")),
        Err(TransportError::Broker(BrokerError::Quarantined))
    );
    assert_eq!(
        next.send(&cleanup, &wire("alpha", 1, "sign_out"))
            .unwrap()
            .state,
        AccountState::SignedOut
    );
    assert_eq!(api.model.lock().unwrap().items.len(), 1);
}
