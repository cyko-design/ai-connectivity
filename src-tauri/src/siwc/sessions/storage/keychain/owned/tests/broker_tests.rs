//! Synthetic peer assertions and RAM Keychain responses only; no OS code-signing/XPC proof.
use super::super::broker::*;
use super::*;
use persistence::{IsolatedOwnership, OwnershipPersistence};
impl SyntheticTransport for MockOs {
    fn rotation_fixture(account: Account) -> Zeroizing<Vec<u8>> {
        data(account)
    }
}
struct Root(Arc<IsolatedOwnership>);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = self.0.storage.teardown();
    } // Explicit registered fixture hygiene.
}
fn setup() -> (Broker<MockOs>, Arc<MockOs>, Root) {
    let api = Arc::new(MockOs::default());
    let (adapter, root) = Adapter::persistent_fixture(api.clone()).unwrap();
    let alpha = adapter
        .create(Account::Alpha, data(Account::Alpha))
        .unwrap();
    let beta = adapter.create(Account::Beta, data(Account::Beta)).unwrap();
    (
        Broker::synthetic(adapter, [alpha, beta]).unwrap(),
        api,
        Root(root),
    )
}
fn req(account: Account, ownership: u64, operation: Operation) -> Request {
    Request {
        account,
        session: 1,
        ownership,
        operation,
    }
}
fn calls(api: &MockOs) -> usize {
    api.model.lock().unwrap().calls.len()
}
#[test]
fn default_broker_is_disabled_without_transport_access() {
    let b = Broker::<DisabledOs>::disabled();
    assert!(matches!(
        b.connect(SyntheticPeer::Alpha),
        Err(BrokerError::Disabled)
    ));
    assert!(matches!(b.interrupt(), Err(BrokerError::Disabled)));
}
#[test]
fn authorized_status_rotation_and_signout_return_only_synthetic_metadata() {
    let (b, api, _root) = setup();
    let c = b.connect(SyntheticPeer::Alpha).unwrap();
    let status = b
        .request(&c, req(Account::Alpha, 1, Operation::Status))
        .unwrap();
    assert_eq!(
        status,
        Reply {
            state: AccountState::Owned,
            ownership: 1,
            synthetic_identity_only: true,
            macos_peer_verified: false,
            inference_enabled: false
        }
    );
    let rotated = b
        .request(&c, req(Account::Alpha, 1, Operation::RotateFixture))
        .unwrap();
    assert_eq!(rotated.ownership, 2);
    assert_eq!(api.count(Call::Read), 0); // No credential-export operation.
    let done = b
        .request(&c, req(Account::Alpha, 2, Operation::SignOut))
        .unwrap();
    assert_eq!(done.state, AccountState::SignedOut);
    assert!(matches!(
        b.connect(SyntheticPeer::Alpha),
        Err(BrokerError::Denied)
    ));
}
#[test]
fn unknown_obsolete_foreign_and_unsupported_requests_never_reach_transport() {
    let (b, api, _root) = setup();
    let before = calls(&api);
    for peer in [SyntheticPeer::Unknown, SyntheticPeer::Obsolete] {
        assert!(matches!(b.connect(peer), Err(BrokerError::Denied)));
    }
    let alpha = b.connect(SyntheticPeer::Alpha).unwrap();
    assert_eq!(
        b.request(&alpha, req(Account::Beta, 1, Operation::SignOut)),
        Err(BrokerError::Denied)
    );
    assert_eq!(
        b.request(&alpha, req(Account::Alpha, 1, Operation::Unsupported)),
        Err(BrokerError::Denied)
    );
    assert_eq!(calls(&api), before);
}
#[test]
fn stale_session_and_ownership_fail_before_native_access() {
    let (b, api, _root) = setup();
    let c = b.connect(SyntheticPeer::Alpha).unwrap();
    let before = calls(&api);
    let mut stale = req(Account::Alpha, 1, Operation::RotateFixture);
    stale.session = 2;
    assert_eq!(b.request(&c, stale), Err(BrokerError::Stale));
    assert_eq!(calls(&api), before);
    b.request(&c, req(Account::Alpha, 1, Operation::RotateFixture))
        .unwrap();
    let before = calls(&api);
    assert_eq!(
        b.request(&c, req(Account::Alpha, 1, Operation::RotateFixture)),
        Err(BrokerError::Stale)
    );
    assert_eq!(calls(&api), before);
}
#[test]
fn simultaneous_same_generation_rotations_have_exactly_one_winner() {
    let (b, api, _root) = setup();
    let b = Arc::new(b);
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let c = b.connect(SyntheticPeer::Alpha).unwrap();
        let b = b.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            b.request(&c, req(Account::Alpha, 1, Operation::RotateFixture))
        }));
    }
    barrier.wait();
    let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(BrokerError::Stale))
            .count(),
        1
    );
    assert_eq!(api.count(Call::Update), 1);
}
#[test]
fn account_signout_invalidates_all_its_connections_without_affecting_beta() {
    let (b, api, _root) = setup();
    let a1 = b.connect(SyntheticPeer::Alpha).unwrap();
    let a2 = b.connect(SyntheticPeer::Alpha).unwrap();
    let beta = b.connect(SyntheticPeer::Beta).unwrap();
    b.request(&a1, req(Account::Alpha, 1, Operation::SignOut))
        .unwrap();
    let before = calls(&api);
    assert_eq!(
        b.request(&a2, req(Account::Alpha, 1, Operation::Status)),
        Err(BrokerError::Denied)
    );
    assert_eq!(
        b.request(&beta, req(Account::Beta, 1, Operation::Status))
            .unwrap()
            .state,
        AccountState::Owned
    );
    assert_eq!(calls(&api), before);
    assert_eq!(api.model.lock().unwrap().items.len(), 1);
}
#[test]
fn interruption_revokes_connections_and_recovery_is_cleanup_only() {
    let (b, api, root) = setup();
    let old = b.connect(SyntheticPeer::Alpha).unwrap();
    b.interrupt().unwrap();
    let before = calls(&api);
    assert_eq!(
        b.request(&old, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Interrupted)
    );
    assert_eq!(calls(&api), before);
    let recovered = Broker::recover(api.clone(), root.0.clone()).unwrap();
    assert_eq!(
        recovered.request(&old, req(Account::Alpha, 1, Operation::Status)),
        Err(BrokerError::Denied)
    );
    let c = recovered.connect(SyntheticPeer::Alpha).unwrap();
    assert_eq!(
        recovered.request(&c, req(Account::Alpha, 1, Operation::RotateFixture)),
        Err(BrokerError::Quarantined)
    );
    recovered
        .request(&c, req(Account::Alpha, 1, Operation::SignOut))
        .unwrap();
    assert_eq!(api.count(Call::Delete), 1);
    assert_eq!(api.model.lock().unwrap().items.len(), 1);
}
#[test]
fn separate_broker_and_fresh_recovery_invalidate_prior_authorities() {
    let (old, api, root) = setup();
    let c = old.connect(SyntheticPeer::Alpha).unwrap();
    let recovered = Broker::recover(api.clone(), root.0.clone()).unwrap();
    let before = calls(&api);
    assert_eq!(
        recovered.request(&c, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Denied)
    );
    assert_eq!(
        old.request(&c, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Storage)
    );
    assert_eq!(calls(&api), before);
}
#[test]
fn failed_rotation_checkpoint_interrupts_broker_and_preserves_known_cleanup() {
    let (b, api, root) = setup();
    let c = b.connect(SyntheticPeer::Alpha).unwrap();
    let epoch = root.0.load(true).unwrap().epoch;
    *root.0.fail_at_epoch.lock().unwrap() = Some(epoch + 2);
    assert_eq!(
        b.request(&c, req(Account::Alpha, 1, Operation::RotateFixture)),
        Err(BrokerError::Storage)
    );
    assert_eq!(api.count(Call::Update), 1);
    let before = calls(&api);
    assert_eq!(
        b.request(&c, req(Account::Alpha, 1, Operation::RotateFixture)),
        Err(BrokerError::Interrupted)
    );
    assert_eq!(calls(&api), before);
    *root.0.fail_at_epoch.lock().unwrap() = None;
    let recovered = Broker::recover(api.clone(), root.0.clone()).unwrap();
    let c = recovered.connect(SyntheticPeer::Alpha).unwrap();
    assert_eq!(
        recovered
            .request(&c, req(Account::Alpha, 1, Operation::Status))
            .unwrap()
            .state,
        AccountState::CleanupOnly
    );
    recovered
        .request(&c, req(Account::Alpha, 1, Operation::SignOut))
        .unwrap();
    assert_eq!(api.model.lock().unwrap().items.len(), 1);
}
#[test]
fn unconfirmed_delete_remains_pending_and_is_never_reported_as_success() {
    let (b, api, root) = setup();
    let c = b.connect(SyntheticPeer::Alpha).unwrap();
    api.model.lock().unwrap().delete = MutationFault::Ambiguous;
    assert_eq!(
        b.request(&c, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Storage)
    );
    let recovered = Broker::recover(api.clone(), root.0.clone()).unwrap();
    let c = recovered.connect(SyntheticPeer::Alpha).unwrap();
    assert_eq!(
        recovered.request(&c, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Storage)
    );
    assert!(root.0.finalize().is_err());
    assert_eq!(api.count(Call::Delete), 1);
}

#[test]
fn missing_receipt_is_quarantined_while_beta_can_be_cleaned() {
    let (b, api, root) = setup();
    b.interrupt().unwrap();
    root.0
        .rewrite_fixture(|value| value["entries"]["alpha"]["reference"] = serde_json::Value::Null);
    let recovered = Broker::recover(api.clone(), root.0.clone()).unwrap();
    let alpha = recovered.connect(SyntheticPeer::Alpha).unwrap();
    let beta = recovered.connect(SyntheticPeer::Beta).unwrap();
    let before = calls(&api);
    assert_eq!(
        recovered
            .request(&alpha, req(Account::Alpha, 1, Operation::Status))
            .unwrap()
            .state,
        AccountState::Quarantined
    );
    assert_eq!(
        recovered.request(&alpha, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Quarantined)
    );
    assert_eq!(calls(&api), before);
    recovered
        .request(&beta, req(Account::Beta, 1, Operation::SignOut))
        .unwrap();
    assert_eq!(api.model.lock().unwrap().items.len(), 1);
    assert!(root.0.finalize().is_err());
}

#[test]
fn failed_preparation_never_dispatches_rotation_or_clears_ownership() {
    let (b, api, root) = setup();
    let alpha = b.connect(SyntheticPeer::Alpha).unwrap();
    let epoch = root.0.load(true).unwrap().epoch;
    *root.0.fail_at_epoch.lock().unwrap() = Some(epoch + 1);
    assert_eq!(
        b.request(&alpha, req(Account::Alpha, 1, Operation::RotateFixture)),
        Err(BrokerError::Storage)
    );
    assert_eq!(api.count(Call::Update), 0);
    assert_eq!(root.0.load(true).unwrap().entries.len(), 2);
}

#[test]
fn unavailable_recovery_authority_and_mock_policy_denial_fail_closed() {
    let (b, api, root) = setup();
    let alpha = b.connect(SyntheticPeer::Alpha).unwrap();
    api.denied.store(true, Ordering::Release);
    assert_eq!(
        b.request(&alpha, req(Account::Alpha, 1, Operation::SignOut)),
        Err(BrokerError::Storage)
    );
    assert_eq!(api.count(Call::Delete), 0);
    assert_eq!(api.model.lock().unwrap().items.len(), 2);
    root.0
        .storage
        .overwrite_fixture(b"corrupt synthetic journal");
    let before = calls(&api);
    assert!(matches!(
        Broker::recover(api.clone(), root.0.clone()),
        Err(BrokerError::Storage)
    ));
    assert_eq!(calls(&api), before);
}

#[test]
fn connection_limits_do_not_evict_or_deny_another_accounts_grants() {
    let (b, api, _root) = setup();
    for _ in 0..8 {
        b.connect(SyntheticPeer::Alpha).unwrap();
    }
    assert!(matches!(
        b.connect(SyntheticPeer::Alpha),
        Err(BrokerError::Denied)
    ));
    let beta = b.connect(SyntheticPeer::Beta).unwrap();
    let before = calls(&api);
    assert_eq!(
        b.request(&beta, req(Account::Beta, 1, Operation::Status))
            .unwrap()
            .state,
        AccountState::Owned
    );
    assert_eq!(calls(&api), before);
}

mod transport_tests;
