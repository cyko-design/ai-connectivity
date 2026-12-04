use super::*;
const NOW: u64 = 1000;
fn manager() -> Manager<FixtureMemoryStore> {
    Manager::new(Arc::new(FixtureMemoryStore::default()), NOW).unwrap()
}
fn ready(m: &mut Manager<FixtureMemoryStore>, account: Account, seed: Seed) {
    m.seed(account, seed, NOW).unwrap();
    m.switch(account, NOW).unwrap();
}
fn ticket(m: &Manager<FixtureMemoryStore>, account: Account) -> String {
    m.in_flight.get(&account).unwrap().id.clone()
}
#[test]
fn restoration_revalidates_records_and_requires_explicit_selection() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::MissingPlan, NOW).unwrap();
    let original = m.storage.load(Account::Alpha).unwrap();
    let mut restored = Manager::new(Arc::clone(&m.storage), NOW + 1).unwrap();
    assert!(restored.active.is_none());
    assert!(!restored.eligible(Account::Alpha, NOW + 1));
    let snapshot = restored.snapshot(NOW + 1).unwrap();
    assert_eq!(snapshot.sessions.len(), 2);
    assert!(snapshot.sessions.iter().all(|s| s.identity_verified));
    restored.switch(Account::Alpha, NOW + 1).unwrap();
    assert!(restored.eligible(Account::Alpha, NOW + 1));
    assert!(
        restored
            .storage
            .load(Account::Alpha)
            .unwrap()
            .credentials
            .as_ref()
            .unwrap()
            .refresh
            == original.credentials.as_ref().unwrap().refresh
    );
}
#[test]
fn expired_access_is_never_eligible_but_explicit_refresh_can_recover() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::ExpiredAccess);
    assert_eq!(
        m.snapshot(NOW).unwrap().sessions[0].credential_status,
        Status::Expired
    );
    assert!(!m.eligible(Account::Alpha, NOW));
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    assert!(!m.eligible(Account::Alpha, NOW));
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
        .unwrap();
    assert!(m.eligible(Account::Alpha, NOW + 1));
}
#[test]
fn refresh_expiry_revocation_invalid_tokens_and_future_receipts_cannot_authorize() {
    for seed in [Seed::ExpiredRefresh, Seed::Revoked] {
        let mut m = manager();
        m.seed(Account::Alpha, seed, NOW).unwrap();
        assert!(m.switch(Account::Alpha, NOW).is_err());
        assert!(!m.eligible(Account::Alpha, NOW));
        assert!(!m.snapshot(NOW).unwrap().sessions[0].identity_verified);
    }
    for future in [false, true] {
        let mut m = manager();
        ready(&mut m, Account::Alpha, Seed::Active);
        {
            let mut records = m.storage.records.lock().unwrap();
            let c = records
                .get_mut(&Account::Alpha)
                .unwrap()
                .credentials
                .as_mut()
                .unwrap();
            if future {
                c.verified_at = NOW + 100;
            } else {
                c.id_token = Zeroizing::new("synthetic-corrupt-jwt".into());
            }
        }
        m.restore(NOW).unwrap();
        assert!(m
            .storage
            .load(Account::Alpha)
            .unwrap()
            .credentials
            .is_none());
        assert!(!m.eligible(Account::Alpha, NOW));
        assert_eq!(
            m.snapshot(NOW).unwrap().sessions[0].credential_status,
            Status::Invalid
        );
    }
}
#[test]
fn historical_verified_identity_can_restore_for_refresh_without_reusing_expired_access() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    let later = NOW + 4000;
    let mut restored = Manager::new(Arc::clone(&m.storage), later).unwrap();
    assert_eq!(
        restored.snapshot(later).unwrap().sessions[0].credential_status,
        Status::Expired
    );
    restored.switch(Account::Alpha, later).unwrap();
    assert!(!restored.eligible(Account::Alpha, later));
    restored.begin_refresh(Account::Alpha, later).unwrap();
    let id = ticket(&restored, Account::Alpha);
    restored
        .finish_refresh(Account::Alpha, &id, RefreshResult::Success, later)
        .unwrap();
    assert!(restored.eligible(Account::Alpha, later));
}
#[test]
fn rotation_replaces_bundle_atomically_and_duplicate_completion_is_stale() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    let old = m.storage.load(Account::Alpha).unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
        .unwrap();
    let fresh = m.storage.load(Account::Alpha).unwrap();
    let c = fresh.credentials.as_ref().unwrap();
    let previous = old.credentials.as_ref().unwrap();
    assert!(
        c.access != previous.access
            && c.refresh != previous.refresh
            && c.id_token != previous.id_token
    );
    assert!(fresh.revision > old.revision);
    assert_eq!(
        m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 2)
            .err(),
        Some(SessionError::StaleOperation)
    );
    assert!(
        m.storage
            .load(Account::Alpha)
            .unwrap()
            .credentials
            .as_ref()
            .unwrap()
            .refresh
            == c.refresh
    );
}
#[test]
fn concurrent_begin_uses_one_refresh_lease() {
    use std::sync::Barrier;
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    let m = Arc::new(Mutex::new(m));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let m = Arc::clone(&m);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                m.lock().unwrap().begin_refresh(Account::Alpha, NOW)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(r, Err(SessionError::Busy))));
    assert_eq!(m.lock().unwrap().in_flight.len(), 1);
}
#[test]
fn shared_adapter_serializes_refresh_across_managers_and_recovery_invalidates_old_writer() {
    let mut first = manager();
    ready(&mut first, Account::Alpha, Seed::Active);
    let mut second = Manager::new(Arc::clone(&first.storage), NOW).unwrap();
    second.switch(Account::Alpha, NOW).unwrap();
    first.begin_refresh(Account::Alpha, NOW).unwrap();
    let stale = ticket(&first, Account::Alpha);
    assert_eq!(
        second.begin_refresh(Account::Alpha, NOW).err(),
        Some(SessionError::Busy)
    );
    // Simulated restart cannot assume an interrupted refresh left the old credential usable.
    second.restore(NOW).unwrap();
    assert!(first
        .storage
        .load(Account::Alpha)
        .unwrap()
        .credentials
        .is_none());
    second.seed(Account::Alpha, Seed::Active, NOW).unwrap();
    let newer = second.storage.load(Account::Alpha).unwrap();
    assert_eq!(
        first
            .finish_refresh(Account::Alpha, &stale, RefreshResult::Success, NOW + 1)
            .err(),
        Some(SessionError::StaleOperation)
    );
    assert!(
        first
            .storage
            .load(Account::Alpha)
            .unwrap()
            .credentials
            .as_ref()
            .unwrap()
            .refresh
            == newer.credentials.as_ref().unwrap().refresh
    );
}
#[test]
fn failed_lease_write_preserves_previous_credentials_without_creating_ticket() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    let old = m.storage.load(Account::Alpha).unwrap();
    m.storage.fail_next_write.store(true, Ordering::Release);
    assert_eq!(
        m.begin_refresh(Account::Alpha, NOW).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert!(m.in_flight.is_empty());
    assert!(m.eligible(Account::Alpha, NOW));
    assert!(
        m.storage
            .load(Account::Alpha)
            .unwrap()
            .credentials
            .as_ref()
            .unwrap()
            .refresh
            == old.credentials.as_ref().unwrap().refresh
    );
}
#[test]
fn post_rotation_storage_failure_quarantines_old_credentials() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::StorageFailure, NOW + 1)
        .unwrap();
    let r = m.storage.load(Account::Alpha).unwrap();
    assert!(r.credentials.is_none());
    assert_eq!(r.state, Status::RecoveryRequired);
    assert_eq!(r.outcome, Outcome::StorageFailure);
    assert!(!m.eligible(Account::Alpha, NOW + 1));
}
#[test]
fn transient_failure_preserves_credentials_while_invalid_grant_clears_them() {
    for result in [RefreshResult::TransientFailure, RefreshResult::InvalidGrant] {
        let mut m = manager();
        ready(&mut m, Account::Alpha, Seed::Active);
        let old = m.storage.load(Account::Alpha).unwrap();
        m.begin_refresh(Account::Alpha, NOW).unwrap();
        let id = ticket(&m, Account::Alpha);
        m.finish_refresh(Account::Alpha, &id, result, NOW + 1)
            .unwrap();
        let current = m.storage.load(Account::Alpha).unwrap();
        if matches!(result, RefreshResult::TransientFailure) {
            assert!(
                current.credentials.as_ref().unwrap().refresh
                    == old.credentials.as_ref().unwrap().refresh
            );
            assert!(m.eligible(Account::Alpha, NOW + 1));
        } else {
            assert!(current.credentials.is_none());
            assert!(!m.eligible(Account::Alpha, NOW + 1));
        }
    }
}
#[test]
fn wrong_account_rotation_cannot_modify_another_account() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::Active, NOW).unwrap();
    let beta = m.storage.load(Account::Beta).unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::WrongAccount, NOW + 1)
        .unwrap();
    assert!(m
        .storage
        .load(Account::Alpha)
        .unwrap()
        .credentials
        .is_none());
    assert!(
        m.storage
            .load(Account::Beta)
            .unwrap()
            .credentials
            .as_ref()
            .unwrap()
            .refresh
            == beta.credentials.as_ref().unwrap().refresh
    );
}
#[test]
fn swapping_stored_credentials_or_binding_is_rejected_on_restore() {
    for swap_binding in [false, true] {
        let mut m = manager();
        ready(&mut m, Account::Alpha, Seed::Active);
        m.seed(Account::Beta, Seed::Active, NOW).unwrap();
        let beta = m.storage.load(Account::Beta).unwrap();
        {
            let mut map = m.storage.records.lock().unwrap();
            let alpha = map.get_mut(&Account::Alpha).unwrap();
            if swap_binding {
                alpha.binding = beta.binding.clone();
            } else {
                alpha.credentials = beta.credentials.clone();
            }
        }
        m.restore(NOW).unwrap();
        assert!(m
            .storage
            .load(Account::Alpha)
            .unwrap()
            .credentials
            .is_none());
        assert!(m.storage.load(Account::Beta).unwrap().credentials.is_some());
    }
}
#[test]
fn permission_is_separate_from_identity_at_creation_and_after_refresh() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::MissingPlan);
    let p = m.snapshot(NOW).unwrap();
    assert!(p.sessions[0].identity_verified);
    assert_eq!(p.sessions[0].plan_permission, PlanPermission::NotGranted);
    assert!(!m.eligible(Account::Alpha, NOW));
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::MissingPlan, NOW + 1)
        .unwrap();
    assert!(!m.eligible(Account::Alpha, NOW + 1));
    assert!(m.snapshot(NOW + 1).unwrap().sessions[0].identity_verified);
}
#[test]
fn cancellation_and_switching_invalidate_pending_rotation() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::Active, NOW).unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let old = ticket(&m, Account::Alpha);
    m.switch(Account::Beta, NOW).unwrap();
    assert_eq!(m.active, Some(Account::Beta));
    assert!(m
        .storage
        .load(Account::Alpha)
        .unwrap()
        .credentials
        .is_none());
    assert_eq!(
        m.finish_refresh(Account::Alpha, &old, RefreshResult::Success, NOW + 1)
            .err(),
        Some(SessionError::StaleOperation)
    );
    m.begin_refresh(Account::Beta, NOW).unwrap();
    let id = ticket(&m, Account::Beta);
    m.cancel(Account::Beta, &id).unwrap();
    assert!(!m.eligible(Account::Beta, NOW));
    assert_eq!(
        m.finish_refresh(Account::Beta, &id, RefreshResult::Success, NOW + 1)
            .err(),
        Some(SessionError::StaleOperation)
    );
}
#[test]
fn sign_out_always_clears_local_credentials_and_retains_registration() {
    for result in [RevokeResult::Confirmed, RevokeResult::Unavailable] {
        let mut m = manager();
        ready(&mut m, Account::Alpha, Seed::Active);
        m.seed(Account::Beta, Seed::Active, NOW).unwrap();
        let binding = m.storage.load(Account::Alpha).unwrap().binding;
        m.begin_refresh(Account::Alpha, NOW).unwrap();
        let id = ticket(&m, Account::Alpha);
        m.sign_out(Account::Alpha, result).unwrap();
        let r = m.storage.load(Account::Alpha).unwrap();
        assert!(r.credentials.is_none());
        assert!(r.binding == binding);
        assert_eq!(r.state, Status::SignedOut);
        assert!(m.active.is_none());
        assert!(m.storage.load(Account::Beta).unwrap().credentials.is_some());
        let expected = if matches!(result, RevokeResult::Confirmed) {
            Revocation::SimulatedConfirmed
        } else {
            Revocation::SimulatedUnconfirmed
        };
        assert_eq!(r.revocation, expected);
        assert_eq!(
            m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
                .err(),
            Some(SessionError::StaleOperation)
        );
        assert!(!m.snapshot(NOW).unwrap().sessions[0].identity_verified);
    }
}
#[test]
fn sign_out_racing_refresh_cannot_resurrect_credentials() {
    use std::sync::Barrier;
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    let m = Arc::new(Mutex::new(m));
    let barrier = Arc::new(Barrier::new(2));
    let (a, b) = (Arc::clone(&m), Arc::clone(&m));
    let (ba, bb) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let refresh = std::thread::spawn(move || {
        ba.wait();
        a.lock()
            .unwrap()
            .finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
    });
    let signout = std::thread::spawn(move || {
        bb.wait();
        b.lock()
            .unwrap()
            .sign_out(Account::Alpha, RevokeResult::Unavailable)
    });
    let _ = refresh.join().unwrap();
    signout.join().unwrap().unwrap();
    let guard = m.lock().unwrap();
    assert!(guard
        .storage
        .load(Account::Alpha)
        .unwrap()
        .credentials
        .is_none());
    assert_eq!(
        guard.storage.load(Account::Alpha).unwrap().state,
        Status::SignedOut
    );
}
#[test]
fn expired_refresh_during_pending_work_clears_session_without_rotating() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 10000)
        .unwrap();
    assert!(m
        .storage
        .load(Account::Alpha)
        .unwrap()
        .credentials
        .is_none());
    assert!(!m.eligible(Account::Alpha, NOW + 10000));
}
#[test]
fn public_snapshots_never_contain_tokens_nonce_subject_client_or_storage_records() {
    let mut m = manager();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::MissingPlan, NOW).unwrap();
    let record = m.storage.load(Account::Alpha).unwrap();
    let c = record.credentials.as_ref().unwrap();
    let wire = serde_json::to_string(&m.snapshot(NOW).unwrap()).unwrap();
    for secret in [
        c.access.as_str(),
        c.refresh.as_str(),
        c.id_token.as_str(),
        c.nonce.as_str(),
        record.binding.subject.as_str(),
        record.binding.client_id.as_str(),
        "access_token",
        "refresh_token",
        "id_token",
    ] {
        assert!(!wire.contains(secret));
    }
    assert!(wire.contains("volatile_test_adapter"));
    assert!(!m.snapshot(NOW).unwrap().inference_enabled);
    assert!(!m.snapshot(NOW).unwrap().real_authentication_enabled);
    m.sign_out(Account::Alpha, RevokeResult::Unavailable)
        .unwrap();
    let wire = serde_json::to_string(&m.snapshot(NOW).unwrap()).unwrap();
    assert!(wire.contains("simulated_unconfirmed"));
    assert!(!wire.contains(c.refresh.as_str()));
}
#[test]
fn runtime_interface_only_accepts_fixed_synthetic_accounts_and_outcomes() {
    assert!(serde_json::from_str::<Account>("\"personal\"").is_err());
    assert!(serde_json::from_str::<Seed>("\"real_account\"").is_err());
    assert!(serde_json::from_str::<RefreshResult>("\"live\"").is_err());
    let state = SessionState::default();
    let empty = operate(&state, |_, _| Ok(())).unwrap();
    assert!(empty.sessions.is_empty());
    assert!(!empty.inference_enabled);
}
