use super::*;
const NOW: u64 = 1000;
fn laboratory() -> (Manager<SyntheticStore>, Arc<SyntheticBackend>) {
    let backend = Arc::new(SyntheticBackend::default());
    let manager = Manager::new(Arc::new(CredentialStore::new(Arc::clone(&backend))), NOW).unwrap();
    (manager, backend)
}
fn ready(manager: &mut Manager<SyntheticStore>, account: Account, seed: Seed) {
    manager.seed(account, seed, NOW).unwrap();
    manager.switch(account, NOW).unwrap();
}
fn ticket(manager: &Manager<SyntheticStore>, account: Account) -> String {
    manager.in_flight.get(&account).unwrap().id.clone()
}
fn corrupt(backend: &SyntheticBackend, account: Account, change: impl FnOnce(&mut Envelope)) {
    let mut items = backend.items.lock().unwrap();
    let bytes = items.get(item_key(account)).unwrap();
    let mut envelope: Envelope = unpack(bytes).unwrap();
    change(&mut envelope);
    items.insert(item_key(account), pack(&envelope).unwrap());
}
#[test]
fn whole_record_roundtrip_and_metadata_journal_never_caches_credentials() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::MissingPlan, NOW).unwrap();
    let original = m.storage.load(Account::Alpha).unwrap();
    let fresh_store = Arc::new(CredentialStore::new(backend));
    let mut restored = Manager::new(fresh_store, NOW + 1).unwrap();
    assert!(restored.active.is_none());
    assert_eq!(restored.snapshot(NOW).unwrap().sessions.len(), 2);
    restored.switch(Account::Alpha, NOW + 1).unwrap();
    assert!(restored.eligible(Account::Alpha, NOW + 1));
    let restored_record = restored.storage.load(Account::Alpha).unwrap();
    let a = original.credentials.as_ref().unwrap();
    let b = restored_record.credentials.as_ref().unwrap();
    assert!(
        a.access == b.access
            && a.refresh == b.refresh
            && a.id_token == b.id_token
            && a.nonce == b.nonce
    );
    assert_eq!(a.access_expires, b.access_expires);
    assert_eq!(a.refresh_expires, b.refresh_expires);
    assert!(m
        .storage
        .journal
        .lock()
        .unwrap()
        .metadata
        .values()
        .all(|r| r.credentials.is_none()));
}
#[test]
fn complete_bundle_rotation_is_atomic_and_duplicate_completion_cannot_overwrite() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::Active, NOW).unwrap();
    let old = m.storage.load(Account::Alpha).unwrap();
    let beta = backend.read(item_key(Account::Beta)).unwrap().unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::MissingPlan, NOW + 1)
        .unwrap();
    let new = m.storage.load(Account::Alpha).unwrap();
    let a = old.credentials.as_ref().unwrap();
    let b = new.credentials.as_ref().unwrap();
    assert!(a.access != b.access && a.refresh != b.refresh && a.id_token != b.id_token);
    assert_eq!(b.access_expires, NOW + 3601);
    assert!(!b.plan);
    assert_eq!(new.revision, old.revision + 2);
    let saved = backend.read(item_key(Account::Alpha)).unwrap().unwrap();
    assert_eq!(
        m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 2)
            .err(),
        Some(SessionError::StaleOperation)
    );
    assert!(backend.read(item_key(Account::Alpha)).unwrap().unwrap() == saved);
    assert!(backend.read(item_key(Account::Beta)).unwrap().unwrap() == beta);
    assert!(!m.eligible(Account::Alpha, NOW + 2));
}
#[test]
fn concurrent_refresh_admits_only_one_lease_for_injected_store() {
    use std::sync::Barrier;
    let (mut m, _) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    let manager = Arc::new(Mutex::new(m));
    let barrier = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let manager = Arc::clone(&manager);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            manager.lock().unwrap().begin_refresh(Account::Alpha, NOW)
        }));
    }
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(SessionError::Busy))
            .count(),
        1
    );
}
#[test]
fn shared_store_recovery_and_newer_rotation_reject_stale_manager_completion() {
    let (mut first, _) = laboratory();
    ready(&mut first, Account::Alpha, Seed::Active);
    first.begin_refresh(Account::Alpha, NOW).unwrap();
    let old_id = ticket(&first, Account::Alpha);
    let mut second = Manager::new(Arc::clone(&first.storage), NOW + 1).unwrap();
    assert!(second
        .storage
        .load(Account::Alpha)
        .unwrap()
        .credentials
        .is_none());
    ready(&mut second, Account::Alpha, Seed::Active);
    second.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&second, Account::Alpha);
    second
        .finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
        .unwrap();
    let new = second.storage.load(Account::Alpha).unwrap();
    assert_eq!(
        first
            .finish_refresh(Account::Alpha, &old_id, RefreshResult::Success, NOW + 2)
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
            == new.credentials.as_ref().unwrap().refresh
    );
}
#[test]
fn failed_lease_write_blocks_use_and_preserves_backend_bundle_without_partial_write() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    let old = backend.read(item_key(Account::Alpha)).unwrap().unwrap();
    backend.fail_write.store(true, Ordering::Release);
    assert_eq!(
        m.begin_refresh(Account::Alpha, NOW).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert!(backend.read(item_key(Account::Alpha)).unwrap().unwrap() == old);
    assert!(!m.eligible(Account::Alpha, NOW));
    assert!(m.in_flight.is_empty());
    m.sign_out(Account::Alpha, RevokeResult::Unavailable)
        .unwrap();
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
}
#[test]
fn failed_rotated_write_removes_old_bundle_and_retains_other_account() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::Active, NOW).unwrap();
    let beta = backend.read(item_key(Account::Beta)).unwrap().unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m, Account::Alpha);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::StorageFailure, NOW + 1)
        .unwrap();
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
    assert!(backend.read(item_key(Account::Beta)).unwrap().unwrap() == beta);
    assert_eq!(
        m.storage.load(Account::Alpha).unwrap().state,
        Status::RecoveryRequired
    );
    assert!(!m.eligible(Account::Alpha, NOW + 1));
}
#[test]
fn sign_out_deletes_one_whole_item_and_retains_only_its_metadata() {
    for result in [RevokeResult::Confirmed, RevokeResult::Unavailable] {
        let (mut m, backend) = laboratory();
        ready(&mut m, Account::Alpha, Seed::Active);
        m.seed(Account::Beta, Seed::Active, NOW).unwrap();
        let beta = backend.read(item_key(Account::Beta)).unwrap().unwrap();
        m.begin_refresh(Account::Alpha, NOW).unwrap();
        let id = ticket(&m, Account::Alpha);
        m.sign_out(Account::Alpha, result).unwrap();
        assert!(m.active.is_none());
        assert!(m.in_flight.is_empty());
        assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
        assert!(backend.read(item_key(Account::Beta)).unwrap().unwrap() == beta);
        let record = m.storage.load(Account::Alpha).unwrap();
        assert!(record.credentials.is_none());
        assert_eq!(record.state, Status::SignedOut);
        assert_eq!(
            m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW)
                .err(),
            Some(SessionError::StaleOperation)
        );
        let restored = Manager::new(Arc::new(CredentialStore::new(backend)), NOW).unwrap();
        assert_eq!(
            restored.storage.load(Account::Alpha).err(),
            Some(SessionError::UnknownAccount)
        );
        assert!(restored.storage.load(Account::Beta).is_ok());
    }
}
#[test]
fn delete_failure_is_reported_and_quarantined_until_successful_sign_out_retry() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.seed(Account::Beta, Seed::Active, NOW).unwrap();
    backend.fail_delete.store(true, Ordering::Release);
    assert_eq!(
        m.sign_out(Account::Alpha, RevokeResult::Unavailable).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert!(m.active.is_none());
    assert!(!m.eligible(Account::Alpha, NOW));
    assert!(m.storage.load(Account::Alpha).is_err());
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_some()); // Never claim deletion succeeded.
    assert!(m.storage.load(Account::Beta).is_ok());
    backend.fail_delete.store(false, Ordering::Release);
    m.sign_out(Account::Alpha, RevokeResult::Unavailable)
        .unwrap();
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
}
#[test]
fn cancelled_refresh_and_switching_delete_uncertain_credentials_without_affecting_target() {
    for switching in [false, true] {
        let (mut m, backend) = laboratory();
        ready(&mut m, Account::Alpha, Seed::Active);
        m.seed(Account::Beta, Seed::Active, NOW).unwrap();
        let beta = backend.read(item_key(Account::Beta)).unwrap().unwrap();
        m.begin_refresh(Account::Alpha, NOW).unwrap();
        let id = ticket(&m, Account::Alpha);
        if switching {
            m.switch(Account::Beta, NOW).unwrap();
        } else {
            m.cancel(Account::Alpha, &id).unwrap();
        }
        assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
        assert!(backend.read(item_key(Account::Beta)).unwrap().unwrap() == beta);
        assert_eq!(
            m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW)
                .err(),
            Some(SessionError::StaleOperation)
        );
    }
}
#[test]
fn malformed_truncated_oversized_duplicate_unknown_fields_and_versions_fail_closed() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    let valid = backend.read(item_key(Account::Alpha)).unwrap().unwrap();
    let mut duplicate = valid.to_vec();
    duplicate.pop();
    duplicate.extend_from_slice(b",\"version\":1}");
    let mut extra = valid.to_vec();
    extra.pop();
    extra.extend_from_slice(b",\"unexpected\":\"synthetic\"}");
    let mut wrong_version = valid.to_vec();
    // All test values are explicitly manufactured synthetic credentials.
    let mut envelope: Envelope = unpack(&valid).unwrap();
    envelope.version = 2;
    wrong_version.clear();
    wrong_version.extend_from_slice(&pack(&envelope).unwrap());
    for bytes in [
        b"{broken".to_vec(),
        valid[..valid.len() - 2].to_vec(),
        vec![b'x'; MAX_RECORD_BYTES + 1],
        duplicate,
        extra,
        wrong_version,
    ] {
        backend
            .replace(item_key(Account::Alpha), Zeroizing::new(bytes))
            .unwrap();
        assert_eq!(
            m.storage.load(Account::Alpha).err(),
            Some(SessionError::InvalidSession)
        );
        assert!(!m.eligible(Account::Alpha, NOW));
        assert!(Manager::new(Arc::new(CredentialStore::new(Arc::clone(&backend))), NOW).is_err());
    }
    // Corrupt records do not prevent explicit account-scoped removal.
    m.sign_out(Account::Alpha, RevokeResult::Unavailable)
        .unwrap();
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
}
#[test]
fn wrong_account_key_client_subject_and_tokens_are_rejected() {
    for change in 0..5 {
        let (mut m, backend) = laboratory();
        ready(&mut m, Account::Alpha, Seed::Active);
        m.seed(Account::Beta, Seed::Active, NOW).unwrap();
        if change == 0 {
            let bytes = backend.read(item_key(Account::Beta)).unwrap().unwrap();
            backend.replace(item_key(Account::Alpha), bytes).unwrap();
        } else {
            corrupt(&backend, Account::Alpha, |e| match change {
                1 => e.client_id = Account::Beta.client().into(),
                2 => e.subject = Account::Beta.subject().into(),
                3 => e.credentials.refresh = Zeroizing::new("synthetic-session-beta-wrong".into()),
                _ => e.credentials.refresh = e.credentials.access.clone(),
            });
        }
        assert!(m.storage.load(Account::Alpha).is_err());
        assert!(m.storage.load(Account::Beta).is_ok());
        assert!(!m.eligible(Account::Alpha, NOW));
    }
}
#[test]
fn signed_identity_corruption_is_removed_on_restoration() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    corrupt(&backend, Account::Alpha, |e| {
        e.credentials.id_token = Zeroizing::new("synthetic-tampered-jwt".into())
    });
    let restored = Manager::new(Arc::new(CredentialStore::new(Arc::clone(&backend))), NOW).unwrap();
    assert!(!restored.eligible(Account::Alpha, NOW));
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
    assert_eq!(
        restored.storage.load(Account::Alpha).unwrap().state,
        Status::Invalid
    );
}
#[test]
fn restart_during_refresh_clears_pending_item_and_requires_reauthentication() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let restored = Manager::new(
        Arc::new(CredentialStore::new(Arc::clone(&backend))),
        NOW + 1,
    )
    .unwrap();
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
    assert_eq!(
        restored.storage.load(Account::Alpha).unwrap().state,
        Status::RecoveryRequired
    );
    assert!(!restored.eligible(Account::Alpha, NOW + 1));
}
#[test]
fn unavailable_backend_never_returns_success_or_fallback_credentials() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    backend.fail_read.store(true, Ordering::Release);
    assert!(m.snapshot(NOW).is_err());
    assert!(!m.eligible(Account::Alpha, NOW));
    assert!(Manager::new(Arc::new(CredentialStore::new(Arc::clone(&backend))), NOW).is_err());
    // Sign-out needs no successful credential read, so it still removes the selected item.
    m.sign_out(Account::Alpha, RevokeResult::Unavailable)
        .unwrap();
    backend.fail_read.store(false, Ordering::Release);
    assert!(backend.read(item_key(Account::Alpha)).unwrap().is_none());
}
#[test]
fn expired_revoked_and_missing_plan_records_never_authorize_inference() {
    for seed in [
        Seed::ExpiredAccess,
        Seed::ExpiredRefresh,
        Seed::Revoked,
        Seed::MissingPlan,
    ] {
        let (mut m, backend) = laboratory();
        m.seed(Account::Alpha, seed, NOW).unwrap();
        let mut restored = Manager::new(Arc::new(CredentialStore::new(backend)), NOW).unwrap();
        let _ = restored.switch(Account::Alpha, NOW);
        assert!(!restored.eligible(Account::Alpha, NOW));
        assert!(!restored.snapshot(NOW).unwrap().inference_enabled);
    }
}
#[test]
fn stored_payload_and_diagnostics_never_cross_snapshot_boundary() {
    let (mut m, _) = laboratory();
    ready(&mut m, Account::Alpha, Seed::Active);
    let record = m.storage.load(Account::Alpha).unwrap();
    let c = record.credentials.as_ref().unwrap();
    let snapshot = serde_json::to_string(&m.snapshot(NOW).unwrap()).unwrap();
    for secret in [
        &*c.access,
        &*c.refresh,
        &*c.id_token,
        &*c.nonce,
        &record.binding.client_id,
        &record.binding.subject,
    ] {
        assert!(!snapshot.contains(secret));
    }
    assert!(snapshot.contains("volatile_test_adapter"));
    assert!(!m.snapshot(NOW).unwrap().real_authentication_enabled);
}
#[test]
fn checksum_rejects_well_formed_payload_corruption_without_claiming_authenticity() {
    let (mut m, backend) = laboratory();
    ready(&mut m, Account::Alpha, Seed::MissingPlan);
    let bytes = backend.read(item_key(Account::Alpha)).unwrap().unwrap();
    let mut checked: CheckedEnvelope = serde_json::from_slice(&bytes).unwrap();
    let mut envelope = unpack(&bytes).unwrap();
    envelope.credentials.plan = true;
    checked.payload = Zeroizing::new(serde_json::to_string(&envelope).unwrap());
    backend
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(serde_json::to_vec(&checked).unwrap()),
        )
        .unwrap();
    assert_eq!(
        m.storage.load(Account::Alpha).err(),
        Some(SessionError::InvalidSession)
    );
    assert!(!m.eligible(Account::Alpha, NOW));
}
