use super::*;
fn fixture() -> (Arc<Harness<MockApi>>, Arc<MockApi>) {
    let api = Arc::new(MockApi::default());
    (Arc::new(Harness::isolated(Arc::clone(&api)).unwrap()), api)
}
fn create(h: &Harness<MockApi>, account: Account) {
    h.replace(
        item_key(account),
        Zeroizing::new(b"synthetic-fixture-only".to_vec()),
    )
    .unwrap();
}
#[test]
fn recovery_after_drop_is_cleanup_only_and_removes_only_saved_receipts() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    let journal = Arc::clone(&h.journal);
    drop(h);
    let recovered = Harness::recover(Arc::clone(&api), journal).unwrap();
    assert!(recovered.read(item_key(Account::Alpha)).is_err());
    assert!(recovered
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic-late".to_vec())
        )
        .is_err());
    assert_eq!(
        recovered.cleanup().unwrap(),
        CleanupReport {
            deleted: 2,
            remaining: 0
        }
    );
    assert!(api.state.lock().unwrap().items.is_empty());
    assert_eq!(recovered.cleanup().unwrap().remaining, 0);
}
#[test]
fn foreign_account_run_invalid_and_weak_policy_references_are_rejected_before_api_calls() {
    for case in 0..5 {
        let (h, api) = fixture();
        create(&h, Account::Alpha);
        create(&h, Account::Beta);
        let other = Harness::isolated(Arc::clone(&api)).unwrap();
        create(&other, Account::Alpha);
        let calls = api.state.lock().unwrap().calls.len();
        {
            let mut state = h.ownership.lock().unwrap();
            match case {
                0 => {
                    let reference = state.items[&Account::Beta].clone();
                    state.items.insert(Account::Alpha, reference);
                }
                1 => {
                    let reference = other.ownership.lock().unwrap().items[&Account::Alpha].clone();
                    state.items.insert(Account::Alpha, reference);
                }
                2 => {
                    state.items.get_mut(&Account::Alpha).unwrap().receipt =
                        "malformed-reference".into()
                }
                3 => {
                    state
                        .items
                        .get_mut(&Account::Alpha)
                        .unwrap()
                        .policy
                        .local_only = false
                }
                _ => {
                    state
                        .items
                        .get_mut(&Account::Alpha)
                        .unwrap()
                        .policy
                        .interaction_allowed = true
                }
            }
        }
        assert!(h.read(item_key(Account::Alpha)).is_err());
        assert!(h.delete(item_key(Account::Alpha)).is_err());
        assert!(h.cleanup().is_err());
        assert_eq!(api.state.lock().unwrap().calls.len(), calls);
        // Recover the authenticated checkpoint instead of trusting the corrupted live handle.
        let recovered = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
        assert_eq!(recovered.cleanup().unwrap().remaining, 0);
        assert_eq!(other.cleanup().unwrap().remaining, 0);
    }
}
#[test]
fn malformed_direct_references_cannot_be_used_even_for_missing_items() {
    let (h, api) = fixture();
    for receipt in [String::new(), "A".repeat(43)] {
        let reference = OwnedItem {
            address: h.address(Account::Alpha).clone(),
            receipt,
            policy: AccessPolicy::required(),
        };
        assert!(api.read_owned(&reference).is_err());
        assert!(api
            .replace_owned(&reference, Zeroizing::new(b"synthetic".to_vec()))
            .is_err());
        assert!(api.delete_owned(&reference).is_err());
    }
    let other = Harness::isolated(Arc::new(MockApi::default())).unwrap();
    create(&other, Account::Alpha);
    let foreign = other.ownership.lock().unwrap().items[&Account::Alpha].clone();
    assert!(api.read_owned(&foreign).is_err());
    assert!(api.delete_owned(&foreign).is_err());
    assert_eq!(other.cleanup().unwrap().remaining, 0);
    assert!(api.state.lock().unwrap().calls.is_empty());
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn locked_wrong_app_and_wrong_device_policies_deny_reads_writes_and_cleanup() {
    for case in 0..3 {
        let (h, api) = fixture();
        create(&h, Account::Alpha);
        let calls = api.state.lock().unwrap().calls.len();
        {
            let mut context = api.context.lock().unwrap();
            match case {
                0 => context.unlocked = false,
                1 => context.application_matches = false,
                _ => context.device_matches = false,
            }
        }
        assert!(h.read(item_key(Account::Alpha)).is_err());
        assert!(h
            .replace(
                item_key(Account::Alpha),
                Zeroizing::new(b"synthetic-new".to_vec())
            )
            .is_err());
        assert!(h
            .replace(
                item_key(Account::Beta),
                Zeroizing::new(b"synthetic-new".to_vec())
            )
            .is_err());
        assert_eq!(h.cleanup().unwrap().remaining, 1);
        assert_eq!(api.state.lock().unwrap().calls.len(), calls);
        *api.context.lock().unwrap() = AccessContext::default();
        assert_eq!(h.cleanup().unwrap().remaining, 0);
    }
}
#[test]
fn weaker_stored_policy_never_exposes_payload_or_forces_deletion() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    api.state
        .lock()
        .unwrap()
        .items
        .get_mut(h.address(Account::Alpha))
        .unwrap()
        .policy
        .device_only = false;
    assert!(h.read(item_key(Account::Alpha)).is_err());
    assert!(h
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic".to_vec())
        )
        .is_err());
    assert_eq!(h.cleanup().unwrap().remaining, 1);
    assert_eq!(api.state.lock().unwrap().items.len(), 1);
}
#[test]
fn journal_write_failure_before_create_makes_no_api_call() {
    let (h, api) = fixture();
    h.journal.fail_save.store(true, Ordering::Release);
    assert!(h
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic".to_vec())
        )
        .is_err());
    assert!(api.state.lock().unwrap().calls.is_empty());
    h.journal.fail_save.store(false, Ordering::Release);
    let recovered = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    assert_eq!(recovered.cleanup().unwrap().remaining, 0);
}
#[test]
fn interrupted_create_acknowledgement_is_recorded_as_uncertain_after_recovery() {
    let (h, api) = fixture();
    // Initial generation 1; preflight 2, write-ahead uncertain 3, ownership receipt commit 4.
    *h.journal.fail_on_generation.lock().unwrap() = Some(4);
    assert!(h
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic".to_vec())
        )
        .is_err());
    assert_eq!(api.state.lock().unwrap().items.len(), 1);
    *h.journal.fail_on_generation.lock().unwrap() = None;
    let recovered = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap(),
        CleanupReport {
            deleted: 0,
            remaining: 1
        }
    );
    assert_eq!(api.state.lock().unwrap().calls.len(), 1); // No namespace search or unowned deletion.
}
#[test]
fn interruption_after_delete_before_checkpoint_is_safely_retried() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    let next = h.ownership.lock().unwrap().generation + 2; // pre-delete checkpoint then completion.
    *h.journal.fail_on_generation.lock().unwrap() = Some(next);
    assert!(h.delete(item_key(Account::Alpha)).is_err());
    assert!(api.state.lock().unwrap().items.is_empty());
    assert!(h.cleanup().is_err()); // Never falsely report durable completion.
    *h.journal.fail_on_generation.lock().unwrap() = None;
    let recovered = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap(),
        CleanupReport {
            deleted: 1,
            remaining: 0
        }
    );
}
#[test]
fn partial_cleanup_failure_survives_harness_drop_and_retry() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    h.delete(item_key(Account::Alpha)).unwrap();
    api.fail_delete.store(true, Ordering::Release);
    assert_eq!(h.cleanup().unwrap().remaining, 1);
    let journal = Arc::clone(&h.journal);
    drop(h);
    let recovered = Harness::recover(Arc::clone(&api), journal).unwrap();
    assert_eq!(recovered.cleanup().unwrap().remaining, 1);
    api.fail_delete.store(false, Ordering::Release);
    assert_eq!(
        recovered.cleanup().unwrap(),
        CleanupReport {
            deleted: 1,
            remaining: 0
        }
    );
}
#[test]
fn corrupted_journal_and_wrong_backend_recovery_make_no_api_calls() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    let calls = api.state.lock().unwrap().calls.len();
    let unrelated = Arc::new(MockApi::default());
    assert!(Harness::recover(Arc::clone(&unrelated), Arc::clone(&h.journal)).is_err());
    assert!(unrelated.state.lock().unwrap().calls.is_empty());
    h.journal.corrupt();
    assert!(Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).is_err());
    assert!(h.read(item_key(Account::Alpha)).is_err());
    assert!(h.cleanup().is_err());
    assert_eq!(api.state.lock().unwrap().calls.len(), calls);
}
#[test]
fn recovered_owner_invalidates_original_and_earlier_recovery_handles() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    let first = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    let second = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    let calls = api.state.lock().unwrap().calls.len();
    assert!(h.read(item_key(Account::Alpha)).is_err());
    assert!(h.cleanup().is_err());
    assert!(first.cleanup().is_err());
    assert_eq!(api.state.lock().unwrap().calls.len(), calls);
    assert_eq!(second.cleanup().unwrap().remaining, 0);
}
#[test]
fn recovery_and_concurrent_operations_are_serialized_without_orphans() {
    use std::sync::Barrier;
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    let barrier = Arc::new(Barrier::new(2));
    let writer = Arc::clone(&h);
    let gate = Arc::clone(&barrier);
    let thread = std::thread::spawn(move || {
        gate.wait();
        writer.replace(
            item_key(Account::Beta),
            Zeroizing::new(b"synthetic".to_vec()),
        )
    });
    barrier.wait();
    let recovered = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    let _ = thread.join().unwrap();
    assert_eq!(recovered.cleanup().unwrap().remaining, 0);
    assert!(api.state.lock().unwrap().items.is_empty());
}
#[test]
fn cancelled_checkpoint_recovers_for_cleanup_without_reopening_credentials() {
    let (h, api) = fixture();
    create(&h, Account::Alpha);
    h.cancel().unwrap();
    let recovered = Harness::recover(Arc::clone(&api), Arc::clone(&h.journal)).unwrap();
    assert!(recovered.read(item_key(Account::Alpha)).is_err());
    assert!(recovered
        .replace(
            item_key(Account::Beta),
            Zeroizing::new(b"synthetic".to_vec())
        )
        .is_err());
    assert_eq!(recovered.cleanup().unwrap().remaining, 0);
}
#[test]
fn journal_is_metadata_only_and_diagnostics_never_expose_credentials_or_references() {
    let (h, api) = fixture();
    let canary = "synthetic-credential-canary-never-journalled";
    h.replace(
        item_key(Account::Alpha),
        Zeroizing::new(canary.as_bytes().to_vec()),
    )
    .unwrap();
    let state = h.journal.load().unwrap();
    let encoded = Zeroizing::new(serde_json::to_string(&state).unwrap());
    assert!(!encoded.contains(canary));
    let report = format!("{:?}", h.cleanup().unwrap());
    assert!(!report.contains(canary));
    for owned in state.items.values() {
        assert!(!report.contains(&owned.receipt));
    }
    assert!(api.state.lock().unwrap().items.is_empty());
}
