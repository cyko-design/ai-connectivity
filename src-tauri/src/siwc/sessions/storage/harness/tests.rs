use super::*;
const NOW: u64 = 1000;
type Lab = Manager<CredentialStore<Harness<MockApi>>>;
fn lab() -> (Lab, Arc<Harness<MockApi>>, Arc<MockApi>) {
    let api = Arc::new(MockApi::default());
    let harness = Arc::new(Harness::isolated(Arc::clone(&api)).unwrap());
    let manager = Manager::new(Arc::new(CredentialStore::new(Arc::clone(&harness))), NOW).unwrap();
    (manager, harness, api)
}
fn ready(m: &mut Lab, account: Account) {
    m.seed(account, Seed::Active, NOW).unwrap();
    m.switch(account, NOW).unwrap();
}
fn ticket(m: &Lab) -> String {
    m.in_flight.get(&Account::Alpha).unwrap().id.clone()
}
fn foreign(api: &MockApi, address: Address) {
    api.state.lock().unwrap().items.insert(
        address,
        MockItem {
            receipt: "synthetic-foreign-owner".into(),
            policy: AccessPolicy::required(),
            bytes: Zeroizing::new(b"synthetic-existing-canary".to_vec()),
        },
    );
}
#[test]
fn identifiers_are_fresh_test_only_and_constructor_and_unowned_reads_make_no_api_calls() {
    let (_, h, api) = lab();
    let other = Harness::isolated(Arc::clone(&api)).unwrap();
    assert!(h
        .address(Account::Alpha)
        .service
        .starts_with(TEST_SERVICE_PREFIX));
    assert!(h.address(Account::Alpha).service != other.address(Account::Alpha).service);
    assert!(h.address(Account::Alpha).account != h.address(Account::Beta).account);
    assert!(h.address(Account::Alpha).account != other.address(Account::Alpha).account);
    assert!(api.state.lock().unwrap().calls.is_empty());
    assert!(h.read(item_key(Account::Alpha)).unwrap().is_none());
    assert!(h.read("personal-saved-account").is_err());
    assert!(h
        .replace(
            "personal-saved-account",
            Zeroizing::new(b"synthetic".to_vec())
        )
        .is_err());
    assert!(h.delete("personal-saved-account").is_err());
    assert!(api.state.lock().unwrap().calls.is_empty());
    assert_eq!(h.cleanup().unwrap().remaining, 0);
    assert_eq!(other.cleanup().unwrap().remaining, 0);
}
#[test]
fn os_route_is_inert_even_with_feature_and_explicit_harness_creation() {
    let h = Harness::isolated(Arc::new(DisabledOsApi)).unwrap();
    assert_eq!(
        h.replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic".to_vec())
        )
        .err(),
        Some(SessionError::StorageUnavailable)
    );
    let owned = OwnedItem {
        address: h.address(Account::Alpha).clone(),
        receipt: "synthetic-only".into(),
        policy: AccessPolicy::required(),
    };
    assert!(matches!(h.api.read_owned(&owned), Err(ApiError::Disabled)));
    assert_eq!(
        h.api
            .replace_owned(&owned, Zeroizing::new(b"synthetic".to_vec()))
            .err(),
        Some(ApiError::Disabled)
    );
    assert_eq!(h.api.delete_owned(&owned).err(), Some(ApiError::Disabled));
    assert_eq!(
        h.cleanup().unwrap(),
        CleanupReport {
            deleted: 0,
            remaining: 0
        }
    );
}
#[test]
fn exact_namespace_collision_never_reads_overwrites_or_deletes_existing_item() {
    let (mut m, h, api) = lab();
    foreign(&api, h.address(Account::Alpha).clone());
    let unrelated = Address {
        service: "synthetic-existing-service-outside-test".into(),
        account: "synthetic-personal-canary".into(),
    };
    foreign(&api, unrelated.clone());
    assert_eq!(
        m.seed(Account::Alpha, Seed::Active, NOW).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert_eq!(
        h.cleanup().unwrap(),
        CleanupReport {
            deleted: 0,
            remaining: 0
        }
    );
    let state = api.state.lock().unwrap();
    assert!(
        state
            .items
            .get(h.address(Account::Alpha))
            .unwrap()
            .bytes
            .as_slice()
            == b"synthetic-existing-canary"
    );
    assert!(state.items.get(&unrelated).unwrap().bytes.as_slice() == b"synthetic-existing-canary");
    assert_eq!(state.calls.len(), 1);
    assert!(state.calls[0].0 == Action::Create);
}
#[test]
fn two_harnesses_sharing_mock_never_touch_each_others_disposable_items() {
    let (mut first, h1, api) = lab();
    ready(&mut first, Account::Alpha);
    let h2 = Arc::new(Harness::isolated(Arc::clone(&api)).unwrap());
    let mut second = Manager::new(Arc::new(CredentialStore::new(Arc::clone(&h2))), NOW).unwrap();
    ready(&mut second, Account::Alpha);
    assert_eq!(api.state.lock().unwrap().items.len(), 2);
    assert_eq!(
        h1.cleanup().unwrap(),
        CleanupReport {
            deleted: 1,
            remaining: 0
        }
    );
    assert!(second.eligible(Account::Alpha, NOW));
    assert_eq!(
        h2.cleanup().unwrap(),
        CleanupReport {
            deleted: 1,
            remaining: 0
        }
    );
    assert!(api.state.lock().unwrap().items.is_empty());
}
#[test]
fn full_record_rotation_and_restoration_keep_accounts_separate_and_reject_stale_completion() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    m.seed(Account::Beta, Seed::MissingPlan, NOW).unwrap();
    let beta = h.read(item_key(Account::Beta)).unwrap().unwrap();
    let old = h.read(item_key(Account::Alpha)).unwrap().unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m);
    m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
        .unwrap();
    let new = h.read(item_key(Account::Alpha)).unwrap().unwrap();
    let a = decode(Account::Alpha, &old).unwrap();
    let b = decode(Account::Alpha, &new).unwrap();
    assert!(a.credentials.as_ref().unwrap().refresh != b.credentials.as_ref().unwrap().refresh);
    assert!(a.credentials.as_ref().unwrap().access != b.credentials.as_ref().unwrap().access);
    assert_eq!(
        m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 2)
            .err(),
        Some(SessionError::StaleOperation)
    );
    assert!(h.read(item_key(Account::Alpha)).unwrap().unwrap() == new);
    assert!(h.read(item_key(Account::Beta)).unwrap().unwrap() == beta);
    let mut restored = Manager::new(Arc::clone(&m.storage), NOW + 2).unwrap();
    assert!(restored.active.is_none());
    restored.switch(Account::Beta, NOW + 2).unwrap();
    assert!(!restored.eligible(Account::Beta, NOW + 2));
    assert!(!restored.snapshot(NOW + 2).unwrap().inference_enabled);
    assert_eq!(h.cleanup().unwrap().remaining, 0);
    assert!(api.state.lock().unwrap().items.is_empty());
}
#[test]
fn concurrent_refresh_uses_one_shared_store_lease() {
    use std::sync::Barrier;
    let (mut m, h, _) = lab();
    ready(&mut m, Account::Alpha);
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
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn concurrent_primitive_reads_see_only_complete_replacements() {
    let (_, h, _) = lab();
    let a = b"synthetic-complete-a".to_vec();
    let b = b"synthetic-complete-b".to_vec();
    h.replace(item_key(Account::Alpha), Zeroizing::new(a.clone()))
        .unwrap();
    let reader = Arc::clone(&h);
    let read = std::thread::spawn(move || {
        for _ in 0..100 {
            let bytes = reader.read(item_key(Account::Alpha)).unwrap().unwrap();
            assert!(
                bytes.as_slice() == b"synthetic-complete-a"
                    || bytes.as_slice() == b"synthetic-complete-b"
            );
        }
    });
    for i in 0..100 {
        h.replace(
            item_key(Account::Alpha),
            Zeroizing::new(if i % 2 == 0 { b.clone() } else { a.clone() }),
        )
        .unwrap();
    }
    read.join().unwrap();
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn failed_replacement_preserves_complete_blob_and_manager_fails_closed() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    let original = h.read(item_key(Account::Alpha)).unwrap().unwrap();
    api.fail_write.store(true, Ordering::Release);
    assert_eq!(
        m.begin_refresh(Account::Alpha, NOW).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert!(h.read(item_key(Account::Alpha)).unwrap().unwrap() == original);
    assert!(!m.eligible(Account::Alpha, NOW));
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn rotation_write_and_recovery_delete_failure_remain_blocked_until_explicit_cleanup_retry() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    m.seed(Account::Beta, Seed::Active, NOW).unwrap();
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m);
    api.fail_write.store(true, Ordering::Release);
    api.fail_delete.store(true, Ordering::Release);
    assert_eq!(
        m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
            .err(),
        Some(SessionError::StorageUnavailable)
    );
    assert!(!m.eligible(Account::Alpha, NOW + 1));
    let report = h.cleanup().unwrap();
    assert_eq!(report.remaining, 2);
    assert_eq!(report.deleted, 0);
    assert_eq!(h.ownership.lock().unwrap().items.len(), 2);
    api.fail_delete.store(false, Ordering::Release);
    assert_eq!(
        h.cleanup().unwrap(),
        CleanupReport {
            deleted: 2,
            remaining: 0
        }
    );
    assert_eq!(
        h.cleanup().unwrap(),
        CleanupReport {
            deleted: 0,
            remaining: 0
        }
    );
}
#[test]
fn corruption_blocks_restore_but_owned_item_can_be_cleaned_without_reading_payload() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    api.state
        .lock()
        .unwrap()
        .items
        .get_mut(h.address(Account::Alpha))
        .unwrap()
        .bytes = Zeroizing::new(b"synthetic-corrupt-record".to_vec());
    assert!(!m.eligible(Account::Alpha, NOW));
    assert!(Manager::new(Arc::clone(&m.storage), NOW).is_err());
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn ownership_replacement_never_exposes_or_deletes_the_new_foreign_item() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    foreign(&api, h.address(Account::Alpha).clone());
    assert!(h.read(item_key(Account::Alpha)).is_err());
    assert!(h
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic-replacement".to_vec())
        )
        .is_err());
    assert_eq!(
        h.cleanup().unwrap(),
        CleanupReport {
            deleted: 0,
            remaining: 1
        }
    );
    let state = api.state.lock().unwrap();
    assert!(
        state
            .items
            .get(h.address(Account::Alpha))
            .unwrap()
            .bytes
            .as_slice()
            == b"synthetic-existing-canary"
    );
}
#[test]
fn cancellation_blocks_new_work_and_cleanup_cannot_race_in_a_late_item() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    m.begin_refresh(Account::Alpha, NOW).unwrap();
    let id = ticket(&m);
    h.cancel().unwrap();
    assert!(m
        .finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
        .is_err());
    assert!(!m.eligible(Account::Alpha, NOW + 1));
    assert!(h
        .replace(
            item_key(Account::Beta),
            Zeroizing::new(b"synthetic".to_vec())
        )
        .is_err());
    assert_eq!(h.cleanup().unwrap().remaining, 0);
    assert!(api.state.lock().unwrap().items.is_empty());
}
#[test]
fn manager_cancellation_and_sign_out_remove_only_selected_account_and_late_work_is_stale() {
    for signout in [false, true] {
        let (mut m, h, api) = lab();
        ready(&mut m, Account::Alpha);
        m.seed(Account::Beta, Seed::Active, NOW).unwrap();
        let beta = h.read(item_key(Account::Beta)).unwrap().unwrap();
        m.begin_refresh(Account::Alpha, NOW).unwrap();
        let id = ticket(&m);
        if signout {
            m.sign_out(Account::Alpha, RevokeResult::Unavailable)
                .unwrap();
        } else {
            m.cancel(Account::Alpha, &id).unwrap();
        }
        assert!(h.read(item_key(Account::Alpha)).unwrap().is_none());
        assert!(h.read(item_key(Account::Beta)).unwrap().unwrap() == beta);
        assert_eq!(
            m.finish_refresh(Account::Alpha, &id, RefreshResult::Success, NOW + 1)
                .err(),
            Some(SessionError::StaleOperation)
        );
        assert_eq!(
            h.cleanup().unwrap(),
            CleanupReport {
                deleted: 1,
                remaining: 0
            }
        );
        assert!(api.state.lock().unwrap().items.is_empty());
    }
}
#[test]
fn cleanup_serializes_with_inflight_writes_and_never_allows_recreation_after_close() {
    use std::sync::Barrier;
    let (_, h, api) = lab();
    let barrier = Arc::new(Barrier::new(2));
    let writer = Arc::clone(&h);
    let gate = Arc::clone(&barrier);
    let thread = std::thread::spawn(move || {
        gate.wait();
        writer.replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic-disposable".to_vec()),
        )
    });
    barrier.wait();
    let report = h.cleanup().unwrap();
    let _ = thread.join().unwrap();
    assert_eq!(report.remaining, 0);
    assert!(api.state.lock().unwrap().items.is_empty());
    assert!(h
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic-late".to_vec())
        )
        .is_err());
}
#[test]
fn scoped_runner_cleans_on_success_and_panic_and_reports_cleanup_failure() {
    let (mut m, h, api) = lab();
    h.run_case(|| ready(&mut m, Account::Alpha)).unwrap();
    assert!(api.state.lock().unwrap().items.is_empty());
    let (mut m, h, api) = lab();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = h.run_case(|| {
            ready(&mut m, Account::Alpha);
            panic!("synthetic test interruption");
        });
    }));
    assert!(outcome.is_err());
    assert!(api.state.lock().unwrap().items.is_empty());
    let (mut m, h, api) = lab();
    api.fail_delete.store(true, Ordering::Release);
    assert_eq!(
        h.run_case(|| ready(&mut m, Account::Alpha)).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert_eq!(h.cleanup().unwrap().remaining, 1);
    api.fail_delete.store(false, Ordering::Release);
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn permission_failure_and_cleanup_failure_diagnostics_contain_no_token_payload() {
    let (mut m, h, api) = lab();
    ready(&mut m, Account::Alpha);
    let record = m.storage.load(Account::Alpha).unwrap();
    let c = record.credentials.as_ref().unwrap();
    let wire = serde_json::to_string(&m.snapshot(NOW).unwrap()).unwrap();
    api.fail_read.store(true, Ordering::Release);
    assert!(m.snapshot(NOW).is_err());
    assert!(!m.eligible(Account::Alpha, NOW));
    api.fail_delete.store(true, Ordering::Release);
    let report = format!("{:?}", h.cleanup().unwrap());
    for secret in [&*c.access, &*c.refresh, &*c.id_token, &*c.nonce] {
        assert!(!wire.contains(secret));
        assert!(!report.contains(secret));
    }
    api.fail_delete.store(false, Ordering::Release);
    assert_eq!(h.cleanup().unwrap().remaining, 0);
}
#[test]
fn uncertain_creation_reports_pending_cleanup_without_searching_or_deleting_unowned_items() {
    let (mut m, h, api) = lab();
    api.uncertain_create.store(true, Ordering::Release);
    assert_eq!(
        m.seed(Account::Alpha, Seed::Active, NOW).err(),
        Some(SessionError::StorageUnavailable)
    );
    assert!(!m.eligible(Account::Alpha, NOW));
    assert!(h.read(item_key(Account::Alpha)).is_err());
    assert!(h
        .replace(
            item_key(Account::Alpha),
            Zeroizing::new(b"synthetic-retry".to_vec())
        )
        .is_err());
    assert!(h.delete(item_key(Account::Alpha)).is_err());
    assert_eq!(
        h.cleanup().unwrap(),
        CleanupReport {
            deleted: 0,
            remaining: 1
        }
    );
    let state = api.state.lock().unwrap();
    assert_eq!(state.calls.len(), 1);
    assert!(state.calls[0].0 == Action::Create);
    assert_eq!(state.items.len(), 1); // Synthetic in-memory orphan only; no ownership receipt, no forced deletion.
}
