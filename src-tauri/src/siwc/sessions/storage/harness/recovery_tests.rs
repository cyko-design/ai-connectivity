use super::*;
use journal::RecoveryRoot;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
fn fixture() -> (Arc<Harness<MockApi>>, Arc<MockApi>, Arc<RecoveryRoot>) {
    let api = Arc::new(MockApi::default());
    let h = Arc::new(Harness::isolated_in_test_storage(Arc::clone(&api)).unwrap());
    let root = h.journal.recovery_root().unwrap();
    (h, api, root)
}
fn create(h: &Harness<MockApi>, account: Account) {
    h.replace(
        item_key(account),
        Zeroizing::new(b"synthetic-secret-fixture".to_vec()),
    )
    .unwrap();
}
fn restart(api: &Arc<MockApi>, root: &Arc<RecoveryRoot>) -> Result<Harness<MockApi>, SessionError> {
    let journal = Arc::new(MockJournal::from_root(Arc::clone(root))?);
    Harness::recover(Arc::clone(api), journal)
}
#[test]
fn private_filesystem_checkpoint_reopens_without_original_journal_and_is_cleanup_only() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    let path = root.storage.journal_path();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    let serialized = root.storage.read().unwrap().unwrap();
    assert!(!String::from_utf8_lossy(&serialized).contains("synthetic-secret-fixture"));
    drop(h);
    let recovered = restart(&api, &root).unwrap();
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
    root.storage.teardown().unwrap();
    assert!(!path.exists());
}
#[test]
fn absent_empty_and_malformed_receipts_remain_uncertain_while_other_owned_account_cleans() {
    for kind in 0..3 {
        let (h, api, root) = fixture();
        create(&h, Account::Alpha);
        create(&h, Account::Beta);
        let unrelated = Harness::isolated(Arc::clone(&api)).unwrap();
        create(&unrelated, Account::Alpha);
        root.rewrite_fixture(|value| {
            let record = value["ownership"]["items"]["alpha"]
                .as_object_mut()
                .unwrap();
            if kind == 0 {
                record.remove("receipt");
            } else {
                record.insert(
                    "receipt".into(),
                    serde_json::Value::String(if kind == 1 {
                        String::new()
                    } else {
                        "invalid-synthetic-receipt".into()
                    }),
                );
            }
        });
        assert!(h.read(item_key(Account::Alpha)).is_err());
        drop(h);
        let recovered = restart(&api, &root).unwrap();
        assert!(recovered
            .ownership
            .lock()
            .unwrap()
            .uncertain
            .contains_key(&Account::Alpha));
        assert!(!recovered
            .ownership
            .lock()
            .unwrap()
            .items
            .contains_key(&Account::Alpha));
        assert_eq!(
            recovered.cleanup().unwrap(),
            CleanupReport {
                deleted: 1,
                remaining: 1
            }
        );
        let state = api.state.lock().unwrap();
        assert!(state.items.contains_key(recovered.address(Account::Alpha)));
        assert!(state.items.contains_key(unrelated.address(Account::Alpha)));
        assert!(!state.items.contains_key(recovered.address(Account::Beta)));
        drop(state);
        assert_eq!(unrelated.cleanup().unwrap().remaining, 0);
    }
}
#[test]
fn authentic_journal_cannot_fabricate_a_reference_to_foreign_credentials() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    let foreign = Harness::isolated(Arc::clone(&api)).unwrap();
    create(&foreign, Account::Alpha);
    let reference = foreign.ownership.lock().unwrap().items[&Account::Alpha]
        .receipt
        .clone();
    root.rewrite_fixture(|v| v["ownership"]["items"]["alpha"]["receipt"] = reference.into());
    let recovered = restart(&api, &root).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap(),
        CleanupReport {
            deleted: 1,
            remaining: 1
        }
    );
    let state = api.state.lock().unwrap();
    assert!(
        state
            .items
            .get(foreign.address(Account::Alpha))
            .unwrap()
            .bytes
            .as_slice()
            == b"synthetic-secret-fixture"
    );
    assert!(state.items.contains_key(recovered.address(Account::Alpha)));
    drop(state);
    assert_eq!(foreign.cleanup().unwrap().remaining, 0);
    drop(h);
}
#[test]
fn never_issued_well_formed_receipt_is_not_ownership() {
    let (h, api2, root2) = fixture();
    create(&h, Account::Alpha);
    root2.rewrite_fixture(|v| v["ownership"]["items"]["alpha"]["receipt"] = "A".repeat(43).into());
    let recovered = restart(&api2, &root2).unwrap();
    assert_eq!(recovered.cleanup().unwrap().remaining, 1);
}
#[test]
fn missing_journal_is_not_reinitialised_as_empty_or_treated_as_successful_cleanup() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    let calls = api.state.lock().unwrap().calls.len();
    fs::remove_file(root.storage.journal_path()).unwrap();
    assert!(restart(&api, &root).is_err());
    assert!(h.cleanup().is_err());
    assert_eq!(api.state.lock().unwrap().calls.len(), calls);
    assert_eq!(api.state.lock().unwrap().items.len(), 1);
}
#[test]
fn truncated_corrupted_oversized_and_invalid_receipt_types_fail_before_mock_operations() {
    for kind in 0..5 {
        let (h, api, root) = fixture();
        create(&h, Account::Alpha);
        let calls = api.state.lock().unwrap().calls.len();
        match kind {
            0 => root.storage.overwrite_fixture(b""),
            1 => root.storage.overwrite_fixture(b"{broken"),
            2 => root.storage.overwrite_fixture(&vec![b'x'; 33000]),
            3 => root.rewrite_fixture(|v| {
                v["ownership"]["items"]["alpha"]["receipt"] = serde_json::Value::Null
            }),
            _ => {
                let mut bytes = root.storage.read().unwrap().unwrap();
                let last = bytes.len() - 2;
                bytes[last] ^= 1;
                root.storage.overwrite_fixture(&bytes);
            }
        }
        assert!(restart(&api, &root).is_err());
        assert!(h.cleanup().is_err());
        assert_eq!(api.state.lock().unwrap().calls.len(), calls);
    }
}
#[test]
fn foreign_run_or_weaker_policy_in_authentic_checkpoint_is_not_salvaged() {
    for policy in [false, true] {
        let (h, api, root) = fixture();
        create(&h, Account::Alpha);
        let calls = api.state.lock().unwrap().calls.len();
        root.rewrite_fixture(|v| {
            if policy {
                v["ownership"]["items"]["alpha"]["policy"]["device_only"] = false.into();
            } else {
                v["ownership"]["items"]["alpha"]["address"]["service"] =
                    "synthetic-foreign-service".into();
            }
        });
        assert!(restart(&api, &root).is_err());
        assert_eq!(api.state.lock().unwrap().calls.len(), calls);
    }
}
#[test]
fn weak_permissions_symlinks_and_hardlinks_are_rejected_without_reading_foreign_targets() {
    for kind in 0..3 {
        let (h, api, root) = fixture();
        create(&h, Account::Alpha);
        let path = root.storage.journal_path();
        let calls = api.state.lock().unwrap().calls.len();
        let extra = path.parent().unwrap().join("synthetic-extra");
        match kind {
            0 => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
            1 => {
                fs::rename(&path, &extra).unwrap();
                symlink(&extra, &path).unwrap();
            }
            _ => fs::hard_link(&path, &extra).unwrap(),
        }
        assert!(restart(&api, &root).is_err());
        assert_eq!(api.state.lock().unwrap().calls.len(), calls);
        match kind {
            0 => fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap(),
            1 => {
                fs::remove_file(&path).unwrap();
                fs::rename(&extra, &path).unwrap();
            }
            _ => fs::remove_file(&extra).unwrap(),
        }
        assert_eq!(
            restart(&api, &root).unwrap().cleanup().unwrap().remaining,
            0
        );
    }
}
#[test]
fn file_replacement_is_not_adopted_even_when_its_bytes_look_valid() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    let bytes = root.storage.read().unwrap().unwrap();
    let path = root.storage.journal_path();
    let replacement = path.parent().unwrap().join("synthetic-unowned-replacement");
    fs::write(&replacement, &*bytes).unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert!(restart(&api, &root).is_err());
    assert!(root.storage.teardown().is_err());
    assert!(path.exists());
    // Test fixture created this replacement explicitly; the storage adapter refused to remove it.
    fs::remove_file(&path).unwrap();
    root.storage.teardown().unwrap();
}
#[test]
fn failed_atomic_commit_before_rename_preserves_last_checkpoint_for_restart_cleanup() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    let previous = root.storage.read().unwrap().unwrap();
    let calls = api.state.lock().unwrap().calls.len();
    root.storage
        .fail_before_rename
        .store(true, Ordering::Release);
    assert!(h.delete(item_key(Account::Alpha)).is_err());
    assert!(root.storage.read().unwrap().unwrap() == previous);
    assert_eq!(api.state.lock().unwrap().calls.len(), calls);
    root.storage
        .fail_before_rename
        .store(false, Ordering::Release);
    drop(h);
    assert_eq!(
        restart(&api, &root).unwrap().cleanup().unwrap().remaining,
        0
    );
}
#[test]
fn ambiguous_commit_after_rename_fails_closed_instead_of_advancing_trust() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    let calls = api.state.lock().unwrap().calls.len();
    root.storage
        .fail_after_rename
        .store(true, Ordering::Release);
    assert!(h.delete(item_key(Account::Alpha)).is_err());
    root.storage
        .fail_after_rename
        .store(false, Ordering::Release);
    assert!(restart(&api, &root).is_err());
    assert_eq!(api.state.lock().unwrap().calls.len(), calls);
}
#[test]
fn crash_after_credential_deletion_before_checkpoint_completion_is_idempotently_recoverable() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    let target = h.ownership.lock().unwrap().generation + 2;
    *h.journal.fail_on_generation.lock().unwrap() = Some(target);
    assert!(h.delete(item_key(Account::Alpha)).is_err());
    assert!(!api
        .state
        .lock()
        .unwrap()
        .items
        .contains_key(h.address(Account::Alpha)));
    drop(h);
    let recovered = restart(&api, &root).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap(),
        CleanupReport {
            deleted: 2,
            remaining: 0
        }
    );
    assert!(api.state.lock().unwrap().items.is_empty());
}
#[test]
fn failed_cleanup_remains_retryable_after_reopening_checkpoint() {
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    api.fail_delete.store(true, Ordering::Release);
    assert_eq!(h.cleanup().unwrap().remaining, 2);
    drop(h);
    let recovered = restart(&api, &root).unwrap();
    assert_eq!(recovered.cleanup().unwrap().remaining, 2);
    api.fail_delete.store(false, Ordering::Release);
    assert_eq!(recovered.cleanup().unwrap().remaining, 0);
}
#[test]
fn concurrent_restarts_never_let_stale_handles_access_or_recreate_credentials() {
    use std::sync::Barrier;
    let (h, api, root) = fixture();
    create(&h, Account::Alpha);
    create(&h, Account::Beta);
    let gate = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let (api, root, gate) = (Arc::clone(&api), Arc::clone(&root), Arc::clone(&gate));
        threads.push(std::thread::spawn(move || {
            gate.wait();
            let recovered = restart(&api, &root)?;
            recovered.cleanup()
        }));
    }
    for thread in threads {
        let _ = thread.join().unwrap();
    }
    let recovered = restart(&api, &root).unwrap();
    assert_eq!(recovered.cleanup().unwrap().remaining, 0);
    assert!(h.read(item_key(Account::Alpha)).is_err());
    assert!(h
        .replace(
            item_key(Account::Beta),
            Zeroizing::new(b"synthetic-late".to_vec())
        )
        .is_err());
    assert!(api.state.lock().unwrap().items.is_empty());
}
#[test]
fn authenticated_old_file_replay_does_not_roll_back_retained_authority() {
    let (h, api, root) = fixture();
    let old = root.storage.read().unwrap().unwrap();
    create(&h, Account::Alpha);
    root.storage.overwrite_fixture(&old);
    assert!(restart(&api, &root).is_err());
    assert!(h.cleanup().is_err());
}
#[test]
fn teardown_refuses_unrelated_files_and_never_recursively_deletes() {
    let (h, _, root) = fixture();
    let path = root.storage.journal_path();
    let unrelated = path.parent().unwrap().join("synthetic-unrelated-record");
    fs::write(&unrelated, b"synthetic-preserve").unwrap();
    assert_eq!(h.cleanup().unwrap().remaining, 0);
    assert!(root.storage.teardown().is_err());
    assert!(fs::read(&unrelated).unwrap() == b"synthetic-preserve");
    fs::remove_file(unrelated).unwrap();
    root.storage.teardown().unwrap();
}
#[test]
fn filesystem_journal_contains_no_native_session_credentials() {
    let (h, api, root) = fixture();
    let mut manager = Manager::new(Arc::new(CredentialStore::new(Arc::clone(&h))), 1000).unwrap();
    manager.seed(Account::Alpha, Seed::Active, 1000).unwrap();
    let record = manager.storage.load(Account::Alpha).unwrap();
    let credentials = record.credentials.as_ref().unwrap();
    let encoded = root.storage.read().unwrap().unwrap();
    let image: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    let payload = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(image["payload"].as_str().unwrap())
            .unwrap(),
    );
    let body = String::from_utf8_lossy(&payload);
    for secret in [
        &*credentials.access,
        &*credentials.refresh,
        &*credentials.id_token,
        &*credentials.nonce,
    ] {
        assert!(!body.contains(secret));
    }
    assert_eq!(
        restart(&api, &root).unwrap().cleanup().unwrap().remaining,
        0
    );
}
