use super::*;
use persistence::{IsolatedOwnership, OwnershipPersistence};
// Explicit test-fixture hygiene, separate from provider lifecycle. Only this test's registered
// temporary artifacts are discarded after assertions; the provider itself never drops obligations.
struct FixtureRoot(Arc<IsolatedOwnership>);
impl std::ops::Deref for FixtureRoot {
    type Target = Arc<IsolatedOwnership>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for FixtureRoot {
    fn drop(&mut self) {
        let _ = self.0.storage.teardown();
    }
}
fn fixture() -> (Adapter<MockOs>, Arc<MockOs>, FixtureRoot) {
    let api = Arc::new(MockOs::default());
    let (adapter, root) = Adapter::persistent_fixture(Arc::clone(&api)).unwrap();
    (adapter, api, FixtureRoot(root))
}
fn recover(api: &Arc<MockOs>, root: &Arc<IsolatedOwnership>) -> Result<Adapter<MockOs>, Error> {
    Adapter::recover(Arc::clone(api), root.clone())
}
fn epoch(root: &IsolatedOwnership) -> u64 {
    root.load(true).unwrap().epoch
}
#[test]
fn restart_authenticates_account_scoped_receipts_but_only_restores_cleanup_permission() {
    let (a, api, root) = fixture();
    let old = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    a.create(Account::Beta, data(Account::Beta)).unwrap();
    drop(a);
    let restored = recover(&api, &root).unwrap();
    let alpha = restored.recovery_handle(Account::Alpha).unwrap();
    let calls = api.model.lock().unwrap().calls.len();
    assert!(restored.read(&alpha).is_err());
    assert!(restored.rotate(&old, data(Account::Alpha)).is_err());
    assert!(restored.create(Account::Beta, data(Account::Beta)).is_err());
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    assert_eq!(restored.unresolved().unwrap(), 2);
    restored.delete(&alpha).unwrap();
    assert_eq!(restored.unresolved().unwrap(), 1);
    restored
        .delete(&restored.recovery_handle(Account::Beta).unwrap())
        .unwrap();
    assert_eq!(restored.unresolved().unwrap(), 0);
    let again = recover(&api, &root).unwrap();
    let calls = api.model.lock().unwrap().calls.len();
    again
        .delete(&again.recovery_handle(Account::Alpha).unwrap())
        .unwrap();
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
}
#[test]
fn missing_empty_invalid_and_oversized_receipts_stay_quarantined_without_affecting_beta() {
    for kind in 0..5 {
        let (a, api, root) = fixture();
        a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        a.create(Account::Beta, data(Account::Beta)).unwrap();
        root.rewrite_fixture(|v| {
            let alpha = v["entries"]["alpha"].as_object_mut().unwrap();
            match kind {
                0 => {
                    alpha.remove("reference");
                }
                1 => {
                    alpha.insert("reference".into(), serde_json::Value::Null);
                }
                2 => {
                    alpha.insert("reference".into(), "".into());
                }
                3 => {
                    alpha.insert("reference".into(), "%%%".into());
                }
                _ => {
                    alpha.insert(
                        "reference".into(),
                        URL_SAFE_NO_PAD.encode(vec![b'x'; MAX_REFERENCE + 1]).into(),
                    );
                }
            }
        });
        assert!(a.unresolved().is_err());
        let restored = recover(&api, &root).unwrap();
        assert!(restored.recovery_handle(Account::Alpha).is_err());
        assert_eq!(restored.unresolved().unwrap(), 2);
        restored
            .delete(&restored.recovery_handle(Account::Beta).unwrap())
            .unwrap();
        assert_eq!(restored.unresolved().unwrap(), 1);
        assert!(api
            .model
            .lock()
            .unwrap()
            .items
            .contains_key(&key(a.address(Account::Alpha))));
        assert_eq!(api.count(Call::Read), 0);
        assert_eq!(api.count(Call::Update), 0);
        assert_eq!(api.count(Call::Delete), 1);
    }
}
#[test]
fn foreign_reference_in_authenticated_file_cannot_read_modify_or_delete_foreign_item() {
    let (a, api, root) = fixture();
    a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    a.create(Account::Beta, data(Account::Beta)).unwrap();
    let other = Adapter::fixture(Arc::clone(&api)).unwrap();
    let foreign_bytes = data(Account::Alpha);
    let foreign = other.create(Account::Alpha, foreign_bytes.clone()).unwrap();
    root.rewrite_fixture(|v| {
        v["entries"]["alpha"]["reference"] = URL_SAFE_NO_PAD.encode(&foreign.reference.0).into()
    });
    let restored = recover(&api, &root).unwrap();
    let forged = restored.recovery_handle(Account::Alpha).unwrap();
    assert!(restored.read(&forged).is_err());
    assert!(restored.rotate(&forged, data(Account::Alpha)).is_err());
    assert!(restored.delete(&forged).is_err());
    assert_eq!(api.count(Call::Read), 0);
    assert_eq!(api.count(Call::Update), 0);
    assert_eq!(api.count(Call::Delete), 0);
    restored
        .delete(&restored.recovery_handle(Account::Beta).unwrap())
        .unwrap();
    assert_eq!(restored.unresolved().unwrap(), 1);
    assert!(other.read(&foreign).unwrap() == foreign_bytes);
}
#[test]
fn conflicting_account_receipts_are_blocked_and_preserved_not_resolved_by_guessing() {
    let (a, api, root) = fixture();
    a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    a.create(Account::Beta, data(Account::Beta)).unwrap();
    root.rewrite_fixture(|v| {
        v["entries"]["beta"]["reference"] = v["entries"]["alpha"]["reference"].clone()
    });
    let calls = api.model.lock().unwrap().calls.len();
    let restored = recover(&api, &root).unwrap();
    assert!(restored.recovery_handle(Account::Alpha).is_err());
    assert!(restored.recovery_handle(Account::Beta).is_err());
    assert_eq!(restored.unresolved().unwrap(), 2);
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    assert_eq!(recover(&api, &root).unwrap().unresolved().unwrap(), 2);
}
#[test]
fn unknown_authority_cannot_be_replaced_by_fresh_root_or_untrusted_handle() {
    let (a, api, root) = fixture();
    let handle = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let unrelated = Arc::new(MockOs::default());
    assert!(recover(&unrelated, &root).is_err());
    assert!(unrelated.model.lock().unwrap().calls.is_empty());
    let (fresh, fresh_root) = Adapter::persistent_fixture(Arc::clone(&api)).unwrap();
    drop(fresh);
    let recovered = recover(&api, &fresh_root).unwrap();
    let calls = api.model.lock().unwrap().calls.len();
    assert!(recovered.delete(&handle).is_err());
    assert!(recovered.read(&handle).is_err());
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    assert_eq!(a.unresolved().unwrap(), 1); // The unrelated empty scope never clears the original obligation.
    fresh_root.finalize().unwrap();
}
#[test]
fn corrupt_truncated_or_missing_storage_never_falls_back_to_empty_authority() {
    for kind in 0..3 {
        let (a, api, root) = fixture();
        a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        let calls = api.model.lock().unwrap().calls.len();
        match kind {
            0 => root.storage.overwrite_fixture(b"{"),
            1 => {
                let mut bytes = root.storage.read().unwrap().unwrap();
                let i = bytes.len() / 2;
                bytes[i] ^= 1;
                root.storage.overwrite_fixture(&bytes);
            }
            _ => std::fs::remove_file(root.storage.journal_path()).unwrap(),
        }
        assert!(recover(&api, &root).is_err());
        assert!(a.unresolved().is_err());
        assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    }
}
#[test]
fn authentic_but_wrong_account_policy_or_run_evidence_fails_before_transport() {
    for kind in 0..3 {
        let (a, api, root) = fixture();
        a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        let calls = api.model.lock().unwrap().calls.len();
        root.rewrite_fixture(|v| match kind {
            0 => v["entries"]["alpha"]["account"] = "beta".into(),
            1 => v["binding"]["policy"]["synchronizable"] = true.into(),
            _ => v["binding"]["addresses"][0]["service"] = "synthetic-foreign-run".into(),
        });
        assert!(recover(&api, &root).is_err());
        assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    }
}
#[test]
fn checkpoint_cas_rejects_concurrent_stale_writers_and_dropped_obligations() {
    use std::sync::Barrier;
    let (a, api, root) = fixture();
    a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let evidence = root.load(false).unwrap();
    assert!(root.commit(evidence.epoch, &BTreeMap::new()).is_err());
    assert_eq!(root.load(false).unwrap().entries.len(), 1);
    let gate = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let (root, gate, entries) = (
            Arc::clone(&root),
            Arc::clone(&gate),
            evidence.entries.clone(),
        );
        let e = evidence.epoch;
        threads.push(std::thread::spawn(move || {
            gate.wait();
            root.commit(e, &entries)
        }));
    }
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(Error::Conflict))
            .count(),
        1
    );
    assert_eq!(api.count(Call::Delete), 0);
    assert!(a.unresolved().is_err());
}
#[test]
fn candidate_conflicting_reference_cannot_overwrite_authenticated_state() {
    let (a, _, root) = fixture();
    a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let evidence = root.load(false).unwrap();
    let mut conflicting = evidence.entries.clone();
    conflicting.insert(Account::Beta, conflicting[&Account::Alpha].clone());
    assert!(root.commit(evidence.epoch, &conflicting).is_err());
    assert_eq!(root.load(false).unwrap().epoch, evidence.epoch);
    assert_eq!(root.load(false).unwrap().entries.len(), 1);
    let old_entries = evidence.entries;
    let handle = Handle {
        owner: a.owner.clone(),
        account: Account::Alpha,
        reference: old_entries[&Account::Alpha].reference.clone().unwrap(),
        generation: old_entries[&Account::Alpha].generation,
    };
    a.rotate(&handle, payload(Account::Alpha, Seed::MissingPlan))
        .unwrap();
    let latest = root.load(false).unwrap();
    assert!(root.commit(latest.epoch, &old_entries).is_err());
    assert_eq!(
        root.load(false).unwrap().entries[&Account::Alpha].generation,
        latest.entries[&Account::Alpha].generation
    );
}
#[test]
fn concurrent_recoveries_invalidate_older_handles_without_losing_newer_state() {
    use std::sync::Barrier;
    let (a, api, root) = fixture();
    a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let gate = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let (api, root, gate) = (Arc::clone(&api), Arc::clone(&root), Arc::clone(&gate));
        threads.push(std::thread::spawn(move || {
            gate.wait();
            recover(&api, &root).unwrap()
        }));
    }
    let recovered: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(
        recovered.iter().filter(|r| r.unresolved().is_ok()).count(),
        1
    );
    assert!(a.unresolved().is_err());
    let latest = recover(&api, &root).unwrap();
    latest
        .delete(&latest.recovery_handle(Account::Alpha).unwrap())
        .unwrap();
    assert_eq!(latest.unresolved().unwrap(), 0);
    assert_eq!(api.count(Call::Delete), 1);
}
#[test]
fn rotation_racing_recovery_cannot_replay_a_newer_generation() {
    use std::sync::Barrier;
    let (a, api, root) = fixture();
    let handle = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let a = Arc::new(a);
    let gate = Arc::new(Barrier::new(2));
    let writer = Arc::clone(&a);
    let g = Arc::clone(&gate);
    let thread = std::thread::spawn(move || {
        let bytes = payload(Account::Alpha, Seed::MissingPlan);
        g.wait();
        writer.rotate(&handle, bytes)
    });
    gate.wait();
    let latest = recover(&api, &root).unwrap();
    let _ = thread.join().unwrap();
    assert!(api.count(Call::Update) <= 1);
    assert!(a.unresolved().is_err());
    latest
        .delete(&latest.recovery_handle(Account::Alpha).unwrap())
        .unwrap();
    assert_eq!(latest.unresolved().unwrap(), 0);
}
#[test]
fn failed_intent_commit_performs_no_transport_operation() {
    let (a, api, root) = fixture();
    *root.fail_at_epoch.lock().unwrap() = Some(epoch(&root) + 1);
    assert!(a.create(Account::Alpha, data(Account::Alpha)).is_err());
    assert!(api.model.lock().unwrap().calls.is_empty());
    assert!(a.unresolved().is_err());
    *root.fail_at_epoch.lock().unwrap() = None;
    assert_eq!(recover(&api, &root).unwrap().unresolved().unwrap(), 0);
}
#[test]
fn lost_creation_receipt_commit_remains_uncertain_after_restart() {
    let (a, api, root) = fixture();
    *root.fail_at_epoch.lock().unwrap() = Some(epoch(&root) + 2);
    assert!(a.create(Account::Alpha, data(Account::Alpha)).is_err());
    assert_eq!(api.count(Call::Create), 1);
    *root.fail_at_epoch.lock().unwrap() = None;
    drop(a);
    let latest = recover(&api, &root).unwrap();
    assert_eq!(latest.unresolved().unwrap(), 1);
    assert!(latest.recovery_handle(Account::Alpha).is_err());
    assert_eq!(api.count(Call::Read), 0);
    assert_eq!(api.count(Call::Delete), 0);
}
#[test]
fn interrupted_rotation_preserves_cleanup_only_evidence_for_the_known_reference() {
    let (a, api, root) = fixture();
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    *root.fail_at_epoch.lock().unwrap() = Some(epoch(&root) + 2);
    assert!(a
        .rotate(&h, payload(Account::Alpha, Seed::MissingPlan))
        .is_err());
    assert_eq!(api.count(Call::Update), 1);
    *root.fail_at_epoch.lock().unwrap() = None;
    drop(a);
    let latest = recover(&api, &root).unwrap();
    let h = latest.recovery_handle(Account::Alpha).unwrap();
    assert!(latest.read(&h).is_err());
    latest.delete(&h).unwrap();
    assert_eq!(latest.unresolved().unwrap(), 0);
}
#[test]
fn cleanup_interruption_before_delete_can_be_retried_after_restart() {
    let (a, api, root) = fixture();
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    *root.fail_at_epoch.lock().unwrap() = Some(epoch(&root) + 1);
    assert!(a.delete(&h).is_err());
    assert_eq!(api.count(Call::Delete), 0);
    *root.fail_at_epoch.lock().unwrap() = None;
    drop(a);
    let latest = recover(&api, &root).unwrap();
    latest
        .delete(&latest.recovery_handle(Account::Alpha).unwrap())
        .unwrap();
    assert_eq!(latest.unresolved().unwrap(), 0);
}
#[test]
fn delete_acknowledgement_lost_before_commit_is_not_silently_marked_complete() {
    let (a, api, root) = fixture();
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    *root.fail_at_epoch.lock().unwrap() = Some(epoch(&root) + 2);
    assert!(a.delete(&h).is_err());
    assert_eq!(api.count(Call::Delete), 1);
    *root.fail_at_epoch.lock().unwrap() = None;
    drop(a);
    let latest = recover(&api, &root).unwrap();
    assert!(latest
        .delete(&latest.recovery_handle(Account::Alpha).unwrap())
        .is_err());
    assert_eq!(latest.unresolved().unwrap(), 1);
    assert_eq!(api.count(Call::Delete), 1); // Not-found attributes are not deletion proof.
}
#[test]
fn denied_cleanup_survives_restart_and_beta_remains_independent() {
    let (a, api, root) = fixture();
    let alpha = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let beta_bytes = data(Account::Beta);
    a.create(Account::Beta, beta_bytes.clone()).unwrap();
    api.model.lock().unwrap().delete = MutationFault::Denied;
    assert!(a.delete(&alpha).is_err());
    drop(a);
    let latest = recover(&api, &root).unwrap();
    assert_eq!(latest.unresolved().unwrap(), 2);
    api.model.lock().unwrap().delete = MutationFault::None;
    latest
        .delete(&latest.recovery_handle(Account::Alpha).unwrap())
        .unwrap();
    assert_eq!(latest.unresolved().unwrap(), 1);
    assert!(
        api.model.lock().unwrap().items[&key(latest.address(Account::Beta))].bytes == beta_bytes
    );
    latest
        .delete(&latest.recovery_handle(Account::Beta).unwrap())
        .unwrap();
    assert_eq!(latest.unresolved().unwrap(), 0);
}
#[test]
fn completed_tombstones_cannot_be_reopened_or_removed_by_a_later_commit() {
    let (a, _, root) = fixture();
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    a.delete(&h).unwrap();
    let evidence = root.load(false).unwrap();
    let mut forged = evidence.entries.clone();
    forged.get_mut(&Account::Alpha).unwrap().state = State::Owned;
    assert!(root.commit(evidence.epoch, &forged).is_err());
    assert!(root.commit(evidence.epoch, &BTreeMap::new()).is_err());
    assert!(root.load(false).unwrap().entries[&Account::Alpha].state == State::Deleted);
}
#[test]
fn persistence_contains_no_credential_payload_and_is_private_test_storage() {
    use std::os::unix::fs::MetadataExt;
    let (a, _, root) = fixture();
    let bytes = data(Account::Alpha);
    let record = decode(Account::Alpha, &bytes).unwrap();
    let credentials = record.credentials.as_ref().unwrap();
    a.create(Account::Alpha, bytes).unwrap();
    let path = root.storage.journal_path();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    let image: serde_json::Value =
        serde_json::from_slice(&root.storage.read().unwrap().unwrap()).unwrap();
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
    assert!(!image.as_object().unwrap().contains_key("key"));
}
#[test]
fn filesystem_commit_failure_or_ambiguous_rename_cannot_enable_recovery() {
    for after in [false, true] {
        let (a, api, root) = fixture();
        a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        if after {
            root.storage
                .fail_after_rename
                .store(true, Ordering::Release);
        } else {
            root.storage
                .fail_before_rename
                .store(true, Ordering::Release);
        }
        assert!(recover(&api, &root).is_err());
        assert_eq!(api.count(Call::Delete), 0);
        root.storage
            .fail_after_rename
            .store(false, Ordering::Release);
        root.storage
            .fail_before_rename
            .store(false, Ordering::Release);
        if after {
            assert!(recover(&api, &root).is_err());
        } else {
            let latest = recover(&api, &root).unwrap();
            latest
                .delete(&latest.recovery_handle(Account::Alpha).unwrap())
                .unwrap();
            assert_eq!(latest.unresolved().unwrap(), 0);
        }
    }
}

#[test]
fn unresolved_evidence_survives_dropping_adapter_and_authority_without_implicit_teardown() {
    let api = Arc::new(MockOs::default());
    let (adapter, root) = Adapter::persistent_fixture(Arc::clone(&api)).unwrap();
    adapter
        .create(Account::Alpha, data(Account::Alpha))
        .unwrap();
    let storage = Arc::clone(&root.storage);
    let path = storage.journal_path();
    assert_eq!(root.finalize().err(), Some(Error::Quarantined));
    drop(adapter);
    drop(root);
    assert!(path.exists());
    assert!(storage.read().unwrap().is_some());
    assert_eq!(api.count(Call::Delete), 0);
    drop(storage); // Exercise the final storage Drop, not just an Arc decrement.
    assert!(path.exists());
    drop(api); // Discard the in-memory mock environment after preservation assertions.
               // Explicit cleanup of the exact synthetic fixture artifact after proving provider retention.
               // No authority can be reconstructed from the file alone; no Keychain operation is performed.
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(path.parent().unwrap()).unwrap();
}
#[test]
fn explicit_finalization_requires_authenticated_confirmed_completion() {
    let (adapter, api, root) = fixture();
    let h = adapter
        .create(Account::Alpha, data(Account::Alpha))
        .unwrap();
    assert!(root.finalize().is_err());
    assert!(root.storage.journal_path().exists());
    adapter.delete(&h).unwrap();
    assert_eq!(adapter.unresolved().unwrap(), 0);
    root.finalize().unwrap();
    assert!(!root.storage.journal_path().exists());
    assert!(adapter.unresolved().is_err());
    assert_eq!(api.count(Call::Delete), 1);
}
