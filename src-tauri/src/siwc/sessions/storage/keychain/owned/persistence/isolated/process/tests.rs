//! These are real child processes and synthetic ownership files, never real Keychain items.
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
const CHILD: &str = "siwc::sessions::storage::keychain::owned::persistence::isolated::process::tests::process_worker";
fn fixture() -> (IsolatedOwnership, Transfer) {
    let adapter = Adapter::fixture(Arc::new(DisabledOs)).unwrap();
    let (provider, transfer) = IsolatedOwnership::coordinated(adapter.binding()).unwrap();
    let entries = [Account::Alpha, Account::Beta]
        .into_iter()
        .enumerate()
        .map(|(i, a)| {
            (
                a,
                Entry {
                    reference: Some(PersistentReference(Zeroizing::new(vec![i as u8 + 1; 32]))),
                    generation: 1,
                    state: State::Owned,
                },
            )
        })
        .collect();
    provider.commit(1, &entries).unwrap();
    (provider, transfer)
}
fn worker(ticket: &Transfer, action: &str) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--nocapture"])
        .env("SIWC_SYNTHETIC_PROCESS_WORKER", action)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Explicit test-owner capability through a pipe, never environment/argv/logs or a disk trust root.
    let bytes = Zeroizing::new(serde_json::to_vec(ticket).unwrap());
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    child
}
fn run(ticket: &Transfer, action: &str) {
    assert!(worker(ticket, action)
        .wait_with_output()
        .unwrap()
        .status
        .success());
}
fn discard(provider: IsolatedOwnership) {
    // Explicit fixture disposal after assertions, not production cleanup or evidence finalization.
    provider
        .lease
        .as_ref()
        .unwrap()
        .finalize(&provider.storage)
        .unwrap();
    provider.storage.teardown().unwrap();
}
#[test]
fn process_worker() {
    let Ok(action) = std::env::var("SIWC_SYNTHETIC_PROCESS_WORKER") else {
        return;
    };
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(32769)
        .read_to_end(&mut input)
        .unwrap();
    assert!(input.len() <= 32768);
    let transfer: Transfer = serde_json::from_slice(&input).unwrap();
    if action == "blocked" {
        assert!(IsolatedOwnership::resume(&transfer).is_err());
        return;
    }
    let provider = IsolatedOwnership::resume(&transfer).unwrap();
    let evidence = provider.load(true).unwrap();
    assert!(evidence.entries.values().all(|e| e.state != State::Owned));
    if action == "hold" || action == "interrupt-cleanup" {
        if action == "interrupt-cleanup" {
            let mut next = evidence.entries;
            next.get_mut(&Account::Alpha).unwrap().state = State::CleanupOnly;
            provider.commit(evidence.epoch, &next).unwrap();
        }
        println!("SYNTHETIC_LEASE_READY");
        std::io::stdout().flush().unwrap();
        // Parent kills this fixture worker only after the deterministic handshake.
        loop {
            std::thread::park();
        }
    }
    if action == "advance" {
        let next = evidence.entries;
        provider.commit(evidence.epoch, &next).unwrap();
        assert!(provider.commit(evidence.epoch, &next).is_err());
    }
}
fn ready(child: &mut Child) {
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    // Read in a thread so a broken child cannot hang the suite indefinitely.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        while output.read_line(&mut line).unwrap_or(0) != 0 {
            if line.contains("SYNTHETIC_LEASE_READY") {
                let _ = tx.send(());
                return;
            }
            line.clear();
        }
    });
    if rx
        .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        panic!("synthetic worker failed handshake");
    }
}
#[test]
fn live_authority_excludes_competing_processes_and_restart_claims_new_epoch() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let (provider, transfer) = fixture();
    let old = provider.load(true).unwrap().epoch;
    run(&transfer, "blocked");
    drop(provider);
    run(&transfer, "advance");
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    let evidence = resumed.load(true).unwrap();
    assert!(evidence.epoch > old);
    assert!(resumed.commit(old, &evidence.entries).is_err());
    assert!(evidence
        .entries
        .values()
        .all(|e| e.state == State::CleanupOnly));
    discard(resumed);
}
#[test]
fn killed_process_releases_lease_but_retains_interrupted_cleanup_and_beta() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let (provider, transfer) = fixture();
    let beta = provider.load(true).unwrap().entries[&Account::Beta].clone();
    drop(provider);
    let mut holder = worker(&transfer, "interrupt-cleanup");
    ready(&mut holder);
    let mut contenders: Vec<_> = (0..4).map(|_| worker(&transfer, "blocked")).collect();
    for child in &mut contenders {
        assert!(child.wait().unwrap().success());
    }
    holder.kill().unwrap();
    assert!(!holder.wait().unwrap().success());
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    let evidence = resumed.load(true).unwrap();
    assert!(evidence.entries[&Account::Alpha].state == State::CleanupOnly);
    let b = &evidence.entries[&Account::Beta];
    assert!(
        b.reference == beta.reference
            && b.generation == beta.generation
            && b.state == State::CleanupOnly
    );
    assert!(resumed.finalize().is_err());
    // Recovery cannot turn authenticated evidence back into credential-use authority.
    let mut forged = evidence.entries.clone();
    forged.get_mut(&Account::Alpha).unwrap().state = State::Owned;
    forged.get_mut(&Account::Alpha).unwrap().generation += 1;
    assert!(resumed.commit(evidence.epoch, &forged).is_err());
    discard(resumed);
}
#[test]
fn missing_corrupt_and_wrong_authority_cannot_resume_or_discard_evidence() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let (provider, mut transfer) = fixture();
    let original = Zeroizing::new(provider.storage.read().unwrap().unwrap());
    provider.storage.overwrite_fixture(b"corrupt");
    drop(provider);
    run(&transfer, "blocked");
    // Restoring test bytes is explicit fixture fault setup, not an exposed recovery method.
    let (storage, lease) = TestStorage::reopen(&transfer.storage).unwrap();
    storage.overwrite_fixture(&original);
    drop(lease);
    drop(storage);
    transfer.key[0] ^= 1;
    run(&transfer, "blocked");
    transfer.key[0] ^= 1;
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    // Use serialized account keys from the actual schema, not a guessed account spelling.
    resumed.rewrite_fixture(|v| {
        let entries = v["entries"].as_object_mut().unwrap();
        for entry in entries.values_mut() {
            entry["reference"] = serde_json::Value::Null;
        }
    });
    drop(resumed);
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    assert!(resumed
        .load(true)
        .unwrap()
        .entries
        .values()
        .all(|e| e.state == State::Uncertain && e.reference.is_none()));
    assert!(resumed.finalize().is_err());
    discard(resumed);
}

#[test]
fn foreign_scope_reference_and_new_account_authority_cannot_be_adopted() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let (provider, mut transfer) = fixture();
    drop(provider);
    let owner = transfer.binding.owner.clone();
    transfer.binding.owner = random_value().unwrap();
    run(&transfer, "blocked");
    transfer.binding.owner = owner;
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    let evidence = resumed.load(true).unwrap();
    let mut foreign = evidence.entries.clone();
    foreign.get_mut(&Account::Alpha).unwrap().reference =
        Some(PersistentReference(Zeroizing::new(vec![99; 32])));
    assert!(resumed.commit(evidence.epoch, &foreign).is_err());
    let mut dropped = evidence.entries.clone();
    dropped.remove(&Account::Beta);
    assert!(resumed.commit(evidence.epoch, &dropped).is_err());
    assert!(resumed.load(true).unwrap().entries == evidence.entries);
    discard(resumed);
}

#[test]
fn missing_journal_never_reinitializes_or_removes_an_unrelated_record() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let (provider, transfer) = fixture();
    let journal = provider.storage.journal_path();
    let unrelated = journal.parent().unwrap().join("unrelated-fixture");
    std::fs::write(&unrelated, b"independent account fixture").unwrap();
    let saved = Zeroizing::new(provider.storage.read().unwrap().unwrap());
    drop(provider);
    std::fs::remove_file(&journal).unwrap();
    run(&transfer, "blocked");
    assert!(!journal.exists());
    assert_eq!(
        std::fs::read(&unrelated).unwrap(),
        b"independent account fixture"
    );
    // Owner fixture reset, not recovery: restore only this registered test image for disposal.
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&journal)
        .unwrap();
    file.write_all(&saved).unwrap();
    drop(file);
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    std::fs::remove_file(unrelated).unwrap();
    discard(resumed);
}

#[test]
fn replaced_lock_quarantines_live_and_restarting_authorities() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let (provider, transfer) = fixture();
    let journal = provider.storage.journal_path();
    let lock = journal.parent().unwrap().join("process-lease");
    let saved_lock = journal.parent().unwrap().join("registered-lock-fixture");
    let original = provider.storage.read().unwrap().unwrap();
    std::fs::rename(&lock, &saved_lock).unwrap();
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    assert!(provider.load(true).is_err());
    assert!(provider.commit(2, &BTreeMap::new()).is_err());
    run(&transfer, "blocked");
    assert_eq!(&*provider.storage.read().unwrap().unwrap(), &*original);
    // Restore the exact registered lock inode, only for test artifact disposal.
    std::fs::remove_file(&lock).unwrap();
    std::fs::rename(&saved_lock, &lock).unwrap();
    discard(provider);
}

#[test]
fn interrupted_checkpoint_preserves_account_obligations_on_process_resume() {
    let (provider, transfer) = fixture();
    let evidence = provider.load(true).unwrap();
    let mut next = evidence.entries.clone();
    next.get_mut(&Account::Alpha).unwrap().state = State::CleanupOnly;
    provider
        .storage
        .fail_after_rename
        .store(true, Ordering::Release);
    assert!(provider.commit(evidence.epoch, &next).is_err());
    drop(provider);
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    let latest = resumed.load(true).unwrap();
    assert_eq!(latest.entries.len(), 2);
    assert!(latest
        .entries
        .values()
        .all(|e| e.state == State::CleanupOnly));
    assert!(latest.entries[&Account::Beta].reference == evidence.entries[&Account::Beta].reference);
    assert!(resumed.commit(evidence.epoch, &evidence.entries).is_err());
    assert!(resumed.finalize().is_err());
    discard(resumed);
}

#[test]
fn explicit_completed_cleanup_never_recursively_removes_unrelated_artifacts() {
    let (provider, transfer) = fixture();
    let journal = provider.storage.journal_path();
    let unrelated = journal.parent().unwrap().join("unrelated-fixture");
    std::fs::write(&unrelated, b"preserve").unwrap();
    drop(provider);
    let resumed = IsolatedOwnership::resume(&transfer).unwrap();
    let evidence = resumed.load(true).unwrap();
    let mut completed = evidence.entries;
    for entry in completed.values_mut() {
        entry.state = State::Deleted;
    }
    resumed.commit(evidence.epoch, &completed).unwrap();
    assert!(resumed.finalize().is_err()); // Unrelated contents prevent directory removal.
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"preserve");
    drop(resumed);
    std::fs::remove_file(unrelated).unwrap();
    std::fs::remove_dir(journal.parent().unwrap()).unwrap();
}
