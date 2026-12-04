//! Synthetic persisted images only; no production storage adapter or Keychain access.
use super::*;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn image(c: &TestClient) -> Zeroizing<Vec<u8>> {
    // Exercise actual serialization, file flush, close and reopen in an owned disposable root.
    // This is not a protected production trust root or proof against hostile filesystem mutation.
    let root =
        std::env::temp_dir().join(format!("siwc-synthetic-image-{}", random_value().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let path = root.join("synthetic-vault.json");
    let value = c.store.vault.lock().unwrap().clone().unwrap();
    let bytes = Zeroizing::new(serde_json::to_vec(&value).unwrap());
    assert!(bytes.len() <= 1_048_576);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(&bytes).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let read = Zeroizing::new(fs::read(&path).unwrap());
    fs::remove_file(path).unwrap();
    fs::remove_dir(root).unwrap();
    read
}
fn restore(bytes: &[u8]) -> Result<TestClient> {
    if bytes.len() > 1_048_576 {
        return Err(Error::Storage);
    }
    let v: Vault = serde_json::from_slice(bytes).map_err(|_| Error::Storage)?;
    v.validate()?;
    Ok(restored_client(Memory {
        vault: Arc::new(Mutex::new(Some(v))),
        ..Memory::default()
    }))
}
fn established() -> (TestClient, Account) {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let account = finish(&mut c, a);
    (c, account)
}
fn assert_unconfirmed(c: &mut TestClient, id: &str) {
    let account = c
        .accounts()
        .unwrap()
        .into_iter()
        .find(|a| a.id == id)
        .unwrap();
    assert!(!account.identity_verified && !account.plan_permission && !account.inference_enabled);
    assert!(matches!(
        c.refresh(id, &AtomicBool::new(false)),
        Err(Error::Reauthorize)
    ));
    assert!(c.http.posts.lock().unwrap().is_empty());
}

#[test]
fn failed_cleanup_cannot_restore_cancelled_authentication_or_refresh_credentials() {
    for refresh in [false, true] {
        let (mut c, other) = established();
        let mut a = begin(&mut c, None);
        a.pending.expected_client = Some("oaiapp_second".into());
        response(&c, &a, "subject-b", true);
        let id = profile_id(&id_token::VerifiedIdentity {
            issuer: ISSUER.into(),
            client_id: "oaiapp_second".into(),
            subject: "subject-b".into(),
        });
        let mut attempt = Some(a);
        if refresh {
            finish(&mut c, attempt.take().unwrap());
            rotation_response(&c);
        }
        let generation = c.store.vault.lock().unwrap().as_ref().unwrap().generation
            + if refresh { 2 } else { 1 };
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
        let result = if refresh {
            refresh_at(&mut c, &id, 200, &stop)
        } else {
            let a = attempt.take().unwrap();
            let cb = callback(&a);
            c.complete(a, cb, &stop)
        };
        assert!(matches!(result, Err(Error::Storage)));
        assert!(c.quarantined);
        let bytes = image(&c);
        let mut restarted = restore(&bytes).unwrap();
        let before = restarted.store.vault.lock().unwrap().clone().unwrap();
        assert!(before.profiles[&id].tokens.is_some());
        assert!(before.profiles[&id].pending_acceptance.is_some());
        assert_unconfirmed(&mut restarted, &id);
        assert!(
            restarted
                .accounts()
                .unwrap()
                .into_iter()
                .find(|a| a.id == other.id)
                .unwrap()
                .identity_verified
        );
        // No pending receipt is promoted or deleted merely by reloading/status/refresh.
        assert!(restarted.store.vault.lock().unwrap().as_ref().unwrap() == &before);
        let (_, url) = restarted
            .prepare(Some(&id), "http://127.0.0.1:12345/auth/callback".into())
            .unwrap();
        assert!(!url.query_pairs().any(|(k, _)| k == "id_token_hint"));
    }
}

#[test]
fn uncheckpointed_success_stays_unrestorable_but_completed_checkpoint_survives_restart() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let cb = callback(&a);
    let account = c.complete(a, cb, &AtomicBool::new(false)).unwrap();
    assert!(account.identity_verified);
    // A crash at the prior storage-write boundary loses the in-memory receipt.
    let mut crash = restore(&image(&c)).unwrap();
    assert_unconfirmed(&mut crash, &account.id);
    c.checkpoint_completed().unwrap();
    let mut restarted = restore(&image(&c)).unwrap();
    assert!(restarted.accounts().unwrap()[0].identity_verified);
    assert!(restarted.completed.is_empty());
}

#[test]
fn interrupted_candidate_or_cleanup_write_never_restores_authentication_authority() {
    for cleanup in [false, true] {
        for refresh in [false, true] {
            let (mut c, account) = established();
            let mut attempt = None;
            if refresh {
                rotation_response(&c);
            } else {
                let a = begin(&mut c, Some(&account.id));
                response(&c, &a, "subject-a", true);
                attempt = Some(a);
            }
            let generation = c.store.vault.lock().unwrap().as_ref().unwrap().generation
                + if refresh { 2 } else { 1 };
            *c.store.fail_after_generation.lock().unwrap() = Some(generation + u64::from(cleanup));
            let stop = Arc::new(AtomicBool::new(false));
            if cleanup {
                let signal = stop.clone();
                *c.store.after_write.lock().unwrap() = Some((
                    generation,
                    Box::new(move |_| signal.store(true, Ordering::Release)),
                ));
            }
            let result = if refresh {
                refresh_at(&mut c, &account.id, 200, &stop)
            } else {
                let a = attempt.take().unwrap();
                let cb = callback(&a);
                c.complete(a, cb, &stop)
            };
            assert!(matches!(result, Err(Error::Storage)));
            let mut restarted = restore(&image(&c)).unwrap();
            assert_unconfirmed(&mut restarted, &account.id);
        }
    }
}

#[test]
fn refresh_intent_remains_quarantined_when_restart_cleanup_also_fails() {
    let (mut c, account) = established();
    let generation = c.store.vault.lock().unwrap().as_ref().unwrap().generation + 1;
    *c.store.fail_after_generation.lock().unwrap() = Some(generation);
    assert!(matches!(
        refresh_at(&mut c, &account.id, 200, &AtomicBool::new(false)),
        Err(Error::Storage)
    ));
    let mut restarted = restore(&image(&c)).unwrap();
    restarted.store.fail.store(true, Ordering::Release);
    assert!(restarted.accounts().is_err());
    // The persistent intent survives the second failure; another clean restart cannot adopt it.
    let mut next = restore(&image(&restarted)).unwrap();
    assert_unconfirmed(&mut next, &account.id);
}

#[test]
fn missing_legacy_markers_and_forged_pending_receipts_never_authorise_restoration() {
    let (c, account) = established();
    for marker in [
        None,
        Some(json!("forged-receipt")),
        Some(json!("legacy-unconfirmed")),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&image(&c)).unwrap();
        let profile = value["profiles"][&account.id].as_object_mut().unwrap();
        if let Some(marker) = marker {
            profile.insert("pending_acceptance".into(), marker);
        } else {
            profile.remove("pending_acceptance");
        }
        let bytes = Zeroizing::new(serde_json::to_vec(&value).unwrap());
        let mut restarted = restore(&bytes).unwrap();
        assert_unconfirmed(&mut restarted, &account.id);
        restarted.checkpoint_completed().unwrap();
        assert_unconfirmed(&mut restarted, &account.id);
    }
    for bytes in [&b"{truncated"[..], &b"{}"[..]] {
        assert!(matches!(restore(bytes), Err(Error::Storage)));
    }
}

#[test]
fn old_completion_receipt_never_promotes_or_deletes_a_newer_account_session() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let cb = callback(&a);
    let account = c.complete(a, cb, &AtomicBool::new(false)).unwrap();
    {
        let mut lock = c.store.vault.lock().unwrap();
        let v = lock.as_mut().unwrap();
        let p = v.profiles.get_mut(&account.id).unwrap();
        p.pending_acceptance = None; // Independently completed newer synthetic session.
        p.tokens.as_mut().unwrap().access =
            Some(Zeroizing::new("synthetic-newer-completed".into()));
        v.bump().unwrap();
    }
    let before = image(&c);
    assert!(matches!(c.checkpoint_completed(), Err(Error::Conflict)));
    assert!(c.quarantined);
    assert!(image(&c).as_slice() == before.as_slice());
    let mut restarted = restore(&before).unwrap();
    assert!(restarted.accounts().unwrap()[0].identity_verified);
}

#[test]
fn checkpoint_write_uncertainty_never_converts_an_uncompleted_operation_into_a_session() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let cb = callback(&a);
    let account = c.complete(a, cb, &AtomicBool::new(false)).unwrap();
    let generation = c.store.vault.lock().unwrap().as_ref().unwrap().generation + 1;
    *c.store.fail_after_generation.lock().unwrap() = Some(generation);
    assert!(matches!(c.checkpoint_completed(), Err(Error::Storage)));
    // The checkpoint may have persisted, but only after the original operation completed.
    let mut restarted = restore(&image(&c)).unwrap();
    assert!(
        restarted
            .accounts()
            .unwrap()
            .into_iter()
            .find(|a| a.id == account.id)
            .unwrap()
            .identity_verified
    );
}

#[test]
fn restart_worker() {
    if std::env::var("SIWC_SYNTHETIC_IMAGE_WORKER").ok().as_deref() != Some("owned-image-v1") {
        return;
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .unwrap();
    let mut c = restore(&bytes).unwrap();
    let v = c.store.vault.lock().unwrap().clone().unwrap();
    let pending: Vec<_> = v
        .profiles
        .iter()
        .filter(|(_, p)| p.pending_acceptance.is_some())
        .map(|(id, _)| id.clone())
        .collect();
    assert!(!pending.is_empty());
    assert!(c.completed.is_empty());
    for id in pending {
        assert_unconfirmed(&mut c, &id);
    }
}

#[test]
fn actual_child_process_cannot_recreate_native_completion_receipts_after_restart() {
    let _scope = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let cb = callback(&a);
    c.complete(a, cb, &AtomicBool::new(false)).unwrap();
    let bytes = image(&c);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "siwc::live::tests::recovery::restart_worker",
            "--nocapture",
        ])
        .env_clear()
        .env("SIWC_SYNTHETIC_IMAGE_WORKER", "owned-image-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("owned synthetic restart worker exceeded deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn signout_cleanup_failure_keeps_a_durable_invalidation_and_preserves_other_accounts() {
    let (mut c, first) = established();
    let mut a = begin(&mut c, None);
    a.pending.expected_client = Some("oaiapp_second".into());
    response(&c, &a, "subject-b", true);
    let other = finish(&mut c, a);
    let before = c.store.vault.lock().unwrap().clone().unwrap();
    let fail = c.store.fail.clone();
    *c.store.after_write.lock().unwrap() = Some((
        before.generation + 1,
        Box::new(move |_| {
            fail.store(true, Ordering::Release);
        }),
    ));
    assert!(matches!(c.sign_out(&first.id), Err(Error::Storage)));
    let mut restarted = restore(&image(&c)).unwrap();
    assert_unconfirmed(&mut restarted, &first.id);
    let stored = restarted.store.vault.lock().unwrap().clone().unwrap();
    assert!(stored.profiles[&other.id] == before.profiles[&other.id]);
    assert!(
        restarted
            .accounts()
            .unwrap()
            .into_iter()
            .find(|a| a.id == other.id)
            .unwrap()
            .identity_verified
    );
}

#[test]
fn completion_checkpoint_rejects_rolled_back_generations_without_touching_records() {
    let mut c = client();
    let a = begin(&mut c, None);
    response(&c, &a, "subject-a", true);
    let cb = callback(&a);
    c.complete(a, cb, &AtomicBool::new(false)).unwrap();
    c.store.vault.lock().unwrap().as_mut().unwrap().generation -= 1;
    let before = image(&c);
    assert!(matches!(c.checkpoint_completed(), Err(Error::Conflict)));
    assert!(c.quarantined);
    assert!(image(&c).as_slice() == before.as_slice());
    let mut restarted = restore(&before).unwrap();
    assert!(!restarted.accounts().unwrap()[0].identity_verified);
}

#[test]
fn malformed_acceptance_markers_fail_closed_instead_of_becoming_legacy_or_completed() {
    let (c, account) = established();
    for marker in [
        json!(""),
        json!("x".repeat(129)),
        json!(false),
        json!({"completed":true}),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&image(&c)).unwrap();
        value["profiles"][&account.id]["pending_acceptance"] = marker;
        assert!(matches!(
            restore(&serde_json::to_vec(&value).unwrap()),
            Err(Error::Storage)
        ));
    }
}
