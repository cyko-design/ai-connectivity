//! Mock Keychain only. Credential values are generated per test, never written to fixtures/logs.
use super::*;
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt},
    path::PathBuf,
    sync::{Arc, Mutex},
};
const GROUP: &str = "SYNTHETIC1.design.cyko.quantcrew.ai-connectivity-poc.siwc-broker";
#[derive(Clone, Default)]
struct Mock {
    state: Arc<Mutex<MockState>>,
}
#[derive(Default)]
struct MockState {
    entry: Option<Entry>,
    calls: usize,
    denied: bool,
    uncertain: bool,
    deletes: usize,
}
impl Mock {
    fn operation(&self) -> Result<std::sync::MutexGuard<'_, MockState>> {
        let mut s = self.state.lock().unwrap();
        s.calls += 1;
        if s.denied {
            return Err(Error::Storage);
        }
        Ok(s)
    }
}
impl Api for Mock {
    fn read(&mut self, s: &Scope) -> Result<Option<Entry>> {
        assert!(s.group == GROUP);
        Ok(self.operation()?.entry.clone())
    }
    fn create(&mut self, s: &Scope, b: &[u8]) -> Result<Entry> {
        let mut state = self.operation()?;
        if state.entry.is_some() {
            return Err(Error::Conflict);
        }
        let e = Entry {
            group: s.group.clone(),
            service: SERVICE.into(),
            account: ACCOUNT.into(),
            accessible: true,
            synchronizable: false,
            generic: true,
            reference: Zeroizing::new(random_value().map_err(protocol)?.into_bytes()),
            bytes: Zeroizing::new(b.to_vec()),
        };
        state.entry = Some(e.clone());
        Ok(e)
    }
    fn replace(&mut self, s: &Scope, r: &[u8], b: &[u8]) -> Result<()> {
        assert!(s.group == GROUP);
        let mut state = self.operation()?;
        let e = state.entry.as_mut().ok_or(Error::Storage)?;
        if e.reference.as_slice() != r {
            return Err(Error::SecurityGate);
        }
        e.bytes = Zeroizing::new(b.to_vec());
        if state.uncertain {
            return Err(Error::Storage);
        }
        Ok(())
    }
    fn delete(&mut self, s: &Scope, r: &[u8]) -> Result<()> {
        assert!(s.group == GROUP);
        let mut state = self.operation()?;
        if state
            .entry
            .as_ref()
            .is_none_or(|e| e.reference.as_slice() != r)
        {
            return Err(Error::SecurityGate);
        }
        state.entry = None;
        state.deletes += 1;
        Ok(())
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("siwc-owner-test-{}", random_value().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn core(root: &Root, api: Mock) -> Core<Mock, owner::FileLease> {
    Core::new(
        api,
        owner::FileLease::open(&root.0, &[]).unwrap(),
        GROUP.into(),
    )
}
fn profile(client: &str, subject: &str) -> Profile {
    Profile {
        identity: id_token::VerifiedIdentity {
            issuer: ISSUER.into(),
            client_id: client.into(),
            subject: subject.into(),
        },
        tokens: Some(Tokens {
            access: Some(Zeroizing::new(random_value().unwrap())),
            refresh: Some(Zeroizing::new(random_value().unwrap())),
            id: Zeroizing::new(random_value().unwrap()),
            scopes: vec!["openid".into()],
            expires: 2000,
            nonce: Zeroizing::new(random_value().unwrap()),
        }),
        refreshing: false,
        pending_acceptance: None,
    }
}
#[test]
fn create_read_rotate_delete_tokens_and_keep_other_account_and_registration() {
    let root = Root::new();
    let mut s = core(&root, Mock::default());
    let mut v = s.load().unwrap().unwrap();
    let a = profile("oaiapp_a", "subject-a");
    let b = profile("oaiapp_b", "subject-b");
    let ka = profile_id(&a.identity);
    let kb = profile_id(&b.identity);
    v.profiles.insert(ka.clone(), a);
    v.profiles.insert(kb.clone(), b);
    v.bump().unwrap();
    s.save(&v).unwrap();
    let mut read = s.load().unwrap().unwrap();
    let other = profile_digest(&Vault {
        profiles: BTreeMap::from([(kb.clone(), read.profiles[&kb].clone())]),
        ..read.clone()
    })
    .unwrap();
    read.profiles
        .get_mut(&ka)
        .unwrap()
        .tokens
        .as_mut()
        .unwrap()
        .refresh = Some(Zeroizing::new(random_value().unwrap()));
    read.bump().unwrap();
    s.save(&read).unwrap();
    let mut read = s.load().unwrap().unwrap();
    read.profiles.get_mut(&ka).unwrap().tokens = None;
    read.bump().unwrap();
    s.save(&read).unwrap();
    let read = s.load().unwrap().unwrap();
    assert!(read.profiles[&ka].tokens.is_none());
    assert!(read.profiles[&kb].tokens.is_some());
    assert!(read.profiles[&ka].identity.client_id == "oaiapp_a");
    assert!(
        other
            == profile_digest(&Vault {
                profiles: BTreeMap::from([(kb.clone(), read.profiles[&kb].clone())]),
                ..read.clone()
            })
            .unwrap()
    );
    assert!(s.retire_empty().is_err());
    assert!(s.api.state.lock().unwrap().deletes == 0);
}
#[test]
fn protected_root_allows_restart_with_same_lease_but_missing_root_is_not_recreated() {
    let root = Root::new();
    let api = Mock::default();
    {
        let mut s = core(&root, api.clone());
        s.load().unwrap();
    }
    {
        let mut s = core(&root, api.clone());
        assert!(s.load().unwrap().is_some());
    }
    api.state.lock().unwrap().entry = None;
    let mut s = core(&root, api.clone());
    assert!(s.load().is_err());
    assert!(api.state.lock().unwrap().entry.is_none());
}
#[test]
fn lost_or_replaced_lock_never_grants_ownership_from_a_receipt() {
    let root = Root::new();
    let api = Mock::default();
    let mut incumbent = core(&root, api.clone());
    incumbent.load().unwrap();
    fs::rename(root.0.join("ownership.lock"), root.0.join("old.lock")).unwrap();
    let mut replacement = core(&root, api.clone());
    assert!(replacement.load().is_err());
    assert!(incumbent.load().is_err());
    assert!(api.state.lock().unwrap().deletes == 0);
}
#[test]
fn corruption_foreign_attributes_references_and_scope_are_quarantined_without_delete() {
    for case in 0..8 {
        let root = Root::new();
        let mut s = core(&root, Mock::default());
        s.load().unwrap();
        {
            let mut state = s.api.state.lock().unwrap();
            let e = state.entry.as_mut().unwrap();
            match case {
                0 => e.group = "foreign".into(),
                1 => e.service = "foreign".into(),
                2 => e.account = "foreign".into(),
                3 => e.synchronizable = true,
                4 => e.accessible = false,
                5 => e.generic = false,
                6 => e.reference.clear(),
                _ => e.bytes = Zeroizing::new(b"invalid".to_vec()),
            };
        }
        assert!(s.load().is_err());
        assert!(s.api.state.lock().unwrap().deletes == 0);
    }
}
#[test]
fn denied_and_uncertain_writes_fail_closed_and_allow_only_protected_restart_recovery() {
    for uncertain in [false, true] {
        let root = Root::new();
        let api = Mock::default();
        let mut s = core(&root, api.clone());
        let mut v = s.load().unwrap().unwrap();
        v.bump().unwrap();
        {
            let mut state = api.state.lock().unwrap();
            state.denied = !uncertain;
            state.uncertain = uncertain;
        }
        assert!(s.save(&v).is_err());
        assert!(s.load().is_err());
        drop(s);
        {
            let mut state = api.state.lock().unwrap();
            state.denied = false;
            state.uncertain = false;
        }
        let mut restarted = core(&root, api.clone());
        assert!(restarted.load().unwrap().is_some());
    }
}
#[test]
fn stale_generation_and_foreign_account_binding_never_overwrite_current_tokens() {
    let root = Root::new();
    let mut s = core(&root, Mock::default());
    let old = s.load().unwrap().unwrap();
    let mut v = old.clone();
    v.bump().unwrap();
    s.save(&v).unwrap();
    assert!(s.save(&old).is_err());
    let root = Root::new();
    let mut s = core(&root, Mock::default());
    let mut v = s.load().unwrap().unwrap();
    v.profiles
        .insert("foreign-map-key".into(), profile("oaiapp_a", "subject-a"));
    v.bump().unwrap();
    assert!(s.save(&v).is_err());
}
#[test]
fn exclusive_lease_blocks_competing_instances_and_recovers_after_release() {
    let root = Root::new();
    let a = owner::FileLease::open(&root.0, &[]).unwrap();
    assert!(matches!(
        owner::FileLease::open(&root.0, &[]),
        Err(Error::Conflict)
    ));
    drop(a);
    assert!(owner::FileLease::open(&root.0, &[]).is_ok());
}
#[test]
fn symlink_and_hardlink_lock_files_are_not_adopted() {
    for hard in [false, true] {
        let root = Root::new();
        let other = root.0.join("sentinel");
        fs::write(&other, b"disposable unmodified sentinel").unwrap();
        if hard {
            fs::hard_link(&other, root.0.join("ownership.lock")).unwrap();
        } else {
            symlink(&other, root.0.join("ownership.lock")).unwrap();
        }
        assert!(owner::FileLease::open(&root.0, &[]).is_err());
        assert!(fs::read(&other).unwrap() == b"disposable unmodified sentinel");
    }
}
#[test]
fn terminal_empty_vault_deletion_uses_owned_reference_and_cannot_silently_rebootstrap() {
    let root = Root::new();
    let api = Mock::default();
    let mut s = core(&root, api.clone());
    s.load().unwrap();
    s.retire_empty().unwrap();
    assert!(s.load().is_err());
    assert!(api.state.lock().unwrap().deletes == 1);
    drop(s);
    let mut restarted = core(&root, api);
    assert!(restarted.load().is_err());
}
#[test]
fn inactive_or_unprovisioned_owner_never_reaches_real_keychain() {
    let mut disabled = MacVault::disabled();
    assert!(matches!(disabled.load(), Err(Error::SecurityGate)));
    assert!(matches!(
        MacVault::open_production(),
        Err(Error::SecurityGate)
    ));
}
#[test]
fn child_process_lease_probe() {
    let Ok(path) = std::env::var("SIWC_DISPOSABLE_LEASE_TEST") else {
        return;
    };
    let mode = std::env::var("SIWC_DISPOSABLE_LEASE_MODE").unwrap();
    let result = owner::FileLease::open(PathBuf::from(path).as_path(), &[]);
    if mode == "contend" {
        assert!(matches!(result, Err(Error::Conflict)));
    } else {
        assert!(result.is_ok());
        std::process::exit(23);
    }
}
fn child(root: &Root, mode: &str) -> std::process::ExitStatus {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "siwc::live::keychain::tests::child_process_lease_probe",
            "--nocapture",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("SIWC_DISPOSABLE_LEASE_TEST", &root.0)
        .env("SIWC_DISPOSABLE_LEASE_MODE", mode)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
}
#[test]
fn actual_competing_process_and_crash_release_os_locks_without_fabricating_protected_root() {
    let _scope = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let root = Root::new();
    let lease = owner::FileLease::open(&root.0, &[]).unwrap();
    assert!(child(&root, "contend").success());
    drop(lease);
    assert!(child(&root, "crash").code() == Some(23));
    let mut restarted = core(&root, Mock::default());
    assert!(restarted.load().is_err());
}

#[test]
fn uncertain_keychain_replacement_retains_unconfirmed_state_across_native_store_restart() {
    let root = Root::new();
    let api = Mock::default();
    let mut store = core(&root, api.clone());
    let mut vault = store.load().unwrap().unwrap();
    let mut candidate = profile("oaiapp_a", "subject-a");
    candidate.pending_acceptance = Some("synthetic-uncompleted-operation".into());
    let id = profile_id(&candidate.identity);
    vault.profiles.insert(id.clone(), candidate);
    vault.bump().unwrap();
    api.state.lock().unwrap().uncertain = true;
    assert!(store.save(&vault).is_err()); // The injected OS response is uncertain after replacement.
    drop(store);
    let mut restarted = core(&root, api.clone());
    let recovered = restarted.load().unwrap().unwrap();
    assert!(recovered.profiles[&id].tokens.is_some());
    assert!(recovered.profiles[&id].pending_acceptance.is_some());
    assert!(!account(&id, &recovered.profiles[&id], 101).identity_verified);
    assert_eq!(api.state.lock().unwrap().deletes, 0);
}

#[test]
fn legacy_keychain_envelope_without_acceptance_metadata_is_readable_but_not_authority() {
    let root = Root::new();
    let api = Mock::default();
    let mut store = core(&root, api.clone());
    let mut vault = store.load().unwrap().unwrap();
    let p = profile("oaiapp_a", "subject-a");
    let id = profile_id(&p.identity);
    vault.profiles.insert(id.clone(), p);
    vault.bump().unwrap();
    store.save(&vault).unwrap();
    drop(store);
    {
        let mut state = api.state.lock().unwrap();
        let entry = state.entry.as_mut().unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&entry.bytes).unwrap();
        value["payload"]["profiles"][&id]
            .as_object_mut()
            .unwrap()
            .remove("pending_acceptance");
        entry.bytes = Zeroizing::new(serde_json::to_vec(&value).unwrap());
    }
    let mut restarted = core(&root, api.clone());
    let recovered = restarted.load().unwrap().unwrap();
    assert_eq!(recovered.profiles[&id].identity.client_id, "oaiapp_a");
    assert!(recovered.profiles[&id].tokens.is_some());
    assert!(!account(&id, &recovered.profiles[&id], 101).identity_verified);
    assert_eq!(api.state.lock().unwrap().deletes, 0);
}
