use super::*;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
fn fixture() -> Adapter {
    // Only the explicit, locally built synthetic Cargo example is read. No actual CLI lookup.
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug/examples/synthetic-claude-cli");
    let meta = fs::symlink_metadata(&source).expect("build the synthetic Cargo example first");
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    let bytes = fs::read(source).unwrap();
    assert!(bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
    let root = std::env::temp_dir().join(format!("ai-poc-synthetic-cli-{}", random_id().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let executable = root.join("synthetic-claude-cli");
    fs::write(&executable, &bytes).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
    Adapter {
        scope: Some(Arc::new(Scope {
            root_identity: directory_identity(&fs::symlink_metadata(&root).unwrap()),
            executable_identity: identity(&fs::symlink_metadata(&executable).unwrap()),
            hash: ring::digest::digest(&ring::digest::SHA256, &bytes)
                .as_ref()
                .to_vec(),
            root,
            executable,
        })),
        ..Adapter::default()
    }
}
fn message(id: &str, role: Specialist, scenario: Scenario) -> Vec<u8> {
    serde_json::to_vec(&Request {
        version: 1,
        request_id: id.into(),
        specialist: role,
        operation: Operation::Analyze,
        question: "Synthetic question only".into(),
        synthetic_permission: true,
        scenario,
    })
    .unwrap()
}
fn execute(adapter: &Adapter, scenario: Scenario) -> Result<Response, Error> {
    adapter.execute(
        &adapter.scope.as_ref().unwrap().executable,
        &message("fixture-request", Specialist::RiskManager, scenario),
        &AtomicBool::new(false),
    )
}
fn clean(adapter: &Adapter) {
    assert_eq!(adapter.active.load(Ordering::Acquire), 0);
    assert_eq!(
        adapter.started.load(Ordering::Acquire),
        adapter.reaped.load(Ordering::Acquire)
    );
    let root = &adapter.scope.as_ref().unwrap().root;
    assert!(fs::read_dir(root)
        .unwrap()
        .all(|p| p.unwrap().file_name() == "synthetic-claude-cli"));
}
#[test]
fn disabled_default_never_selects_or_executes_any_path() {
    assert_eq!(
        Adapter::default()
            .execute(Path::new("/unselected"), b"{}", &AtomicBool::new(false))
            .err(),
        Some(Error::Disabled)
    );
}
#[test]
fn structured_success_is_explicitly_synthetic_and_resources_are_removed() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let adapter = fixture();
    let root = adapter.scope.as_ref().unwrap().root.clone();
    let result = execute(&adapter, Scenario::Success).unwrap();
    assert_eq!(result.specialist, Specialist::RiskManager);
    assert_eq!(result.usage.provenance, "synthetic_fixture");
    clean(&adapter);
    drop(adapter);
    assert!(!root.exists());
}
#[test]
fn five_specialists_use_distinct_native_processes_and_request_attribution() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let adapter = Arc::new(fixture());
    let barrier = Arc::new(std::sync::Barrier::new(6));
    let mut workers = Vec::new();
    for (index, role) in [
        Specialist::MarketAnalyst,
        Specialist::StockAnalyst,
        Specialist::NewsAnalyst,
        Specialist::TradeStrategist,
        Specialist::RiskManager,
    ]
    .into_iter()
    .enumerate()
    {
        let a = adapter.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            let id = format!("specialist-{index}");
            barrier.wait();
            let r = a
                .execute(
                    &a.scope.as_ref().unwrap().executable,
                    &message(&id, role, Scenario::Success),
                    &AtomicBool::new(false),
                )
                .unwrap();
            assert_eq!(r.request_id, id);
            assert_eq!(r.specialist, role);
            r.synthetic_pid
        }));
    }
    barrier.wait();
    let pids: std::collections::BTreeSet<_> =
        workers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(pids.len(), 5);
    assert_eq!(adapter.started.load(Ordering::Acquire), 5);
    clean(&adapter);
}
#[test]
fn malformed_attribution_extra_fields_and_nonzero_exit_are_not_results() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    for (scenario, error) in [
        (Scenario::Malformed, Error::InvalidOutput),
        (Scenario::WrongAttribution, Error::InvalidOutput),
        (Scenario::UnknownField, Error::InvalidOutput),
        (Scenario::Nonzero, Error::Nonzero),
    ] {
        let a = fixture();
        assert_eq!(execute(&a, scenario).err(), Some(error));
        clean(&a);
    }
}
#[test]
fn stdout_and_stderr_are_bounded_and_children_reaped() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    for scenario in [Scenario::StdoutFlood, Scenario::StderrFlood] {
        let a = fixture();
        assert_eq!(execute(&a, scenario).err(), Some(Error::OutputLimit));
        clean(&a);
    }
}
#[test]
fn timeout_kills_and_reaps_only_the_owned_synthetic_child() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let a = fixture();
    let before = Instant::now();
    assert_eq!(execute(&a, Scenario::Timeout).err(), Some(Error::Timeout));
    assert!(before.elapsed() < Duration::from_secs(5));
    clean(&a);
}
#[test]
fn cancellation_prevents_start_or_terminates_inflight_child() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let a = Arc::new(fixture());
    let cancel = Arc::new(AtomicBool::new(true));
    assert_eq!(
        a.execute(
            &a.scope.as_ref().unwrap().executable,
            &message("cancel", Specialist::RiskManager, Scenario::Success),
            &cancel
        )
        .err(),
        Some(Error::Cancelled)
    );
    assert_eq!(a.started.load(Ordering::Acquire), 0);
    cancel.store(false, Ordering::Release);
    let task = a.clone();
    let token = cancel.clone();
    let worker = std::thread::spawn(move || {
        task.execute(
            &task.scope.as_ref().unwrap().executable,
            &message("cancel", Specialist::RiskManager, Scenario::Timeout),
            &token,
        )
        .err()
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while a.started.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(a.started.load(Ordering::Acquire), 1);
    cancel.store(true, Ordering::Release);
    assert_eq!(worker.join().unwrap(), Some(Error::Cancelled));
    clean(&a);
}
#[test]
fn missing_permission_and_unexpected_operations_start_no_process() {
    let a = fixture();
    let mut missing: serde_json::Value = serde_json::from_slice(&message(
        "missing",
        Specialist::RiskManager,
        Scenario::Success,
    ))
    .unwrap();
    missing
        .as_object_mut()
        .unwrap()
        .remove("synthetic_permission");
    assert_eq!(
        a.execute(
            &a.scope.as_ref().unwrap().executable,
            &serde_json::to_vec(&missing).unwrap(),
            &AtomicBool::new(false)
        )
        .err(),
        Some(Error::InvalidRequest)
    );
    for (key, value, error) in [
        (
            "synthetic_permission",
            serde_json::json!(false),
            Error::Permission,
        ),
        (
            "operation",
            serde_json::json!("shell"),
            Error::InvalidRequest,
        ),
        (
            "arguments",
            serde_json::json!(["--dangerously-skip-permissions"]),
            Error::InvalidRequest,
        ),
        (
            "specialist",
            serde_json::json!("foreign"),
            Error::InvalidRequest,
        ),
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(&message(
            "denied",
            Specialist::RiskManager,
            Scenario::Success,
        ))
        .unwrap();
        v[key] = value;
        assert_eq!(
            a.execute(
                &a.scope.as_ref().unwrap().executable,
                &serde_json::to_vec(&v).unwrap(),
                &AtomicBool::new(false)
            )
            .err(),
            Some(error)
        );
    }
    assert_eq!(a.started.load(Ordering::Acquire), 0);
    clean(&a);
}
#[test]
fn wrong_path_substitution_symlink_and_missing_execute_permissions_fail_closed() {
    let a = fixture();
    let s = a.scope.as_ref().unwrap();
    assert_eq!(
        a.execute(
            &s.root.join("unselected"),
            &message("x", Specialist::RiskManager, Scenario::Success),
            &AtomicBool::new(false)
        )
        .err(),
        Some(Error::InvalidExecutable)
    );
    fs::set_permissions(&s.executable, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        execute(&a, Scenario::Success).err(),
        Some(Error::Permission)
    );
    fs::set_permissions(&s.executable, fs::Permissions::from_mode(0o500)).unwrap();
    let saved = s.root.join("saved-fixture");
    fs::rename(&s.executable, &saved).unwrap();
    fs::write(&s.executable, b"unapproved replacement").unwrap();
    fs::set_permissions(&s.executable, fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(
        execute(&a, Scenario::Success).err(),
        Some(Error::InvalidExecutable)
    );
    fs::remove_file(&s.executable).unwrap();
    std::os::unix::fs::symlink(&saved, &s.executable).unwrap();
    assert_eq!(
        execute(&a, Scenario::Success).err(),
        Some(Error::InvalidExecutable)
    );
    fs::remove_file(&s.executable).unwrap();
    fs::rename(saved, &s.executable).unwrap();
    assert_eq!(a.started.load(Ordering::Acquire), 0);
    clean(&a);
}
#[test]
fn prompt_metacharacters_are_data_and_fixture_rejects_unexpected_arguments() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let a = fixture();
    let s = a.scope.as_ref().unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&message(
        "data-only",
        Specialist::RiskManager,
        Scenario::Success,
    ))
    .unwrap();
    let sentinel = s.root.join("must-not-exist");
    v["question"] = format!(
        "; touch {}; $(false) --dangerously-skip-permissions",
        sentinel.display()
    )
    .into();
    a.execute(
        &s.executable,
        &serde_json::to_vec(&v).unwrap(),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(!sentinel.exists());
    let result = Command::new(&s.executable)
        .arg("--unapproved")
        .env_clear()
        .current_dir(&s.root)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(64));
    assert!(result.stdout.is_empty());
    clean(&a);
}

#[test]
fn same_inode_content_tampering_is_rejected_before_execution() {
    let a = fixture();
    let s = a.scope.as_ref().unwrap();
    let mut bytes = fs::read(&s.executable).unwrap();
    bytes[0] ^= 1;
    fs::set_permissions(&s.executable, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&s.executable, bytes).unwrap();
    fs::set_permissions(&s.executable, fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(
        execute(&a, Scenario::Success).err(),
        Some(Error::InvalidExecutable)
    );
    assert_eq!(a.started.load(Ordering::Acquire), 0);
    clean(&a);
}

#[test]
fn sixth_request_is_not_admitted_and_cancelled_slots_are_released() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let a = Arc::new(fixture());
    let cancel = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for i in 0..5 {
        let a = a.clone();
        let token = cancel.clone();
        workers.push(std::thread::spawn(move || {
            a.execute(
                &a.scope.as_ref().unwrap().executable,
                &message(
                    &format!("bounded-{i}"),
                    Specialist::RiskManager,
                    Scenario::Timeout,
                ),
                &token,
            )
            .err()
        }));
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while a.active.load(Ordering::Acquire) < 5 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(a.active.load(Ordering::Acquire), 5);
    assert_eq!(execute(&a, Scenario::Success).err(), Some(Error::Busy));
    cancel.store(true, Ordering::Release);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Some(Error::Cancelled));
    }
    clean(&a);
    assert!(execute(&a, Scenario::Success).is_ok());
    clean(&a);
}
