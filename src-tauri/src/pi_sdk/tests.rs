use super::*;
fn request(id: &str) -> Request {
    Request {
        version: 1,
        request_id: id.into(),
        provider: ProviderId::Anthropic,
        method: AuthMethod::Subscription,
        account_id: "fixture-account".into(),
        permission: true,
        question: "Synthetic question only".into(),
    }
}
#[test]
fn default_native_commands_cannot_activate_a_runtime() {
    let state = NativeState::for_app();
    assert_eq!(state.run(request("disabled")).code, Code::Disabled);
    assert_eq!(state.cancel("disabled"), Code::InvalidRequest);
    assert_eq!(state.0.started.load(Ordering::Acquire), 0);
}
#[test]
fn request_wire_rejects_privileged_fields_and_unrecognised_methods() {
    let value = serde_json::json!({"version":1,"requestId":"wire","provider":"anthropic","method":"subscription","accountId":"fixture-account","permission":true,"question":"Synthetic question only"});
    for field in [
        "executable",
        "arguments",
        "scenario",
        "accessToken",
        "enabled",
    ] {
        let mut bad = value.clone();
        bad[field] = serde_json::json!("unapproved");
        assert!(serde_json::from_value::<Request>(bad).is_err());
    }
    for (field, v) in [("provider", "unsupported_provider"), ("method", "shell")] {
        let mut bad = value.clone();
        bad[field] = serde_json::json!(v);
        assert!(serde_json::from_value::<Request>(bad).is_err());
    }
}
#[cfg(feature = "pi-sdk-fixture")]
mod integration {
    use super::*;
    fn state(scenario: &'static str) -> NativeState {
        let config = Config::fixture(scenario).unwrap();
        NativeState(Arc::new(Bridge {
            config: Some(config),
            ..Bridge::default()
        }))
    }
    fn clean(state: &NativeState) {
        assert!(state.0.jobs.lock().unwrap().active.is_none());
        assert_eq!(
            state.0.started.load(Ordering::Acquire),
            state.0.reaped.load(Ordering::Acquire)
        );
        assert_eq!(
            fs::read_dir(&state.0.config.as_ref().unwrap().work_root)
                .unwrap()
                .count(),
            0
        );
    }
    #[test]
    fn native_dispatch_invokes_actual_sdk_auth_and_five_independent_specialists() {
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let state = state("success");
        let reply = tauri::async_runtime::block_on(dispatch(state.clone(), request("native-sdk")));
        assert_eq!(reply.code, Code::None);
        assert_eq!(reply.state, "completed");
        assert_eq!(reply.results.len(), 5);
        assert_eq!(
            reply.authentication,
            "synthetic_identity_and_fixture_permission"
        );
        assert_eq!(
            reply
                .results
                .iter()
                .map(|r| &r.request_id)
                .collect::<HashSet<_>>()
                .len(),
            5
        );
        assert!(reply
            .results
            .iter()
            .all(|r| !r.live_enabled && r.cost_microusd.is_none()));
        assert_eq!(state.0.started.load(Ordering::Acquire), 1);
        assert_eq!(state.run(request("native-sdk")).code, Code::Duplicate);
        assert_eq!(state.run(request("second-run")).code, Code::None);
        clean(&state);
    }
    #[test]
    fn all_four_methods_are_isolated_and_foreign_accounts_or_missing_permission_start_no_child() {
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let state = state("success");
        for (provider, method) in [
            (ProviderId::Openai, AuthMethod::ApiKey),
            (ProviderId::Openai, AuthMethod::Subscription),
            (ProviderId::Anthropic, AuthMethod::ApiKey),
        ] {
            let mut r = request(&format!(
                "method-{}",
                state.0.started.load(Ordering::Acquire)
            ));
            r.provider = provider;
            r.method = method;
            let expected = adapter(&r);
            let reply = state.run(r);
            assert_eq!(reply.code, Code::None);
            assert!(reply.results.iter().all(|result| result.method == expected));
        }
        let mut r = request("account");
        r.account_id = "foreign".into();
        assert_eq!(state.run(r).code, Code::InvalidRequest);
        let mut r = request("permission");
        r.permission = false;
        assert_eq!(state.run(r).code, Code::PermissionRequired);
        let mut r = request("oversized");
        r.question = "x".repeat(1025);
        assert_eq!(state.run(r).code, Code::InvalidRequest);
        assert_eq!(state.0.started.load(Ordering::Acquire), 3);
        clean(&state);
    }
    #[test]
    fn malformed_extra_misattributed_and_overflow_output_fail_then_next_request_recovers() {
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let mut state = state("success");
        for (scenario, expected) in [
            ("wire_malformed", Code::InvalidResponse),
            ("wire_extra", Code::InvalidResponse),
            ("wire_wrong_id", Code::InvalidResponse),
            ("flood", Code::OutputLimit),
            ("nonzero", Code::BackendUnavailable),
        ] {
            Arc::get_mut(&mut state.0)
                .unwrap()
                .config
                .as_mut()
                .unwrap()
                .scenario = scenario;
            assert_eq!(state.run(request(scenario)).code, expected);
            clean(&state);
            Arc::get_mut(&mut state.0)
                .unwrap()
                .config
                .as_mut()
                .unwrap()
                .scenario = "success";
            assert_eq!(
                state.run(request(&format!("recovered-{scenario}"))).code,
                Code::None
            );
            clean(&state);
        }
    }
    #[test]
    fn sdk_errors_and_missing_plan_are_sanitised_without_authentication_fallback() {
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let mut state = state("success");
        for (scenario, expected) in [
            ("malformed", Code::SdkFailure),
            ("failure", Code::SdkFailure),
            ("no_plan", Code::PlanPermissionRequired),
        ] {
            Arc::get_mut(&mut state.0)
                .unwrap()
                .config
                .as_mut()
                .unwrap()
                .scenario = scenario;
            let reply = state.run(request(scenario));
            assert_eq!(reply.code, expected);
            assert_eq!(reply.authentication, "none");
            assert!(reply.results.is_empty());
            clean(&state);
        }
    }
    #[test]
    fn cancellation_is_request_scoped_and_reaps_child_before_reusing_slot() {
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let mut state = state("wait");
        let task = state.clone();
        let thread = std::thread::spawn(move || task.run(request("cancel-this")));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while state.0.started.load(Ordering::Acquire) == 0 && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(state.0.started.load(Ordering::Acquire), 1);
        assert_eq!(state.run(request("competing")).code, Code::Busy);
        assert_eq!(state.cancel("foreign-request"), Code::InvalidRequest);
        assert_eq!(state.cancel("cancel-this"), Code::Cancelled);
        assert_eq!(thread.join().unwrap().code, Code::Cancelled);
        clean(&state);
        Arc::get_mut(&mut state.0)
            .unwrap()
            .config
            .as_mut()
            .unwrap()
            .scenario = "success";
        assert_eq!(state.run(request("after-cancel")).code, Code::None);
        clean(&state);
        // Batch 36 desktop sequence: an acknowledged Claude cancellation followed
        // by a fresh Anthropic API-key contract request must not inherit its token.
        assert_eq!(state.cancel("cancel-this"), Code::InvalidRequest);
        let mut next = request("api-key-after-claude-cancel");
        next.method = AuthMethod::ApiKey;
        let reply = tauri::async_runtime::block_on(dispatch(state.clone(), next));
        assert_eq!(reply.code, Code::None);
        assert_eq!(reply.state, "completed");
        assert_eq!(reply.results.len(), 5);
        assert!(reply
            .results
            .iter()
            .zip(SPECIALISTS)
            .all(|(r, specialist)| {
                r.method == "anthropic_api_key"
                    && r.specialist == specialist
                    && r.request_id == format!("api-key-after-claude-cancel:{specialist}")
                    && r.cost_microusd.is_none()
                    && !r.live_enabled
            }));
        clean(&state);
    }
    #[test]
    fn private_worker_tampering_unexpected_files_and_symlinks_start_no_child() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let state = state("success");
        let host = state.0.config.as_ref().unwrap().host.clone();
        let worker = host.join("native-worker.mjs");
        let approved = fs::read(&worker).unwrap();
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&worker, b"unapproved worker").unwrap();
        assert_eq!(
            state.run(request("tampered-private-worker")).code,
            Code::BackendUnavailable
        );
        fs::write(&worker, &approved).unwrap();
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o400)).unwrap();
        let extra = host.join("unapproved.js");
        fs::write(&extra, b"unapproved dependency").unwrap();
        assert_eq!(
            state.run(request("unexpected-private-file")).code,
            Code::BackendUnavailable
        );
        fs::remove_file(&extra).unwrap();
        symlink(&worker, &extra).unwrap();
        assert_eq!(
            state.run(request("private-symlink")).code,
            Code::BackendUnavailable
        );
        fs::remove_file(&extra).unwrap();
        assert_eq!(state.0.started.load(Ordering::Acquire), 0);
        clean(&state);
        assert_eq!(
            state.run(request("verified-private-recovery")).code,
            Code::None
        );
        clean(&state);
    }
    #[test]
    fn deadline_and_missing_or_replaced_native_runtime_fail_closed() {
        let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let mut state = state("wait");
        Arc::get_mut(&mut state.0)
            .unwrap()
            .config
            .as_mut()
            .unwrap()
            .deadline = Duration::from_millis(50);
        assert_eq!(state.run(request("deadline")).code, Code::Timeout);
        clean(&state);
        let count = state.0.started.load(Ordering::Acquire);
        Arc::get_mut(&mut state.0)
            .unwrap()
            .config
            .as_mut()
            .unwrap()
            .runtime = PathBuf::from("/unselected-native-runtime");
        assert_eq!(state.run(request("missing")).code, Code::BackendUnavailable);
        assert_eq!(state.0.started.load(Ordering::Acquire), count);
        clean(&state);
    }
}

#[test]
fn completed_reply_requires_an_explicit_unknown_cost_field() {
    let r = request("wire-cost");
    let reply = Reply {
        version: 1,
        request_id: r.request_id.clone(),
        state: "completed".into(),
        code: Code::None,
        authentication: "synthetic_identity_and_fixture_permission".into(),
        sdk_version: "1.6.1".into(),
        provenance: "synthetic_fixture".into(),
        live_enabled: false,
        results: SPECIALISTS
            .into_iter()
            .map(|specialist| SpecialistResult {
                request_id: format!("{}:{specialist}", r.request_id),
                specialist: specialist.into(),
                method: "claude_pi_sdk".into(),
                summary: "Synthetic specialist result only".into(),
                provenance: "synthetic_fixture".into(),
                cost_microusd: None,
                live_enabled: false,
            })
            .collect(),
    };
    let mut wire = serde_json::to_value(reply).unwrap();
    let decoded: Reply = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(validate_reply(&decoded, &r), Ok(()));
    let mut foreign_method = r.clone();
    foreign_method.provider = ProviderId::Openai;
    assert_eq!(
        validate_reply(&decoded, &foreign_method),
        Err(Code::InvalidResponse)
    );
    wire["results"][0]
        .as_object_mut()
        .unwrap()
        .remove("costMicrousd");
    assert!(serde_json::from_value::<Reply>(wire).is_err());
}

#[test]
fn acknowledged_late_cancellation_cannot_complete_and_closed_jobs_cannot_be_cancelled() {
    use std::sync::mpsc;
    let state = NativeState::default();
    let cancel = Arc::new(AtomicBool::new(false));
    state.0.jobs.lock().unwrap().active = Some(Active {
        id: "race".into(),
        cancel: cancel.clone(),
    });
    let (ready_tx, ready_rx) = mpsc::channel();
    let (finish_tx, finish_rx) = mpsc::channel();
    let job = state.clone();
    let thread = std::thread::spawn(move || {
        let claim = Claim {
            bridge: &job.0,
            id: "race",
            armed: true,
        };
        assert!(!cancel.load(Ordering::Acquire)); // The former pre-validation cancellation check.
        ready_tx.send(()).unwrap();
        finish_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        claim.finish()
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(state.cancel("race"), Code::Cancelled);
    finish_tx.send(()).unwrap();
    assert_eq!(thread.join().unwrap(), Err(Code::Cancelled));
    assert!(state.0.jobs.lock().unwrap().active.is_none());

    state.0.jobs.lock().unwrap().active = Some(Active {
        id: "completed".into(),
        cancel: Arc::new(AtomicBool::new(false)),
    });
    Claim {
        bridge: &state.0,
        id: "completed",
        armed: true,
    }
    .finish()
    .unwrap();
    assert_eq!(state.cancel("completed"), Code::InvalidRequest);
    let next_cancel = Arc::new(AtomicBool::new(false));
    state.0.jobs.lock().unwrap().active = Some(Active {
        id: "next".into(),
        cancel: next_cancel.clone(),
    });
    assert_eq!(state.cancel("completed"), Code::InvalidRequest);
    assert!(!next_cancel.load(Ordering::Acquire));
}
