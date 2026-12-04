use super::*;
fn addr() -> SocketAddr {
    "127.0.0.1:1455".parse().unwrap()
}
fn peer() -> SocketAddr {
    "127.0.0.1:33333".parse().unwrap()
}
fn target() -> String {
    format!(
        "/auth/callback?state={}&code={}&client_id=oaiapp_fixture_local_only",
        "A".repeat(43),
        synthetic::CODE
    )
}
fn request(target: &str, headers: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: {}\r\n{headers}\r\n", addr())
}
fn rejects(raw: &str) {
    assert!(parse(raw.as_bytes(), addr(), peer()).is_err());
}
#[test]
fn accepts_exact_target_with_absent_or_allowlisted_origin_and_discards_scope() {
    for origin in [
        "".to_owned(),
        format!("Origin: http://{}\r\n", addr()),
        "Origin: https://auth.openai.com\r\n".into(),
    ] {
        let raw = request(
            &format!("{}&scope=chatgpt.tokens.use.direct", target()),
            &origin,
        );
        let callback = parse(raw.as_bytes(), addr(), peer()).unwrap();
        assert_eq!(callback.uri, "http://127.0.0.1:1455/auth/callback");
        assert_eq!(callback.state, "A".repeat(43));
        assert!(!callback.denied);
        assert_eq!(callback.code.unwrap().as_str(), synthetic::CODE);
    }
}
#[test]
fn validates_denial_shape_instead_of_exchanging_error_responses() {
    let raw=request("/auth/callback?state=fixture-state&error=access_denied&error_description=synthetic+decline","");
    let callback = parse(raw.as_bytes(), addr(), peer()).unwrap();
    assert!(callback.denied);
    assert!(callback.code.is_none());
    for query in [
        "state=s&error=server_error",
        "state=s&error=access_denied&code=synthetic-only-code",
        "state=s&code=synthetic-only-code&error_description=unexpected",
        "error=access_denied",
    ] {
        rejects(&request(&format!("/auth/callback?{query}"), ""));
    }
}
#[test]
fn rejects_nonlocal_peers_and_rebinding_host_aliases_and_forged_origins() {
    let raw = request(&target(), "");
    assert!(parse(raw.as_bytes(), addr(), "203.0.113.10:3".parse().unwrap()).is_err());
    assert!(parse(raw.as_bytes(), "0.0.0.0:1455".parse().unwrap(), peer()).is_err());
    for host in [
        "localhost:1455",
        "example.invalid:1455",
        "127.0.0.1:1456",
        "127.0.0.1",
        "127.0.0.1:1455@evil.invalid",
        "[::1]:1455",
    ] {
        rejects(&raw.replace("Host: 127.0.0.1:1455", &format!("Host: {host}")));
    }
    for origin in [
        "null",
        "https://evil.invalid",
        "http://localhost:1455",
        "http://127.0.0.1:1456",
        "https://auth.openai.com.evil.invalid",
        "https://auth.openai.com/path",
    ] {
        rejects(&request(&target(), &format!("Origin: {origin}\r\n")));
    }
}
#[test]
fn rejects_duplicate_or_encoded_duplicate_parameters_and_credentials() {
    for query in [
        "state=a&state=b&code=synthetic-only-code",
        "state=a&st%61te=b&code=synthetic-only-code",
        "state=a&code=synthetic-only-code&code=synthetic-only-code",
        "state=a&code=synthetic-only-code&client_id=x&client_id=y",
        "state=a&code=synthetic-only-code&access_token=synthetic-secret",
        "state=a&code=not-a-synthetic-code",
        "state=&code=synthetic-only-code",
    ] {
        rejects(&request(&format!("/auth/callback?{query}"), ""));
    }
}
#[test]
fn rejects_malformed_encoding_paths_versions_and_header_framing() {
    for query in [
        "state=%",
        "state=%0",
        "state=%GG",
        "state=%ff",
        "state=%0d%0a",
        "state=x&&code=synthetic-only-code",
        "state=x&scope",
        "state=x#fragment",
    ] {
        rejects(&request(&format!("/auth/callback?{query}"), ""));
    }
    for path in [
        "/callback",
        "/auth/%63allback",
        "//auth/callback",
        "/auth/../auth/callback",
        "http://127.0.0.1:1455/auth/callback",
        "/auth\\callback",
    ] {
        rejects(&request(
            &format!("{path}?state=x&code=synthetic-only-code"),
            "",
        ));
    }
    let raw = request(&target(), "");
    for method in ["POST", "OPTIONS", "CONNECT"] {
        rejects(&raw.replacen("GET", method, 1));
    }
    rejects(&raw.replace("HTTP/1.1", "HTTP/1.0"));
    rejects(&raw.replace("GET ", "GET  "));
    rejects(&raw.replace("\r\n", "\n"));
    rejects(&format!("{raw}body"));
    rejects(&raw.replace("Host: ", " Host: "));
    rejects(&raw.replace("Host: ", "Host:\t"));
    rejects(&request(&target(), "host: 127.0.0.1:1455\r\n"));
    for header in [
        "Origin: http://127.0.0.1:1455\r\nOrigin: https://auth.openai.com\r\n",
        "Content-Length: 0\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Cookie: synthetic=canary\r\n",
        "Authorization: synthetic-only\r\n",
        "Forwarded: host=evil.invalid\r\n",
        "X-Forwarded-Host: evil.invalid\r\n",
    ] {
        rejects(&request(&target(), header));
    }
    rejects(&request(
        &target(),
        &format!("X-Large: {}\r\n", "x".repeat(MAX_HEADERS)),
    ));
    rejects(&request(
        &format!("{}{}", target(), "x".repeat(MAX_TARGET)),
        "",
    ));
}

fn native() -> NativeState {
    NativeState::default()
}
fn begin_socket(
    state: &NativeState,
    scenario: Scenario,
    lifetime: Duration,
) -> (String, SocketAddr) {
    let snapshot = begin_local(state, scenario, lifetime).unwrap();
    assert_eq!(snapshot.connection_state, ConnectionState::AwaitingCallback);
    with_engine(state, |e| {
        let p = e.pending.as_ref().unwrap();
        Ok((p.id.clone(), p.listener.as_ref().unwrap().addr))
    })
    .unwrap()
}
fn wire(state: &NativeState) -> Zeroizing<String> {
    with_engine(state, |e| {
        let p = e.pending.as_ref().unwrap();
        let addr = p.listener.as_ref().unwrap().addr;
        Ok(fixture_request(p, addr))
    })
    .unwrap()
}
fn status(state: &NativeState) -> Snapshot {
    with_engine(state, |e| Ok(e.snapshot())).unwrap()
}
fn wait_state(state: &NativeState, expected: ConnectionState) -> Snapshot {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let snapshot = status(state);
        if snapshot.connection_state == expected {
            return snapshot;
        }
        assert!(Instant::now() < until, "callback state did not settle");
        thread::sleep(POLL);
    }
}
fn raw_send(addr: SocketAddr, raw: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(raw.as_bytes())?;
    let mut output = String::new();
    stream.take(2048).read_to_string(&mut output)?;
    Ok(output)
}
fn assert_closed(addr: SocketAddr) {
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err(),
        "one-shot port remained open"
    );
}
#[test]
fn socket_success_only_accepts_callback_then_separate_fixture_exchange_proves_identity() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    let raw = wire(&state);
    let response = raw_send(addr, &raw).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    for header in [
        "Cache-Control: no-store",
        "Referrer-Policy: no-referrer",
        "Connection: close",
    ] {
        assert!(response.contains(header));
    }
    assert!(!response.contains(synthetic::CODE));
    assert!(!response.contains("oaiapp_fixture_"));
    let callback = status(&state);
    assert_eq!(callback.connection_state, ConnectionState::Exchanging);
    assert!(callback.identity.is_none());
    assert_eq!(callback.plan_permission, PlanPermission::Unknown);
    assert_closed(addr);
    let completed = advance_local(&state, &id).unwrap();
    assert_eq!(completed.connection_state, ConnectionState::PlanAuthorized);
    assert!(!completed.inference_enabled);
    assert!(!completed.real_authentication_enabled);
}
#[test]
fn runtime_advance_uses_own_http_listener_and_scope_stays_separate() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (id, addr) = begin_socket(
        &state,
        Scenario::MissingPlanPermission,
        Duration::from_secs(5),
    );
    assert_eq!(
        advance_local(&state, &id).unwrap().connection_state,
        ConnectionState::Exchanging
    );
    assert_closed(addr);
    let completed = advance_local(&state, &id).unwrap();
    assert!(completed.identity.is_some());
    assert_eq!(completed.plan_permission, PlanPermission::NotGranted);
    assert!(!completed.inference_enabled);
}
#[test]
fn socket_decline_and_wrong_state_close_attempt_without_identity() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    for (scenario, expected, failure) in [
        (Scenario::DeclinedConsent, ConnectionState::Declined, None),
        (
            Scenario::InvalidState,
            ConnectionState::Failed,
            Some(Failure::InvalidState),
        ),
    ] {
        let state = native();
        let (id, addr) = begin_socket(&state, scenario, Duration::from_secs(5));
        advance_local(&state, &id).unwrap();
        let final_state = wait_state(&state, expected);
        assert_eq!(final_state.failure, failure);
        assert!(final_state.identity.is_none());
        assert_closed(addr);
        assert_eq!(
            advance_local(&state, &id).err(),
            Some(Failure::StaleAttempt)
        );
    }
}
#[test]
fn socket_malformed_callback_is_terminal_and_cannot_be_replaced_by_valid_replay() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (_id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    let valid = wire(&state);
    let bad = valid.replace(
        "/auth/callback?",
        "/auth/callback?state=synthetic-duplicate&",
    );
    assert!(raw_send(addr, &bad).unwrap().starts_with("HTTP/1.1 400"));
    let failed = wait_state(&state, ConnectionState::Failed);
    assert_eq!(failed.failure, Some(Failure::InvalidCallback));
    assert!(failed.identity.is_none());
    assert!(raw_send(addr, &valid).is_err());
    assert_closed(addr);
}
#[test]
fn replay_cannot_reopen_listener_or_consume_another_attempt() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    let old = wire(&state);
    raw_send(addr, &old).unwrap();
    assert!(raw_send(addr, &old).is_err());
    advance_local(&state, &id).unwrap();
    let (_next, new_addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    // Correct new Host with stale state is still rejected, even if the OS reused a port.
    let replay = old.replace(&format!("Host: {addr}"), &format!("Host: {new_addr}"));
    assert!(raw_send(new_addr, &replay)
        .unwrap()
        .starts_with("HTTP/1.1 400"));
    assert_eq!(status(&state).failure, Some(Failure::InvalidState));
    assert!(status(&state).identity.is_none());
}
#[test]
fn cancellation_closes_listener_interrupts_partial_reads_and_rejects_late_callbacks() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    for partial in [false, true] {
        let state = native();
        let (id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
        let old = wire(&state);
        let mut stream = if partial {
            Some(TcpStream::connect(addr).unwrap())
        } else {
            None
        };
        if let Some(stream) = stream.as_mut() {
            stream.write_all(b"GET /auth/callback?").unwrap();
            thread::sleep(Duration::from_millis(30));
        }
        let start = Instant::now();
        with_engine(&state, |e| e.cancel(&id)).unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(status(&state).connection_state, ConnectionState::Cancelled);
        assert_closed(addr);
        assert!(raw_send(addr, &old).is_err());
        assert!(status(&state).identity.is_none());
    }
}
#[test]
fn monotonic_timeout_automatically_clears_waiting_and_exchanging_authorisation() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    for exchange in [false, true] {
        let state = native();
        let (id, addr) = begin_socket(&state, Scenario::Success, Duration::from_millis(150));
        if exchange {
            advance_local(&state, &id).unwrap();
        }
        // Read snapshot directly: no polling-triggered expiry can satisfy this assertion.
        let failed = wait_state(&state, ConnectionState::Failed);
        assert_eq!(failed.failure, Some(Failure::AttemptExpired));
        assert!(failed.attempt_id.is_none());
        assert!(failed.identity.is_none());
        assert_closed(addr);
        assert_eq!(
            advance_local(&state, &id).err(),
            Some(Failure::StaleAttempt)
        );
    }
}
#[test]
fn partial_request_cannot_hold_socket_past_authorisation_deadline() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (_id, addr) = begin_socket(&state, Scenario::Success, Duration::from_millis(100));
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(b"GET /auth/callback?").unwrap();
    assert_eq!(
        wait_state(&state, ConnectionState::Failed).failure,
        Some(Failure::AttemptExpired)
    );
    assert_closed(addr);
}
#[test]
fn reset_and_owner_drop_release_socket_and_pending_attempt() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (_id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    with_engine(&state, |e| Ok(e.reset())).unwrap();
    assert_closed(addr);
    assert_eq!(
        status(&state).connection_state,
        ConnectionState::Disconnected
    );
    let (_id, next) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    drop(state);
    assert_closed(next);
}
#[test]
fn parser_rejections_over_tcp_never_create_identity_or_scope() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    for bad_header in [
        "Origin: https://evil.invalid\r\n",
        "Host: localhost\r\n",
        "Content-Length: 1\r\n",
        "X-Forwarded-Host: evil.invalid\r\n",
    ] {
        let state = native();
        let (_id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
        let valid = wire(&state);
        let split = valid.find("Connection: close").unwrap();
        let raw = format!("{}{}{}", &valid[..split], bad_header, &valid[split..]);
        assert!(raw_send(addr, &raw).unwrap().starts_with("HTTP/1.1 400"));
        let failed = status(&state);
        assert_eq!(failed.failure, Some(Failure::InvalidCallback));
        assert!(failed.identity.is_none());
        assert_eq!(failed.plan_permission, PlanPermission::Unknown);
        assert_closed(addr);
    }
}

#[test]
fn slow_request_has_a_total_read_deadline_not_a_per_byte_extension() {
    let _isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let state = native();
    let (_id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(b"GET /auth/callback?").unwrap();
    let sender = thread::spawn(move || {
        for _ in 0..100 {
            if stream.write_all(b"x").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
    });
    let failed = wait_state(&state, ConnectionState::Failed);
    assert_eq!(failed.failure, Some(Failure::InvalidCallback));
    assert!(failed.identity.is_none());
    assert_closed(addr);
    sender.join().unwrap();
}

#[test]
fn closed_listener_probe_worker() {
    let Ok(addr) = std::env::var("SIWC_SYNTHETIC_CLOSED_LISTENER") else {
        return;
    };
    let addr: SocketAddr = addr.parse().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_closed(addr);
}

#[test]
fn subprocess_fixture_waits_for_callback_cleanup_and_observes_closed_port() {
    use std::process::{Command, Stdio};
    use std::sync::{mpsc, TryLockError};
    for consumed in [false, true] {
        // Acquire before binding/timing. Independent process fixtures cannot fork an open listener.
        let isolation = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
        let state = native();
        let (id, addr) = begin_socket(&state, Scenario::Success, Duration::from_secs(5));
        let (tx, rx) = mpsc::channel();
        let process = thread::spawn(move || {
            tx.send(matches!(
                crate::SOCKET_PROCESS_FIXTURE.try_lock(),
                Err(TryLockError::WouldBlock)
            ))
            .unwrap();
            let _process_scope = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "siwc::loopback::tests::closed_listener_probe_worker",
                    "--nocapture",
                ])
                .env_clear()
                .env("SIWC_SYNTHETIC_CLOSED_LISTENER", addr.to_string())
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "closed-listener synthetic child failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        });
        assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap());
        if consumed {
            assert!(raw_send(addr, &wire(&state))
                .unwrap()
                .starts_with("HTTP/1.1 200"));
            assert_eq!(status(&state).connection_state, ConnectionState::Exchanging);
        } else {
            with_engine(&state, |e| e.cancel(&id)).unwrap();
            assert_eq!(status(&state).connection_state, ConnectionState::Cancelled);
        }
        assert_closed(addr);
        drop(state); // Join any watchdog before releasing this fixture's scope.
        drop(isolation);
        process.join().unwrap();
    }
}

#[test]
fn live_parser_retains_callback_security_without_fixture_code_or_client_restrictions() {
    let raw = request(
        "/auth/callback?state=fresh-state&code=disposable-code&client_id=oaiapp_native_test",
        "Origin: https://auth.openai.com\r\n",
    );
    assert!(parse(raw.as_bytes(), addr(), peer()).is_err());
    let cb = parse_mode(raw.as_bytes(), addr(), peer(), true).unwrap();
    assert_eq!(cb.code.unwrap().as_str(), "disposable-code");
    for target in [
        "/auth/callback?state=x&code=x&code=y&client_id=oaiapp_native_test",
        "/auth/callback?state=x&code=x&client_id=oaiapp_fixture_local_only",
        "/auth/callback?state=x&error=access_denied&code=x",
    ] {
        assert!(parse_mode(request(target, "").as_bytes(), addr(), peer(), true).is_err());
    }
    assert!(parse_mode(
        request(
            "/auth/callback?state=x&code=x&client_id=oaiapp_native_test",
            "Origin: https://foreign.invalid\r\n"
        )
        .as_bytes(),
        addr(),
        peer(),
        true
    )
    .is_err());
}
#[test]
fn live_listener_cancel_closes_port_without_browser_or_provider_access() {
    let _scope = crate::SOCKET_PROCESS_FIXTURE.lock().unwrap();
    let b = Bound::bind().unwrap();
    let uri = b.redirect().unwrap();
    let port = Url::parse(&uri).unwrap().port().unwrap();
    let cancelled = AtomicBool::new(true);
    assert!(b
        .receive_live(Instant::now() + Duration::from_secs(1), &cancelled)
        .is_err());
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
}
