use super::*;
fn engine() -> FixtureEngine {
    FixtureEngine::new().unwrap()
}
fn begin(e: &mut FixtureEngine, scenario: Scenario) -> String {
    e.begin(scenario, 100).unwrap().attempt_id.unwrap()
}
fn finish(e: &mut FixtureEngine, scenario: Scenario) -> Snapshot {
    let id = begin(e, scenario);
    let first = e.advance(&id, 101).unwrap();
    if first.connection_state == ConnectionState::Exchanging {
        e.advance(&id, 102).unwrap()
    } else {
        first
    }
}
#[test]
fn pkce_matches_rfc7636_vector() {
    assert_eq!(
        challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}
#[test]
fn dynamic_registration_uses_official_parameters_without_returning_url_or_secrets() {
    let mut e = engine();
    let id = begin(&mut e, Scenario::Success);
    let p = e.pending.as_ref().unwrap();
    let url = authorization_request(p, &e.store.host_id).unwrap();
    let q: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(
        url.origin().ascii_serialization(),
        "https://auth.openai.com"
    );
    assert_eq!(url.path(), "/api/accounts/authorize");
    for (key, expected) in [
        ("client_id", DYNAMIC_CLIENT),
        ("agent_name_hint", "QuantCrew AI Connectivity POC"),
        ("scope", SCOPES),
        ("resource", RESOURCE),
        ("redirect_uri", CALLBACK),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(q.get(key).unwrap(), expected);
    }
    assert_eq!(q["code_challenge"], challenge(&p.verifier));
    assert_eq!(q["ext_agent_host_id"], e.store.host_id);
    assert_eq!(q["state"], *p.state);
    assert_eq!(q["nonce"], *p.nonce);
    let public = serde_json::to_string(&e.snapshot()).unwrap();
    for forbidden in [
        p.state.as_str(),
        p.nonce.as_str(),
        p.verifier.as_str(),
        AUTHORIZE,
        e.store.host_id.as_str(),
    ] {
        assert!(!public.contains(forbidden));
    }
    assert!(public.contains(&id));
}
#[test]
fn host_is_stable_attempt_material_is_fresh_and_rfc_uuid_v4_shaped() {
    let mut e = engine();
    let host = e.store.host_id.clone();
    assert!(host.starts_with("urn:uuid:"));
    assert_eq!(host.len(), 45);
    let id = begin(&mut e, Scenario::Success);
    let p = e.pending.as_ref().unwrap();
    let secrets = [
        p.state.to_string(),
        p.nonce.to_string(),
        p.verifier.to_string(),
    ];
    assert_ne!(secrets[0], secrets[1]);
    assert_ne!(secrets[1], secrets[2]);
    e.cancel(&id).unwrap();
    begin(&mut e, Scenario::Success);
    let p = e.pending.as_ref().unwrap();
    assert_ne!(secrets[0], *p.state);
    assert_ne!(secrets[1], *p.nonce);
    assert_ne!(secrets[2], *p.verifier);
    assert_eq!(e.store.host_id, host);
    assert_ne!(engine().store.host_id, host);
}
#[test]
fn successful_fixture_identity_and_plan_permission_never_enable_inference() {
    let result = finish(&mut engine(), Scenario::Success);
    assert_eq!(result.connection_state, ConnectionState::PlanAuthorized);
    assert!(result.identity.is_some());
    assert_eq!(result.plan_permission, PlanPermission::Granted);
    assert!(!result.inference_enabled);
    assert!(!result.real_authentication_enabled);
    assert!(result.attempt_id.is_none());
}
#[test]
fn callback_claim_of_plan_permission_does_not_override_token_response() {
    let result = finish(&mut engine(), Scenario::MissingPlanPermission);
    assert_eq!(result.connection_state, ConnectionState::IdentityOnly);
    assert!(result.identity.is_some());
    assert_eq!(result.plan_permission, PlanPermission::NotGranted);
    assert!(!result.inference_enabled);
}
#[test]
fn declined_consent_ends_without_exchange_or_registration() {
    let mut e = engine();
    let result = finish(&mut e, Scenario::DeclinedConsent);
    assert_eq!(result.connection_state, ConnectionState::Declined);
    assert!(e.store.issued_client.is_none());
    assert!(e.pending.is_none());
    assert!(result.identity.is_none());
    assert!(!result.inference_enabled);
}
#[test]
fn failures_clear_identity_and_never_enable_plan_or_inference() {
    for (scenario, reason) in [
        (Scenario::InvalidState, Failure::InvalidState),
        (Scenario::InvalidNonce, Failure::InvalidNonce),
        (Scenario::ExpiredRegistration, Failure::RegistrationExpired),
        (Scenario::ExpiredCode, Failure::CodeExpired),
    ] {
        let mut e = engine();
        finish(&mut e, Scenario::Success);
        let result = finish(&mut e, scenario);
        assert_eq!(result.connection_state, ConnectionState::Failed);
        assert_eq!(result.failure, Some(reason));
        assert!(result.identity.is_none());
        assert_eq!(result.plan_permission, PlanPermission::Unknown);
        assert!(!result.inference_enabled);
    }
}
#[test]
fn bad_state_is_checked_even_on_declined_consent() {
    let mut e = engine();
    let id = begin(&mut e, Scenario::DeclinedConsent);
    let mut callback = synthetic::callback(e.pending.as_ref().unwrap());
    callback.state = "wrong".into();
    assert_eq!(
        e.callback(&id, callback, 101).unwrap().failure,
        Some(Failure::InvalidState)
    );
}
#[test]
fn incomplete_or_dynamic_client_registration_rejected() {
    for client in [None, Some(DYNAMIC_CLIENT.to_owned())] {
        let mut e = engine();
        let id = begin(&mut e, Scenario::Success);
        let mut callback = synthetic::callback(e.pending.as_ref().unwrap());
        callback.client_id = client;
        assert_eq!(
            e.callback(&id, callback, 101).unwrap().failure,
            Some(Failure::IncompleteRegistration)
        );
        assert!(e.store.issued_client.is_none());
    }
}
#[test]
fn exact_loopback_uri_is_required() {
    for uri in [
        "http://localhost:1455/auth/callback",
        "http://127.0.0.1:9999/auth/callback",
        "tauri://localhost/auth/callback",
        "http://127.0.0.1:1455/callback",
    ] {
        let mut e = engine();
        let id = begin(&mut e, Scenario::Success);
        let mut cb = synthetic::callback(e.pending.as_ref().unwrap());
        cb.uri = uri.into();
        assert_eq!(
            e.callback(&id, cb, 101).unwrap().failure,
            Some(Failure::InvalidState)
        );
    }
}
#[test]
fn reauthorization_reuses_client_and_host_and_accepts_omitted_callback_client() {
    let mut e = engine();
    finish(&mut e, Scenario::Success);
    let client = e.store.issued_client.clone().unwrap();
    let host = e.store.host_id.clone();
    let id = begin(&mut e, Scenario::Success);
    let p = e.pending.as_ref().unwrap();
    let url = authorization_request(p, &host).unwrap();
    let q: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(q["client_id"], client);
    assert!(!q.contains_key("agent_name_hint"));
    assert_eq!(q["ext_agent_host_id"], host);
    let mut cb = synthetic::callback(p);
    cb.client_id = None;
    assert_eq!(
        e.callback(&id, cb, 101).unwrap().connection_state,
        ConnectionState::Exchanging
    );
    assert_eq!(
        e.advance(&id, 102).unwrap().connection_state,
        ConnectionState::PlanAuthorized
    );
}
#[test]
fn reauthorization_rejects_client_and_subject_substitution() {
    let mut e = engine();
    finish(&mut e, Scenario::Success);
    let original = e.store.issued_client.clone();
    let id = begin(&mut e, Scenario::Success);
    let mut cb = synthetic::callback(e.pending.as_ref().unwrap());
    cb.client_id = Some("oaiapp_fixture_other".into());
    assert_eq!(
        e.callback(&id, cb, 101).unwrap().failure,
        Some(Failure::RegistrationMismatch)
    );
    assert_eq!(e.store.issued_client, original);
    e.store.selected_identity.as_mut().unwrap().subject = "different-selected-account".into();
    assert_eq!(
        finish(&mut e, Scenario::Success).failure,
        Some(Failure::InvalidIdentity)
    );
}
#[test]
fn expired_code_retains_provisional_registration_and_restart_cannot_restore_identity() {
    let mut e = engine();
    finish(&mut e, Scenario::ExpiredCode);
    assert!(e.store.issued_client.is_some());
    assert!(e.store.selected_identity.is_none());
    // Models a memory-store snapshot, not actual disk persistence.
    let mut recovered = FixtureEngine::restore(e.store.clone()).unwrap();
    assert!(recovered.snapshot().identity.is_none());
    let id = begin(&mut recovered, Scenario::Success);
    assert!(recovered
        .pending
        .as_ref()
        .unwrap()
        .expected_client
        .is_some());
    recovered.advance(&id, 101).unwrap();
    assert_eq!(
        recovered.advance(&id, 102).unwrap().connection_state,
        ConnectionState::PlanAuthorized
    );
}
#[test]
fn rejected_registration_does_not_silently_reregister() {
    let mut e = engine();
    finish(&mut e, Scenario::ExpiredRegistration);
    assert_eq!(
        e.begin(Scenario::Success, 200).unwrap().failure,
        Some(Failure::RegistrationExpired)
    );
    assert!(e.pending.is_none());
    let host = e.store.host_id.clone();
    e.reset();
    assert_eq!(e.store.host_id, host);
    assert!(e.store.issued_client.is_none());
    assert_eq!(
        finish(&mut e, Scenario::Success).connection_state,
        ConnectionState::PlanAuthorized
    );
}
#[test]
fn cancellation_at_each_stage_invalidates_late_completion() {
    for advance_first in [false, true] {
        let mut e = engine();
        let id = begin(&mut e, Scenario::Success);
        if advance_first {
            e.advance(&id, 101).unwrap();
        }
        let result = e.cancel(&id).unwrap();
        assert_eq!(result.connection_state, ConnectionState::Cancelled);
        assert!(e.pending.is_none());
        assert_eq!(e.advance(&id, 102).err(), Some(Failure::StaleAttempt));
        assert!(e.snapshot().identity.is_none());
        assert!(!e.snapshot().inference_enabled);
    }
}
#[test]
fn timeout_duplicate_callbacks_and_old_attempts_fail_closed() {
    let mut e = engine();
    let id = begin(&mut e, Scenario::Success);
    assert_eq!(e.begin(Scenario::Success, 101).err(), Some(Failure::Busy));
    assert_eq!(
        e.advance(&id, 400).unwrap().failure,
        Some(Failure::AttemptExpired)
    );
    let next = begin(&mut e, Scenario::Success);
    assert_eq!(e.cancel(&id).err(), Some(Failure::StaleAttempt));
    assert_eq!(e.snapshot().attempt_id, Some(next.clone()));
    let cb = synthetic::callback(e.pending.as_ref().unwrap());
    e.advance(&next, 101).unwrap();
    assert_eq!(
        e.callback(&next, cb, 101).err(),
        Some(Failure::StaleAttempt)
    );
    e.advance(&next, 102).unwrap();
    assert_eq!(e.advance(&next, 103).err(), Some(Failure::StaleAttempt));
}
#[test]
fn all_public_outcomes_are_redacted_and_cannot_enable_live_operations() {
    for scenario in [
        Scenario::Success,
        Scenario::MissingPlanPermission,
        Scenario::DeclinedConsent,
        Scenario::InvalidState,
        Scenario::InvalidNonce,
        Scenario::ExpiredRegistration,
        Scenario::ExpiredCode,
    ] {
        let result = finish(&mut engine(), scenario);
        let wire = serde_json::to_string(&result).unwrap();
        for secret in [
            "synthetic-only-code",
            "synthetic-subject",
            "id_token",
            "access_token",
            "refresh_token",
            "\"nonce\"",
            "\"verifier\"",
            "client_id",
            "auth.openai.com",
        ] {
            assert!(!wire.contains(secret));
        }
        assert!(!result.inference_enabled);
        assert!(!result.real_authentication_enabled);
    }
}
#[test]
fn unknown_renderer_scenarios_are_rejected() {
    for scenario in ["live", "real_sign_in", "https://auth.openai.com"] {
        assert!(serde_json::from_value::<Scenario>(serde_json::json!(scenario)).is_err());
    }
}

#[test]
fn status_refresh_expires_pending_attempt_and_clock_overflow_stays_disconnected() {
    let mut e = engine();
    begin(&mut e, Scenario::Success);
    assert_eq!(e.status_at(400).failure, Some(Failure::AttemptExpired));
    assert!(e.pending.is_none());
    assert_eq!(
        e.begin(Scenario::Success, u64::MAX).err(),
        Some(Failure::Unavailable)
    );
    assert_eq!(e.snapshot().connection_state, ConnectionState::Disconnected);
    assert!(e.snapshot().identity.is_none());
}

#[test]
fn every_public_state_matches_the_shared_frontend_wire_fixture() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/siwc/public-snapshots.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut e = engine();
        let result = match name {
            "disconnected" => e.snapshot(),
            "pending" => {
                begin(&mut e, Scenario::Success);
                e.snapshot()
            }
            "exchanging" => {
                let id = begin(&mut e, Scenario::Success);
                e.advance(&id, 101).unwrap()
            }
            "cancelled" => {
                let id = begin(&mut e, Scenario::Success);
                e.cancel(&id).unwrap()
            }
            other => {
                let scenario: Scenario = serde_json::from_value(serde_json::json!(other)).unwrap();
                finish(&mut e, scenario)
            }
        };
        let mut wire = serde_json::to_value(result).unwrap();
        if !wire["attemptId"].is_null() {
            wire["attemptId"] = serde_json::json!("A".repeat(43));
        }
        assert_eq!(wire, case["snapshot"], "wire contract mismatch: {name}");
    }
}
