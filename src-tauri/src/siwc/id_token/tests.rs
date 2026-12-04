use super::*;
use serde_json::{json, Value};
const CLIENT: &str = "oaiapp_fixture_local_only";
const NONCE: &str = "fixture-nonce";
const OVERLAP: &str = include_str!("../../../../fixtures/siwc/jwks-overlap.json");
const ROTATED: &str = include_str!("../../../../fixtures/siwc/jwks-rotated.json");
fn header(rotated: bool) -> Value {
    json!({"alg":"RS256","typ":"JWT","kid":if rotated {"synthetic-rotated"} else {"synthetic-only"}})
}
fn claims() -> Value {
    json!({"iss":FIXTURE_ISSUER,"aud":CLIENT,"sub":"synthetic-subject","exp":200,"iat":100,"nonce":NONCE})
}
fn token(header: &Value, claims: &Value, rotated: bool) -> Zeroizing<String> {
    synthetic::sign_test_bytes(
        &serde_json::to_vec(header).unwrap(),
        &serde_json::to_vec(claims).unwrap(),
        rotated,
    )
}
fn verify(verifier: &OfflineVerifier, token: &str) -> Result<VerifiedIdentity, Failure> {
    verifier.verify(
        token,
        Context {
            issued_client: CLIENT,
            nonce: NONCE,
            selected: None,
            now: 101,
        },
    )
}
fn rejects(verifier: &OfflineVerifier, token: &str) {
    assert!(verify(verifier, token).is_err());
}
#[test]
fn valid_jwk_components_verify_real_rs256_and_bind_issuer_client_subject() {
    let verifier = OfflineVerifier::fixture().unwrap();
    let signed = token(&header(false), &claims(), false);
    let identity = verify(&verifier, &signed).unwrap();
    assert_eq!(identity.issuer, FIXTURE_ISSUER);
    assert_eq!(identity.client_id, CLIENT);
    assert_eq!(identity.subject, "synthetic-subject");
}
#[test]
fn wrong_signing_key_and_tampered_signature_payload_or_header_fail() {
    let verifier = OfflineVerifier::fixture().unwrap();
    rejects(&verifier, &token(&header(false), &claims(), true));
    let original = token(&header(false), &claims(), false);
    let parts: Vec<_> = original.split('.').collect();
    let mut changed_claims = claims();
    changed_claims["sub"] = json!("another-subject");
    rejects(
        &verifier,
        &format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed_claims).unwrap()),
            parts[2]
        ),
    );
    let mut sig = decode(parts[2]).unwrap();
    sig[0] ^= 1;
    rejects(
        &verifier,
        &format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(sig)),
    );
    let changed_header = json!({"alg":"RS256","kid":"synthetic-only"});
    rejects(
        &verifier,
        &format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed_header).unwrap()),
            parts[1],
            parts[2]
        ),
    );
}
#[test]
fn unknown_missing_empty_or_duplicate_kid_never_falls_back_to_other_keys() {
    let verifier = OfflineVerifier::fixture().unwrap();
    for kid in [
        json!("unknown"),
        json!(""),
        Value::Null,
        json!("synthetic-only/path"),
    ] {
        let mut h = header(false);
        h["kid"] = kid;
        rejects(&verifier, &token(&h, &claims(), false));
    }
    let mut h = header(false);
    h.as_object_mut().unwrap().remove("kid");
    rejects(&verifier, &token(&h, &claims(), false));
    let raw = br#"{"alg":"RS256","kid":"synthetic-only","kid":"synthetic-only"}"#;
    rejects(
        &verifier,
        &synthetic::sign_test_bytes(raw, &serde_json::to_vec(&claims()).unwrap(), false),
    );
}
#[test]
fn rotation_accepts_overlap_then_rejects_removed_old_key() {
    let old = token(&header(false), &claims(), false);
    let new = token(&header(true), &claims(), true);
    let mut verifier = OfflineVerifier::fixture().unwrap();
    assert!(verify(&verifier, &old).is_ok());
    rejects(&verifier, &new);
    verifier.replace_fixture_jwks(OVERLAP).unwrap();
    assert!(verify(&verifier, &old).is_ok());
    assert!(verify(&verifier, &new).is_ok());
    let mut reverse: Value = serde_json::from_str(OVERLAP).unwrap();
    reverse["keys"].as_array_mut().unwrap().reverse();
    verifier.replace_fixture_jwks(&reverse.to_string()).unwrap();
    assert!(verify(&verifier, &old).is_ok());
    assert!(verify(&verifier, &new).is_ok());
    verifier.replace_fixture_jwks(ROTATED).unwrap();
    rejects(&verifier, &old);
    assert!(verify(&verifier, &new).is_ok());
}
#[test]
fn explicit_replacement_of_same_kid_does_not_retain_stale_key_material() {
    let mut rotated: Value = serde_json::from_str(ROTATED).unwrap();
    rotated["keys"][0]["kid"] = json!("synthetic-only");
    let old = token(&header(false), &claims(), false);
    let new_same_id = token(&header(false), &claims(), true);
    let mut verifier = OfflineVerifier::fixture().unwrap();
    verifier.replace_fixture_jwks(&rotated.to_string()).unwrap();
    rejects(&verifier, &old);
    assert!(verify(&verifier, &new_same_id).is_ok());
}
#[test]
fn malformed_or_ambiguous_jwks_is_rejected_atomically() {
    let base: Value = serde_json::from_str(INITIAL_JWKS).unwrap();
    let mut bad_sets = vec![
        json!({"keys":[]}),
        json!({"keys":"invalid"}),
        json!({"keys":[base["keys"][0].clone(),base["keys"][0].clone()]}),
        json!({"keys":vec![base["keys"][0].clone();9]}),
    ];
    for (field, value) in [
        ("kty", json!("EC")),
        ("alg", json!("HS256")),
        ("alg", Value::Null),
        ("use", json!("enc")),
        ("key_ops", json!(["sign"])),
        ("key_ops", json!(["verify", "verify"])),
        ("key_ops", json!(["verify", "decrypt"])),
        ("key_ops", Value::Null),
        ("kid", json!("")),
        ("n", json!("")),
        ("n", json!("%invalid")),
        ("e", json!("AA")),
        ("e", json!("Aw")),
        ("e", json!("AQAC")),
        ("d", json!("synthetic-private-field")),
        ("jku", json!("https://untrusted.invalid/keys")),
    ] {
        let mut bad = base.clone();
        bad["keys"][0][field] = value;
        bad_sets.push(bad);
    }
    for n in [vec![0u8; 256], vec![1u8; 255], vec![0xffu8; 1025]] {
        let mut bad = base.clone();
        bad["keys"][0]["n"] = json!(URL_SAFE_NO_PAD.encode(n));
        bad_sets.push(bad);
    }
    let signed = token(&header(false), &claims(), false);
    let mut verifier = OfflineVerifier::fixture().unwrap();
    for bad in bad_sets {
        assert!(verifier.replace_fixture_jwks(&bad.to_string()).is_err());
        assert!(verify(&verifier, &signed).is_ok());
    }
    for raw in [
        "{".into(),
        "x".repeat(MAX_JWKS + 1),
        format!(r#"{{"keys":{},"keys":[]}}"#, base["keys"]),
    ] {
        assert!(verifier.replace_fixture_jwks(&raw).is_err());
    }
}
#[test]
fn optional_key_metadata_is_supported_but_conflicting_metadata_is_not() {
    let mut raw: Value = serde_json::from_str(INITIAL_JWKS).unwrap();
    for field in ["alg", "use", "key_ops"] {
        raw["keys"][0].as_object_mut().unwrap().remove(field);
    }
    let mut verifier = OfflineVerifier::fixture().unwrap();
    verifier.replace_fixture_jwks(&raw.to_string()).unwrap();
    assert!(verify(&verifier, &token(&header(false), &claims(), false)).is_ok());
}
#[test]
fn algorithm_confusion_and_key_url_or_inline_key_headers_are_rejected() {
    let verifier = OfflineVerifier::fixture().unwrap();
    for algorithm in ["none", "HS256", "RS384", "PS256", "ES256", "rs256", ""] {
        let mut h = header(false);
        h["alg"] = json!(algorithm);
        rejects(&verifier, &token(&h, &claims(), false));
    }
    for (field, value) in [
        ("jku", json!("https://untrusted.invalid/jwks")),
        ("jwk", json!({"kty":"RSA"})),
        ("x5u", json!("https://untrusted.invalid/cert")),
        ("crit", json!(["b64"])),
        ("b64", json!(false)),
        ("typ", json!("at+jwt")),
        ("typ", Value::Null),
    ] {
        let mut h = header(false);
        h[field] = value;
        rejects(&verifier, &token(&h, &claims(), false));
    }
    let mut no_type = header(false);
    no_type.as_object_mut().unwrap().remove("typ");
    assert!(verify(&verifier, &token(&no_type, &claims(), false)).is_ok());
}
#[test]
fn malformed_unsigned_and_oversize_compact_tokens_fail_closed() {
    let verifier = OfflineVerifier::fixture().unwrap();
    for raw in [
        "".into(),
        "a.b.c.d".into(),
        "e30.e30.".into(),
        "a..a".into(),
        "*.e30.c".into(),
        "x".repeat(MAX_TOKEN + 1),
    ] {
        rejects(&verifier, &raw);
    }
    rejects(
        &verifier,
        &synthetic::sign_test_bytes(
            br#"{"alg":"RS256","kid":"synthetic-only"}"#,
            b"{invalid-json",
            false,
        ),
    );
    let duplicate = format!(
        r#"{{"iss":"{FIXTURE_ISSUER}","iss":"{FIXTURE_ISSUER}","aud":"{CLIENT}","sub":"synthetic-subject","exp":200,"iat":100,"nonce":"{NONCE}"}}"#
    );
    rejects(
        &verifier,
        &synthetic::sign_test_bytes(
            &serde_json::to_vec(&header(false)).unwrap(),
            duplicate.as_bytes(),
            false,
        ),
    );
}
#[test]
fn issuer_audience_nonce_and_required_claims_are_checked_after_signature() {
    let verifier = OfflineVerifier::fixture().unwrap();
    for (field, value) in [
        ("iss", json!("https://auth.openai.com")),
        ("iss", json!(format!("{FIXTURE_ISSUER}/"))),
        ("aud", json!("other-client")),
        ("aud", json!(RESOURCE)),
        ("sub", json!("")),
        ("sub", json!("account with spaces")),
        ("sub", json!("x".repeat(256))),
        ("exp", json!(101)),
        ("iat", json!(102)),
        ("nbf", json!(102)),
        ("azp", json!("other-client")),
        ("azp", Value::Null),
        ("nbf", Value::Null),
        ("exp", json!(-1)),
        ("exp", json!(200.5)),
    ] {
        let mut c = claims();
        c[field] = value;
        rejects(&verifier, &token(&header(false), &c, false));
    }
    for field in ["iss", "aud", "sub", "exp", "iat", "nonce"] {
        let mut c = claims();
        c.as_object_mut().unwrap().remove(field);
        rejects(&verifier, &token(&header(false), &c, false));
    }
    let mut wrong_nonce = claims();
    wrong_nonce["nonce"] = json!("another-nonce");
    assert!(matches!(
        verify(&verifier, &token(&header(false), &wrong_nonce, false)),
        Err(Failure::InvalidNonce)
    ));
}
#[test]
fn audience_array_and_authorized_party_follow_strict_single_client_policy() {
    let verifier = OfflineVerifier::fixture().unwrap();
    let mut c = claims();
    c["aud"] = json!([CLIENT]);
    c["azp"] = json!(CLIENT);
    assert!(verify(&verifier, &token(&header(false), &c, false)).is_ok());
    for audiences in [
        json!([]),
        json!([CLIENT, "another-audience"]),
        json!([CLIENT, CLIENT]),
        json!(["wrong-client"]),
    ] {
        let mut c = claims();
        c["aud"] = audiences;
        c["azp"] = json!(CLIENT);
        rejects(&verifier, &token(&header(false), &c, false));
    }
}
#[test]
fn expiry_not_before_and_issued_at_boundaries_have_zero_skew() {
    let verifier = OfflineVerifier::fixture().unwrap();
    let signed = token(&header(false), &claims(), false);
    for now in [99, 200, 201] {
        assert!(verifier
            .verify(
                &signed,
                Context {
                    issued_client: CLIENT,
                    nonce: NONCE,
                    selected: None,
                    now
                }
            )
            .is_err());
    }
    assert!(verifier
        .verify(
            &signed,
            Context {
                issued_client: CLIENT,
                nonce: NONCE,
                selected: None,
                now: 100
            }
        )
        .is_ok());
    let mut c = claims();
    c["nbf"] = json!(101);
    assert!(verify(&verifier, &token(&header(false), &c, false)).is_ok());
}
#[test]
fn selected_identity_is_bound_to_issuer_subject_and_client_not_email() {
    let verifier = OfflineVerifier::fixture().unwrap();
    let mut c = claims();
    c["email"] = json!("synthetic@example.invalid");
    let signed = token(&header(false), &c, false);
    let identity = verify(&verifier, &signed).unwrap();
    assert!(verifier
        .verify(
            &signed,
            Context {
                issued_client: CLIENT,
                nonce: NONCE,
                selected: Some(&identity),
                now: 101
            }
        )
        .is_ok());
    for field in ["issuer", "subject", "client"] {
        let mut selected = identity.clone();
        match field {
            "issuer" => selected.issuer = "other-issuer".into(),
            "subject" => selected.subject = "other-account".into(),
            _ => selected.client_id = "oaiapp_fixture_other".into(),
        }
        assert!(verifier
            .verify(
                &signed,
                Context {
                    issued_client: CLIENT,
                    nonce: NONCE,
                    selected: Some(&selected),
                    now: 101
                }
            )
            .is_err());
    }
    let mut changed = c.clone();
    changed["sub"] = json!("other-subject");
    let changed = token(&header(false), &changed, false);
    assert!(verifier
        .verify(
            &changed,
            Context {
                issued_client: CLIENT,
                nonce: NONCE,
                selected: Some(&identity),
                now: 101
            }
        )
        .is_err());
}

fn exchanging() -> (FixtureEngine, String) {
    let mut e = FixtureEngine::new().unwrap();
    let id = e.begin(Scenario::Success, 100).unwrap().attempt_id.unwrap();
    e.advance(&id, 101).unwrap();
    (e, id)
}
#[test]
fn invalid_jwt_with_granted_scope_cannot_create_engine_identity() {
    for fault in [
        "signature",
        "unknown_key",
        "issuer",
        "audience",
        "nonce",
        "expired",
        "subject",
    ] {
        let (mut e, id) = exchanging();
        let mut c = claims();
        c["nonce"] = json!(e.pending.as_ref().unwrap().nonce.as_str());
        let mut h = header(false);
        match fault {
            "unknown_key" => h["kid"] = json!("unknown"),
            "issuer" => c["iss"] = json!("https://auth.openai.com"),
            "audience" => c["aud"] = json!(RESOURCE),
            "nonce" => c["nonce"] = json!("wrong"),
            "expired" => c["exp"] = json!(100),
            "subject" => c["sub"] = json!(""),
            _ => {}
        }
        let signed = token(&h, &c, fault == "signature");
        let outcome = e
            .finish_response(
                &id,
                synthetic::TokenResponse {
                    id_token: signed,
                    scope: SCOPES.into(),
                },
                102,
            )
            .unwrap();
        assert_eq!(outcome.connection_state, ConnectionState::Failed);
        assert!(outcome.identity.is_none());
        assert_eq!(outcome.plan_permission, PlanPermission::Unknown);
        assert!(!outcome.inference_enabled);
        assert!(!outcome.real_authentication_enabled);
    }
}
#[test]
fn plan_grant_comes_only_from_response_scope_not_signed_identity_claims() {
    let (mut e, id) = exchanging();
    let mut c = claims();
    c["nonce"] = json!(e.pending.as_ref().unwrap().nonce.as_str());
    c["scope"] = json!(PLAN_SCOPE);
    let response = synthetic::TokenResponse {
        id_token: token(&header(false), &c, false),
        scope: "openid email profile".into(),
    };
    let outcome = e.finish_response(&id, response, 102).unwrap();
    assert!(outcome.identity.is_some());
    assert_eq!(outcome.connection_state, ConnectionState::IdentityOnly);
    assert_eq!(outcome.plan_permission, PlanPermission::NotGranted);
    assert!(!outcome.inference_enabled);
}
#[test]
fn engine_rotation_and_account_substitution_preserve_registration_binding() {
    let (mut e, id) = exchanging();
    e.verifier.replace_fixture_jwks(ROTATED).unwrap();
    let mut c = claims();
    c["nonce"] = json!(e.pending.as_ref().unwrap().nonce.as_str());
    let response = synthetic::TokenResponse {
        id_token: token(&header(true), &c, true),
        scope: SCOPES.into(),
    };
    assert_eq!(
        e.finish_response(&id, response, 102)
            .unwrap()
            .connection_state,
        ConnectionState::PlanAuthorized
    );
    let prior = e.store.selected_identity.clone().unwrap();
    // Simulate another valid signed account with the same client; it must not replace this registration.
    let id = e.begin(Scenario::Success, 110).unwrap().attempt_id.unwrap();
    e.advance(&id, 111).unwrap();
    c["sub"] = json!("another-account");
    c["nonce"] = json!(e.pending.as_ref().unwrap().nonce.as_str());
    let response = synthetic::TokenResponse {
        id_token: token(&header(true), &c, true),
        scope: SCOPES.into(),
    };
    let outcome = e.finish_response(&id, response, 112).unwrap();
    assert_eq!(outcome.failure, Some(Failure::InvalidIdentity));
    assert!(outcome.identity.is_none());
    assert!(e.store.selected_identity.as_ref() == Some(&prior));
}
