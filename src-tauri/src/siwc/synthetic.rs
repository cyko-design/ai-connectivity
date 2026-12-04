//! Only this local fixture issuer and key can produce an accepted identity here.
//! This is NOT an OpenAI discovery/JWKS implementation and must never serve live authentication.
use super::*;
use ring::signature;
const ISSUER: &str = id_token::FIXTURE_ISSUER;
const CLIENT: &str = "oaiapp_fixture_local_only";
const PRIVATE: &[u8] = include_bytes!("../../../fixtures/siwc/SYNTHETIC-ONLY-private.pk8");
pub(super) const CODE: &str = "synthetic-only-code";

pub(super) struct TokenResponse {
    pub id_token: Zeroizing<String>,
    pub scope: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    exp: u64,
    iat: u64,
    nonce: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

pub(super) fn callback(p: &Pending) -> Callback {
    Callback {
        uri: p.redirect.clone(),
        state: if p.scenario == Scenario::InvalidState {
            "synthetic-wrong-state".into()
        } else {
            p.state.to_string()
        },
        client_id: p.expected_client.clone().or_else(|| Some(CLIENT.into())),
        code: Some(Zeroizing::new(CODE.into())),
        denied: p.scenario == Scenario::DeclinedConsent,
    }
}
fn sign(claims: &Claims) -> Result<Zeroizing<String>, Failure> {
    let header = Header {
        alg: "RS256".into(),
        typ: "JWT".into(),
        kid: "synthetic-only".into(),
    };
    sign_bytes(
        &serde_json::to_vec(&header).map_err(|_| Failure::Unavailable)?,
        &serde_json::to_vec(claims).map_err(|_| Failure::Unavailable)?,
        PRIVATE,
    )
}
fn sign_bytes(header: &[u8], payload: &[u8], private: &[u8]) -> Result<Zeroizing<String>, Failure> {
    let body = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let key = signature::RsaKeyPair::from_pkcs8(private).map_err(|_| Failure::Unavailable)?;
    let mut sig = vec![0; key.public().modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        body.as_bytes(),
        &mut sig,
    )
    .map_err(|_| Failure::Unavailable)?;
    Ok(Zeroizing::new(format!(
        "{body}.{}",
        URL_SAFE_NO_PAD.encode(sig)
    )))
}
#[cfg(test)]
pub(super) fn sign_test_bytes(header: &[u8], payload: &[u8], rotated: bool) -> Zeroizing<String> {
    let private = if rotated {
        include_bytes!("../../../fixtures/siwc/SYNTHETIC-ROTATED-private.pk8").as_slice()
    } else {
        PRIVATE
    };
    sign_bytes(header, payload, private).unwrap()
}
pub(super) fn session_identity(
    client: &str,
    subject: &str,
    nonce: &str,
    issued_at: u64,
) -> Result<Zeroizing<String>, Failure> {
    sign(&Claims {
        iss: ISSUER.into(),
        aud: client.into(),
        sub: subject.into(),
        exp: issued_at.checked_add(3600).ok_or(Failure::Unavailable)?,
        iat: issued_at,
        nonce: nonce.into(),
    })
}
pub(super) fn exchange(p: &Pending, issued: &str, now: u64) -> Result<TokenResponse, Failure> {
    // No real exchange exists. Validate the exact fixture request before manufacturing a response.
    if p.code.as_ref().map(|c| c.as_str()) != Some(CODE)
        || !valid_redirect(&p.redirect)
        || p.verifier.len() != 43
        || issued == DYNAMIC_CLIENT
    {
        return Err(Failure::CodeExpired);
    }
    match p.scenario {
        Scenario::ExpiredRegistration => return Err(Failure::RegistrationExpired),
        Scenario::ExpiredCode => return Err(Failure::CodeExpired),
        _ => {}
    }
    let claims = Claims {
        iss: ISSUER.into(),
        aud: issued.into(),
        sub: "synthetic-subject".into(),
        exp: now.checked_add(3600).ok_or(Failure::Unavailable)?,
        iat: now,
        nonce: if p.scenario == Scenario::InvalidNonce {
            "synthetic-wrong-nonce".into()
        } else {
            p.nonce.to_string()
        },
    };
    let scope = if p.scenario == Scenario::MissingPlanPermission {
        "openid profile email"
    } else {
        SCOPES
    };
    Ok(TokenResponse {
        id_token: sign(&claims)?,
        scope: scope.into(),
    })
}
#[cfg(test)]
pub(super) fn verify_identity(
    token: &str,
    issued: &str,
    nonce: &str,
    now: u64,
) -> Result<String, Failure> {
    id_token::OfflineVerifier::fixture()?
        .verify(
            token,
            id_token::Context {
                issued_client: issued,
                nonce,
                selected: None,
                now,
            },
        )
        .map(|identity| identity.subject)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn claims() -> Claims {
        Claims {
            iss: ISSUER.into(),
            aud: CLIENT.into(),
            sub: "synthetic-subject".into(),
            exp: 200,
            iat: 100,
            nonce: "test-nonce".into(),
        }
    }
    #[test]
    fn verifies_synthetic_signature_and_rejects_tampering() {
        let token = sign(&claims()).unwrap();
        assert_eq!(
            verify_identity(&token, CLIENT, "test-nonce", 101),
            Ok("synthetic-subject".into())
        );
        let mut parts: Vec<_> = token.split('.').map(str::to_owned).collect();
        let mut bad = claims();
        bad.sub = "other-subject".into();
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&bad).unwrap());
        assert_eq!(
            verify_identity(&parts.join("."), CLIENT, "test-nonce", 101),
            Err(Failure::InvalidIdentity)
        );
    }
    #[test]
    fn rejects_wrong_issuer_audience_expiry_future_iat_and_empty_subject() {
        for field in ["iss", "aud", "exp", "iat", "sub"] {
            let mut c = claims();
            match field {
                "iss" => c.iss = "https://auth.openai.com".into(),
                "aud" => c.aud = "other-client".into(),
                "exp" => c.exp = 100,
                "iat" => c.iat = 300,
                _ => c.sub.clear(),
            }
            assert_eq!(
                verify_identity(&sign(&c).unwrap(), CLIENT, "test-nonce", 101),
                Err(Failure::InvalidIdentity)
            );
        }
    }
    #[test]
    fn rejects_unsigned_malformed_and_oversize_tokens() {
        for token in [
            "".to_owned(),
            "e30.e30.".into(),
            "a.b.c.d".into(),
            "x".repeat(16385),
        ] {
            assert_eq!(
                verify_identity(&token, CLIENT, "test-nonce", 101),
                Err(Failure::InvalidIdentity)
            );
        }
    }
}
