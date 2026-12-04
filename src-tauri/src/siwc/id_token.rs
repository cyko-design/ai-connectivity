//! Separate fixture/OpenAI JOSE profiles. RSA signature operations are delegated to ring.
//! This verifier never retrieves keys; the native live caller supplies only fixed-origin HTTPS JWKS.
use super::*;
use ring::signature;
use std::collections::HashSet;

pub(super) const FIXTURE_ISSUER: &str = "https://siwc-fixture.invalid";
pub(super) const INITIAL_JWKS: &str = include_str!("../../../fixtures/siwc/jwks-initial.json");
const MAX_JWKS: usize = 65536;
const MAX_KEYS: usize = 8;
const MAX_TOKEN: usize = 16384;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifiedIdentity {
    pub issuer: String,
    pub client_id: String,
    pub subject: String,
}
pub(super) struct Context<'a> {
    pub issued_client: &'a str,
    pub nonce: &'a str,
    pub selected: Option<&'a VerifiedIdentity>,
    pub now: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default, deserialize_with = "present")]
    typ: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJwks {
    keys: Vec<RawJwk>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJwk {
    kty: String,
    kid: String,
    #[serde(default, deserialize_with = "present")]
    alg: Option<String>,
    #[serde(rename = "use", default, deserialize_with = "present")]
    purpose: Option<String>,
    #[serde(default, deserialize_with = "present")]
    key_ops: Option<Vec<String>>,
    n: String,
    e: String,
    #[serde(default, rename = "x5c")]
    _chain: Option<Vec<String>>,
    #[serde(default, rename = "x5t")]
    _thumbprint: Option<String>,
    #[serde(default, rename = "x5t#S256")]
    _thumbprint256: Option<String>,
}
struct PublicKey {
    kid: String,
    n: Vec<u8>,
    e: Vec<u8>,
}
pub(super) struct OfflineVerifier {
    keys: Vec<PublicKey>,
    openai: bool,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    List(Vec<String>),
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    sub: String,
    exp: u64,
    iat: u64,
    nonce: String,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    // Additional profile claims are ignored, never used for account binding or permissions.
}
fn present<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn decode(value: &str) -> Result<Vec<u8>, Failure> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Failure::InvalidIdentity)
}
impl OfflineVerifier {
    pub fn fixture() -> Result<Self, Failure> {
        let mut verifier = Self {
            keys: Vec::new(),
            openai: false,
        };
        verifier.replace_fixture_jwks(INITIAL_JWKS)?;
        Ok(verifier)
    }
    pub fn openai(jwks: &str) -> Result<Self, Failure> {
        let mut verifier = Self {
            keys: Vec::new(),
            openai: true,
        };
        verifier.replace_keys(jwks)?;
        Ok(verifier)
    }
    pub fn replace_fixture_jwks(&mut self, json: &str) -> Result<(), Failure> {
        if self.openai {
            return Err(Failure::InvalidIdentity);
        }
        self.replace_keys(json)
    }
    fn replace_keys(&mut self, json: &str) -> Result<(), Failure> {
        // Validate fully before changing trust; production instances cannot use the fixture mutator.
        if json.len() > MAX_JWKS {
            return Err(Failure::InvalidIdentity);
        }
        let raw: RawJwks = serde_json::from_str(json).map_err(|_| Failure::InvalidIdentity)?;
        if raw.keys.is_empty() || raw.keys.len() > MAX_KEYS {
            return Err(Failure::InvalidIdentity);
        }
        let mut seen = HashSet::new();
        let mut keys = Vec::with_capacity(raw.keys.len());
        for key in raw.keys {
            if key.kty != "RSA"
                || !id(&key.kid)
                || !seen.insert(key.kid.clone())
                || key.alg.as_deref().is_some_and(|alg| alg != "RS256")
                || key
                    .purpose
                    .as_deref()
                    .is_some_and(|purpose| purpose != "sig")
                || key
                    .key_ops
                    .as_ref()
                    .is_some_and(|ops| ops.as_slice() != ["verify"])
            {
                return Err(Failure::InvalidIdentity);
            }
            let n = decode(&key.n)?;
            let e = decode(&key.e)?;
            // Bounds/canonical encoding checks, not RSA arithmetic. ring enforces RSA parameters.
            // The synthetic profile deliberately permits the standard exponent 65537 only.
            if !(256..=1024).contains(&n.len())
                || n[0] == 0
                || (n.len() == 256 && n[0] & 0x80 == 0)
                || e.as_slice() != [1, 0, 1]
            {
                return Err(Failure::InvalidIdentity);
            }
            keys.push(PublicKey { kid: key.kid, n, e });
        }
        self.keys = keys;
        Ok(())
    }
    pub fn verify(&self, token: &str, context: Context<'_>) -> Result<VerifiedIdentity, Failure> {
        if token.len() > MAX_TOKEN
            || (!self.openai && !context.issued_client.starts_with("oaiapp_fixture_"))
            || (self.openai
                && (!context.issued_client.starts_with("oaiapp_")
                    || context.issued_client.starts_with("oaiapp_fixture_")))
            || !id(context.issued_client)
            || context.nonce.is_empty()
            || context.nonce.len() > 128
        {
            return Err(Failure::InvalidIdentity);
        }
        let mut segments = token.split('.');
        let header = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(Failure::InvalidIdentity)?;
        let payload = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(Failure::InvalidIdentity)?;
        let sig = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(Failure::InvalidIdentity)?;
        if segments.next().is_some() {
            return Err(Failure::InvalidIdentity);
        }
        let raw_header = decode(header)?;
        if raw_header.len() > 2048 {
            return Err(Failure::InvalidIdentity);
        }
        let parsed: Header =
            serde_json::from_slice(&raw_header).map_err(|_| Failure::InvalidIdentity)?;
        if parsed.alg != "RS256"
            || !id(&parsed.kid)
            || parsed.typ.as_deref().is_some_and(|typ| typ != "JWT")
        {
            return Err(Failure::InvalidIdentity);
        }
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == parsed.kid)
            .ok_or(Failure::InvalidIdentity)?;
        let signature = decode(sig)?;
        signature::RsaPublicKeyComponents {
            n: key.n.as_slice(),
            e: key.e.as_slice(),
        }
        .verify(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            format!("{header}.{payload}").as_bytes(),
            &signature,
        )
        .map_err(|_| Failure::InvalidIdentity)?;
        // Interpret claims only after cryptographic verification over the original encoded segments.
        let raw_payload = Zeroizing::new(decode(payload)?);
        if raw_payload.len() > 8192 {
            return Err(Failure::InvalidIdentity);
        }
        let claims: Claims =
            serde_json::from_slice(&raw_payload).map_err(|_| Failure::InvalidIdentity)?;
        let audience = match &claims.aud {
            Audience::One(client) => client.as_str(),
            Audience::List(clients) if clients.len() == 1 => clients[0].as_str(),
            _ => return Err(Failure::InvalidIdentity), // No additional audience is trusted by this profile.
        };
        if claims.iss
            != if self.openai {
                "https://auth.openai.com"
            } else {
                FIXTURE_ISSUER
            }
            || audience != context.issued_client
            || claims
                .azp
                .as_deref()
                .is_some_and(|azp| azp != context.issued_client)
            || claims.sub.is_empty()
            || claims.sub.len() > 255
            || !claims.sub.is_ascii()
            || claims.sub.bytes().any(|b| b < 33 || b == 127)
            || claims.exp <= context.now
            || claims.iat > context.now
            || claims.exp <= claims.iat
            || claims.nbf.is_some_and(|nbf| nbf > context.now)
        {
            return Err(Failure::InvalidIdentity);
        }
        if !bool::from(claims.nonce.as_bytes().ct_eq(context.nonce.as_bytes())) {
            return Err(Failure::InvalidNonce);
        }
        let verified = VerifiedIdentity {
            issuer: claims.iss,
            client_id: context.issued_client.into(),
            subject: claims.sub,
        };
        if context
            .selected
            .is_some_and(|selected| selected != &verified)
        {
            return Err(Failure::InvalidIdentity);
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests;
