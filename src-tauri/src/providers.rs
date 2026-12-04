//! No credential, environment, filesystem, subprocess or HTTP access in this module.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    Openai,
    Anthropic,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Subscription,
    ApiKey,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Method {
    method: AuthMethod,
    adapter: String,
    eligibility: String,
    reason: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Model {
    pub id: String,
    label: String,
    provenance: String,
    structured_output: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Provider {
    pub provider: ProviderId,
    label: String,
    methods: Vec<Method>,
    pub models: Vec<Model>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    mode: String,
    live_enabled: bool,
    pub providers: Vec<Provider>,
}

pub fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../fixtures/foundation.json"))
        .expect("compile-time synthetic fixture must match native contract")
}

// Deliberately no native authentication/inference command or live adapter.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_snapshot_matches_shared_fixture_and_has_no_live_switch() {
        let value = serde_json::to_value(snapshot()).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../fixtures/foundation.json")).unwrap();
        assert_eq!(value, fixture);
        assert_eq!(value["liveEnabled"], false);
        assert_eq!(value["mode"], "synthetic_only");
    }

    #[test]
    fn catalogs_remain_provider_scoped_and_marked_synthetic() {
        let data = snapshot();
        assert_eq!(data.providers.len(), 2);
        let adapters: std::collections::BTreeSet<_> = data
            .providers
            .iter()
            .flat_map(|p| p.methods.iter().map(|m| m.adapter.as_str()))
            .collect();
        assert_eq!(
            adapters,
            [
                "anthropic_api_key",
                "chatgpt_siwc",
                "claude_pi_sdk",
                "openai_api_key"
            ]
            .into_iter()
            .collect()
        );
        assert_ne!(data.providers[0].provider, data.providers[1].provider);
        for provider in &data.providers {
            assert_eq!(provider.methods.len(), 2);
            assert_eq!(provider.models[0].provenance, "synthetic_fixture");
        }
        assert_ne!(
            data.providers[0].models[0].id,
            data.providers[1].models[0].id
        );
    }

    #[test]
    fn anthropic_sdk_subscription_remains_permission_blocked() {
        let data = snapshot();
        let provider = &data.providers[1];
        let method = provider
            .methods
            .iter()
            .find(|m| m.method == AuthMethod::Subscription)
            .unwrap();
        assert_eq!(method.eligibility, "blocked_permission");
        assert_eq!(method.adapter, "claude_pi_sdk");
    }

    #[test]
    fn unknown_provider_and_secret_fields_rejected() {
        assert!(serde_json::from_str::<ProviderId>("\"unsupported_provider\"").is_err());
        let mut value = serde_json::to_value(snapshot()).unwrap();
        value["accessToken"] = "synthetic-canary".into();
        assert!(serde_json::from_value::<Snapshot>(value).is_err());
    }
}
