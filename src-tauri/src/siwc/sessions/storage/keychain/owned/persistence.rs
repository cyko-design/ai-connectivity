//! Native-only ownership evidence boundary. No production trust-root or credential persistence provider.
use super::*;
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub(super) owner: String,
    pub(super) api_identity: String,
    pub(super) addresses: [Address; 2],
    pub(super) policy: Policy,
}
pub(super) struct Evidence {
    pub(super) epoch: u64,
    pub(super) entries: BTreeMap<Account, Entry>,
}
pub(super) trait OwnershipPersistence: Send + Sync {
    fn gate(&self) -> &Mutex<()>;
    fn binding(&self) -> &Binding;
    // Recovery may quarantine missing references, never create replacement authority.
    fn load(&self, recovery: bool) -> Result<Evidence, Error>;
    fn finalize(&self) -> Result<(), Error>;
    fn commit(&self, expected_epoch: u64, entries: &BTreeMap<Account, Entry>)
        -> Result<u64, Error>;
}
#[cfg(test)]
mod isolated;
#[cfg(test)]
pub(super) use isolated::IsolatedOwnership;
