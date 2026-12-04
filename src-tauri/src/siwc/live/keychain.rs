//! Broker-owned Data Protection Keychain boundary. No live GUI/IPC activation or secret export.
use super::*;
mod os;
mod owner;
#[cfg(test)]
mod tests;
use owner::{Binding, Lease};
const SERVICE: &str = "design.cyko.quantcrew.ai-connectivity-poc.siwc.v1";
const ACCOUNT: &str = "native-vault-v1";
struct Scope {
    group: String,
}
#[derive(Clone)]
struct Entry {
    group: String,
    service: String,
    account: String,
    accessible: bool,
    synchronizable: bool,
    generic: bool,
    reference: Zeroizing<Vec<u8>>,
    bytes: Zeroizing<Vec<u8>>,
}
trait Api {
    fn read(&mut self, scope: &Scope) -> Result<Option<Entry>>;
    fn create(&mut self, scope: &Scope, bytes: &[u8]) -> Result<Entry>;
    fn replace(&mut self, scope: &Scope, reference: &[u8], bytes: &[u8]) -> Result<()>;
    fn delete(&mut self, scope: &Scope, reference: &[u8]) -> Result<()>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: u8,
    binding: Binding,
    revision: u64,
    payload: Vault,
}
struct Core<A: Api, L: Lease> {
    api: A,
    lease: L,
    scope: Scope,
    loaded: bool,
    quarantined: bool,
    reference: Option<Zeroizing<Vec<u8>>>,
    revision: Option<u64>,
    generation: Option<u64>,
    host: Option<String>,
    profiles_hash: Option<Vec<u8>>,
}
impl<A: Api, L: Lease> Core<A, L> {
    fn new(api: A, lease: L, group: String) -> Self {
        Self {
            api,
            lease,
            scope: Scope { group },
            loaded: false,
            quarantined: false,
            reference: None,
            revision: None,
            generation: None,
            host: None,
            profiles_hash: None,
        }
    }
    fn check(&self) -> Result<()> {
        if self.quarantined {
            return Err(Error::SecurityGate);
        }
        self.lease.check()
    }
    fn decode(&self, entry: &Entry) -> Result<Envelope> {
        if entry.group != self.scope.group
            || entry.service != SERVICE
            || entry.account != ACCOUNT
            || !entry.generic
            || !entry.accessible
            || entry.synchronizable
            || entry.reference.is_empty()
            || entry.reference.len() > 4096
            || entry.bytes.len() > 1_048_576
        {
            return Err(Error::SecurityGate);
        }
        let e: Envelope = serde_json::from_slice(&entry.bytes).map_err(|_| Error::Storage)?;
        if e.format != 1 || e.revision == 0 || e.binding != self.lease.binding() {
            return Err(Error::SecurityGate);
        }
        e.payload.validate()?;
        Ok(e)
    }
    fn remember(&mut self, e: &Envelope, reference: Zeroizing<Vec<u8>>) -> Result<()> {
        self.revision = Some(e.revision);
        self.generation = Some(e.payload.generation);
        self.host = Some(e.payload.host.clone());
        self.profiles_hash = Some(profile_digest(&e.payload)?);
        self.reference = Some(reference);
        self.loaded = true;
        Ok(())
    }
    fn verify_current(&mut self) -> Result<()> {
        let entry = self.api.read(&self.scope)?.ok_or(Error::SecurityGate)?;
        let e = self.decode(&entry)?;
        if Some(e.revision) != self.revision
            || self.reference.as_ref().map(|x| x.as_slice()) != Some(entry.reference.as_slice())
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn load_inner(&mut self) -> Result<Option<Vault>> {
        self.check()?;
        let Some(entry) = self.api.read(&self.scope)? else {
            // Missing protected root is not proof of absence/ownership after restart or prior use.
            if !self.lease.fresh() || self.loaded {
                return Err(Error::SecurityGate);
            }
            self.loaded = true;
            let initial = Vault {
                version: 1,
                host: host_id().map_err(protocol)?,
                generation: 0,
                provisional: None,
                profiles: BTreeMap::new(),
            };
            self.save_inner(&initial)?;
            return Ok(Some(initial));
        };
        let e = self.decode(&entry)?;
        if self.revision.is_some_and(|r| r != e.revision) {
            return Err(Error::Conflict);
        }
        self.check()?;
        let payload = e.payload.clone();
        self.remember(&e, entry.reference)?;
        Ok(Some(payload))
    }
    fn save_inner(&mut self, v: &Vault) -> Result<()> {
        self.check()?;
        v.validate()?;
        if !self.loaded {
            return Err(Error::Storage);
        }
        if let Some(g) = self.generation {
            if v.generation < g
                || v.generation > g.checked_add(1).ok_or(Error::Storage)?
                || self.host.as_deref() != Some(v.host.as_str())
                || (v.generation == g
                    && self.profiles_hash.as_deref() != Some(profile_digest(v)?.as_slice()))
            {
                return Err(Error::Conflict);
            }
        } else if !v.profiles.is_empty() || v.generation > 1 {
            return Err(Error::SecurityGate);
        }
        let e = Envelope {
            format: 1,
            binding: self.lease.binding(),
            revision: self
                .revision
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(Error::Storage)?,
            payload: v.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&e).map_err(|_| Error::Storage)?);
        if bytes.len() > 1_048_576 {
            return Err(Error::Storage);
        }
        if let Some(reference) = self.reference.as_ref().cloned() {
            self.verify_current()?;
            self.check()?;
            self.api.replace(&self.scope, &reference, &bytes)?;
            self.check()?;
            self.remember(&e, reference)?;
        } else {
            if !self.lease.fresh() {
                return Err(Error::SecurityGate);
            }
            let entry = self.api.create(&self.scope, &bytes)?;
            let returned = self.decode(&entry)?;
            if entry.bytes.as_slice() != bytes.as_slice() || returned.revision != e.revision {
                return Err(Error::SecurityGate);
            }
            self.check()?;
            self.remember(&returned, entry.reference)?;
        }
        Ok(())
    }
    // Owner-only terminal disposal of an empty installation, not ordinary sign-out.
    fn retire_empty(&mut self) -> Result<()> {
        let result = (|| {
            self.check()?;
            self.verify_current()?;
            let entry = self.api.read(&self.scope)?.ok_or(Error::Storage)?;
            let e = self.decode(&entry)?;
            if e.payload
                .profiles
                .values()
                .any(|p| p.tokens.is_some() || p.refreshing)
            {
                return Err(Error::Conflict);
            }
            self.api.delete(
                &self.scope,
                self.reference.as_ref().ok_or(Error::SecurityGate)?,
            )?;
            Ok(())
        })();
        self.quarantined = true;
        result
    }
}
fn profile_digest(v: &Vault) -> Result<Vec<u8>> {
    let bytes = Zeroizing::new(serde_json::to_vec(&v.profiles).map_err(|_| Error::Storage)?);
    Ok(digest::digest(&digest::SHA256, &bytes).as_ref().to_vec())
}
impl<A: Api, L: Lease> Storage for Core<A, L> {
    fn load(&mut self) -> Result<Option<Vault>> {
        let r = self.load_inner();
        if r.is_err() {
            self.quarantined = true
        }
        r
    }
    fn save(&mut self, v: &Vault) -> Result<()> {
        let r = self.save_inner(v);
        if r.is_err() {
            self.quarantined = true
        }
        r
    }
}
pub(super) struct MacVault {
    inner: Option<Core<os::SystemApi, owner::BrokerLease>>,
}
impl MacVault {
    pub fn disabled() -> Self {
        Self { inner: None }
    }
    pub fn open_production() -> Result<Self> {
        // No path/group/identity comes from Tauri, renderer, Node, environment or persisted receipt.
        let lease = owner::BrokerLease::acquire()?;
        let group = lease.group().to_owned();
        Ok(Self {
            inner: Some(Core::new(os::SystemApi, lease, group)),
        })
    }
}
impl Storage for MacVault {
    fn load(&mut self) -> Result<Option<Vault>> {
        self.inner.as_mut().ok_or(Error::SecurityGate)?.load()
    }
    fn save(&mut self, v: &Vault) -> Result<()> {
        self.inner.as_mut().ok_or(Error::SecurityGate)?.save(v)
    }
}
