use super::*;
#[derive(Clone, Copy, PartialEq)]
enum Call {
    Create,
    Attributes,
    Read,
    Update,
    Delete,
}
#[derive(Clone, Copy, Default)]
enum CreateFault {
    #[default]
    None,
    Duplicate,
    Missing,
    Empty,
    Oversized,
    Foreign,
    Weak,
    Reused,
    Ambiguous,
}
#[derive(Clone, Copy)]
enum AttrFault {
    Application,
    Store,
    Accessibility,
    Interaction,
    Account,
    Service,
    Reference,
    Group,
    Policy,
    Class,
    Multiple,
}
#[derive(Clone, Copy, Default)]
enum MutationFault {
    #[default]
    None,
    Denied,
    Ambiguous,
    Multiple,
    NotFound,
}
struct Item {
    selector: Selector,
    bytes: Zeroizing<Vec<u8>>,
}
#[derive(Default)]
struct Model {
    items: BTreeMap<(String, String), Item>,
    calls: Vec<Call>,
    create: CreateFault,
    attributes: Option<AttrFault>,
    update: MutationFault,
    delete: MutationFault,
}
struct MockOs {
    id: String,
    model: Mutex<Model>,
    denied: AtomicBool,
    foreign_identity: AtomicBool,
    invalid_data: AtomicBool,
    denied_read: AtomicBool,
}
impl Default for MockOs {
    fn default() -> Self {
        Self {
            id: random_value().unwrap(),
            model: Mutex::new(Model::default()),
            denied: AtomicBool::new(false),
            foreign_identity: AtomicBool::new(false),
            invalid_data: AtomicBool::new(false),
            denied_read: AtomicBool::new(false),
        }
    }
}
fn key(a: &Address) -> (String, String) {
    (a.service.clone(), a.account.clone())
}
impl MockOs {
    fn access(&self) -> Result<(), OsError> {
        if self.denied.load(Ordering::Acquire) {
            Err(OsError::Denied)
        } else {
            Ok(())
        }
    }
    fn valid(model: &Model, selector: &Selector) -> Result<(), OsError> {
        let item = model
            .items
            .get(&key(&selector.address))
            .ok_or(OsError::NotFound)?;
        if item.selector != *selector {
            return Err(OsError::Denied);
        }
        Ok(())
    }
    fn count(&self, call: Call) -> usize {
        self.model
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|v| **v == call)
            .count()
    }
}
impl NativeApi for MockOs {
    fn identity(&self) -> &str {
        if self.foreign_identity.load(Ordering::Acquire) {
            "synthetic-foreign-backend"
        } else {
            &self.id
        }
    }
    fn create_exclusive(
        &self,
        address: &Address,
        policy: &Policy,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Created, OsError> {
        self.access()?;
        let mut m = self.model.lock().unwrap();
        m.calls.push(Call::Create);
        if matches!(m.create, CreateFault::Duplicate) || m.items.contains_key(&key(address)) {
            return Err(OsError::Duplicate);
        }
        let reference = PersistentReference(Zeroizing::new(random_value().unwrap().into_bytes()));
        let selector = Selector {
            address: address.clone(),
            reference: reference.clone(),
            policy: policy.clone(),
        };
        let mut returned = selector.clone();
        let mut response = Some(reference);
        match m.create {
            CreateFault::Missing => response = None,
            CreateFault::Empty => response = Some(PersistentReference(Zeroizing::new(Vec::new()))),
            CreateFault::Oversized => {
                response = Some(PersistentReference(Zeroizing::new(vec![
                    b'x';
                    MAX_REFERENCE + 1
                ])))
            }
            CreateFault::Foreign => returned.address.service = "synthetic-foreign-service".into(),
            CreateFault::Weak => returned.policy.interaction_allowed = true,
            CreateFault::Reused => {
                let r = m.items.values().next().unwrap().selector.reference.clone();
                returned.reference = r.clone();
                response = Some(r);
            }
            _ => {}
        }
        m.items.insert(key(address), Item { selector, bytes });
        if matches!(m.create, CreateFault::Ambiguous) {
            return Err(OsError::Ambiguous);
        }
        Ok(Created {
            reference: response,
            attributes: Attributes {
                selector: returned,
                generic_password: true,
                matches: 1,
            },
        })
    }
    fn attributes(&self, selector: &Selector) -> Result<Attributes, OsError> {
        self.access()?;
        let mut m = self.model.lock().unwrap();
        m.calls.push(Call::Attributes);
        Self::valid(&m, selector)?;
        let mut a = Attributes {
            selector: selector.clone(),
            generic_password: true,
            matches: 1,
        };
        match m.attributes {
            Some(AttrFault::Application) => {
                a.selector.policy.application = "synthetic-other-app".into()
            }
            Some(AttrFault::Store) => a.selector.policy.store = Store::Legacy,
            Some(AttrFault::Accessibility) => {
                a.selector.policy.accessibility = Accessibility::Unrestricted
            }
            Some(AttrFault::Interaction) => a.selector.policy.interaction_allowed = true,
            Some(AttrFault::Account) => {
                a.selector.address.account = "synthetic-other-account".into()
            }
            Some(AttrFault::Service) => a.selector.address.service = "synthetic-other-run".into(),
            Some(AttrFault::Reference) => {
                a.selector.reference =
                    PersistentReference(Zeroizing::new(b"synthetic-wrong-reference".to_vec()))
            }
            Some(AttrFault::Group) => a.selector.policy.group = "synthetic-other-group".into(),
            Some(AttrFault::Policy) => a.selector.policy.synchronizable = true,
            Some(AttrFault::Class) => a.generic_password = false,
            Some(AttrFault::Multiple) => a.matches = 2,
            None => {}
        }
        Ok(a)
    }
    fn read_owned(&self, selector: &Selector) -> Result<Zeroizing<Vec<u8>>, OsError> {
        self.access()?;
        let mut m = self.model.lock().unwrap();
        m.calls.push(Call::Read);
        Self::valid(&m, selector)?;
        if self.denied_read.load(Ordering::Acquire) {
            return Err(OsError::Denied);
        }
        if self.invalid_data.load(Ordering::Acquire) {
            return Ok(Zeroizing::new(b"synthetic-corrupt-data".to_vec()));
        }
        Ok(m.items[&key(&selector.address)].bytes.clone())
    }
    fn replace_owned(
        &self,
        selector: &Selector,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<usize, OsError> {
        self.access()?;
        let mut m = self.model.lock().unwrap();
        m.calls.push(Call::Update);
        Self::valid(&m, selector)?;
        match m.update {
            MutationFault::Denied => return Err(OsError::Denied),
            MutationFault::NotFound => return Err(OsError::NotFound),
            _ => {}
        }
        m.items.get_mut(&key(&selector.address)).unwrap().bytes = bytes;
        match m.update {
            MutationFault::Ambiguous => Err(OsError::Ambiguous),
            MutationFault::Multiple => Ok(2),
            _ => Ok(1),
        }
    }
    fn delete_owned(&self, selector: &Selector) -> Result<usize, OsError> {
        self.access()?;
        let mut m = self.model.lock().unwrap();
        m.calls.push(Call::Delete);
        Self::valid(&m, selector)?;
        match m.delete {
            MutationFault::Denied => return Err(OsError::Denied),
            MutationFault::NotFound => return Err(OsError::NotFound),
            _ => {}
        }
        m.items.remove(&key(&selector.address));
        match m.delete {
            MutationFault::Ambiguous => Err(OsError::Ambiguous),
            MutationFault::Multiple => Ok(2),
            _ => Ok(1),
        }
    }
}
fn fixture() -> (Adapter<MockOs>, Arc<MockOs>) {
    let api = Arc::new(MockOs::default());
    (Adapter::fixture(Arc::clone(&api)).unwrap(), api)
}
fn payload(account: Account, kind: Seed) -> Zeroizing<Vec<u8>> {
    let mut m = Manager::new(Arc::new(SyntheticStore::default()), 1000).unwrap();
    m.seed(account, kind, 1000).unwrap();
    encode(&m.storage.load(account).unwrap()).unwrap()
}
fn data(account: Account) -> Zeroizing<Vec<u8>> {
    payload(account, Seed::Active)
}
#[test]
fn disabled_transport_cannot_create_read_update_or_delete_even_through_owned_contract() {
    let adapter = Adapter::fixture(Arc::new(DisabledOs)).unwrap();
    assert_eq!(
        adapter.create(Account::Alpha, data(Account::Alpha)).err(),
        Some(Error::Disabled)
    );
    let selector = Selector {
        address: adapter.address(Account::Alpha).clone(),
        reference: PersistentReference(Zeroizing::new(b"synthetic".to_vec())),
        policy: Policy::fixture(),
    };
    assert!(adapter.api.attributes(&selector).is_err());
    assert!(adapter.api.read_owned(&selector).is_err());
    assert!(adapter
        .api
        .replace_owned(&selector, data(Account::Alpha))
        .is_err());
    assert!(adapter.api.delete_owned(&selector).is_err());
}
#[test]
fn duplicate_creation_never_becomes_update_read_or_adoption() {
    let (a, api) = fixture();
    api.model.lock().unwrap().create = CreateFault::Duplicate;
    assert_eq!(
        a.create(Account::Alpha, data(Account::Alpha)).err(),
        Some(Error::Conflict)
    );
    assert_eq!(
        a.create(Account::Alpha, data(Account::Alpha)).err(),
        Some(Error::Conflict)
    );
    assert_eq!(api.count(Call::Create), 1);
    assert_eq!(api.count(Call::Read), 0);
    assert_eq!(api.count(Call::Update), 0);
    assert_eq!(api.count(Call::Delete), 0);
    assert!(a.entries.lock().unwrap()[&Account::Alpha]
        .reference
        .is_none());
}
#[test]
fn repeated_create_with_owned_account_is_not_an_upsert() {
    let (a, api) = fixture();
    let bytes = data(Account::Alpha);
    let h = a.create(Account::Alpha, bytes.clone()).unwrap();
    assert_eq!(
        a.create(Account::Alpha, payload(Account::Alpha, Seed::MissingPlan))
            .err(),
        Some(Error::Conflict)
    );
    assert!(a.read(&h).unwrap() == bytes);
    assert_eq!(api.count(Call::Create), 1);
    assert_eq!(api.count(Call::Update), 0);
}
#[test]
fn uncertain_or_invalid_creation_evidence_never_creates_an_owned_handle() {
    for fault in [
        CreateFault::Missing,
        CreateFault::Empty,
        CreateFault::Oversized,
        CreateFault::Foreign,
        CreateFault::Weak,
        CreateFault::Ambiguous,
    ] {
        let (a, api) = fixture();
        api.model.lock().unwrap().create = fault;
        assert_eq!(
            a.create(Account::Alpha, data(Account::Alpha)).err(),
            Some(Error::Unconfirmed)
        );
        let entries = a.entries.lock().unwrap();
        assert!(entries[&Account::Alpha].reference.is_none());
        assert!(entries[&Account::Alpha].state == State::Uncertain);
        drop(entries);
        assert_eq!(api.count(Call::Create), 1);
        assert_eq!(api.count(Call::Read), 0);
        assert_eq!(api.count(Call::Update), 0);
        assert_eq!(api.count(Call::Delete), 0);
    }
}
#[test]
fn cross_account_reused_creation_reference_is_quarantined_without_touching_other_account() {
    let (a, api) = fixture();
    let beta = data(Account::Beta);
    let h = a.create(Account::Beta, beta.clone()).unwrap();
    api.model.lock().unwrap().create = CreateFault::Reused;
    assert_eq!(
        a.create(Account::Alpha, data(Account::Alpha)).err(),
        Some(Error::Unconfirmed)
    );
    assert!(a.read(&h).unwrap() == beta);
    assert_eq!(api.count(Call::Update), 0);
    assert_eq!(api.count(Call::Delete), 0);
}
#[test]
fn foreign_invalid_unowned_and_stale_handles_are_rejected_before_transport_calls() {
    for kind in 0..5 {
        let (a, api) = fixture();
        let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        let other = Adapter::fixture(Arc::clone(&api)).unwrap();
        let foreign = other.create(Account::Alpha, data(Account::Alpha)).unwrap();
        let mut forged = h.clone();
        match kind {
            0 => forged.owner = foreign.owner,
            1 => forged.account = Account::Beta,
            2 => forged.reference = foreign.reference,
            3 => forged.reference = PersistentReference(Zeroizing::new(Vec::new())),
            _ => forged.generation += 1,
        }
        let calls = api.model.lock().unwrap().calls.len();
        assert!(a.read(&forged).is_err());
        assert!(a.rotate(&forged, data(Account::Alpha)).is_err());
        assert!(a.delete(&forged).is_err());
        assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    }
}
#[test]
fn every_attribute_scope_and_policy_mismatch_blocks_payload_and_mutations() {
    for fault in [
        AttrFault::Application,
        AttrFault::Store,
        AttrFault::Accessibility,
        AttrFault::Interaction,
        AttrFault::Account,
        AttrFault::Service,
        AttrFault::Reference,
        AttrFault::Group,
        AttrFault::Policy,
        AttrFault::Class,
        AttrFault::Multiple,
    ] {
        let (a, api) = fixture();
        let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        api.model.lock().unwrap().attributes = Some(fault);
        assert_eq!(a.read(&h).err(), Some(Error::Policy));
        assert!(a.rotate(&h, data(Account::Alpha)).is_err());
        assert!(a.delete(&h).is_err());
        assert_eq!(api.count(Call::Read), 0);
        assert_eq!(api.count(Call::Update), 0);
        assert_eq!(api.count(Call::Delete), 0);
    }
}
#[test]
fn rejected_local_policy_never_reaches_a_transport() {
    for kind in 0..6 {
        let (mut a, api) = fixture();
        match kind {
            0 => a.policy.store = Store::Legacy,
            1 => a.policy.group = "synthetic-unknown-group".into(),
            2 => a.policy.application = "synthetic-other-app".into(),
            3 => a.policy.accessibility = Accessibility::Unrestricted,
            4 => a.policy.synchronizable = true,
            _ => a.policy.interaction_allowed = true,
        }
        assert_eq!(
            a.create(Account::Alpha, data(Account::Alpha)).err(),
            Some(Error::Policy)
        );
        assert!(api.model.lock().unwrap().calls.is_empty());
    }
}
#[test]
fn denied_attributes_or_payload_never_expose_data_and_leave_cleanup_only_state() {
    for payload_denial in [false, true] {
        let (a, api) = fixture();
        let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        if payload_denial {
            api.denied_read.store(true, Ordering::Release);
        } else {
            api.denied.store(true, Ordering::Release);
        }
        assert_eq!(a.read(&h).err(), Some(Error::Unavailable));
        assert!(a.entries.lock().unwrap()[&Account::Alpha].state == State::CleanupOnly);
        assert!(a.read(&h).is_err());
        assert!(a.rotate(&h, data(Account::Alpha)).is_err());
        api.denied.store(false, Ordering::Release);
        api.denied_read.store(false, Ordering::Release);
        a.delete(&h).unwrap(); // Explicit cleanup after fresh successful attribute checks, not a data retry.
    }
}
#[test]
fn invalid_payloads_and_corrupt_reads_never_authorize_or_trigger_fallback_writes() {
    let (a, api) = fixture();
    assert_eq!(
        a.create(Account::Alpha, data(Account::Beta)).err(),
        Some(Error::InvalidInput)
    );
    assert!(api.model.lock().unwrap().calls.is_empty());
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let calls = api.model.lock().unwrap().calls.len();
    assert_eq!(
        a.rotate(&h, Zeroizing::new(b"synthetic-corruption".to_vec()))
            .err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    api.invalid_data.store(true, Ordering::Release);
    assert_eq!(a.read(&h).err(), Some(Error::InvalidInput));
    assert!(a.entries.lock().unwrap()[&Account::Alpha].state == State::CleanupOnly);
}
#[test]
fn rotation_replaces_one_combined_record_and_stale_handle_cannot_repeat_it() {
    let (a, api) = fixture();
    let alpha = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let beta_bytes = data(Account::Beta);
    let beta = a.create(Account::Beta, beta_bytes.clone()).unwrap();
    let new_bytes = payload(Account::Alpha, Seed::MissingPlan);
    let fresh = a.rotate(&alpha, new_bytes.clone()).unwrap();
    assert!(a.read(&fresh).unwrap() == new_bytes);
    assert!(a.read(&beta).unwrap() == beta_bytes);
    let calls = api.model.lock().unwrap().calls.len();
    assert_eq!(
        a.rotate(&alpha, data(Account::Alpha)).err(),
        Some(Error::ForeignReference)
    );
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    assert_eq!(api.count(Call::Update), 1);
}
#[test]
fn concurrent_rotation_and_creation_have_single_winners() {
    use std::sync::Barrier;
    let (a, api) = fixture();
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let a = Arc::new(a);
    let gate = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let (a, gate, h) = (Arc::clone(&a), Arc::clone(&gate), h.clone());
        threads.push(std::thread::spawn(move || {
            let bytes = data(Account::Alpha);
            gate.wait();
            a.rotate(&h, bytes)
        }));
    }
    let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(api.count(Call::Update), 1);
    let gate = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let (a, gate) = (Arc::clone(&a), Arc::clone(&gate));
        threads.push(std::thread::spawn(move || {
            let bytes = data(Account::Beta);
            gate.wait();
            a.create(Account::Beta, bytes)
        }));
    }
    assert_eq!(
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|r| r.is_ok())
            .count(),
        1
    );
    assert_eq!(api.count(Call::Create), 2);
}
#[test]
fn ambiguous_failed_or_multi_item_updates_are_not_retried_or_treated_as_success() {
    for fault in [
        MutationFault::Denied,
        MutationFault::NotFound,
        MutationFault::Ambiguous,
        MutationFault::Multiple,
    ] {
        let (a, api) = fixture();
        let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        api.model.lock().unwrap().update = fault;
        assert_eq!(
            a.rotate(&h, data(Account::Alpha)).err(),
            Some(Error::Unconfirmed)
        );
        assert!(a.read(&h).is_err());
        assert!(a.rotate(&h, data(Account::Alpha)).is_err());
        assert_eq!(api.count(Call::Update), 1);
        a.delete(&h).unwrap();
    }
}
#[test]
fn deletion_requires_confirmation_and_never_assumes_not_found_means_removed() {
    for fault in [
        MutationFault::Denied,
        MutationFault::NotFound,
        MutationFault::Ambiguous,
        MutationFault::Multiple,
    ] {
        let (a, api) = fixture();
        let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
        api.model.lock().unwrap().delete = fault;
        assert_eq!(a.delete(&h).err(), Some(Error::Unconfirmed));
        assert!(a.entries.lock().unwrap()[&Account::Alpha].state == State::CleanupOnly);
        assert!(a.read(&h).is_err());
        if matches!(fault, MutationFault::Ambiguous | MutationFault::Multiple) {
            assert!(a.delete(&h).is_err());
        }
    }
}
#[test]
fn explicit_sign_out_is_account_scoped_idempotent_and_blocks_late_rotation() {
    let (a, api) = fixture();
    let alpha = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let beta_bytes = data(Account::Beta);
    let beta = a.create(Account::Beta, beta_bytes.clone()).unwrap();
    a.delete(&alpha).unwrap();
    let calls = api.model.lock().unwrap().calls.len();
    a.delete(&alpha).unwrap();
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
    assert_eq!(api.count(Call::Delete), 1);
    assert!(a.read(&alpha).is_err());
    assert!(a.rotate(&alpha, data(Account::Alpha)).is_err());
    assert_eq!(
        a.create(Account::Alpha, data(Account::Alpha)).err(),
        Some(Error::Conflict)
    );
    assert!(a.read(&beta).unwrap() == beta_bytes);
}
#[test]
fn changed_backend_identity_cannot_use_existing_ownership() {
    let (a, api) = fixture();
    let h = a.create(Account::Alpha, data(Account::Alpha)).unwrap();
    let calls = api.model.lock().unwrap().calls.len();
    api.foreign_identity.store(true, Ordering::Release);
    assert_eq!(a.read(&h).err(), Some(Error::ForeignReference));
    assert!(a.rotate(&h, data(Account::Alpha)).is_err());
    assert!(a.delete(&h).is_err());
    assert_eq!(api.model.lock().unwrap().calls.len(), calls);
}
#[test]
fn errors_and_diagnostics_have_no_credentials_or_persistent_reference_bytes() {
    let (a, api) = fixture();
    let bytes = data(Account::Alpha);
    let record = decode(Account::Alpha, &bytes).unwrap();
    let c = record.credentials.as_ref().unwrap();
    let h = a.create(Account::Alpha, bytes).unwrap();
    api.denied.store(true, Ordering::Release);
    let diagnostic = format!("{:?}", a.read(&h).err().unwrap());
    for secret in [&*c.access, &*c.refresh, &*c.id_token, &*c.nonce] {
        assert!(!diagnostic.contains(secret));
    }
    assert!(!diagnostic
        .as_bytes()
        .windows(h.reference.0.len())
        .any(|part| part == h.reference.0.as_slice()));
}

#[cfg(target_os = "macos")]
#[test]
fn unclassified_native_status_is_redacted_without_message_lookup_or_success_inference() {
    // The pinned Error::from_code is a pure Rust NonZeroI32 wrapper; no OS operation occurs.
    let raw = security_framework::base::Error::from_code(-12345);
    let error = OsError::from(raw);
    assert_eq!(error, OsError::Unavailable);
    assert_eq!(format!("{error:?}"), "Unavailable");
}

mod persistence_tests;

mod broker_tests;
