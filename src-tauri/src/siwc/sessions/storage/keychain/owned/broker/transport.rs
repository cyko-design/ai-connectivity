//! Inactive native transport contract; no XPC service, OS peer handles or signing verification.
//! Wire messages never establish identity. Mock policy decisions are test-only evidence.
use super::*;
const MAX_MESSAGE: usize = 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum TransportError {
    Disabled,
    Malformed,
    Unsupported,
    PeerUnavailable,
    PeerDenied,
    BrokerUnverified,
    Closed,
    Broker(BrokerError),
}
// Native transport context, not deserializable from a request; no actual OS identity is represented.
pub(in super::super) struct PeerContext {
    fixture_id: Option<String>,
}
impl PeerContext {
    pub(in super::super) fn unavailable() -> Self {
        Self { fixture_id: None }
    }
    #[cfg(test)]
    pub(in super::super) fn fixture_label(&self) -> Option<&str> {
        self.fixture_id.as_deref()
    }
    #[cfg(test)]
    pub(in super::super) fn fixture(id: &str) -> Self {
        Self {
            fixture_id: Some(id.into()),
        }
    }
}
pub(in super::super) trait PeerVerification: Send + Sync {
    fn broker_allowed(&self) -> Result<(), TransportError>;
    fn peer(&self, context: &PeerContext) -> Result<SyntheticPeer, TransportError>;
}
pub(in super::super) struct UnavailableVerification;
impl PeerVerification for UnavailableVerification {
    fn broker_allowed(&self) -> Result<(), TransportError> {
        Err(TransportError::BrokerUnverified)
    }
    fn peer(&self, _: &PeerContext) -> Result<SyntheticPeer, TransportError> {
        Err(TransportError::PeerUnavailable)
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireOperation {
    Status,
    RotateFixture,
    SignOut,
    #[serde(other)]
    Unsupported,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    version: u8,
    account: Account,
    session: u64,
    ownership: u64,
    operation: WireOperation,
}
fn decode_request(bytes: &[u8]) -> Result<Request, TransportError> {
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE {
        return Err(TransportError::Malformed);
    }
    let wire: WireRequest = serde_json::from_slice(bytes).map_err(|_| TransportError::Malformed)?;
    if wire.version != 1 || wire.session == 0 || wire.ownership == 0 {
        return Err(TransportError::Malformed);
    }
    let operation = match wire.operation {
        WireOperation::Status => Operation::Status,
        WireOperation::RotateFixture => Operation::RotateFixture,
        WireOperation::SignOut => Operation::SignOut,
        WireOperation::Unsupported => return Err(TransportError::Unsupported),
    };
    Ok(Request {
        account: wire.account,
        session: wire.session,
        ownership: wire.ownership,
        operation,
    })
}
pub(in super::super) struct Channel<A: NativeApi> {
    transport: String,
    broker: Arc<Broker<A>>,
    peer: PeerContext,
    authorized_peer: SyntheticPeer,
    connection: Mutex<Option<Connection>>,
}
impl<A: NativeApi> Channel<A> {
    pub(in super::super) fn interrupt(&self) -> Result<(), TransportError> {
        let mut connection = self.connection.lock().map_err(|_| TransportError::Closed)?;
        self.close(&mut connection)
    }
    fn close(&self, connection: &mut Option<Connection>) -> Result<(), TransportError> {
        if let Some(capability) = connection.take() {
            self.broker
                .disconnect(&capability)
                .map_err(TransportError::Broker)?;
        }
        Ok(())
    }
}
impl<A: NativeApi> Drop for Channel<A> {
    fn drop(&mut self) {
        // Revoke metadata only; never delete credentials or imply completion of admitted work.
        if let Ok(connection) = self.connection.get_mut() {
            if let Some(capability) = connection.take() {
                let _ = self.broker.disconnect(&capability);
            }
        }
    }
}
pub(in super::super) struct Transport<A: NativeApi, V: PeerVerification> {
    broker: Arc<Broker<A>>,
    verification: Arc<V>,
    instance: String,
    enabled: bool,
}
impl<A: NativeApi> Transport<A, UnavailableVerification> {
    pub(in super::super) fn disabled(broker: Arc<Broker<A>>) -> Self {
        Self {
            broker,
            verification: Arc::new(UnavailableVerification),
            instance: "disabled-transport".into(),
            enabled: false,
        }
    }
}
impl<A: NativeApi, V: PeerVerification> Transport<A, V> {
    fn verify(&self, context: &PeerContext) -> Result<SyntheticPeer, TransportError> {
        self.verification.broker_allowed()?;
        if context.fixture_id.is_none() {
            return Err(TransportError::PeerUnavailable);
        }
        self.verification.peer(context)
    }
    pub(in super::super) fn open(&self, peer: PeerContext) -> Result<Channel<A>, TransportError> {
        if !self.enabled {
            return Err(TransportError::Disabled);
        }
        let decision = self.verify(&peer)?;
        let connection = self
            .broker
            .connect(decision)
            .map_err(TransportError::Broker)?;
        Ok(Channel {
            transport: self.instance.clone(),
            broker: self.broker.clone(),
            peer,
            authorized_peer: decision,
            connection: Mutex::new(Some(connection)),
        })
    }
    pub(in super::super) fn send(
        &self,
        channel: &Channel<A>,
        bytes: &[u8],
    ) -> Result<Reply, TransportError> {
        if !self.enabled {
            return Err(TransportError::Disabled);
        }
        if channel.transport != self.instance {
            return Err(TransportError::Closed);
        }
        // Serialize invalidation with admitted requests on this channel; broker serializes account mutation.
        let mut connection = channel
            .connection
            .lock()
            .map_err(|_| TransportError::Closed)?;
        if connection.is_none() {
            return Err(TransportError::Closed);
        }
        match self.verify(&channel.peer) {
            Ok(decision) if decision == channel.authorized_peer => {}
            Ok(_) => {
                let _ = channel.close(&mut connection);
                return Err(TransportError::PeerDenied);
            }
            Err(error) => {
                let _ = channel.close(&mut connection);
                return Err(error);
            }
        }
        let request = decode_request(bytes)?;
        let capability = connection.as_ref().ok_or(TransportError::Closed)?;
        let result = self
            .broker
            .request(capability, request)
            .map_err(TransportError::Broker);
        if matches!(
            result,
            Err(TransportError::Broker(
                BrokerError::Storage | BrokerError::Interrupted | BrokerError::Disabled
            ))
        ) {
            let _ = channel.close(&mut connection);
        }
        result
    }
}
#[cfg(test)]
impl<A: SyntheticTransport, V: PeerVerification> Transport<A, V> {
    pub(in super::super) fn synthetic(broker: Arc<Broker<A>>, verification: Arc<V>) -> Self {
        Self {
            broker,
            verification,
            instance: random_value().unwrap(),
            enabled: true,
        }
    }
}
