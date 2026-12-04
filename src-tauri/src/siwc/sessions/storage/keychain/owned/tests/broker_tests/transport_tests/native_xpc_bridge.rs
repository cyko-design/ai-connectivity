//! Opt-in bridge for the disposable native fixture; mock credentials only, not application IPC.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io::{BufRead, Read, Write};
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    Send { message: String },
    Interrupt,
}
#[test]
fn native_xpc_bridge_worker() {
    if std::env::var("AI_POC_NATIVE_XPC_BRIDGE").ok().as_deref() != Some("synthetic-v1") {
        return;
    }
    let (transport, _broker, api, _verification, _root) = transport();
    let channel = transport.open(PeerContext::fixture("alpha")).unwrap();
    println!("B20_READY");
    std::io::stdout().flush().unwrap();
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    loop {
        let mut bytes = Vec::new();
        let n = input
            .by_ref()
            .take(8193)
            .read_until(b'\n', &mut bytes)
            .unwrap();
        if n == 0 {
            break;
        }
        if n > 8192 || !bytes.ends_with(b"\n") {
            break;
        }
        let frame: Frame = match serde_json::from_slice(&bytes) {
            Ok(f) => f,
            Err(_) => break,
        };
        let result = match frame {
            Frame::Send { message } => match STANDARD.decode(message) {
                Ok(message) => match transport.send(&channel, &message) {
                    Ok(reply) => {
                        serde_json::json!({"outcome":format!("{:?}", reply.state),"ownership":reply.ownership,"macos_peer_verified":false,"synthetic_identity_only":true,"inference_enabled":false})
                    }
                    Err(error) => serde_json::json!({"outcome":format!("{error:?}")}),
                },
                Err(_) => serde_json::json!({"outcome":"Malformed"}),
            },
            Frame::Interrupt => {
                channel.interrupt().unwrap();
                let closed = transport.send(&channel, &wire("alpha", 1, "status"))
                    == Err(TransportError::Closed);
                serde_json::json!({"outcome":"Closed","grant_revoked":closed})
            }
        };
        let mut result = result;
        result["mock_keychain_calls"] = serde_json::json!(calls(&api));
        writeln!(output, "B20_REPLY {}", result).unwrap();
        output.flush().unwrap();
    }
    channel.interrupt().unwrap();
}
