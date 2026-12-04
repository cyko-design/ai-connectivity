//! Disposable synthetic executable. This is not Claude Code and never invokes it.
#[allow(dead_code)]
#[path = "../../src-tauri/src/anthropic_cli/protocol.rs"]
mod protocol;
use protocol::*;
use std::io::{Read, Write};
fn main() {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--synthetic-json-v1"] {
        std::process::exit(64);
    }
    if std::env::var("AI_POC_SYNTHETIC_CLI").ok().as_deref() != Some(MARKER)
        || std::env::vars_os().any(|(k, _)| k != "AI_POC_SYNTHETIC_CLI" && k != "TMPDIR")
    {
        std::process::exit(65);
    }
    let mut input = Vec::new();
    std::io::stdin().take(4097).read_to_end(&mut input).unwrap();
    if input.len() > 4096 {
        std::process::exit(66);
    }
    let request: Request = match serde_json::from_slice(&input) {
        Ok(r) => r,
        Err(_) => std::process::exit(67),
    };
    match request.scenario {
        Scenario::Nonzero => {
            eprintln!("synthetic redacted failure");
            std::process::exit(23);
        }
        Scenario::Timeout => std::thread::sleep(std::time::Duration::from_secs(30)),
        Scenario::StdoutFlood => {
            let _ = std::io::stdout().write_all(&[b'x'; 32768]);
            return;
        }
        Scenario::StderrFlood => {
            let _ = std::io::stderr().write_all(&[b'x'; 8192]);
            return;
        }
        Scenario::Malformed => {
            print!("not-json");
            return;
        }
        _ => {}
    }
    let response = Response {
        version: 1,
        marker: MARKER.into(),
        request_id: request.request_id,
        specialist: request.specialist,
        summary: "Synthetic specialist result only".into(),
        synthetic_pid: std::process::id(),
        usage: Usage {
            provenance: "synthetic_fixture".into(),
            input_tokens: 3,
            output_tokens: 5,
        },
    };
    let mut response = serde_json::to_value(response).unwrap();
    match request.scenario {
        Scenario::WrongAttribution => response["request_id"] = "different-synthetic-request".into(),
        Scenario::UnknownField => response["unapproved_charge"] = "not-an-invoice".into(),
        _ => {}
    }
    print!("{}", response);
}
