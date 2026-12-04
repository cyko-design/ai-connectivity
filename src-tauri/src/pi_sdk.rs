//! Default-off native bridge to the existing offline Pi host. Private pipes only.
use crate::{
    anthropic_cli::{run_bounded, Error as ProcessError, ProcessLimits},
    providers::{AuthMethod, ProviderId},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub request_id: String,
    pub provider: ProviderId,
    pub method: AuthMethod,
    pub account_id: String,
    pub permission: bool,
    pub question: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    None,
    Disabled,
    InvalidRequest,
    UnsupportedMethod,
    PermissionRequired,
    Busy,
    Duplicate,
    Cancelled,
    Timeout,
    BackendUnavailable,
    InvalidResponse,
    OutputLimit,
    PlanPermissionRequired,
    SdkFailure,
    CleanupFailed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpecialistResult {
    request_id: String,
    specialist: String,
    method: String,
    summary: String,
    provenance: String,
    #[serde(deserialize_with = "Option::<u64>::deserialize")]
    cost_microusd: Option<u64>,
    live_enabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reply {
    version: u8,
    request_id: String,
    state: String,
    code: Code,
    authentication: String,
    sdk_version: String,
    provenance: String,
    live_enabled: bool,
    results: Vec<SpecialistResult>,
}
impl Reply {
    fn failure(id: &str, code: Code) -> Self {
        Self {
            version: 1,
            request_id: if valid_id(id) {
                id.into()
            } else {
                "invalid".into()
            },
            state: "failed".into(),
            code,
            authentication: "none".into(),
            sdk_version: "1.6.1".into(),
            provenance: "synthetic_fixture".into(),
            live_enabled: false,
            results: vec![],
        }
    }
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
#[derive(PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
    len: u64,
}
fn identity(m: &fs::Metadata) -> Identity {
    Identity {
        dev: m.dev(),
        ino: m.ino(),
        uid: m.uid(),
        mode: m.mode(),
        len: m.len(),
    }
}
mod trust;
struct Config {
    runtime: PathBuf,
    host: PathBuf,
    trust: trust::Runtime,
    work_root: PathBuf,
    deadline: Duration,
    scenario: &'static str,
}
impl Config {
    fn validate(&self) -> Result<(), Code> {
        if self.runtime != self.trust.node() || self.host != self.trust.host() {
            return Err(Code::BackendUnavailable);
        }
        self.trust.validate()
    }
    #[cfg(any(
        all(test, feature = "pi-sdk-fixture"),
        all(debug_assertions, feature = "pi-sdk-dev-gui", target_arch = "x86_64")
    ))]
    fn fixture(scenario: &'static str) -> Result<Self, Code> {
        let host = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or(Code::BackendUnavailable)?
            .join("sdk-host");
        let trust = trust::Runtime::approved(
            &host,
            Path::new("/private/tmp/quantcrew-tools/node-v22.23.5-darwin-x64/bin/node"),
        )?;
        let mut root = Workspace::create(
            &fs::canonicalize(std::env::temp_dir()).map_err(|_| Code::BackendUnavailable)?,
        )?;
        root.cleaned = true;
        Ok(Self {
            runtime: trust.node(),
            host: trust.host(),
            trust,
            work_root: root.path.clone(),
            deadline: Duration::from_secs(15),
            scenario,
        })
    }
}
impl Drop for Config {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.work_root);
    }
}
struct Active {
    id: String,
    cancel: Arc<AtomicBool>,
}
#[derive(Default)]
struct Jobs {
    active: Option<Active>,
    seen: HashSet<String>,
}
#[derive(Clone, Default)]
pub struct NativeState(Arc<Bridge>);
#[derive(Default)]
struct Bridge {
    config: Option<Config>,
    jobs: Mutex<Jobs>,
    started: AtomicUsize,
    reaped: AtomicUsize,
}
struct Claim<'a> {
    bridge: &'a Bridge,
    id: &'a str,
    armed: bool,
}
impl Claim<'_> {
    fn finish(mut self) -> Result<(), Code> {
        // Completion and accepted cancellation share one linearisation point.
        let mut jobs = self
            .bridge
            .jobs
            .lock()
            .map_err(|_| Code::BackendUnavailable)?;
        let active = jobs
            .active
            .as_ref()
            .filter(|active| active.id == self.id)
            .ok_or(Code::BackendUnavailable)?;
        if active.cancel.load(Ordering::Acquire) {
            return Err(Code::Cancelled);
        }
        self.armed = false;
        jobs.active = None;
        Ok(())
    }
}
impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut jobs) = self.bridge.jobs.lock() {
                if jobs
                    .active
                    .as_ref()
                    .is_some_and(|active| active.id == self.id)
                {
                    jobs.active = None;
                }
            }
        }
    }
}
struct Workspace {
    path: PathBuf,
    owned: (u64, u64),
    cleaned: bool,
}
impl Workspace {
    fn create(root: &Path) -> Result<Self, Code> {
        use ring::rand::SecureRandom;
        let mut bytes = [0u8; 24];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Code::BackendUnavailable)?;
        let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = root.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| Code::BackendUnavailable)?;
        let m = fs::symlink_metadata(&path).map_err(|_| Code::BackendUnavailable)?;
        Ok(Self {
            path,
            owned: (m.dev(), m.ino()),
            cleaned: false,
        })
    }
    fn cleanup(&mut self) -> Result<(), Code> {
        let m = fs::symlink_metadata(&self.path).map_err(|_| Code::CleanupFailed)?;
        if !m.is_dir() || (m.dev(), m.ino()) != self.owned {
            return Err(Code::CleanupFailed);
        }
        fs::remove_dir_all(&self.path).map_err(|_| Code::CleanupFailed)?;
        self.cleaned = true;
        Ok(())
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self.cleanup();
        }
    }
}
impl NativeState {
    // A source-checkout fixture only: release builds and ordinary debug launches stay off.
    pub fn for_app() -> Self {
        #[cfg(all(debug_assertions, feature = "pi-sdk-dev-gui", target_arch = "x86_64"))]
        if std::env::args().skip(1).collect::<Vec<_>>() == ["--synthetic-analysis"] {
            if let Ok(state) = Self::development_fixture() {
                return state;
            }
        }
        Self::default()
    }
    #[cfg(all(debug_assertions, feature = "pi-sdk-dev-gui", target_arch = "x86_64"))]
    fn development_fixture() -> Result<Self, Code> {
        Ok(Self(Arc::new(Bridge {
            config: Some(Config::fixture("success")?),
            ..Bridge::default()
        })))
    }
    pub fn run(&self, request: Request) -> Reply {
        match self.execute(&request) {
            Ok(reply) => reply,
            Err(code) => Reply::failure(&request.request_id, code),
        }
    }
    fn execute(&self, request: &Request) -> Result<Reply, Code> {
        let b = &self.0;
        let config = b.config.as_ref().ok_or(Code::Disabled)?;
        if request.version != 1
            || !valid_id(&request.request_id)
            || request.account_id != "fixture-account"
            || request.question.is_empty()
            || request.question.len() > 1024
        {
            return Err(Code::InvalidRequest);
        }
        if !request.permission {
            return Err(Code::PermissionRequired);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut jobs = b.jobs.lock().map_err(|_| Code::BackendUnavailable)?;
            if jobs.active.is_some() {
                return Err(Code::Busy);
            }
            if jobs.seen.len() >= 128 || !jobs.seen.insert(request.request_id.clone()) {
                return Err(Code::Duplicate);
            }
            jobs.active = Some(Active {
                id: request.request_id.clone(),
                cancel: cancel.clone(),
            });
        }
        let claim = Claim {
            bridge: b,
            id: &request.request_id,
            armed: true,
        };
        config.validate()?;
        let mut work = Workspace::create(&config.work_root)?;
        let message = serde_json::to_vec(&serde_json::json!({"version":1,"requestId":request.request_id,"adapter":adapter(request),"accountId":request.account_id,"permission":true,"question":request.question,"scenario":config.scenario})).map_err(|_| Code::InvalidRequest)?;
        if message.len() > 4096 {
            return Err(Code::InvalidRequest);
        }
        let mut command = Command::new(&config.runtime);
        command
            .arg("--permission")
            .arg(format!("--allow-fs-read={}", config.host.display()))
            .arg(format!("--allow-fs-read={}", work.path.display()))
            .arg(format!("--allow-fs-write={}", work.path.display()))
            .arg("--import")
            .arg(config.host.join("offline-guard.mjs"))
            .arg(config.host.join("native-worker.mjs"))
            .arg("--native-pi-fixture-v1")
            .env_clear()
            .env(
                "PATH",
                config.runtime.parent().ok_or(Code::BackendUnavailable)?,
            )
            .env("TMPDIR", &work.path)
            .env("PI_CODING_AGENT_DIR", work.path.join("pi"))
            .env("PI_SKIP_VERSION_CHECK", "1")
            .env("PI_TELEMETRY", "0")
            .env("PI_OFFLINE", "1")
            .env("AI_POC_OFFLINE_DIR", &work.path)
            .env("AI_POC_NATIVE_BRIDGE", "synthetic-v1")
            .current_dir(&work.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = run_bounded(
            command,
            &message,
            &cancel,
            ProcessLimits {
                deadline: config.deadline,
                stdout: 16384,
                stderr: 4096,
            },
            &b.started,
            &b.reaped,
            || {
                config
                    .validate()
                    .map_err(|_| ProcessError::InvalidExecutable)
            },
        );
        work.cleanup()?;
        let bytes = output
            .map_err(|e| match e {
                ProcessError::Cancelled => Code::Cancelled,
                ProcessError::Timeout => Code::Timeout,
                ProcessError::OutputLimit => Code::OutputLimit,
                ProcessError::InvalidOutput => Code::InvalidResponse,
                _ => Code::BackendUnavailable,
            })?
            .stdout;
        if cancel.load(Ordering::Acquire) {
            return Err(Code::Cancelled);
        }
        let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| Code::InvalidResponse)?;
        validate_reply(&reply, request)?;
        claim.finish()?;
        Ok(reply)
    }
    pub fn cancel(&self, request_id: &str) -> Code {
        let Ok(jobs) = self.0.jobs.lock() else {
            return Code::BackendUnavailable;
        };
        if let Some(active) = &jobs.active {
            if active.id == request_id {
                active.cancel.store(true, Ordering::Release);
                return Code::Cancelled;
            }
        }
        Code::InvalidRequest
    }
}
fn adapter(request: &Request) -> &'static str {
    match (&request.provider, &request.method) {
        (ProviderId::Openai, AuthMethod::ApiKey) => "openai_api_key",
        (ProviderId::Openai, AuthMethod::Subscription) => "chatgpt_siwc",
        (ProviderId::Anthropic, AuthMethod::ApiKey) => "anthropic_api_key",
        (ProviderId::Anthropic, AuthMethod::Subscription) => "claude_pi_sdk",
    }
}
#[tauri::command]
pub fn pi_sdk_fixture_enabled(state: tauri::State<'_, NativeState>) -> bool {
    state.0.config.is_some()
}
const SPECIALISTS: [&str; 5] = [
    "market_analyst",
    "stock_analyst",
    "news_analyst",
    "risk_manager",
    "trade_strategist",
];
fn validate_reply(reply: &Reply, request: &Request) -> Result<(), Code> {
    if reply.version != 1
        || reply.request_id != request.request_id
        || reply.sdk_version != "1.6.1"
        || reply.provenance != "synthetic_fixture"
        || reply.live_enabled
    {
        return Err(Code::InvalidResponse);
    }
    if reply.state == "failed" {
        if !matches!(
            reply.code,
            Code::SdkFailure | Code::PlanPermissionRequired | Code::CleanupFailed
        ) || reply.authentication != "none"
            || !reply.results.is_empty()
        {
            return Err(Code::InvalidResponse);
        }
        return Ok(());
    }
    if reply.state != "completed"
        || reply.code != Code::None
        || reply.authentication != "synthetic_identity_and_fixture_permission"
        || reply.results.len() != 5
    {
        return Err(Code::InvalidResponse);
    }
    for (r, specialist) in reply.results.iter().zip(SPECIALISTS) {
        if r.specialist != specialist
            || r.request_id != format!("{}:{specialist}", request.request_id)
            || r.method != adapter(request)
            || r.summary != "Synthetic specialist result only"
            || r.provenance != "synthetic_fixture"
            || r.live_enabled
            || r.cost_microusd.is_some()
        {
            return Err(Code::InvalidResponse);
        }
    }
    Ok(())
}
#[tauri::command]
pub async fn pi_sdk_fixture_run(
    state: tauri::State<'_, NativeState>,
    request: Request,
) -> Result<Reply, Code> {
    Ok(dispatch(state.inner().clone(), request).await)
}
pub async fn dispatch(state: NativeState, request: Request) -> Reply {
    let id = request.request_id.clone();
    tauri::async_runtime::spawn_blocking(move || state.run(request))
        .await
        .unwrap_or_else(|_| Reply::failure(&id, Code::BackendUnavailable))
}
#[tauri::command]
pub fn pi_sdk_fixture_cancel(state: tauri::State<'_, NativeState>, request_id: String) -> Code {
    state.cancel(&request_id)
}
#[cfg(test)]
mod tests;
