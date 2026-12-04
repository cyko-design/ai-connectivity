//! Historical synthetic CLI adapter and reusable private native process lifecycle.
mod protocol;
use protocol::*;
use std::os::unix::fs::MetadataExt;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
fn directory_identity(meta: &fs::Metadata) -> Identity {
    let mut id = identity(meta);
    id.len = 0;
    id
}
const STDOUT_LIMIT: usize = 16384;
const STDERR_LIMIT: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(2);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Disabled,
    InvalidRequest,
    Permission,
    InvalidExecutable,
    Busy,
    Cancelled,
    Timeout,
    OutputLimit,
    InvalidOutput,
    Nonzero,
    Io,
}
#[derive(PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
    len: u64,
}
fn identity(meta: &fs::Metadata) -> Identity {
    Identity {
        dev: meta.dev(),
        ino: meta.ino(),
        uid: meta.uid(),
        mode: meta.mode(),
        len: meta.len(),
    }
}
struct Scope {
    root: PathBuf,
    root_identity: Identity,
    executable: PathBuf,
    executable_identity: Identity,
    hash: Vec<u8>,
}
impl Scope {
    fn validate(&self, selected: &Path) -> Result<(), Error> {
        if selected != self.executable {
            return Err(Error::InvalidExecutable);
        } // No PATH, aliases or arbitrary path probes.
        let root = fs::symlink_metadata(&self.root).map_err(|_| Error::InvalidExecutable)?;
        let meta = fs::symlink_metadata(selected).map_err(|_| Error::InvalidExecutable)?;
        if !root.is_dir()
            || directory_identity(&root) != self.root_identity
            || root.mode() & 0o777 != 0o700
        {
            return Err(Error::InvalidExecutable);
        }
        if meta.mode() & 0o100 == 0 {
            return Err(Error::Permission);
        }
        if !meta.is_file()
            || meta.nlink() != 1
            || identity(&meta) != self.executable_identity
            || meta.uid() != root.uid()
        {
            return Err(Error::InvalidExecutable);
        }
        let file = fs::File::open(selected).map_err(|_| Error::InvalidExecutable)?;
        if identity(&file.metadata().map_err(|_| Error::InvalidExecutable)?)
            != self.executable_identity
        {
            return Err(Error::InvalidExecutable);
        }
        let mut bytes = Vec::new();
        file.take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Io)?;
        if bytes.len() > 64 * 1024 * 1024
            || ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref() != self.hash.as_slice()
        {
            return Err(Error::InvalidExecutable);
        }
        Ok(())
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.root)
            .is_ok_and(|m| m.is_dir() && directory_identity(&m) == self.root_identity)
        {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

struct OwnedChild<'a> {
    child: std::process::Child,
    reaped: bool,
    counter: &'a AtomicUsize,
}
impl std::ops::Deref for OwnedChild<'_> {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.child
    }
}
impl std::ops::DerefMut for OwnedChild<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}
impl Drop for OwnedChild<'_> {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            if self.child.wait().is_ok() {
                self.counter.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[derive(Default)]
struct Adapter {
    scope: Option<Arc<Scope>>,
    active: AtomicUsize,
    started: AtomicUsize,
    reaped: AtomicUsize,
}
struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
fn random_id() -> Result<String, Error> {
    use base64::Engine;
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 24];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Io)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}
fn bounded(
    mut reader: impl Read,
    limit: usize,
    overflow: Arc<AtomicBool>,
) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > limit {
        overflow.store(true, Ordering::Release);
    }
    Ok(bytes)
}
impl Adapter {
    fn execute(
        &self,
        selected: &Path,
        message: &[u8],
        cancel: &AtomicBool,
    ) -> Result<Response, Error> {
        let scope = self.scope.as_ref().ok_or(Error::Disabled)?;
        if message.len() > 4096 {
            return Err(Error::InvalidRequest);
        }
        let request: Request =
            serde_json::from_slice(message).map_err(|_| Error::InvalidRequest)?;
        if request.version != 1
            || request.request_id.is_empty()
            || request.request_id.len() > 64
            || !request
                .request_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || request.question.is_empty()
            || request.question.len() > 1024
        {
            return Err(Error::InvalidRequest);
        }
        if !request.synthetic_permission {
            return Err(Error::Permission);
        }
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        scope.validate(selected)?;
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 5).then_some(n + 1)
            })
            .map_err(|_| Error::Busy)?;
        let _slot = Slot(&self.active);
        use std::os::unix::fs::DirBuilderExt;
        let path = scope.root.join(format!("request-{}", random_id()?));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| Error::Io)?;
        let work = Workspace(path);
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let mut command = Command::new(selected);
        command
            .arg("--synthetic-json-v1")
            .env_clear()
            .env("AI_POC_SYNTHETIC_CLI", MARKER)
            .env("TMPDIR", &work.0)
            .current_dir(&work.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = run_bounded(
            command,
            message,
            cancel,
            ProcessLimits {
                deadline: DEADLINE,
                stdout: STDOUT_LIMIT,
                stderr: STDERR_LIMIT,
            },
            &self.started,
            &self.reaped,
            || scope.validate(selected),
        )?;
        let pid = output.pid;
        let stdout = output.stdout;
        let response: Response =
            serde_json::from_slice(&stdout).map_err(|_| Error::InvalidOutput)?;
        if response.version != 1
            || response.marker != MARKER
            || response.request_id != request.request_id
            || response.specialist != request.specialist
            || response.synthetic_pid != pid
            || response.summary != "Synthetic specialist result only"
            || response.usage.provenance != "synthetic_fixture"
            || response.usage.input_tokens > 10000
            || response.usage.output_tokens > 10000
        {
            return Err(Error::InvalidOutput);
        }
        Ok(response)
    }
}
#[cfg(all(test, feature = "anthropic-cli-fixture"))]
mod tests;

pub(crate) struct ProcessLimits {
    pub deadline: Duration,
    pub stdout: usize,
    pub stderr: usize,
}
pub(crate) struct ProcessOutput {
    pub pid: u32,
    pub stdout: Vec<u8>,
}
// Callers construct the fixed native command; this is never exposed as a renderer command.
pub(crate) fn run_bounded(
    mut command: Command,
    message: &[u8],
    cancel: &AtomicBool,
    limits: ProcessLimits,
    started: &AtomicUsize,
    reaped: &AtomicUsize,
    validate_after_spawn: impl FnOnce() -> Result<(), Error>,
) -> Result<ProcessOutput, Error> {
    if message.len() > 4096 {
        return Err(Error::InvalidRequest);
    }
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    let start = Instant::now();
    let child = command.spawn().map_err(|_| Error::Io)?;
    started.fetch_add(1, Ordering::AcqRel);
    let mut child = OwnedChild {
        child,
        reaped: false,
        counter: reaped,
    };
    let pid = child.id();
    let overflow = Arc::new(AtomicBool::new(false));
    let stdout = child.stdout.take().ok_or(Error::Io)?;
    let stderr = child.stderr.take().ok_or(Error::Io)?;
    let out_flag = overflow.clone();
    let err_flag = overflow.clone();
    let out = std::thread::spawn(move || bounded(stdout, limits.stdout, out_flag));
    let err = std::thread::spawn(move || bounded(stderr, limits.stderr, err_flag));
    let input = child.stdin.take().ok_or(Error::Io)?;
    let mut failure = None;
    if validate_after_spawn().is_err() {
        failure = Some(Error::InvalidExecutable);
    }
    let mut input = input;
    if failure.is_none() && cancel.load(Ordering::Acquire) {
        failure = Some(Error::Cancelled);
    }
    if failure.is_none() && start.elapsed() >= limits.deadline {
        failure = Some(Error::Timeout);
    }
    if failure.is_none() && input.write_all(message).is_err() {
        failure = Some(Error::Io);
    }
    drop(input);
    let status = loop {
        if failure.is_some() {
            let _ = child.kill();
            break child.wait().map_err(|_| Error::Io);
        }
        if cancel.load(Ordering::Acquire) {
            failure = Some(Error::Cancelled);
            continue;
        }
        if start.elapsed() >= limits.deadline {
            failure = Some(Error::Timeout);
            continue;
        }
        if overflow.load(Ordering::Acquire) {
            failure = Some(Error::OutputLimit);
            continue;
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            Err(_) => {
                failure = Some(Error::Io);
            }
        }
    };
    if status.is_ok() {
        child.reaped = true;
        reaped.fetch_add(1, Ordering::AcqRel);
    }
    let out_result = out.join().map_err(|_| Error::Io);
    let err_result = err.join().map_err(|_| Error::Io);
    let stdout = out_result??;
    let stderr = err_result??;
    if let Some(error) = failure {
        return Err(error);
    }
    if stdout.len() > limits.stdout || stderr.len() > limits.stderr {
        return Err(Error::OutputLimit);
    }
    if !status?.success() {
        return Err(Error::Nonzero);
    }
    if !stderr.is_empty() {
        return Err(Error::InvalidOutput);
    }
    Ok(ProcessOutput { pid, stdout })
}
