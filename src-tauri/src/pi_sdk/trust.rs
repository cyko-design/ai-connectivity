//! Compiled local integrity index and disposable private runtime; not publisher attestation.
use super::{identity, Code, Identity, Workspace};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Index {
    schema_version: u8,
    node_version: String,
    sdk_version: String,
    packages: Vec<Package>,
    files: Vec<Entry>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    path: String,
    version: String,
    integrity: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    size: u64,
    sha256: String,
}
fn denied<T>() -> Result<T, Code> {
    Err(Code::BackendUnavailable)
}
fn relative(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b >= 0x20 && b != 0x7f)
        && !s.contains(['\\', '\0'])
        && Path::new(s)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && Path::new(s)
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
            == s
}
fn no_links(path: &Path) -> Result<(), Code> {
    if !path.is_absolute() {
        return denied();
    }
    let mut current = PathBuf::new();
    for c in path.components() {
        current.push(c);
        if fs::symlink_metadata(&current)
            .map_err(|_| Code::BackendUnavailable)?
            .file_type()
            .is_symlink()
        {
            return denied();
        }
    }
    Ok(())
}
fn hash(s: &str) -> Result<Vec<u8>, Code> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return denied();
    }
    (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Code::BackendUnavailable))
        .collect()
}
impl Index {
    fn checked(self) -> Result<Self, Code> {
        if self.schema_version != 1
            || self.node_version != "22.23.5"
            || self.sdk_version != "1.6.1"
            || self.files.is_empty()
            || self.files.len() > 20000
        {
            return denied();
        }
        let mut paths = BTreeSet::new();
        let mut total = 0u64;
        for e in &self.files {
            if !relative(&e.path)
                || !(e.path == "node" || e.path.starts_with("host/"))
                || !paths.insert(e.path.clone())
                || e.size > 128 * 1024 * 1024
            {
                return denied();
            }
            hash(&e.sha256)?;
            total = total.checked_add(e.size).ok_or(Code::BackendUnavailable)?;
        }
        if total > 512 * 1024 * 1024 || !paths.contains("node") {
            return denied();
        }
        let mut packages = BTreeSet::new();
        for p in &self.packages {
            if !relative(&p.path)
                || !p.path.starts_with("node_modules/")
                || !packages.insert(&p.path)
                || p.version.is_empty()
                || !p.integrity.starts_with("sha512-")
            {
                return denied();
            }
        }
        Ok(self)
    }
    fn approved() -> Result<Self, Code> {
        let index: Self = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../sdk-host/runtime-manifest.json"
        )))
        .map_err(|_| Code::BackendUnavailable)?;
        let index = index.checked()?;
        if index.files.len() != 16126 || index.packages.len() != 123 {
            return denied();
        }
        Ok(index)
    }
}
struct Seal {
    path: PathBuf,
    id: Identity,
    size: u64,
    digest: Vec<u8>,
}
fn stream(path: &Path, e: &Entry, mut dest: Option<&mut File>) -> Result<(), Code> {
    let m = fs::symlink_metadata(path).map_err(|_| Code::BackendUnavailable)?;
    if !m.is_file() || m.nlink() != 1 || m.mode() & 0o022 != 0 || m.len() != e.size {
        return denied();
    }
    let mut f = File::open(path).map_err(|_| Code::BackendUnavailable)?;
    if identity(&f.metadata().map_err(|_| Code::BackendUnavailable)?) != identity(&m) {
        return denied();
    }
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0u8; 65536];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buffer).map_err(|_| Code::BackendUnavailable)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > e.size {
            return denied();
        }
        ctx.update(&buffer[..n]);
        if let Some(out) = dest.as_mut() {
            out.write_all(&buffer[..n])
                .map_err(|_| Code::BackendUnavailable)?;
        }
    }
    if size != e.size
        || ctx.finish().as_ref() != hash(&e.sha256)?
        || identity(&f.metadata().map_err(|_| Code::BackendUnavailable)?) != identity(&m)
        || identity(&fs::symlink_metadata(path).map_err(|_| Code::BackendUnavailable)?)
            != identity(&m)
    {
        return denied();
    }
    Ok(())
}
fn directories(entries: &[Entry]) -> BTreeSet<PathBuf> {
    let mut dirs = BTreeSet::new();
    for e in entries {
        let mut p = Path::new(&e.path).parent();
        while let Some(dir) = p {
            if dir.as_os_str().is_empty() {
                break;
            }
            dirs.insert(dir.to_path_buf());
            p = dir.parent();
        }
    }
    dirs
}
// Only npm's installer metadata/CLI aliases in the SOURCE checkout are outside the runtime.
// They are never traversed, copied or granted filesystem access by the worker.
fn scan(
    root: &Path,
    files: &BTreeSet<PathBuf>,
    dirs: &BTreeSet<PathBuf>,
    dependency_source: bool,
) -> Result<(), Code> {
    let initial = if dependency_source {
        PathBuf::from("node_modules")
    } else {
        PathBuf::new()
    };
    let mut pending = vec![initial];
    let mut found = BTreeSet::new();
    let mut found_dirs = BTreeSet::new();
    while let Some(rel) = pending.pop() {
        let meta = fs::symlink_metadata(root.join(&rel)).map_err(|_| Code::BackendUnavailable)?;
        if !meta.is_dir() || (!rel.as_os_str().is_empty() && !dirs.contains(&rel)) {
            return denied();
        }
        if !rel.as_os_str().is_empty() {
            found_dirs.insert(rel.clone());
        }
        for item in fs::read_dir(root.join(&rel)).map_err(|_| Code::BackendUnavailable)? {
            let item = item.map_err(|_| Code::BackendUnavailable)?;
            let path = rel.join(item.file_name());
            let m = fs::symlink_metadata(item.path()).map_err(|_| Code::BackendUnavailable)?;
            if dependency_source && path == Path::new("node_modules/.bin") && m.is_dir() {
                continue;
            }
            if dependency_source
                && path == Path::new("node_modules/.package-lock.json")
                && m.is_file()
            {
                continue;
            }
            if m.is_dir() && dirs.contains(&path) {
                pending.push(path);
            } else if m.is_file() && m.nlink() == 1 && files.contains(&path) {
                found.insert(path);
            } else {
                return denied();
            }
        }
    }
    if &found != files || &found_dirs != dirs {
        return denied();
    }
    Ok(())
}
pub(super) struct Runtime {
    root: PathBuf,
    root_id: Identity,
    files: Vec<Seal>,
    dirs: BTreeMap<PathBuf, Identity>,
    expected: BTreeSet<PathBuf>,
    expected_dirs: BTreeSet<PathBuf>,
}
impl Runtime {
    #[cfg(any(
        all(test, feature = "pi-sdk-fixture"),
        all(debug_assertions, feature = "pi-sdk-dev-gui", target_arch = "x86_64")
    ))]
    pub(super) fn approved(host: &Path, node: &Path) -> Result<Self, Code> {
        let index = Index::approved()?;
        let expected = index.packages.clone();
        let runtime = Self::prepare(host, node, index)?;
        let lock: serde_json::Value = serde_json::from_slice(
            &fs::read(runtime.host().join("package-lock.json"))
                .map_err(|_| Code::BackendUnavailable)?,
        )
        .map_err(|_| Code::BackendUnavailable)?;
        let packages = lock["packages"]
            .as_object()
            .ok_or(Code::BackendUnavailable)?;
        if packages.len() != 124 {
            return denied();
        }
        for p in &expected {
            let record = packages.get(&p.path).ok_or(Code::BackendUnavailable)?;
            if record["version"] != p.version || record["integrity"] != p.integrity {
                return denied();
            }
        }
        Ok(runtime)
    }
    fn prepare(host: &Path, node: &Path, index: Index) -> Result<Self, Code> {
        let index = index.checked()?;
        no_links(host)?;
        no_links(node)?;
        // Scan ONLY the dependency source scope. Root host scripts are individually allowlisted.
        let source_files = index
            .files
            .iter()
            .filter_map(|e| {
                e.path
                    .strip_prefix("host/node_modules/")
                    .map(|p| PathBuf::from(p))
            })
            .collect::<BTreeSet<_>>();
        let source_entries = source_files
            .iter()
            .map(|p| Entry {
                path: p.to_string_lossy().into(),
                size: 0,
                sha256: String::new(),
            })
            .collect::<Vec<_>>();
        let source_dirs = directories(&source_entries);
        // Scan from host with a node_modules prefix, allowing only the two non-executable npm artifacts.
        let files = source_files
            .iter()
            .map(|p| Path::new("node_modules").join(p))
            .collect::<BTreeSet<_>>();
        let dirs = source_dirs
            .iter()
            .map(|p| Path::new("node_modules").join(p))
            .chain([PathBuf::from("node_modules")])
            .collect::<BTreeSet<_>>();
        scan(host, &files, &dirs, true)?;
        let temp = fs::canonicalize(std::env::temp_dir()).map_err(|_| Code::BackendUnavailable)?;
        no_links(&temp)?;
        let mut stage = Workspace::create(&temp)?;
        let expected = index.files.iter().map(|e| PathBuf::from(&e.path)).collect();
        let expected_dirs = directories(&index.files);
        for dir in &expected_dirs {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(stage.path.join(dir))
                .map_err(|_| Code::BackendUnavailable)?;
        }
        let mut seals = vec![];
        for e in &index.files {
            let src = if e.path == "node" {
                node.to_path_buf()
            } else {
                host.join(
                    e.path
                        .strip_prefix("host/")
                        .ok_or(Code::BackendUnavailable)?,
                )
            };
            let path = stage.path.join(&e.path);
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|_| Code::BackendUnavailable)?;
            stream(&src, e, Some(&mut out))?;
            drop(out);
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(if e.path == "node" { 0o500 } else { 0o400 }),
            )
            .map_err(|_| Code::BackendUnavailable)?;
            seals.push(Seal {
                path: path.clone(),
                id: identity(&fs::symlink_metadata(&path).map_err(|_| Code::BackendUnavailable)?),
                size: e.size,
                digest: hash(&e.sha256)?,
            });
        }
        // Capture directory identities before activation. Only file permission bits are reduced;
        // private 0700 directories remain writable by their owner, with exact-inventory checks.
        let mut identities = BTreeMap::new();
        for d in &expected_dirs {
            identities.insert(
                d.clone(),
                identity(
                    &fs::symlink_metadata(stage.path.join(d))
                        .map_err(|_| Code::BackendUnavailable)?,
                ),
            );
        }
        let runtime = Self {
            root: stage.path.clone(),
            root_id: identity(
                &fs::symlink_metadata(&stage.path).map_err(|_| Code::BackendUnavailable)?,
            ),
            files: seals,
            dirs: identities,
            expected,
            expected_dirs,
        };
        runtime.validate()?;
        stage.cleaned = true;
        Ok(runtime)
    }
    pub(super) fn node(&self) -> PathBuf {
        self.root.join("node")
    }
    pub(super) fn host(&self) -> PathBuf {
        self.root.join("host")
    }
    pub(super) fn validate(&self) -> Result<(), Code> {
        no_links(&self.root)?;
        if identity(&fs::symlink_metadata(&self.root).map_err(|_| Code::BackendUnavailable)?)
            != self.root_id
        {
            return denied();
        }
        scan(&self.root, &self.expected, &self.expected_dirs, false)?;
        for (p, id) in &self.dirs {
            if &identity(
                &fs::symlink_metadata(self.root.join(p)).map_err(|_| Code::BackendUnavailable)?,
            ) != id
            {
                return denied();
            }
        }
        for s in &self.files {
            if identity(&fs::symlink_metadata(&s.path).map_err(|_| Code::BackendUnavailable)?)
                != s.id
            {
                return denied();
            }
            let e = Entry {
                path: String::new(),
                size: s.size,
                sha256: s.digest.iter().map(|b| format!("{b:02x}")).collect(),
            };
            stream(&s.path, &e, None)?;
        }
        Ok(())
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.root).is_ok_and(|m| {
            m.is_dir()
                && m.dev() == self.root_id.dev
                && m.ino() == self.root_id.ino
                && m.uid() == self.root_id.uid
                && m.mode() & 0o022 == 0
        }) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}
#[cfg(test)]
mod tests;
