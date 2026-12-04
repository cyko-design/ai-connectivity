//! Broker-only authority. No PID/path/renderer receipt or synthetic identity can mint this proof.
use super::*;
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    boolean::CFBoolean,
    dictionary::CFDictionary,
    number::CFNumber,
    string::{CFString, CFStringRef},
};
use std::{
    ffi::CString,
    fs::File,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::Path,
};
unsafe fn string(s: CFStringRef) -> CFString {
    unsafe { CFString::wrap_under_get_rule(s) }
}
use security_framework_sys::code_signing::*;
pub(super) const BROKER: &str = "design.cyko.quantcrew.ai-connectivity-poc.siwc-broker";
// Must be supplied by a separately reviewed signing/provisioning configuration, never env or IPC.
const APPROVED_TEAM: Option<&str> = None;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    uid: u32,
    root_device: u64,
    root_inode: u64,
    device: u64,
    inode: u64,
}
pub(super) trait Lease {
    fn check(&self) -> Result<()>;
    fn binding(&self) -> Binding;
    fn fresh(&self) -> bool;
}
pub(super) struct Identity {
    pub identifier: String,
    pub team: String,
    pub app_id: String,
    pub groups: Vec<String>,
    pub app_groups: Vec<String>,
    pub flags: i64,
    pub entitlements: BTreeMap<String, bool>,
}
fn team_valid(s: &str) -> bool {
    s.len() == 10
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}
fn validate(i: &Identity, team: &str) -> Result<()> {
    if !team_valid(team)
        || i.identifier != BROKER
        || i.team != team
        || i.app_id != format!("{team}.{BROKER}")
        || i.flags & 0x10000 == 0
        || i.flags & 2 != 0
        || !i.app_groups.is_empty()
        || i.groups.iter().any(|g| g != &i.app_id)
        || i.groups.len() > 1
    {
        return Err(Error::SecurityGate);
    }
    // Broker gets only its private default group; UI/Node get no shared access group.
    if i.entitlements.get("com.apple.security.app-sandbox") != Some(&true)
        || i.entitlements.get("com.apple.security.network.client") != Some(&true)
        || i.entitlements.iter().any(|(key, value)| {
            *value
                && !matches!(
                    key.as_str(),
                    "com.apple.security.app-sandbox" | "com.apple.security.network.client"
                )
        })
    {
        return Err(Error::SecurityGate);
    }
    Ok(())
}
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: u32,
        info: *mut core_foundation::dictionary::CFDictionaryRef,
    ) -> i32;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoEntitlementsDict: CFStringRef;
}
fn current_identity(team: &str) -> Result<Identity> {
    // Validate the actual running main executable and its certificate lineage, never a supplied path.
    let mut raw = std::ptr::null_mut();
    if unsafe { SecCodeCopySelf(0, &mut raw) } != 0 || raw.is_null() {
        return Err(Error::SecurityGate);
    }
    let _code = unsafe { CFType::wrap_under_create_rule(raw.cast()) };
    let text=CFString::new(&format!("anchor apple generic and identifier \"{BROKER}\" and certificate leaf[subject.OU] = \"{team}\""));
    let mut req = std::ptr::null_mut();
    if unsafe { SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut req) } != 0
        || req.is_null()
    {
        return Err(Error::SecurityGate);
    }
    let _req = unsafe { CFType::wrap_under_create_rule(req.cast()) };
    if unsafe { SecCodeCheckValidity(raw, kSecCSStrictValidate | kSecCSNoNetworkAccess, req) } != 0
    {
        return Err(Error::SecurityGate);
    }
    let mut info = std::ptr::null();
    if unsafe { SecCodeCopySigningInformation(raw.cast(), 2, &mut info) } != 0 || info.is_null() {
        return Err(Error::SecurityGate);
    }
    let info: CFDictionary = unsafe { CFDictionary::wrap_under_create_rule(info) };
    let get = |k: CFStringRef| {
        info.find(unsafe { string(k) }.as_CFTypeRef())
            .map(|v| unsafe { CFType::wrap_under_get_rule(*v) })
            .ok_or(Error::SecurityGate)
    };
    let as_string = |v: CFType| {
        v.downcast::<CFString>()
            .map(|s| s.to_string())
            .ok_or(Error::SecurityGate)
    };
    let ent = get(unsafe { kSecCodeInfoEntitlementsDict })?
        .downcast::<CFDictionary>()
        .ok_or(Error::SecurityGate)?;
    let value = |k: &str| {
        ent.find(CFString::new(k).as_CFTypeRef())
            .map(|v| unsafe { CFType::wrap_under_get_rule(*v) })
    };
    let strings = |k: &str| -> Result<Vec<String>> {
        match value(k) {
            None => Ok(vec![]),
            Some(v) => {
                let a = v.downcast::<CFArray>().ok_or(Error::SecurityGate)?;
                a.iter()
                    .map(|v| as_string(unsafe { CFType::wrap_under_get_rule(*v) }))
                    .collect()
            }
        }
    };
    let mut flags = BTreeMap::new();
    let (keys, values) = ent.get_keys_and_values();
    for (k, v) in keys.iter().zip(values.iter()) {
        let key = as_string(unsafe { CFType::wrap_under_get_rule(*k) })?;
        if matches!(
            key.as_str(),
            "com.apple.application-identifier"
                | "com.apple.developer.team-identifier"
                | "keychain-access-groups"
                | "com.apple.security.application-groups"
        ) {
            continue;
        }
        flags.insert(
            key,
            unsafe { CFType::wrap_under_get_rule(*v) }
                .downcast::<CFBoolean>()
                .map(|b| bool::from(b))
                .ok_or(Error::SecurityGate)?,
        );
    }
    let i = Identity {
        identifier: as_string(get(unsafe { kSecCodeInfoIdentifier })?)?,
        team: as_string(get(unsafe { kSecCodeInfoTeamIdentifier })?)?,
        app_id: as_string(value("com.apple.application-identifier").ok_or(Error::SecurityGate)?)?,
        groups: strings("keychain-access-groups")?,
        app_groups: strings("com.apple.security.application-groups")?,
        flags: get(unsafe { kSecCodeInfoFlags })?
            .downcast::<CFNumber>()
            .and_then(|n| n.to_i64())
            .ok_or(Error::SecurityGate)?,
        entitlements: flags,
    };
    if as_string(value("com.apple.developer.team-identifier").ok_or(Error::SecurityGate)?)? != team
    {
        return Err(Error::SecurityGate);
    }
    validate(&i, team)?;
    Ok(i)
}
pub(super) struct BrokerLease {
    file: FileLease,
    team: &'static str,
    group: String,
}
impl BrokerLease {
    pub fn acquire() -> Result<Self> {
        let team = APPROVED_TEAM.ok_or(Error::SecurityGate)?;
        if !team_valid(team) {
            return Err(Error::SecurityGate);
        }
        let identity = current_identity(team)?;
        let home = user_home()?;
        let file = FileLease::open(
            &home,
            &[
                "Library",
                "Containers",
                BROKER,
                "Data",
                "Library",
                "Application Support",
                "SIWC-Ownership",
            ],
        )?;
        Ok(Self {
            file,
            team,
            group: identity.app_id,
        })
    }
    pub fn group(&self) -> &str {
        &self.group
    }
}
impl Lease for BrokerLease {
    fn check(&self) -> Result<()> {
        current_identity(self.team)?;
        self.file.check()
    }
    fn binding(&self) -> Binding {
        self.file.binding()
    }
    fn fresh(&self) -> bool {
        self.file.fresh()
    }
}
fn user_home() -> Result<std::path::PathBuf> {
    if unsafe { libc::geteuid() } == 0 || unsafe { libc::geteuid() } != unsafe { libc::getuid() } {
        return Err(Error::SecurityGate);
    }
    let mut bytes = vec![0u8; 65536];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut out = std::ptr::null_mut();
    if unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            pwd.as_mut_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            &mut out,
        )
    } != 0
        || out.is_null()
    {
        return Err(Error::SecurityGate);
    }
    let p = unsafe { pwd.assume_init() };
    if p.pw_dir.is_null() {
        return Err(Error::SecurityGate);
    }
    let home = unsafe { std::ffi::CStr::from_ptr(p.pw_dir) }
        .to_str()
        .map_err(|_| Error::SecurityGate)?;
    if !Path::new(home).is_absolute() {
        return Err(Error::SecurityGate);
    }
    Ok(home.into())
}
pub(super) struct FileLease {
    dir: File,
    file: File,
    binding: Binding,
    fresh: bool,
}
fn metadata(file: &File, private: bool) -> Result<std::fs::Metadata> {
    let m = file.metadata().map_err(|_| Error::SecurityGate)?;
    if m.uid() != unsafe { libc::getuid() } || (private && m.permissions().mode() & 0o777 != 0o700)
    {
        return Err(Error::SecurityGate);
    }
    Ok(m)
}
fn open_dir(parent: &File, name: &str) -> Result<File> {
    let name = CString::new(name).map_err(|_| Error::SecurityGate)?;
    let mut fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        let status = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
        if status != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err(Error::SecurityGate);
        }
        fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
    }
    if fd < 0 {
        return Err(Error::SecurityGate);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    metadata(&file, false)?;
    Ok(file)
}
impl FileLease {
    // Root is supplied only by the verified broker factory; tests use private synthetic directories.
    pub fn open(home: &Path, components: &[&str]) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(home)
            .map_err(|_| Error::SecurityGate)?;
        metadata(&dir, false)?;
        for component in components {
            if component.is_empty() || component.contains('/') || matches!(*component, "." | "..") {
                return Err(Error::SecurityGate);
            }
            dir = open_dir(&dir, component)?;
        }
        let d = metadata(&dir, true)?;
        let name = c"ownership.lock";
        let mut fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        let fresh = fd >= 0;
        if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
            fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
        }
        if fd < 0 {
            return Err(Error::SecurityGate);
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let m = metadata(&file, false)?;
        if !m.is_file() || m.nlink() != 1 || m.permissions().mode() & 0o777 != 0o600 {
            return Err(Error::SecurityGate);
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Conflict);
        }
        let lease = Self {
            dir,
            file,
            binding: Binding {
                uid: m.uid(),
                root_device: d.dev(),
                root_inode: d.ino(),
                device: m.dev(),
                inode: m.ino(),
            },
            fresh,
        };
        lease.check()?;
        Ok(lease)
    }
}
impl Lease for FileLease {
    fn check(&self) -> Result<()> {
        let d = metadata(&self.dir, true)?;
        let m = metadata(&self.file, false)?;
        if !m.is_file()
            || m.nlink() != 1
            || m.permissions().mode() & 0o777 != 0o600
            || (d.dev(), d.ino(), m.dev(), m.ino())
                != (
                    self.binding.root_device,
                    self.binding.root_inode,
                    self.binding.device,
                    self.binding.inode,
                )
        {
            return Err(Error::SecurityGate);
        }
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                c"ownership.lock".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(Error::SecurityGate);
        }
        let current = unsafe { File::from_raw_fd(fd) };
        let n = metadata(&current, false)?;
        if (n.dev(), n.ino()) != (m.dev(), m.ino()) {
            return Err(Error::SecurityGate);
        }
        Ok(())
    }
    fn binding(&self) -> Binding {
        self.binding.clone()
    }
    fn fresh(&self) -> bool {
        self.fresh
    }
}
#[cfg(test)]
pub(super) mod tests {
    use super::*;
    fn identity() -> Identity {
        Identity {
            identifier: BROKER.into(),
            team: "SYNTHETIC1".into(),
            app_id: format!("SYNTHETIC1.{BROKER}"),
            groups: vec![],
            app_groups: vec![],
            flags: 0x10000,
            entitlements: BTreeMap::from([
                ("com.apple.security.app-sandbox".into(), true),
                ("com.apple.security.network.client".into(), true),
            ]),
        }
    }
    #[test]
    fn rejects_foreign_process_team_shared_groups_debuggers_and_unsigned_owners() {
        assert!(validate(&identity(), "SYNTHETIC1").is_ok());
        for case in 0..7 {
            let mut i = identity();
            match case {
                0 => i.identifier = "design.cyko.quantcrew.ai-connectivity-poc".into(),
                1 => i.team = "FOREIGN000".into(),
                2 => i.flags |= 2,
                3 => i.flags = 0,
                4 => i.groups.push("shared".into()),
                5 => i.app_groups.push("shared".into()),
                _ => {
                    i.entitlements
                        .insert("com.apple.security.get-task-allow".into(), true);
                }
            }
            assert!(validate(&i, "SYNTHETIC1").is_err());
        }
    }
    #[test]
    fn explicit_release_unlocks_even_while_a_fork_equivalent_descriptor_remains_open() {
        use std::os::unix::fs::DirBuilderExt;
        struct Root(std::path::PathBuf);
        impl Drop for Root {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let path = std::env::temp_dir().join(format!(
            "siwc-lease-release-test-{}",
            random_value().unwrap()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let root = Root(path);
        let owner = FileLease::open(&root.0, &[]).unwrap();
        // dup shares the same kernel open-file description, like a fork-inherited descriptor.
        let inherited = owner.file.try_clone().unwrap();
        drop(owner);
        let successor = FileLease::open(&root.0, &[]).unwrap();
        successor.check().unwrap();
        drop(successor);
        drop(inherited);
    }
    #[test]
    fn unconfigured_production_policy_rejects_before_keychain_or_filesystem_bootstrap() {
        assert!(matches!(BrokerLease::acquire(), Err(Error::SecurityGate)));
    }
    #[test]
    fn actual_development_process_cannot_impersonate_production_broker() {
        assert!(current_identity("SYNTHETIC1").is_err());
    }
}

impl Drop for FileLease {
    fn drop(&mut self) {
        // Explicit release ends this authority even while a concurrent fork briefly holds a
        // close-on-exec copy of the descriptor. Closing one fd alone does not release that lock.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
