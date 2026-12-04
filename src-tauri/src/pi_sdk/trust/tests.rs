use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
struct Source {
    scope: Workspace,
    host: PathBuf,
    node: PathBuf,
    index: Index,
}
impl Source {
    fn new() -> Self {
        let scope = Workspace::create(&fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let host = scope.path.join("source");
        let node = scope.path.join("node");
        fs::create_dir_all(host.join("node_modules/pkg")).unwrap();
        let contents = [
            ("node", b"Synthetic executable bytes only".as_slice()),
            ("host/host.mjs", b"// Synthetic worker only".as_slice()),
            (
                "host/node_modules/pkg/package.json",
                b"{\"version\":\"1.6.1\"}".as_slice(),
            ),
            (
                "host/node_modules/pkg/main.js",
                b"// Synthetic dependency only".as_slice(),
            ),
        ];
        let mut files = vec![];
        for (path, data) in contents {
            let dest = if path == "node" {
                node.clone()
            } else {
                host.join(path.strip_prefix("host/").unwrap())
            };
            fs::write(dest, data).unwrap();
            files.push(Entry {
                path: path.into(),
                size: data.len() as u64,
                sha256: ring::digest::digest(&ring::digest::SHA256, data)
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            });
        }
        Self {
            scope,
            host,
            node,
            index: Index {
                schema_version: 1,
                node_version: "22.23.5".into(),
                sdk_version: "1.6.1".into(),
                packages: vec![],
                files,
            },
        }
    }
    fn prepare(&self) -> Result<Runtime, Code> {
        Runtime::prepare(&self.host, &self.node, self.index.clone())
    }
}
#[test]
fn pinned_private_layout_is_complete_read_only_and_removed_on_controlled_drop() {
    let source = Source::new();
    let runtime = source.prepare().unwrap();
    let root = runtime.root.clone();
    assert!(!runtime.host().starts_with(&source.scope.path));
    assert_eq!(runtime.validate(), Ok(()));
    for f in &runtime.files {
        assert_eq!(fs::metadata(&f.path).unwrap().mode() & 0o222, 0);
    }
    assert!(!runtime.host().join("node_modules/.bin").exists());
    drop(runtime);
    assert!(!root.exists());
    assert!(source.node.exists());
}
#[test]
fn tampered_source_node_scripts_and_dependencies_are_rejected() {
    for which in [
        "node",
        "host.mjs",
        "node_modules/pkg/main.js",
        "node_modules/pkg/package.json",
    ] {
        let source = Source::new();
        let path = if which == "node" {
            source.node.clone()
        } else {
            source.host.join(which)
        };
        fs::write(path, b"Unexpected substituted bytes").unwrap();
        assert!(matches!(source.prepare(), Err(Code::BackendUnavailable)));
    }
}
#[test]
fn missing_unexpected_and_hardlinked_source_entries_fail_closed() {
    for kind in ["missing", "file", "directory", "hardlink"] {
        let s = Source::new();
        let f = s.host.join("node_modules/pkg/main.js");
        match kind {
            "missing" => fs::remove_file(f).unwrap(),
            "file" => fs::write(s.host.join("node_modules/injected.js"), b"not approved").unwrap(),
            "directory" => fs::create_dir(s.host.join("node_modules/unapproved")).unwrap(),
            _ => fs::hard_link(f, s.scope.path.join("outside-link")).unwrap(),
        };
        assert!(s.prepare().is_err());
    }
}
#[test]
fn source_leaf_dependency_directory_and_host_ancestor_symlinks_are_rejected() {
    for kind in ["leaf", "node", "directory", "ancestor"] {
        let s = Source::new();
        match kind {
            "leaf" => {
                let f = s.host.join("node_modules/pkg/main.js");
                fs::remove_file(&f).unwrap();
                symlink(&s.node, f).unwrap();
                assert!(s.prepare().is_err());
            }
            "node" => {
                let original = s.scope.path.join("original-synthetic-node");
                fs::rename(&s.node, &original).unwrap();
                symlink(original, &s.node).unwrap();
                assert!(s.prepare().is_err());
            }
            "directory" => {
                let pkg = s.host.join("node_modules/pkg");
                let foreign = s.scope.path.join("foreign-synthetic");
                fs::rename(&pkg, &foreign).unwrap();
                symlink(foreign, pkg).unwrap();
                assert!(s.prepare().is_err());
            }
            _ => {
                let alias = s.scope.path.join("alias");
                symlink(&s.host, &alias).unwrap();
                assert!(Runtime::prepare(&alias, &s.node, s.index.clone()).is_err());
            }
        }
    }
}
#[test]
fn post_copy_tampering_substitution_and_extras_fail_verification() {
    for kind in [
        "tamper",
        "replacement",
        "symlink",
        "extra",
        "root-extra",
        "extra-dir",
        "missing",
        "missing-node",
        "replacement-node",
    ] {
        let s = Source::new();
        let r = s.prepare().unwrap();
        let f = r.host().join("host.mjs");
        match kind {
            "tamper" => {
                fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
                fs::write(&f, b"unapproved").unwrap();
            }
            "replacement" => {
                let data = fs::read(&f).unwrap();
                fs::remove_file(&f).unwrap();
                fs::write(&f, data).unwrap();
                fs::set_permissions(&f, fs::Permissions::from_mode(0o400)).unwrap();
            }
            "symlink" => {
                fs::remove_file(&f).unwrap();
                symlink(s.host.join("host.mjs"), &f).unwrap();
            }
            "root-extra" => fs::write(r.root.join("unapproved"), b"unexpected root entry").unwrap(),
            "extra-dir" => fs::create_dir(r.host().join("unapproved-empty-dir")).unwrap(),
            "missing-node" => fs::remove_file(r.node()).unwrap(),
            "replacement-node" => {
                let data = fs::read(r.node()).unwrap();
                fs::remove_file(r.node()).unwrap();
                fs::write(r.node(), data).unwrap();
                fs::set_permissions(r.node(), fs::Permissions::from_mode(0o500)).unwrap();
            }
            "extra" => fs::write(r.host().join("injected.js"), b"unapproved").unwrap(),
            _ => fs::remove_file(&f).unwrap(),
        };
        assert_eq!(r.validate(), Err(Code::BackendUnavailable));
        let owned_root = r.root.clone();
        drop(r);
        assert!(!owned_root.exists());
    }
}
#[test]
fn changing_the_checkout_after_copy_cannot_change_the_private_runtime() {
    let s = Source::new();
    let r = s.prepare().unwrap();
    let before = fs::read(r.host().join("host.mjs")).unwrap();
    fs::write(s.host.join("host.mjs"), b"changed checkout").unwrap();
    assert_eq!(r.validate(), Ok(()));
    assert_eq!(fs::read(r.host().join("host.mjs")).unwrap(), before);
}
#[test]
fn invalid_versions_paths_duplicates_and_digests_never_establish_trust() {
    for bad in [
        "../escape",
        "/absolute",
        "host/../escape",
        "host//main.js",
        "host/./main.js",
        "host\\main.js",
        "host/with\tcontrol.js",
    ] {
        let mut s = Source::new();
        s.index.files[1].path = bad.into();
        assert!(s.prepare().is_err());
    }
    let mut s = Source::new();
    s.index.files.push(s.index.files[0].clone());
    assert!(s.prepare().is_err());
    let mut s = Source::new();
    s.index.node_version = "24.22.3".into();
    assert!(s.prepare().is_err());
    let mut s = Source::new();
    s.index.sdk_version = "unapproved".into();
    assert!(s.prepare().is_err());
    let mut s = Source::new();
    s.index.files[0].sha256 = "invalid".into();
    assert!(s.prepare().is_err());
    assert!(serde_json::from_str::<Index>("{}").is_err());
}
#[test]
fn compiled_index_pins_all_unique_archive_files_and_exact_dependency_versions() {
    let i = Index::approved().unwrap();
    assert_eq!(i.files.len(), 16126);
    assert_eq!(i.packages.len(), 123);
    for name in [
        "node_modules/@earendil-works/pi-coding-agent",
        "node_modules/@earendil-works/pi-ai",
    ] {
        assert_eq!(
            i.packages.iter().find(|p| p.path == name).unwrap().version,
            "1.6.1"
        );
    }
    assert_eq!(
        i.files.iter().find(|p| p.path == "node").unwrap().sha256,
        "25cc84c694014b6c97991915ce3916c331344d7f8f15f73544ae59c05b0778db"
    );
}

#[test]
fn source_installer_metadata_and_cli_aliases_are_not_part_of_the_private_runtime() {
    let s = Source::new();
    let bin = s.host.join("node_modules/.bin");
    fs::create_dir(&bin).unwrap();
    symlink(&s.node, bin.join("unapproved-cli")).unwrap();
    fs::write(
        s.host.join("node_modules/.package-lock.json"),
        b"installer bookkeeping only",
    )
    .unwrap();
    let r = s.prepare().unwrap();
    assert_eq!(r.validate(), Ok(()));
    assert!(!r.host().join("node_modules/.bin").exists());
    assert!(!r.host().join("node_modules/.package-lock.json").exists());
}
#[test]
fn unknown_manifest_fields_and_missing_node_evidence_are_rejected() {
    let raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../sdk-host/runtime-manifest.json"
    ));
    let bad = format!("{{\"unapproved\":true,{}", &raw[1..]);
    assert!(serde_json::from_str::<Index>(&bad).is_err());
    let mut s = Source::new();
    s.index.files.retain(|e| e.path != "node");
    assert!(s.prepare().is_err());
}
