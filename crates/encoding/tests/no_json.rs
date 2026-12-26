//! JSON stays a dev-dependency of the protocol crates (D82, D133): nothing
//! a device stores, signs, sends or exchanges with a window is JSON, and
//! the test vectors, the one place JSON is used, are read by tests alone.
//!
//! This fails if any of the protocol crates (encoding, crypto, link,
//! identity, space, sync, blob) lists a JSON crate among its normal
//! dependencies, for any target, or reaches one through them: through
//! another crate of this workspace, by its manifest, or through a crate
//! from outside, by `Cargo.lock`. The daemon and the command line keep
//! JSON for their local files and `--json`; they are not protocol crates.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const PROTOCOL_CRATES: &[&str] = &[
    "encoding", "crypto", "link", "identity", "space", "sync", "blob",
];

/// A crate whose name says JSON, or one of the JSON crates whose name does
/// not.
fn is_json(name: &str) -> bool {
    name.to_ascii_lowercase().contains("json")
        || ["miniserde", "sonic-rs", "jzon", "nanoserde"].contains(&name)
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The dependencies a manifest lists for a build: `[dependencies]`,
/// `[build-dependencies]` and every `[target.*.dependencies]`, but not
/// `[dev-dependencies]`. Each name as the dependency table writes it.
fn normal_dependencies(manifest: &Path) -> Vec<String> {
    let text =
        std::fs::read_to_string(manifest).unwrap_or_else(|e| panic!("{}: {e}", manifest.display()));
    let mut out = Vec::new();
    let mut normal = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let section = line.trim_matches(|c| c == '[' || c == ']');
            normal = section == "dependencies"
                || section == "build-dependencies"
                || (section.starts_with("target.") && section.ends_with(".dependencies"));
            // a dependency written as its own table: [dependencies.serde_json]
            if let Some(name) = section
                .strip_prefix("dependencies.")
                .or_else(|| section.strip_prefix("build-dependencies."))
            {
                out.push(name.to_owned());
                normal = false;
            }
            continue;
        }
        if !normal || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = line
            .split(['=', '.', ' '])
            .next()
            .unwrap()
            .trim()
            .trim_matches('"');
        if !name.is_empty() {
            out.push(name.to_owned());
        }
    }
    out
}

/// Each package of `Cargo.lock` and the names of what it depends on, every
/// name with `-` for `_`.
fn lock() -> BTreeMap<String, BTreeSet<String>> {
    let text = std::fs::read_to_string(workspace().join("Cargo.lock")).unwrap();
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
        } else if let Some(name) = line.strip_prefix("name = ") {
            let name = name.trim_matches('"').replace('_', "-");
            out.entry(name.clone()).or_default();
            current = Some(name);
        } else if line.starts_with("dependencies = [") {
            in_deps = !line.ends_with(']');
        } else if in_deps && line == "]" {
            in_deps = false;
        } else if in_deps {
            // "name", or "name version", or "name version (source)"
            let dep = line.trim_end_matches(',').trim_matches('"');
            let dep = dep.split(' ').next().unwrap().replace('_', "-");
            if let Some(c) = &current {
                out.get_mut(c).unwrap().insert(dep);
            }
        }
    }
    out
}

#[test]
fn the_protocol_crates_do_not_depend_on_json() {
    let lock = lock();
    assert!(
        lock.contains_key("cardinal-encoding"),
        "Cargo.lock not read"
    );
    let internal = |name: &str| {
        name.strip_prefix("cardinal-")
            .map(|c| workspace().join("crates").join(c).join("Cargo.toml"))
            .filter(|p| p.exists())
    };
    for krate in PROTOCOL_CRATES {
        let manifest = workspace().join("crates").join(krate).join("Cargo.toml");
        let direct = normal_dependencies(&manifest);
        assert!(!direct.is_empty(), "{krate}: no dependencies read");
        // what it reaches, and by what path, for the message
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        let mut todo: Vec<(String, String)> = direct
            .into_iter()
            .map(|d| (d.replace('_', "-"), format!("cardinal-{krate}")))
            .collect();
        while let Some((name, via)) = todo.pop() {
            if seen.contains_key(&name) {
                continue;
            }
            let path = format!("{via} -> {name}");
            assert!(
                !is_json(&name),
                "the protocol crate {krate} depends on JSON outside its \
                 dev-dependencies: {path}"
            );
            let next: Vec<String> = match internal(&name) {
                Some(m) => normal_dependencies(&m),
                None => {
                    let d = lock.get(&name);
                    assert!(d.is_some(), "{path}: not in Cargo.lock");
                    d.unwrap().iter().cloned().collect()
                }
            };
            todo.extend(
                next.into_iter()
                    .map(|d| (d.replace('_', "-"), path.clone())),
            );
            seen.insert(name, path);
        }
    }
}

/// The test above would see a JSON crate where one is listed.
#[test]
fn a_json_dependency_would_be_seen() {
    let dir = std::env::temp_dir().join(format!("cardinal-no-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let m = dir.join("Cargo.toml");
    std::fs::write(
        &m,
        "[package]\nname = \"x\"\n\n[dependencies]\nblake3.workspace = true\n\
         serde_json = \"1\"\n\n[target.'cfg(unix)'.dependencies]\nsimd-json = \"0.1\"\n\n\
         [dev-dependencies]\nhex = \"0.4\"\n\n[dependencies.json5]\nversion = \"0.4\"\n",
    )
    .unwrap();
    let deps = normal_dependencies(&m);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(deps, ["blake3", "serde_json", "simd-json", "json5"]);
    assert!(deps.iter().skip(1).all(|d| is_json(d)));
    assert!(!is_json("blake3") && !is_json("hex"));
}
