//! Embeds build information and the release public key.
//!
//! Environment overrides (each triggers a rebuild when it changes):
//!
//! - `CARDINAL2_VERSION`: the version to report and compare against
//!   releases (default: the crate version). `scripts/dev-release.sh` sets
//!   it to a `-dev.<timestamp>` pre-release.
//! - `CARDINAL2_GIT_COMMIT`: the commit to report (default: `git rev-parse`).
//! - `CARDINAL2_BUILD_DATE`: the build date (default: today, UTC, or
//!   `SOURCE_DATE_EPOCH` when set).
//! - `CARDINAL2_RELEASE_PUBKEY_FILE`: the release public key to embed
//!   (default: the line's own, `packaging/cardinal2-release-key.pub`, once
//!   it is committed; while it is not, the all-zero placeholder
//!   `build_info::LINE_RELEASE_PUBLIC_KEY`). Tests use this to build
//!   against a throwaway key.
//! - `CARDINAL2_RELEASE_PUBKEY_2_FILE`: the second release public key,
//!   which signs releases beside the first against a quantum computer
//!   (`manifest.rs`). Default: `packaging/cardinal2-release-key-2.pub`,
//!   once it is committed; while it is not, and where this is set and
//!   empty (tests), the build carries none and needs only the first
//!   signature.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace = manifest_dir.join("../..");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed=build.rs");
    for var in [
        "CARDINAL2_VERSION",
        "CARDINAL2_GIT_COMMIT",
        "CARDINAL2_BUILD_DATE",
        "CARDINAL2_RELEASE_PUBKEY_FILE",
        "CARDINAL2_RELEASE_PUBKEY_2_FILE",
        "SOURCE_DATE_EPOCH",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    // Version.
    let version = env::var("CARDINAL2_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env::var("CARGO_PKG_VERSION").unwrap());
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        || !version.starts_with(|c: char| c.is_ascii_digit())
    {
        panic!("CARDINAL2_VERSION {version:?} is not a semantic version");
    }
    println!("cargo:rustc-env=CARDINAL2_VERSION={version}");

    // Target triple.
    println!(
        "cargo:rustc-env=CARDINAL2_TARGET={}",
        env::var("TARGET").unwrap()
    );

    // Commit.
    let commit = env::var("CARDINAL2_GIT_COMMIT")
        .ok()
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| git_commit(&workspace));
    println!("cargo:rustc-env=CARDINAL2_GIT_COMMIT={commit}");

    // Date.
    let date = env::var("CARDINAL2_BUILD_DATE")
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| {
            let secs = env::var("SOURCE_DATE_EPOCH")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(|| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                });
            civil_date(secs)
        });
    println!("cargo:rustc-env=CARDINAL2_BUILD_DATE={date}");

    // Release public key: the one `CARDINAL2_RELEASE_PUBKEY_FILE` names
    // (release.sh, tests with a throwaway key), or else the line's own,
    // `packaging/cardinal2-release-key.pub`, once it is committed, so
    // that every build carries it and not only release.sh's; while it is
    // not, the placeholder `build_info::LINE_RELEASE_PUBLIC_KEY`.
    // `packaging/release-key.pub` is 0.1.x's key, and this line does not
    // take it: its updates come signed by a key of its own (D183).
    let packaging = workspace.join("packaging");
    let committed = packaging.join("cardinal2-release-key.pub");
    // The folder, not the file: a file that is not there would rerun
    // this script on every build, and the folder changes when it comes.
    println!("cargo:rerun-if-changed={}", packaging.display());
    let named = env::var_os("CARDINAL2_RELEASE_PUBKEY_FILE").map(PathBuf::from);
    let key = match named.or_else(|| committed.is_file().then_some(committed)) {
        Some(key_path) => {
            println!("cargo:rerun-if-changed={}", key_path.display());
            let text = fs::read_to_string(&key_path)
                .unwrap_or_else(|e| panic!("release public key {}: {e}", key_path.display()));
            Some(
                parse_key::<32>(&text)
                    .unwrap_or_else(|e| panic!("release public key {}: {e}", key_path.display())),
            )
        }
        None => None,
    };
    let code = match key {
        Some(k) => format!("Some({k:?})"),
        None => "Some(LINE_RELEASE_PUBLIC_KEY)".to_string(),
    };
    // The second key, which no build may carry by half: a file that is
    // named or committed and cannot be read fails the build.
    let committed_2 = packaging.join("cardinal2-release-key-2.pub");
    let path_2 = match env::var_os("CARDINAL2_RELEASE_PUBKEY_2_FILE") {
        Some(p) => Some(PathBuf::from(p)).filter(|p| !p.as_os_str().is_empty()),
        None => committed_2.is_file().then_some(committed_2),
    };
    let code_2 = match path_2 {
        Some(p) => {
            println!("cargo:rerun-if-changed={}", p.display());
            let key = fs::read_to_string(&p)
                .map_err(|e| e.to_string())
                .and_then(|text| parse_key::<64>(&text))
                .unwrap_or_else(|e| panic!("second release public key {}: {e}", p.display()));
            format!("Some({key:?})")
        }
        None => "None".to_string(),
    };
    fs::write(
        out.join("release_key.rs"),
        format!(
            "/// The embedded release public key.\n\
             pub const RELEASE_PUBLIC_KEY: Option<[u8; 32]> = {code};\n\
             /// The embedded second release public key, once there is one.\n\
             pub const RELEASE_PUBLIC_KEY_2: Option<[u8; 64]> = {code_2};\n"
        ),
    )
    .unwrap();
}

/// Parses a public key file: two hex digits for each of its bytes, optionally surrounded by
/// whitespace, with `#` comment lines allowed.
fn parse_key<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let hex: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if hex.len() != 2 * N || !hex.is_ascii() {
        return Err(format!(
            "expected {} hex digits, found {}",
            2 * N,
            hex.len()
        ));
    }
    let mut key = [0u8; N];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(key)
}

fn git_commit(workspace: &Path) -> String {
    let run = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    // Rebuild when HEAD moves.
    if let Some(dir) = run(&["rev-parse", "--absolute-git-dir"]) {
        println!("cargo:rerun-if-changed={dir}/HEAD");
        if let Some(r) = run(&["symbolic-ref", "-q", "HEAD"]) {
            println!("cargo:rerun-if-changed={dir}/{r}");
        }
    }
    match run(&["rev-parse", "--short=12", "HEAD"]) {
        Some(c) => {
            let dirty = run(&["status", "--porcelain", "--untracked-files=no"])
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if dirty {
                format!("{c}-dirty")
            } else {
                c
            }
        }
        None => "unknown".to_string(),
    }
}

/// Days since the epoch to a proleptic Gregorian `YYYY-MM-DD` (Howard
/// Hinnant's `civil_from_days`).
fn civil_date(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}
