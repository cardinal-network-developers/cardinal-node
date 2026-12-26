//! What this binary is: version, commit, date, target, release key.

include!(concat!(env!("OUT_DIR"), "/release_key.rs"));

/// PLACEHOLDER, NOT A REAL KEY: the release public key of the "2" line,
/// which signs its manifests; a new key, not 0.1.x's, so that `cardinal
/// update` on 0.1.x never moves to this line nor this line to 0.1.x
/// (D183). No key is generated or committed here: this is all zeros, a
/// point of small order, which verifies no signature
/// (`crypto.md#signature-verification`), so that until it is replaced no
/// release is accepted. A build embeds it only while
/// `packaging/cardinal2-release-key.pub` is absent and
/// `CARDINAL2_RELEASE_PUBKEY_FILE` names no other key (tests, with a
/// throwaway one): committing the line's public key there is enough for
/// every build to carry it (`build.rs`).
pub const LINE_RELEASE_PUBLIC_KEY: [u8; 32] = [0; 32];

/// The version this binary reports and compares releases against.
pub const VERSION: &str = env!("CARDINAL2_VERSION");
/// The git commit it was built from (`-dirty` if the tree had changes).
pub const GIT_COMMIT: &str = env!("CARDINAL2_GIT_COMMIT");
/// The build date, `YYYY-MM-DD` (UTC).
pub const BUILD_DATE: &str = env!("CARDINAL2_BUILD_DATE");
/// The target triple it was built for.
pub const TARGET: &str = env!("CARDINAL2_TARGET");

/// Whether this is a development build (`scripts/dev-release.sh`).
pub fn is_dev_build() -> bool {
    is_dev_version(VERSION)
}

/// Whether `version` is a development pre-release (`X.Y.Z-dev.N`).
pub fn is_dev_version(version: &str) -> bool {
    version
        .split_once('-')
        .is_some_and(|(_, pre)| pre == "dev" || pre.starts_with("dev."))
}

/// A short, human-comparable fingerprint of a release public key: the
/// first 16 bytes of its BLAKE3 hash, in groups of four hex digits.
pub fn key_fingerprint(key: &[u8]) -> String {
    let h = blake3::hash(key);
    let hex = hex::encode(&h.as_bytes()[..16]);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `cardinal2 version` report.
pub fn report() -> String {
    let key = match RELEASE_PUBLIC_KEY {
        Some(k) => key_fingerprint(&k),
        None => "none (this build cannot verify updates)".to_string(),
    };
    // a line of its own, so that whatever reads the first still does
    let second = match RELEASE_PUBLIC_KEY_2 {
        Some(k) => format!("release key 2: {}\n", key_fingerprint(&k)),
        None => String::new(),
    };
    let line = crate::LINE;
    format!(
        "{line} {VERSION}\n\
         commit:      {GIT_COMMIT}\n\
         built:       {BUILD_DATE}\n\
         target:      {TARGET}\n\
         release key: {key}\n{second}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_versions() {
        assert!(is_dev_version("0.1.0-dev.20261027120000"));
        assert!(is_dev_version("0.1.0-dev"));
        assert!(!is_dev_version("0.1.0"));
        assert!(!is_dev_version("0.1.0-rc.1"));
        assert!(!is_dev_version("0.1.0-devil"));
    }

    /// Every build embeds the line's release key once its public half is
    /// committed at `packaging/cardinal2-release-key.pub`, not only the
    /// builds `scripts/release.sh` makes: a client's own build of the
    /// service, Android's, a plain `cargo build`. The all-zero
    /// placeholder only while that file is absent.
    #[test]
    fn a_build_embeds_the_committed_line_key() {
        if option_env!("CARDINAL2_RELEASE_PUBKEY_FILE").is_some() {
            // Built against a key named for it (release.sh, tests).
            return;
        }
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/cardinal2-release-key.pub");
        match std::fs::read_to_string(&file) {
            Ok(text) => {
                let hex: String = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                let key: [u8; 32] = hex::decode(hex).unwrap().try_into().unwrap();
                assert_eq!(RELEASE_PUBLIC_KEY, Some(key), "{}", file.display());
            }
            Err(_) => assert_eq!(RELEASE_PUBLIC_KEY, Some(LINE_RELEASE_PUBLIC_KEY)),
        }
    }

    #[test]
    fn report_starts_with_version_line() {
        assert!(report().starts_with(&format!("{} {VERSION}\n", crate::LINE)));
        assert_eq!(key_fingerprint(&[0; 32]).len(), 39);
    }
}
