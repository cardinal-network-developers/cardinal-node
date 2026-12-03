//! What host names resolved to (`implementing.md#a-host-named-by-dns`,
//! D107): each time a name this device dials resolves, the addresses it
//! gave are kept, with when, in `resolved.json`; when the name does not
//! resolve, or gives nothing, those are tried instead. A session proves
//! itself by the peer's key, so an address gone stale costs one attempt.
//! The endpoint is kept as it came: the name is what others were given.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

/// What one name gave last, and when, in seconds since 1970.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Resolved {
    pub addrs: Vec<SocketAddr>,
    pub at: u64,
}

/// The most names kept: the oldest go first.
const MOST: usize = 256;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}

fn load(file: &Path) -> BTreeMap<String, Resolved> {
    std::fs::read(file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(file: &Path, all: &BTreeMap<String, Resolved>) {
    if let Ok(b) = serde_json::to_vec_pretty(all) {
        if let Err(e) = crate::paths::write_private(file, &b, 0o600) {
            tracing::debug!("keeping what names resolved to: {e:#}");
        }
    }
}

/// What `looked` gave for `name` (`host:port`), kept in `file` where it
/// gave something; or, where it gave nothing, what the name gave last.
pub fn remembered(file: &Path, name: &str, looked: Option<Vec<SocketAddr>>) -> Vec<SocketAddr> {
    let mut all = load(file);
    match looked.filter(|a| !a.is_empty()) {
        Some(addrs) => {
            let fresh = Resolved {
                addrs: addrs.clone(),
                at: now(),
            };
            if all.get(name).map(|r| &r.addrs) != Some(&addrs) || all.len() > MOST {
                all.insert(name.to_owned(), fresh);
                while all.len() > MOST {
                    let oldest = all
                        .iter()
                        .min_by_key(|(_, r)| r.at)
                        .map(|(k, _)| k.clone())
                        .expect("not empty");
                    all.remove(&oldest);
                }
                save(file, &all);
            }
            addrs
        }
        None => {
            let kept = all.get(name).map(|r| r.addrs.clone()).unwrap_or_default();
            if !kept.is_empty() {
                tracing::info!("{name} does not resolve now: trying what it gave before");
            }
            kept
        }
    }
}

/// Resolves `name` (`host:port`), falling back on what it resolved to
/// before ([`remembered`]).
pub async fn lookup(file: &Path, name: &str) -> Vec<SocketAddr> {
    let looked = tokio::net::lookup_host(name)
        .await
        .ok()
        .map(|it| it.collect::<Vec<SocketAddr>>());
    remembered(file, name, looked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_stops_resolving_gives_what_it_gave_before() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("resolved.json");
        let a: SocketAddr = "192.0.2.7:7171".parse().unwrap();
        assert!(remembered(&file, "nuc.lan:7171", None).is_empty());
        assert_eq!(remembered(&file, "nuc.lan:7171", Some(vec![a])), [a]);
        assert_eq!(remembered(&file, "nuc.lan:7171", None), [a]);
        assert_eq!(remembered(&file, "nuc.lan:7171", Some(vec![])), [a]);
        let b: SocketAddr = "192.0.2.8:7171".parse().unwrap();
        assert_eq!(remembered(&file, "nuc.lan:7171", Some(vec![b])), [b]);
        assert_eq!(remembered(&file, "nuc.lan:7171", None), [b]);
        assert!(remembered(&file, "other.lan:7171", None).is_empty());
    }
}
