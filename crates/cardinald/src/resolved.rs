//! What host names resolved to (`implementing.md#a-host-named-by-dns`,
//! D107, D142). Nothing needs a name: a device dials the addresses in a
//! list first, and looks a name up only when none of them answered. Each
//! time a name resolves, the addresses it gave are kept, with when, in
//! `resolved.json`; when the name does not resolve, or gives nothing, those
//! are tried instead. A session proves itself by the peer's key, so an
//! address gone stale costs one attempt. The endpoint is kept as it came:
//! the name is what others were given. And where this device writes a
//! list, a name goes with the addresses it stands for ([`Names::fill`]).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cardinal_space::grant::Endpoint;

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

/// How long what a name gave is used before it is looked up again.
const FRESH: Duration = Duration::from_secs(60);

/// How long a lookup may take: a name that does not answer is one that
/// does not resolve now.
const LOOKUP_WITHIN: Duration = Duration::from_secs(5);

/// `host:port`, with an IPv6 address in brackets.
pub fn named(host: &str, port: u16) -> String {
    match host.contains(':') {
        true => format!("[{host}]:{port}"),
        false => format!("{host}:{port}"),
    }
}

/// The host names in endpoints this device dials (a grant's, a reach
/// node's, an invitation's), with what each gave when it was last looked
/// up here. Addresses come first (`hosts.md#grants`, D142): a place that
/// dials tries [`literal`] addresses, and awaits [`Names::looked_up`] only
/// when none of them answered; what cannot wait reads [`Names::known`].
/// Lookups go to the machine's own resolver, at most once a minute for a
/// name, and fall back on `resolved.json`.
pub struct Names {
    file: PathBuf,
    seen: Mutex<HashMap<String, (Vec<SocketAddr>, Instant)>>,
    /// Lookups made, for tests and the log.
    lookups: AtomicU64,
}

/// The addresses `endpoints` give as they are, in their order, each once:
/// what is dialled first (D142). Names and endpoints this version cannot
/// use are left out.
pub fn literal<'a>(endpoints: impl IntoIterator<Item = &'a Endpoint>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for a in endpoints.into_iter().filter_map(Endpoint::socket_addr) {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Why a host name cannot be written: it gives no address here, and a
/// list of endpoints never names a host by a name alone (D142).
#[derive(Debug, PartialEq, Eq)]
pub struct NoAddress(pub String);

impl std::fmt::Display for NoAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} does not resolve to an address here, and a host is never named by a name \
             alone, since a device need not look names up: give its address too",
            self.0
        )
    }
}

impl std::error::Error for NoAddress {}

impl Names {
    pub fn new(file: PathBuf) -> Names {
        Names {
            file,
            seen: Mutex::new(HashMap::new()),
            lookups: AtomicU64::new(0),
        }
    }

    /// How many times a name was looked up.
    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// Takes `addrs` as what `name` (`host:port`) resolves to now, without
    /// asking the resolver: tests name hosts no resolver knows.
    #[cfg(test)]
    pub fn answer(&self, name: &str, addrs: Vec<SocketAddr>) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.insert(name.to_owned(), (addrs, Instant::now()));
    }

    /// Where `host` and `port` lead: an address as it is, and a name as it
    /// resolves now, or else as it resolved before.
    pub async fn resolve(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![SocketAddr::new(ip, port)];
        }
        let name = named(host, port);
        let fresh = {
            let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            seen.get(&name)
                .filter(|(_, at)| at.elapsed() < FRESH)
                .map(|(a, _)| a.clone())
        };
        if let Some(addrs) = fresh {
            return addrs;
        }
        self.lookups.fetch_add(1, Ordering::Relaxed);
        tracing::debug!("looking up {name}");
        let looked = tokio::time::timeout(LOOKUP_WITHIN, tokio::net::lookup_host(name.clone()))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|it| it.collect::<Vec<SocketAddr>>());
        let addrs = remembered(&self.file, &name, looked);
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.insert(name, (addrs.clone(), Instant::now()));
        addrs
    }

    /// What the host names in `endpoints` lead to, in their order, each
    /// once, leaving out `tried`: dialled only when none of the addresses
    /// beside them answered (D142).
    pub async fn looked_up<'a>(
        &self,
        endpoints: impl IntoIterator<Item = &'a Endpoint>,
        tried: &[SocketAddr],
    ) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for e in endpoints.into_iter().filter(|e| e.is_name()) {
            let (Some(host), Some(port)) = (e.host(), e.port()) else {
                continue;
            };
            for a in self.resolve(&host, port).await {
                if !out.contains(&a) && !tried.contains(&a) {
                    out.push(a);
                }
            }
        }
        out
    }

    /// `endpoints` as this device writes them (D142): each host name
    /// followed by the addresses it resolves to, those not already in the
    /// list. A name that gives none is refused.
    pub async fn fill(&self, endpoints: &[Endpoint]) -> Result<Vec<Endpoint>, NoAddress> {
        let mut out: Vec<Endpoint> = Vec::new();
        for e in endpoints {
            if !out.contains(e) {
                out.push(e.clone());
            }
            let (true, Some(host), Some(port)) = (e.is_name(), e.host(), e.port()) else {
                continue;
            };
            let addrs = self.resolve(&host, port).await;
            if addrs.is_empty() {
                return Err(NoAddress(e.to_string()));
            }
            for a in addrs {
                let at = e.at(a);
                if !out.contains(&at) && !endpoints.contains(&at) {
                    out.push(at);
                }
            }
        }
        Ok(out)
    }

    /// `endpoints`, written by another device, as this one may copy them
    /// into a list of its own (a reach node, a grant): as they are where
    /// they give an address, and otherwise, a list written before D142
    /// that names its host only by a name, with what those names gave when
    /// last looked up here. `None` where nothing is known: the list is not
    /// copied.
    pub fn beside_known(&self, endpoints: &[Endpoint]) -> Option<Vec<Endpoint>> {
        if !endpoints.iter().any(Endpoint::is_name)
            || endpoints.iter().any(|e| e.socket_addr().is_some())
        {
            return Some(endpoints.to_vec());
        }
        let mut out = endpoints.to_vec();
        for e in endpoints.iter().filter(|e| e.is_name()) {
            for a in self.known(e) {
                let at = e.at(a);
                if !out.contains(&at) {
                    out.push(at);
                }
            }
        }
        out.iter().any(|e| e.socket_addr().is_some()).then_some(out)
    }

    /// Where `e` leads as far as is known without waiting: its address, or
    /// what its name gave when last looked up.
    pub fn known(&self, e: &Endpoint) -> Vec<SocketAddr> {
        let (Some(host), Some(port)) = (e.host(), e.port()) else {
            return Vec::new();
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![SocketAddr::new(ip, port)];
        }
        let name = named(&host, port);
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        match seen.get(&name) {
            Some((a, _)) => a.clone(),
            None => load(&self.file)
                .remove(&name)
                .map(|r| r.addrs)
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name is looked up, kept, and read by what cannot wait; an address
    /// is what it is. `localhost` is the machine's own name, so nothing
    /// leaves it.
    #[tokio::test]
    async fn a_name_is_looked_up_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let names = Names::new(dir.path().join("resolved.json"));
        let e = Endpoint::parse("localhost:7171").unwrap();
        assert!(e.socket_addr().is_none());
        assert!(names.known(&e).is_empty());
        assert!(literal([&e]).is_empty(), "a name is no address");
        let got = names.looked_up([&e], &[]).await;
        assert_eq!(names.lookups(), 1);
        assert!(!got.is_empty(), "localhost resolves");
        assert!(
            got.iter().all(|a| a.ip().is_loopback() && a.port() == 7171),
            "{got:?}"
        );
        assert_eq!(names.known(&e), got);
        // kept on disk, for when the name stops resolving
        let again = Names::new(dir.path().join("resolved.json"));
        assert_eq!(again.known(&e), got);
        let literal = Endpoint::parse("192.0.2.7:7171").unwrap();
        let at: SocketAddr = "192.0.2.7:7171".parse().unwrap();
        assert_eq!(names.known(&literal), [at]);
        assert_eq!(super::literal([&literal, &literal]), [at]);
        assert!(names.looked_up([&literal], &[]).await.is_empty());
    }
    fn at(s: &str) -> Endpoint {
        Endpoint::parse(s).unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Where a host is written by a name, the addresses the name stands
    /// for are written beside it (D142); an address is written as it is.
    #[tokio::test]
    async fn a_name_is_written_with_the_addresses_it_stands_for() {
        let dir = tempfile::tempdir().unwrap();
        let names = Names::new(dir.path().join("resolved.json"));
        names.answer("nuc.lan:7171", vec![addr("192.0.2.7:7171")]);
        let filled = names.fill(&[at("nuc.lan:7171")]).await.unwrap();
        assert_eq!(filled, [at("nuc.lan:7171"), at("192.0.2.7:7171")]);
        // an address given beside it is not written twice
        let given = [at("nuc.lan:7171"), at("192.0.2.7:7171")];
        assert_eq!(names.fill(&given).await.unwrap(), given);
        let given = [at("192.0.2.9:7171")];
        assert_eq!(names.fill(&given).await.unwrap(), given);
        assert_eq!(names.lookups(), 0, "the answers were given");
    }

    /// A name that gives no address is not written, alone or beside an
    /// address: the person is told to give its address (D142).
    #[tokio::test]
    async fn a_name_that_gives_no_address_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let names = Names::new(dir.path().join("resolved.json"));
        names.answer("gone.lan:7171", Vec::new());
        let e = names.fill(&[at("gone.lan:7171")]).await.unwrap_err();
        assert_eq!(e, NoAddress("gone.lan:7171".into()));
        assert!(e.to_string().contains("give its address too"), "{e}");
        let both = [at("192.0.2.9:7171"), at("gone.lan:7171")];
        assert!(names.fill(&both).await.is_err());
    }

    /// The addresses in a list are what is dialled first, with no lookup;
    /// a name gives only what was not tried already (D142).
    #[tokio::test]
    async fn addresses_come_before_names() {
        let dir = tempfile::tempdir().unwrap();
        let names = Names::new(dir.path().join("resolved.json"));
        let list = [
            at("nuc.lan:7171"),
            at("192.0.2.7:7171"),
            at("192.0.2.7:7171"),
        ];
        assert_eq!(literal(&list), [addr("192.0.2.7:7171")]);
        assert_eq!(names.lookups(), 0);
        names.answer(
            "nuc.lan:7171",
            vec![addr("192.0.2.7:7171"), addr("192.0.2.8:7171")],
        );
        let tried = literal(&list);
        assert_eq!(
            names.looked_up(&list, &tried).await,
            [addr("192.0.2.8:7171")]
        );
    }

    /// A list written by another device before D142, naming its host only
    /// by a name, is copied with what the name gave here, or not at all.
    #[test]
    fn a_list_of_names_alone_is_copied_with_addresses_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let names = Names::new(dir.path().join("resolved.json"));
        let mixed = [at("nuc.lan:7171"), at("192.0.2.9:7171")];
        assert_eq!(names.beside_known(&mixed).unwrap(), mixed);
        let alone = [at("nuc.lan:7171")];
        assert_eq!(names.beside_known(&alone), None);
        names.answer("nuc.lan:7171", vec![addr("192.0.2.7:7171")]);
        assert_eq!(
            names.beside_known(&alone).unwrap(),
            [at("nuc.lan:7171"), at("192.0.2.7:7171")]
        );
    }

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
