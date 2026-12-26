//! A device as a host for its own identity (`hosts.md`), and restoring
//! from one: "lost everything: the 24 words and the always-on device's
//! address" (`hosts.md#restore`).
//!
//! `cardinal2 host` makes a device of this person's a host: it keeps
//! everything, records a grant in the account space, and accepts restore
//! sessions. Those come from devices it has never seen, so until one
//! proves it holds the root key it may do nothing else ([`is_unproven`]).
//!
//! A restoring device then joins as a paired device does: it collects the
//! identity log, adds itself with the root key, and reconnects as one of
//! this person's devices, and ordinary sync brings every space.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use cardinal_crypto::suite::Algorithm;
pub(crate) use cardinal_crypto::suite::RESTORE_CONTEXT;
use cardinal_crypto::{RecoveryPhrase, RootKey};
use cardinal_encoding::{Record, Value};
use cardinal_identity::Power;
use cardinal_link::{Admission, LinkError, Priority, Role, Service, Session, Stream, Target};
use cardinal_space::account;
use cardinal_space::grant::{Endpoint, Grant, MAILBOX, STORAGE};
use cardinal_space::SpaceOp;
use cardinal_sync::identity_log_label;
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::daemon::{Daemon, PairState};
use crate::net::{self, Access};

/// How long a session from an unknown device has to prove itself.
pub const PROVE_WITHIN: Duration = Duration::from_secs(30);

const OP_ERROR: u64 = 0;
pub(crate) const OP_PROVE: u64 = 5;
pub(crate) const NOT_PERMITTED: u64 = 1;
const UNKNOWN: u64 = 3;

/// Characters of a sheet key: Crockford's base 32, which has no letters
/// that read like others, in lower case.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const CHECK_BYTES: usize = 3;

/// A static key as a person copies it from a recovery sheet, with a check
/// so that a slip is caught at once, not as a host that seems to be down.
pub fn sheet_key(key: &[u8; 32]) -> String {
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&blake3::hash(key).as_bytes()[..CHECK_BYTES]);
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0);
    for b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if !out.is_empty() && out.replace('-', "").len() % 4 == 0 {
                out.push('-');
            }
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    out
}

/// Reads a sheet key, however it was typed.
pub fn read_sheet_key(s: &str) -> Option<[u8; 32]> {
    let (mut acc, mut bits) = (0u32, 0);
    let mut bytes = Vec::new();
    for c in s.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
        let c = match c.to_ascii_lowercase() {
            'o' => '0',
            'i' | 'l' => '1',
            c => c,
        };
        let v = ALPHABET.iter().position(|a| *a as char == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bytes.len() != 32 + CHECK_BYTES {
        return None;
    }
    let key: [u8; 32] = bytes[..32].try_into().ok()?;
    (blake3::hash(&key).as_bytes()[..CHECK_BYTES] == bytes[32..]).then_some(key)
}

/// Whether a session came from a device this one does not know, and has
/// not proved anything: it may do nothing but `prove`.
pub fn is_unproven(d: &Daemon, s: &Session) -> bool {
    s.role() == Role::Responder
        && (s.admission() == Admission::Restore || crate::helped::session_of(d, s).is_some())
        && !d.is_proven(&s.peer_static())
}

/// Makes this device a host for its own identity, at `addresses`. A host
/// name among them is written with the addresses it resolves to, and one
/// that resolves to none is refused: a host is never named by a name alone
/// (`hosts.md#grants`, D142).
pub async fn enable(
    d: &Arc<Daemon>,
    addresses: &[String],
) -> anyhow::Result<crate::api::HostReply> {
    let endpoints = given(d, addresses).await?;
    let reply = enable_at(d, endpoints)?;
    keep_given(d, addresses)?;
    Ok(reply)
}

/// What a person gave `cardinal2 host`, read, each host name followed by
/// the addresses it resolves to now.
async fn given(d: &Daemon, addresses: &[String]) -> anyhow::Result<Vec<Endpoint>> {
    if addresses.is_empty() {
        let port = d.endpoint.tcp_addr().map_or(0, |a| a.port());
        anyhow::bail!(
            "{}",
            no_address(port, &crate::addresses::offered_now(d, port))
        );
    }
    let endpoints = addresses
        .iter()
        .map(|a| {
            Endpoint::parse(a).ok_or_else(|| {
                anyhow::anyhow!("{a} is not an address; it looks like 192.168.1.20:7172")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(d.names.fill(&endpoints).await?)
}

/// Keeps what the person gave, for [`keep_names_current`].
fn keep_given(d: &Daemon, addresses: &[String]) -> anyhow::Result<()> {
    d.config().host_given = addresses.to_vec();
    d.save_config()
}

/// Writes this host's endpoints again where a host name among what its
/// person gave resolves to other addresses now (`hosts.md#grants`: "a host
/// on changing addresses writes its new ones as they change", D142). A
/// list written before D142 that names this host only by names counts as
/// what was given. A name that resolves to nothing now leaves the list as
/// it is.
pub async fn keep_names_current(d: &Arc<Daemon>) {
    if !d.config().host {
        return;
    }
    let Some(grant) = own_grant(d) else {
        return;
    };
    let given: Vec<Endpoint> = {
        let c = d.config();
        c.host_given
            .iter()
            .filter_map(|a| Endpoint::parse(a))
            .collect()
    };
    let given = match given.is_empty() {
        false => given,
        true if grant.endpoints.iter().all(|e| e.socket_addr().is_none()) => {
            grant.endpoints.clone()
        }
        true => return,
    };
    if !given.iter().any(Endpoint::is_name) {
        return;
    }
    let now = match d.names.fill(&given).await {
        Ok(now) if now != grant.endpoints => now,
        Ok(_) => return,
        Err(e) => {
            tracing::info!("keeping this host's addresses as they are: {e}");
            return;
        }
    };
    let written = own_nodes(d, true, &now).and_then(|(space, ops)| d.write_and_push(&space, ops));
    match written {
        Ok(_) => tracing::info!(
            "this host's addresses are now {}",
            now.iter()
                .map(Endpoint::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Err(e) => tracing::debug!("writing this host's addresses again: {e:#}"),
    }
}

/// What to say when no address is given: this device's address on each
/// local network and VPN it is on, with the port it listens on, ready to
/// copy; never one the default route leaves from that only the device
/// itself or its carrier can reach (D316).
fn no_address(port: u16, here: &[SocketAddr]) -> String {
    let (networks, example) = match here {
        [] => ("this network", format!("<this device's address>:{port}")),
        [one] => ("this network", one.to_string()),
        several => (
            "the networks it is on",
            several
                .iter()
                .map(SocketAddr::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        ),
    };
    format!(
        "give the address other devices reach this one at, with the port it listens on \
         ({port}): for {networks}, {example}. For devices elsewhere, add the internet's \
         address and the port your router forwards here as another address."
    )
}

/// [`enable`], at endpoints already read.
pub(crate) fn enable_at(
    d: &Arc<Daemon>,
    endpoints: Vec<Endpoint>,
) -> anyhow::Result<crate::api::HostReply> {
    let listening = d.endpoint.tcp_addr().map_or(0, |a| a.port());
    let mut warnings: Vec<String> = endpoints
        .iter()
        .filter_map(|e| address_warning(e, listening))
        .collect();
    warnings.extend(away_warning(&endpoints));
    warnings.extend(crate::stays::host_warning(d));
    // its device node says so, and the account that it is a restore
    // point (D107): no grant to itself
    let (space, ops) = own_nodes(d, true, &endpoints)?;
    d.write_and_push(&space, ops)?;
    {
        let mut c = d.config();
        c.host = true;
        c.retention = "full".into();
    }
    d.save_config()?;
    d.stays.look_soon();
    d.endpoint.set_allow_restore(true);
    crate::mailbox::open(d);
    d.housekeeping();
    Ok(crate::api::HostReply {
        hosts: hosts(d)?,
        warnings,
    })
}

/// Why a restore would not reach this device at `e`, as far as this device
/// can tell. Host names and addresses that belong to a router in front of
/// it cannot be checked from here.
fn address_warning(e: &Endpoint, listening: u16) -> Option<String> {
    let at = e.socket_addr()?;
    let here = std::net::UdpSocket::bind((at.ip(), 0)).is_ok();
    if here && e.port() != Some(listening) {
        return Some(format!(
            "this device listens on port {listening}, so {e} will not reach it."
        ));
    }
    let private = matches!(at.ip(), IpAddr::V4(ip) if ip.is_private());
    (!here && private).then(|| {
        format!("{e} is not an address of this device, so a restore will not reach it there.")
    })
}

/// Contacts' devices, and this person's own away from home, reach a host only
/// at the addresses its grant gives: with none beyond this network, nobody
/// elsewhere can.
fn away_warning(endpoints: &[Endpoint]) -> Option<String> {
    let local = |e: &Endpoint| {
        e.socket_addr().is_some_and(|a| match a.ip() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
        })
    };
    endpoints.iter().all(local).then(|| {
        "every address given is on this network only, so devices elsewhere, yours and \
         your contacts', cannot reach this one. Give the address the internet sees too, \
         with the port your router forwards here, beside this network's."
            .to_owned()
    })
}

/// What says this device is its person's host, as a grant
/// ([`crate::core::Core::own_hosts`]), if it is one.
pub(crate) fn own_grant(d: &Daemon) -> Option<Grant> {
    let me = d.keys.key();
    d.core()
        .own_hosts()
        .into_iter()
        .find(|(_, signer)| *signer == me)
        .map(|(g, _)| g)
}

/// Offers what this version of a host offers, on a device that became one
/// under an older version.
pub fn refresh(d: &Arc<Daemon>) -> anyhow::Result<()> {
    if !d.config().host {
        return Ok(());
    }
    let old = own_grant(d);
    let Some(old) = old.filter(|g| !g.services.contains(&MAILBOX)) else {
        return Ok(());
    };
    // each endpoint as the grant had it, one this version cannot use too
    enable_at(d, old.endpoints).map(|_| ())
}

/// After the device moved off a port that was taken, the addresses in its
/// grant that reach this device itself follow it to the new port. One that
/// reaches it some other way, a router's forward, cannot, and is shown in
/// the status until the person changes it.
pub fn follow_port(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let Some(old) = d.config().this_run.moved_from else {
        return Ok(());
    };
    if !d.config().host {
        return Ok(());
    }
    let Some(grant) = own_grant(d) else {
        return Ok(());
    };
    let now = d.endpoint.tcp_addr().map_or(0, |a| a.port());
    let mut changed = false;
    let mut left_behind = Vec::new();
    let endpoints = grant
        .endpoints
        .into_iter()
        .map(|e| match (e.port(), e.host()) {
            (Some(p), Some(host)) if p == old && is_this_device(&host) => {
                let at = if host.contains(':') {
                    format!("[{host}]:{now}")
                } else {
                    format!("{host}:{now}")
                };
                match Endpoint::parse(&at) {
                    Some(moved) => {
                        changed = true;
                        moved
                    }
                    None => e,
                }
            }
            (Some(p), Some(_)) if p == old => {
                left_behind.push(e.to_string());
                e
            }
            _ => e,
        })
        .collect();
    d.config().this_run.left_behind = left_behind;
    if changed {
        enable_at(d, endpoints)?;
        // what was given moves with it, for `keep_names_current`
        let given: Vec<String> = d.config().host_given.clone();
        let moved = given.iter().map(|a| match Endpoint::parse(a) {
            Some(e) if e.port() == Some(old) && e.host().is_some_and(|h| is_this_device(&h)) => {
                crate::resolved::named(&e.host().unwrap_or_default(), now)
            }
            _ => a.clone(),
        });
        keep_given(d, &moved.collect::<Vec<_>>())?;
    }
    Ok(())
}

/// Whether `host` (an address or a name) is this machine.
fn is_this_device(host: &str) -> bool {
    use std::net::ToSocketAddrs;
    let mine = |ip: IpAddr| ip.is_loopback() || std::net::UdpSocket::bind((ip, 0)).is_ok();
    match host.parse::<IpAddr>() {
        Ok(ip) => mine(ip),
        Err(_) => (host, 0)
            .to_socket_addrs()
            .is_ok_and(|mut a| a.any(|a| mine(a.ip()))),
    }
}

/// Stops being a host: this device keeps what it has, and no longer offers
/// to restore anyone.
pub fn disable(d: &Arc<Daemon>) -> anyhow::Result<crate::api::HostsReply> {
    let (space, ops) = own_nodes(d, false, &[])?;
    d.write_and_push(&space, ops)?;
    {
        let mut c = d.config();
        c.host = false;
        c.host_given.clear();
    }
    d.save_config()?;
    d.endpoint.set_allow_restore(crate::returning::answers(d));
    crate::mailbox::close(d);
    // Nor is it named as a device that named itself (D72) where it was
    // named as the person's host: that starts again, with the next address
    // the router gives, and only where every other member is trusted.
    crate::outside::forget(d);
    // It serves no longer, and takes itself out of the lists that name it.
    // Nobody else does: whether a device still serves is its own to know.
    crate::mailbox::keep_own_entry(d);
    Ok(crate::api::HostsReply { hosts: hosts(d)? })
}

/// The account space, and ops that mark this device as a host or not.
fn own_nodes(
    d: &Daemon,
    host: bool,
    endpoints: &[Endpoint],
) -> anyhow::Result<([u8; 32], Vec<SpaceOp>)> {
    let core = d.core();
    let acc = core
        .account()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet; try again shortly"))?;
    let st = acc
        .space
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("the account space is not open yet"))?
        .state();
    let me = d.keys.key();
    // Whether it is always on, field 3, is its own to say as it helps
    // others or not (`hosting::say_always_on`), host or not.
    let ops = account::own_host_ops(st, &me, host, host, endpoints, host);
    Ok((acc.id, ops))
}

/// What belongs on the recovery sheet: this identity's hosts, each with
/// its static key as bytes, which a sheet writes as [`sheet_key`] does.
/// As main had it, by name, with the contacts' devices that store for this
/// person after them (D333).
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn sheet(d: &Daemon) -> anyhow::Result<Json> {
    let mut hosts = own_sheet(d)?;
    for h in crate::returning::sheet(d) {
        hosts.push(
            json!({"name": h.name, "addresses": h.addresses, "key": hex::encode(h.key),
            "who": h.who.map(hex::encode)}),
        );
    }
    Ok(json!({"hosts": hosts}))
}

/// The person's own hosts, of [`sheet`].
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub(crate) fn own_sheet(d: &Daemon) -> anyhow::Result<Vec<Json>> {
    let core = d.core();
    let ident = core
        .identity
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
    let st = ident.state();
    let names = core.device_names();
    let hosts = core.own_hosts();
    Ok(hosts
        .into_iter()
        .filter(|(g, signer)| {
            g.services.contains(&STORAGE) && g.served == ident.id() && st.power(signer).is_some()
        })
        .map(|(g, signer)| {
            json!({
                "name": names.get(&signer).cloned().unwrap_or_else(|| account::short_key(&signer)),
                "addresses": g.endpoints.iter().map(Endpoint::to_string).collect::<Vec<_>>(),
                "key": hex::encode(g.link_key.x25519()),
            })
        })
        .collect())
}

/// [`sheet`], typed: the hosts it names.
pub fn hosts(d: &Daemon) -> anyhow::Result<Vec<crate::api::Host>> {
    let core = d.core();
    let ident = core
        .identity
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
    let st = ident.state();
    let names = core.device_names();
    let hosts = core.own_hosts();
    Ok(hosts
        .into_iter()
        .filter(|(g, signer)| {
            g.services.contains(&STORAGE) && g.served == ident.id() && st.power(signer).is_some()
        })
        .map(|(g, signer)| crate::api::Host {
            name: names
                .get(&signer)
                .cloned()
                .unwrap_or_else(|| account::short_key(&signer)),
            addresses: g.endpoints.iter().map(Endpoint::to_string).collect(),
            key: *g.link_key.x25519(),
            who: None,
        })
        .collect())
}

/// Why a host closes a session from a device it does not know, until it
/// proves it holds the recovery words.
pub const PROVE_FIRST: &str = "prove first";

/// Serves a stream of the storage service.
pub async fn serve(d: &Arc<Daemon>, s: &Session, mut st: Stream) -> anyhow::Result<()> {
    // a `prove` is 7,994 bytes encoded (`hosts.md#restore`); a `drop` of
    // what is stored here may name as many ids as a sync message lists
    let most = match is_unproven(d, s) {
        true => 16 * 1024,
        false => 80 * 1024,
    };
    let Some(v) = st.recv_message_max(most).await? else {
        return Ok(());
    };
    let op = v
        .as_record()
        .and_then(|r| r.get(0))
        .and_then(Value::as_uint);
    // a session with a code shown to help a contact come back (D341)
    if let Some(who) = crate::helped::session_of(d, s) {
        let proving = op == Some(OP_PROVE);
        if !proving && is_unproven(d, s) {
            s.close(PROVE_FIRST);
            return Ok(());
        }
        let (reply, over) = match proving {
            true => crate::helped::prove(d, s, who, &v),
            false => (error(NOT_PERMITTED), false),
        };
        st.send_message(&Value::Record(reply)).await?;
        st.shutdown().await?;
        if over {
            // once the answer had time to arrive
            tokio::time::sleep(Duration::from_secs(1)).await;
            s.close(PROVE_FIRST);
        }
        return Ok(());
    }
    let reply = match op {
        Some(OP_PROVE) if s.admission() != Admission::Restore => error(NOT_PERMITTED),
        Some(OP_PROVE) => match prove(d, s, &v) {
            Some(id) => {
                tracing::info!("a new device proved it holds the recovery words");
                Record::new().with(0, OP_PROVE).with(1, id)
            }
            None => error(NOT_PERMITTED),
        },
        _ if is_unproven(d, s) => {
            s.close(PROVE_FIRST);
            return Ok(());
        }
        _ => {
            let (d, kind) = (d.clone(), d.classify(s));
            let answer = move || crate::stored::asked(&d, kind, v.as_record()?);
            let reply = tokio::task::spawn_blocking(answer).await?;
            reply.unwrap_or_else(|| error(UNKNOWN))
        }
    };
    st.send_message(&Value::Record(reply)).await?;
    st.shutdown().await?;
    Ok(())
}

pub(crate) fn error(code: u64) -> Record {
    Record::new().with(0, OP_ERROR).with(1, code)
}

/// Checks a `prove`: a root key of the identity this device serves, and
/// its signature over this session.
fn prove(d: &Daemon, s: &Session, v: &Value) -> Option<[u8; 32]> {
    let r = v.as_record()?;
    // the whole root key, and a root signature under `cardinal 2 restore`
    // over what the session's mandatory rekey made (`hosts.md#restore`,
    // D350): there is none before it
    let public = r.get(1)?.as_bytes()?;
    let signature = r.get(2)?.as_bytes()?;
    Algorithm::Root1
        .verify(public, RESTORE_CONTEXT, &s.restore_binding()?, signature)
        .ok()?;
    let root = Algorithm::Root1.fingerprint(public);
    let host = d.config().host;
    let id = {
        let core = d.core();
        let ident = core.identity.as_ref()?;
        // a contact's device shows a new device of its own person's nothing
        // while it is no restore point of theirs
        let own = host && ident.state().power(&root) == Some(Power::Root);
        own.then(|| ident.id())
    };
    let id = id.or_else(|| crate::returning::whose_root(d, &root))?;
    d.set_proven(s.peer_static(), id);
    Some(id)
}

pub(crate) async fn send_proof(s: &Session, root: &RootKey) -> anyhow::Result<Option<[u8; 32]>> {
    let told = send_proof_for(s, root).await?;
    Ok(told.map(|(id, _)| id))
}

/// Whose the words are, and the hosts the reply names.
pub(crate) type Told = ([u8; 32], Vec<(Vec<Endpoint>, [u8; 32])>);

/// [`send_proof`], with the person's hosts where a contact's device that
/// helps answers (`hosts.md#with-a-contacts-help`).
pub(crate) async fn send_proof_for(s: &Session, root: &RootKey) -> anyhow::Result<Option<Told>> {
    // never over anything a live relay could share, however it broke X25519
    let binding = s
        .restore_binding()
        .ok_or_else(|| anyhow::anyhow!("the connection has not made its last keys yet"))?;
    let mut st = s.open_stream(Service::STORAGE, Priority::Interactive)?;
    let request = Record::new()
        .with(0, OP_PROVE)
        .with(1, root.public_key().to_vec())
        .with(2, root.sign(RESTORE_CONTEXT, &binding)?);
    st.send_message(&Value::Record(request)).await?;
    let reply = tokio::time::timeout(Duration::from_secs(20), st.recv_message_max(64 * 1024))
        .await
        .map_err(|_| anyhow::anyhow!("that device did not answer"))??
        .ok_or_else(|| anyhow::anyhow!("that device closed the connection"))?;
    let r = reply
        .as_record()
        .ok_or_else(|| anyhow::anyhow!("that device sent something unexpected"))?;
    if r.get(0).and_then(Value::as_uint) != Some(OP_PROVE) {
        return Ok(None);
    }
    let Ok(id) = r.bytes_n::<32>(1) else {
        return Ok(None);
    };
    let one = |h: &Record| {
        let at = h
            .record_list(1)
            .ok()?
            .into_iter()
            .map(Endpoint::from_record);
        Some((at.filter(Endpoint::usable).collect(), h.bytes_n(2).ok()?))
    };
    let hosts = match r.get(2) {
        None => Vec::new(),
        Some(_) => r.record_list(2)?.into_iter().filter_map(one).collect(),
    };
    Ok(Some((id, hosts)))
}

/// What a failed connection to a host means, as far as it can be told. A
/// host says nothing to a key that is not its own, so a connection that
/// opens and then stays silent is all there is to see of a wrong key.
async fn not_reached(at: &str, addr: SocketAddr, e: LinkError) -> anyhow::Error {
    let open = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .is_ok_and(|c| c.is_ok());
    match e {
        LinkError::Timeout if open => anyhow::anyhow!(
            "a device at {at} does not answer to that key. Check the key against your recovery \
             sheet; that device may also have stopped being a host."
        ),
        LinkError::Timeout => anyhow::anyhow!(
            "no answer from {at}. Check the address against your recovery sheet, that the device \
             is on, and that no firewall is in the way."
        ),
        LinkError::Io(e) => anyhow::anyhow!(
            "nothing is listening at {at} ({e}). Check the address against your recovery sheet, \
             and that the device is on."
        ),
        e => anyhow::anyhow!("could not restore from {at}: {e}"),
    }
}

/// What a person is told of a host key that is not as the recovery sheet
/// prints it, or whose check does not match (`hosts.md#restore`, D312).
pub const KEY_SLIP: &str = "that key has a slip in it. Check it against your recovery sheet; \
     nothing was changed.";

/// Restores this device from a host (`hosts.md#restore`): the recovery
/// words and the host's address and static key, from the recovery sheet,
/// the key as the sheet prints it, read and checked here
/// ([`read_sheet_key`], D312), so that a slip is told as one and not as a
/// host that is down.
pub async fn restore(
    d: &Arc<Daemon>,
    words: &str,
    at: &str,
    key: &str,
) -> anyhow::Result<crate::api::RestoreFromHostReply> {
    {
        let core = d.core();
        if core.me().is_some() && core.account_id().is_some() {
            anyhow::bail!("this device already belongs to someone. Nothing was changed.");
        }
    }
    let phrase = RecoveryPhrase::parse(words).map_err(|e| anyhow::anyhow!("{e}"))?;
    let key = read_sheet_key(key).ok_or_else(|| anyhow::anyhow!("{KEY_SLIP}"))?;
    restore_at(d, &phrase, at, &key, Duration::MAX).await?;
    Ok(crate::api::RestoreFromHostReply { at: at.to_owned() })
}

/// [`restore`], from words and a key already read, the device given `within`
/// to answer.
pub(crate) async fn restore_at(
    d: &Arc<Daemon>,
    phrase: &RecoveryPhrase,
    at: &str,
    key: &[u8; 32],
    within: Duration,
) -> anyhow::Result<()> {
    // One that joined and got no further, as where the contact it came back
    // from went away, may go on from there.
    let joined = {
        let core = d.core();
        let me = core.me();
        me.filter(|_| core.account_id().is_none())
            .ok_or(me.is_some())
    };
    if joined == Err(true) {
        anyhow::bail!("this device already belongs to someone. Nothing was changed.");
    }
    let root = phrase.root_signing_key();
    let (s, addr, host, host_key) = tokio::time::timeout(within, open_restore(d, at, key))
        .await
        .map_err(|_| anyhow::anyhow!("no answer from {at}"))??;
    let identity = send_proof(&s, &root).await?.ok_or_else(|| {
        anyhow::anyhow!("that device does not know these recovery words; nothing was changed")
    })?;
    let own = {
        let theirs = s.peer_identity().map(|p| p.identity);
        theirs == Some(identity)
    };
    if let Ok(me) = joined {
        anyhow::ensure!(
            me == identity,
            "this device already belongs to someone. Nothing was changed."
        );
        if !own {
            s.close("reconnecting");
            return crate::returning::bring_back(d, at, key, &root).await;
        }
        // One of the person's own: it learns of this device, and sends it
        // everything as it does any other of theirs.
        net::reconcile_as(d, &s, identity_log_label(&me), Access::Full).await?;
        d.learn_addr(&host_key, addr);
        crate::recovering::restored(d);
        s.close("reconnecting");
        let d = d.clone();
        tokio::spawn(async move { d.connect_all().await });
        return Ok(());
    }
    {
        let mut ps = d.pairing.lock().unwrap_or_else(|e| e.into_inner());
        // a code on show is ended: this device is being added from its host
        crate::pair::end_shown(d);
        *ps = PairState::Joining {
            identity,
            admin_static: host,
            admin_name: at.to_owned(),
            admin_key: Some(host_key),
            admin_addr: Some(addr),
            power: None,
        };
    }
    d.on_session(s.clone());
    // The log, then this device in it, signed by the root.
    let label = identity_log_label(&identity);
    net::reconcile(d, &s, label).await?;
    let (entry, id) = d.core().add_restoring_device(&identity, phrase)?;
    net::deliver(&s, label, entry.clone(), id).await?;
    d.ingest(label, vec![entry], Access::Join(identity))?;
    if !own {
        // a contact's device, which stores the rest
        return crate::returning::bring_back(d, at, key, &root).await;
    }
    // the steps after go on from 5, as the sheet's (clients.md)
    crate::recovering::restored(d);
    Ok(())
}

/// A restore session with the host at `at` whose static key is `key`: the
/// session, the address it reached, the host's static key, and its
/// signing key.
pub(crate) async fn open_restore(
    d: &Arc<Daemon>,
    at: &str,
    key: &[u8; 32],
) -> anyhow::Result<(Session, SocketAddr, [u8; 32], [u8; 32])> {
    let host = *key;
    let endpoint = Endpoint::parse(at).ok_or_else(|| {
        anyhow::anyhow!("{at} is not an address; it looks like 192.168.1.20:7172")
    })?;
    // A name can have several addresses, and not all of them need work.
    // what a person typed parses to an address this version can use
    let (name, port) = (endpoint.host().unwrap_or_default(), endpoint.port());
    // what the name gave before, where it gives nothing now (D107)
    let named = match name.contains(':') {
        true => format!("[{name}]:{}", port.unwrap_or(0)),
        false => format!("{name}:{}", port.unwrap_or(0)),
    };
    let addrs = crate::resolved::lookup(&d.paths.resolved(), &named).await;
    let mut failed = anyhow::anyhow!("cannot find {at}");
    let mut found = None;
    for addr in addrs {
        match d.dial(|c| Target::restore(addr, c, host)).await {
            Ok(s) => {
                found = Some((s, addr));
                break;
            }
            Err(e) => failed = not_reached(at, addr, e).await,
        }
    }
    let Some((s, addr)) = found else {
        return Err(failed);
    };
    let host_key = s
        .peer_identity()
        .ok_or_else(|| anyhow::anyhow!("that device did not say who it is"))?
        .signing_key;
    Ok((s, addr, host, host_key))
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`api/same_bytes.rs`). They go with the way by name.

/// Makes this device a host for its own identity, at `addresses`.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub async fn enable_by_name(d: &Arc<Daemon>, addresses: &[String]) -> anyhow::Result<Json> {
    let endpoints = given(d, addresses).await?;
    let out = enable_at_by_name(d, endpoints)?;
    keep_given(d, addresses)?;
    Ok(out)
}

/// [`enable`], at endpoints already read.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn enable_at_by_name(d: &Arc<Daemon>, endpoints: Vec<Endpoint>) -> anyhow::Result<Json> {
    let listening = d.endpoint.tcp_addr().map_or(0, |a| a.port());
    let mut warnings: Vec<String> = endpoints
        .iter()
        .filter_map(|e| address_warning(e, listening))
        .collect();
    warnings.extend(away_warning(&endpoints));
    warnings.extend(crate::stays::host_warning(d));
    // its device node says so, and the account that it is a restore
    // point (D107): no grant to itself
    let (space, ops) = own_nodes(d, true, &endpoints)?;
    d.write_and_push(&space, ops)?;
    {
        let mut c = d.config();
        c.host = true;
        c.retention = "full".into();
    }
    d.save_config()?;
    d.stays.look_soon();
    d.endpoint.set_allow_restore(true);
    crate::mailbox::open(d);
    d.housekeeping();
    let mut out = sheet(d)?;
    out["warnings"] = json!(warnings);
    Ok(out)
}

/// Stops being a host: this device keeps what it has, and no longer offers
/// to restore anyone.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn disable_by_name(d: &Arc<Daemon>) -> anyhow::Result<Json> {
    let (space, ops) = own_nodes(d, false, &[])?;
    d.write_and_push(&space, ops)?;
    {
        let mut c = d.config();
        c.host = false;
        c.host_given.clear();
    }
    d.save_config()?;
    d.endpoint.set_allow_restore(crate::returning::answers(d));
    crate::mailbox::close(d);
    // Nor is it named as a device that named itself (D72) where it was
    // named as the person's host: that starts again, with the next address
    // the router gives, and only where every other member is trusted.
    crate::outside::forget(d);
    // It serves no longer, and takes itself out of the lists that name it.
    // Nobody else does: whether a device still serves is its own to know.
    crate::mailbox::keep_own_entry(d);
    sheet(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sheet_key_reads_back_however_it_is_typed() {
        let key = [0x5a; 32];
        let s = sheet_key(&key);
        assert_eq!(s.len(), 56 + 13, "14 groups of 4: {s}");
        assert_eq!(read_sheet_key(&s), Some(key));
        assert_eq!(read_sheet_key(&s.to_uppercase()), Some(key));
        assert_eq!(read_sheet_key(&s.replace('-', " ")), Some(key));
        assert_eq!(read_sheet_key(&s.replace('-', "")), Some(key));
        // letters that read like digits
        let k = sheet_key(&[1; 32]);
        assert_eq!(read_sheet_key(&k.replace('1', "l")), Some([1; 32]));
        assert_eq!(read_sheet_key(&k.replace('0', "o")), Some([1; 32]));
    }

    #[test]
    fn an_address_that_cannot_reach_this_device_is_pointed_out() {
        let e = |s| Endpoint::parse(s).unwrap();
        let said = no_address(47555, &["172.20.0.251:47555".parse().unwrap()]);
        assert!(
            said.contains("for this network, 172.20.0.251:47555."),
            "{said}"
        );
        assert!(no_address(7171, &[]).contains("<this device's address>:7171"));
        let both = [
            "172.20.0.20:7171".parse().unwrap(),
            "10.8.0.2:7171".parse().unwrap(),
        ];
        let said = no_address(7171, &both);
        assert!(
            said.contains("for the networks it is on, 172.20.0.20:7171, 10.8.0.2:7171."),
            "{said}"
        );
        let warning = |s| address_warning(&e(s), 7171);
        assert_eq!(warning("127.0.0.1:7171"), None);
        assert!(warning("127.0.0.1:7172").unwrap().contains("port 7171"));
        // Nothing here has this address.
        assert!(warning("10.255.255.1:7171")
            .unwrap()
            .contains("not an address of this device"));
        // A router's, or a name: only the other end could tell.
        assert_eq!(warning("203.0.113.9:7171"), None);
        assert_eq!(warning("home.example.org:7171"), None);
    }

    #[test]
    fn a_slip_in_a_sheet_key_is_caught() {
        let s = sheet_key(&[7; 32]);
        for at in [0, 10, 30, s.len() - 1] {
            let mut t: Vec<char> = s.chars().collect();
            if t[at] == '-' {
                continue;
            }
            t[at] = if t[at] == '2' { '3' } else { '2' };
            let t: String = t.into_iter().collect();
            assert_eq!(read_sheet_key(&t), None, "{t}");
        }
        assert_eq!(read_sheet_key("not a key"), None);
        assert_eq!(read_sheet_key(""), None);
    }

    /// D312 (`interface.md`, `restore-from-host`): the service takes the
    /// key as the sheet prints it, in field 3, reads it as the sheet's
    /// reader does (any case, separators, o for 0, i and l for 1), and
    /// refuses a slip as one, before anything is dialled. Field 4, the key
    /// in bytes, is no longer used: passed over, so a request with only it
    /// has no key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_service_reads_the_sheets_key_and_catches_a_slip() {
        use cardinal_encoding::{Record, Value};
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::Paths::at(dir.path());
        let mut config = crate::Config {
            listen: "127.0.0.1:0".into(),
            ..Default::default()
        };
        config.this_run.no_mount = true;
        config.this_run.no_discovery = true;
        config.this_run.no_udp = true;
        let d = Daemon::start(paths, config).await.unwrap();
        let words = cardinal_crypto::RecoveryPhrase::generate()
            .to_words()
            .to_string();
        let ask = |fields: Vec<(u64, Value)>| {
            let mut r = Record::new().with(0, 172u64);
            for (k, v) in fields {
                r.insert(k, v);
            }
            let d = d.clone();
            async move {
                let reply = crate::control::typed::reply(&d, &r.encode()).await.unwrap();
                let r = Record::decode(&reply).unwrap();
                let why = r.opt_text(1).unwrap().unwrap_or_default().to_owned();
                (r.uint(0).unwrap(), why)
            }
        };
        let key = sheet_key(&[0x5a; 32]);
        let mut slipped: Vec<char> = key.chars().collect();
        slipped[1] = if slipped[1] == '2' { '3' } else { '2' };
        let slipped: String = slipped.into_iter().collect();
        let base = |key: &str| {
            vec![
                (1, Value::from(words.as_str())),
                (2, Value::from("nowhere")),
                (3, Value::from(key)),
            ]
        };
        // a slip, and something that is no key at all
        for k in [slipped.as_str(), "zz", ""] {
            let (status, why) = ask(base(k)).await;
            assert_ne!(status, 0);
            assert!(why.starts_with("that key has a slip in it"), "{k:?}: {why}");
        }
        // read however it was typed: on to the address, which is no address
        let typed = key.to_uppercase().replace('-', " ").replace('0', "o");
        for k in [key.as_str(), typed.as_str()] {
            let (status, why) = ask(base(k)).await;
            assert_ne!(status, 0);
            assert!(why.contains("is not an address"), "{k:?}: {why}");
        }
        // field 4 alone: passed over, and there is no key
        let only_bytes = vec![
            (1, Value::from(words.as_str())),
            (2, Value::from("nowhere")),
            (4, Value::from(vec![0x5au8; 32])),
        ];
        let (status, why) = ask(only_bytes).await;
        assert_ne!(status, 0);
        assert!(why.contains("key"), "{why}");
        assert!(d.core().identity.is_none(), "nothing was changed");
        let _ = d.stopping.send(true);
    }
}
