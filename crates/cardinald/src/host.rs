//! A device as a host for its own identity (`hosts.md`), and restoring
//! from one: "lost everything: the 24 words and the always-on device's
//! address" (`hosts.md#restore`).
//!
//! `cardinal host` makes a device of this person's a host: it keeps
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

use cardinal_crypto::{verify, RecoveryPhrase, SigningKey};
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

const PROVE_CONTEXT: &[u8] = b"cardinal restore";
const OP_ERROR: u64 = 0;
const OP_PROVE: u64 = 5;
const NOT_PERMITTED: u64 = 1;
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
    for c in s.chars().filter(|c| !matches!(c, '-' | ' ')) {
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
        && s.admission() == Admission::Restore
        && !d.is_proven(&s.peer_static())
}

/// Makes this device a host for its own identity, at `addresses`.
pub fn enable(d: &Arc<Daemon>, addresses: &[String]) -> anyhow::Result<crate::api::HostReply> {
    if addresses.is_empty() {
        let port = d.endpoint.tcp_addr().map_or(0, |a| a.port());
        anyhow::bail!("{}", no_address(port, &crate::daemon::local_ips()));
    }
    let endpoints = addresses
        .iter()
        .map(|a| {
            Endpoint::parse(a).ok_or_else(|| {
                anyhow::anyhow!("{a} is not an address; it looks like 192.168.1.20:7171")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    enable_at(d, endpoints)
}

/// What to say when no address is given: the address this device has on
/// its network, with the port it listens on, ready to copy.
fn no_address(port: u16, ips: &[IpAddr]) -> String {
    let here = ips.iter().find(|ip| !ip.is_loopback());
    let example = match here {
        Some(ip) => format!("{}", std::net::SocketAddr::new(*ip, port)),
        None => format!("<this device's address>:{port}"),
    };
    format!(
        "give the address other devices reach this one at, with the port it listens on \
         ({port}): for this network, `cardinal host --address {example}`. For devices \
         elsewhere, add the internet's address and the port your router forwards here as \
         another `--address`."
    )
}

/// [`enable`], at endpoints already read.
fn enable_at(d: &Arc<Daemon>, endpoints: Vec<Endpoint>) -> anyhow::Result<crate::api::HostReply> {
    let listening = d.endpoint.tcp_addr().map_or(0, |a| a.port());
    let mut warnings: Vec<String> = endpoints
        .iter()
        .filter_map(|e| address_warning(e, listening))
        .collect();
    warnings.extend(names_warning(&endpoints, listening));
    warnings.extend(away_warning(&endpoints));
    warnings.extend(logout_warning());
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

/// Devices look up no names: a name is for the recovery sheet, and nothing
/// may depend on a registrar (`hosts.md#grants`). So a host given only
/// names is found by nobody, until a restore types one.
fn names_warning(endpoints: &[Endpoint], listening: u16) -> Option<String> {
    let names: Vec<String> = endpoints
        .iter()
        .filter(|e| e.usable() && e.socket_addr().is_none())
        .map(Endpoint::to_string)
        .collect();
    if names.is_empty() || endpoints.iter().any(|e| e.socket_addr().is_some()) {
        return None;
    }
    let given: Vec<String> = names.iter().map(|n| format!("--address {n}")).collect();
    Some(format!(
        "{} {} a name, and your devices and your contacts' look up no names, so they will          not find this host there; it goes on the recovery sheet as it is. Give the address          too, with the port {listening}: `cardinal host {} --address <address>:{listening}`.",
        names.join(", "),
        if names.len() == 1 { "is" } else { "are" },
        given.join(" "),
    ))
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
         with the port your router forwards here: `cardinal host --address <this network> \
         --address <public address:port>`."
            .to_owned()
    })
}

/// Whether a daemon in this control group stops at logout: a user service
/// lasts only as long as its user manager, unless the user lingers.
#[cfg(target_os = "linux")]
fn stops_at_logout(cgroup: &str, linger: &str) -> bool {
    cgroup.contains("/user@") && linger.trim() == "no"
}

#[cfg(not(target_os = "linux"))]
fn logout_warning() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn logout_warning() -> Option<String> {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() }.to_string();
    let linger = std::process::Command::new("loginctl")
        .args(["show-user", &uid, "--property=Linger", "--value"])
        .output()
        .ok()?;
    let linger = String::from_utf8_lossy(&linger.stdout);
    stops_at_logout(&cgroup, &linger).then(|| {
        let user = std::env::var("USER").unwrap_or(uid);
        format!(
            "this device stops when you log out of it, so it would not be there for a restore. \
             Keep it running with: sudo loginctl enable-linger {user}"
        )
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

/// Writes in this device's node what the grant to itself that 0.1.29 or
/// before wrote said, and takes that grant away (D107): its host flag, its
/// mailbox and its endpoints, and for a host by the person's act, the
/// restore point setting. Run at start; writes nothing once done, or where
/// there is no such grant.
pub fn migrate_own_grant(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let me = d.keys.key();
    let (space, ops) = {
        let core = d.core();
        let Some(ident) = core.identity.as_ref() else {
            return Ok(());
        };
        let Some(acc) = core.account() else {
            return Ok(());
        };
        let Some(sp) = acc.space.as_ref() else {
            return Ok(());
        };
        let st = sp.state();
        let mine: Vec<(cardinal_space::NodeId, Grant)> = account::hosts(st)
            .into_iter()
            .filter_map(|h| {
                let (g, signer) = Grant::open(&h.grant)?;
                (signer == me && g.host == ident.id() && g.served == ident.id())
                    .then_some((h.node, g))
            })
            .collect();
        let Some((_, g)) = mine.first() else {
            return Ok(());
        };
        let restore = g.services.contains(&STORAGE);
        let mut ops: Vec<SpaceOp> = mine.iter().map(|(n, _)| SpaceOp::delete(*n)).collect();
        ops.extend(account::own_host_ops(
            st,
            &me,
            true,
            g.services.contains(&MAILBOX),
            &g.endpoints,
            restore,
        ));
        (acc.id, ops)
    };
    d.write_and_push(&space, ops)?;
    tracing::info!("this device's grant to itself is now what its device node says");
    Ok(())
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
    d.config().host = false;
    d.save_config()?;
    d.endpoint.set_allow_restore(false);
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

/// The account space, and ops that mark this device as a host or not and
/// take back any grant it made before.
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
    let mut ops = Vec::new();
    // what 0.1.29 wrote, a grant to itself, goes: the device node says it
    for h in account::hosts(st) {
        if Grant::open(&h.grant).is_some_and(|(_, signer)| signer == me) {
            ops.push(SpaceOp::delete(h.node));
        }
    }
    // Whether it is always on, field 3, is its own to say as it helps
    // others or not (`hosting::say_always_on`), host or not.
    ops.extend(account::own_host_ops(st, &me, host, host, endpoints, host));
    Ok((acc.id, ops))
}

/// What belongs on the recovery sheet: this identity's hosts, each with
/// its static key as bytes, which a sheet writes as [`sheet_key`] does.
/// As main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn sheet(d: &Daemon) -> anyhow::Result<Json> {
    let core = d.core();
    let ident = core
        .identity
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
    let st = ident.state();
    let names = core.device_names();
    let hosts = core.own_hosts();
    let hosts: Vec<Json> = hosts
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
        .collect();
    Ok(json!({"hosts": hosts}))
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
        })
        .collect())
}

/// Why a host closes a session from a device it does not know, until it
/// proves it holds the recovery words.
pub const PROVE_FIRST: &str = "prove first";

/// Serves a stream of the storage service.
pub async fn serve(d: &Arc<Daemon>, s: &Session, mut st: Stream) -> anyhow::Result<()> {
    let Some(v) = st.recv_message_max(4096).await? else {
        return Ok(());
    };
    let op = v
        .as_record()
        .and_then(|r| r.get(0))
        .and_then(Value::as_uint);
    let reply = match op {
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
        _ => error(UNKNOWN),
    };
    st.send_message(&Value::Record(reply)).await?;
    st.shutdown().await?;
    Ok(())
}

fn error(code: u64) -> Record {
    Record::new().with(0, OP_ERROR).with(1, code)
}

/// Checks a `prove`: a root key of the identity this device serves, and
/// its signature over this session.
fn prove(d: &Daemon, s: &Session, v: &Value) -> Option<[u8; 32]> {
    let r = v.as_record()?;
    let root: [u8; 32] = r.get(1)?.as_bytes()?.try_into().ok()?;
    let signature: [u8; 64] = r.get(2)?.as_bytes()?.try_into().ok()?;
    verify(&root, &proof_message(s), &signature).ok()?;
    let id = {
        let core = d.core();
        let ident = core.identity.as_ref()?;
        if ident.state().power(&root) != Some(Power::Root) {
            return None;
        }
        ident.id()
    };
    d.set_proven(s.peer_static());
    Some(id)
}

fn proof_message(s: &Session) -> Vec<u8> {
    let mut msg = PROVE_CONTEXT.to_vec();
    msg.extend_from_slice(&s.handshake_hash());
    msg
}

pub(crate) async fn send_proof(s: &Session, root: &SigningKey) -> anyhow::Result<Option<[u8; 32]>> {
    let mut st = s.open_stream(Service::STORAGE, Priority::Interactive)?;
    let request = Record::new()
        .with(0, OP_PROVE)
        .with(1, root.public_key())
        .with(2, root.sign(&proof_message(s)));
    st.send_message(&Value::Record(request)).await?;
    let reply = tokio::time::timeout(Duration::from_secs(20), st.recv_message_max(4096))
        .await
        .map_err(|_| anyhow::anyhow!("that device did not answer"))??
        .ok_or_else(|| anyhow::anyhow!("that device closed the connection"))?;
    let r = reply
        .as_record()
        .ok_or_else(|| anyhow::anyhow!("that device sent something unexpected"))?;
    if r.get(0).and_then(Value::as_uint) != Some(OP_PROVE) {
        return Ok(None);
    }
    let id = r
        .get(1)
        .and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok());
    Ok(id)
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

/// Restores this device from a host (`hosts.md#restore`): the recovery
/// words and the host's address and static key, from the recovery sheet,
/// the key as bytes (hex here), as [`read_sheet_key`] reads it off one.
pub async fn restore(
    d: &Arc<Daemon>,
    words: &str,
    at: &str,
    key: &[u8],
) -> anyhow::Result<crate::api::RestoreFromHostReply> {
    if d.core().identity.is_some() {
        anyhow::bail!("this device already belongs to someone. Nothing was changed.");
    }
    let phrase = RecoveryPhrase::parse(words).map_err(|e| anyhow::anyhow!("{e}"))?;
    let root = phrase.root_signing_key();
    let (s, addr, host, host_key) = open_restore(d, at, key).await?;
    let identity = send_proof(&s, &root).await?.ok_or_else(|| {
        anyhow::anyhow!("that device does not know these recovery words; nothing was changed")
    })?;
    *d.pairing.lock().unwrap_or_else(|e| e.into_inner()) = PairState::Joining {
        identity,
        admin_static: host,
        admin_name: at.to_owned(),
        admin_key: host_key,
        admin_addr: Some(addr),
        power: None,
    };
    d.on_session(s.clone());
    // The log, then this device in it, signed by the root.
    let label = identity_log_label(&identity);
    net::reconcile(d, &s, label).await?;
    let (entry, id) = d.core().add_restoring_device(&identity, &phrase)?;
    net::deliver(&s, label, entry.clone(), id).await?;
    d.ingest(label, vec![entry], Access::Join(identity))?;
    Ok(crate::api::RestoreFromHostReply { at: at.to_owned() })
}

/// [`restore`] as main had it, by name: its key, held in hex, as bytes.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub async fn restore_by_name(
    d: &Arc<Daemon>,
    words: &str,
    at: &str,
    key: &str,
) -> anyhow::Result<Json> {
    if d.core().identity.is_some() {
        anyhow::bail!("this device already belongs to someone. Nothing was changed.");
    }
    let phrase = RecoveryPhrase::parse(words).map_err(|e| anyhow::anyhow!("{e}"))?;
    let root = phrase.root_signing_key();
    let (s, addr, host, host_key) =
        open_restore(d, at, &hex::decode(key).unwrap_or_default()).await?;
    let identity = send_proof(&s, &root).await?.ok_or_else(|| {
        anyhow::anyhow!("that device does not know these recovery words; nothing was changed")
    })?;
    *d.pairing.lock().unwrap_or_else(|e| e.into_inner()) = PairState::Joining {
        identity,
        admin_static: host,
        admin_name: at.to_owned(),
        admin_key: host_key,
        admin_addr: Some(addr),
        power: None,
    };
    d.on_session(s.clone());
    // The log, then this device in it, signed by the root.
    let label = identity_log_label(&identity);
    net::reconcile(d, &s, label).await?;
    let (entry, id) = d.core().add_restoring_device(&identity, &phrase)?;
    net::deliver(&s, label, entry.clone(), id).await?;
    d.ingest(label, vec![entry], Access::Join(identity))?;
    Ok(json!({"at": at}))
}

/// A restore session with the host at `at` whose static key is `key`, its
/// 32 bytes: the session, the address it reached, the host's static
/// key, and its signing key.
pub(crate) async fn open_restore(
    d: &Arc<Daemon>,
    at: &str,
    key: &[u8],
) -> anyhow::Result<(Session, SocketAddr, [u8; 32], [u8; 32])> {
    let host: [u8; 32] = key
        .try_into()
        .ok()
        .ok_or_else(|| anyhow::anyhow!("a host's key is its 32 bytes"))?;
    let endpoint = Endpoint::parse(at).ok_or_else(|| {
        anyhow::anyhow!("{at} is not an address; it looks like 192.168.1.20:7171")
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
pub fn enable_by_name(d: &Arc<Daemon>, addresses: &[String]) -> anyhow::Result<Json> {
    if addresses.is_empty() {
        let port = d.endpoint.tcp_addr().map_or(0, |a| a.port());
        anyhow::bail!("{}", no_address(port, &crate::daemon::local_ips()));
    }
    let endpoints = addresses
        .iter()
        .map(|a| {
            Endpoint::parse(a).ok_or_else(|| {
                anyhow::anyhow!("{a} is not an address; it looks like 192.168.1.20:7171")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    enable_at_by_name(d, endpoints)
}

/// [`enable`], at endpoints already read.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn enable_at_by_name(d: &Arc<Daemon>, endpoints: Vec<Endpoint>) -> anyhow::Result<Json> {
    let listening = d.endpoint.tcp_addr().map_or(0, |a| a.port());
    let mut warnings: Vec<String> = endpoints
        .iter()
        .filter_map(|e| address_warning(e, listening))
        .collect();
    warnings.extend(names_warning(&endpoints, listening));
    warnings.extend(away_warning(&endpoints));
    warnings.extend(logout_warning());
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
    d.config().host = false;
    d.save_config()?;
    d.endpoint.set_allow_restore(false);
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
        let said = no_address(47555, &["172.20.0.251".parse().unwrap()]);
        assert!(
            said.contains("`cardinal host --address 172.20.0.251:47555`"),
            "{said}"
        );
        assert!(no_address(7171, &[]).contains("<this device's address>:7171"));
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
        // A name alone is found by nobody.
        let said = names_warning(&[e("saint-joseph.home:47555")], 47555).unwrap();
        assert!(said.contains("saint-joseph.home:47555 is a name"), "{said}");
        assert!(
            said.contains(
                "`cardinal host --address saint-joseph.home:47555 --address <address>:47555`"
            ),
            "{said}"
        );
        let both = [e("saint-joseph.home:47555"), e("172.20.1.20:47555")];
        assert_eq!(names_warning(&both, 47555), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn only_a_user_service_without_linger_stops_at_logout() {
        let user = "0::/user.slice/user-1001.slice/user@1001.service/app.slice/cardinal.service\n";
        assert!(stops_at_logout(user, "no\n"));
        assert!(!stops_at_logout(user, "yes\n"));
        assert!(!stops_at_logout(
            "0::/system.slice/cardinal.service\n",
            "no\n"
        ));
        assert!(!stops_at_logout(user, ""), "no answer from loginctl");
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
}
