//! Adding a device (`contact.md#pairing`, "adding your own device").
//!
//! The new device shows a code ([`show`]); an admin device that already
//! belongs to the person types it ([`type_code`]), having chosen the power
//! the new device joins at, which it sends. The admin then opens a link
//! session with the pairing secret, in which the new device sends first,
//! on the `contact` service, its whole key and its proof of possession for
//! exactly that power (D201, [`send_device`]); the admin checks them,
//! ending the session and writing nothing on a bad one, adds the new
//! device to the identity log, names it in the account space, and the new
//! device receives the log over the session. Once the log names it, the
//! new device lists its space key, reconnects as a member, and everything
//! syncs.
//!
//! The pairing socket is bound where the service listens, and the code is
//! advertised and looked for by multicast DNS only where the service does
//! local discovery; without it, pairing goes by the code and the address.
//!
//! Both carriers at once: the LAN (multicast DNS and UDP), and, where
//! Bluetooth is on, the tag made from the code's channel, with the pairing
//! and then the link session on one L2CAP channel. Over Bluetooth the admin
//! dials the new device again once it has joined, since a new device knows
//! no address of the admin's there. On the LAN too the admin device opens a
//! session to the new one as soon as the pairing session closes, whatever
//! its conditions, since the new one may not be able to reach it (D312).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cardinal_contact::discovery::{advertise_pairing, find_pairing};
use cardinal_contact::pairing::{POWER_ADMIN, POWER_DEVICE};
use cardinal_contact::{
    pair_typer, pair_typer_on, EndpointAddr, LocalDevice, Paired, PairingCode, Shower,
};
use cardinal_contact::{Adds, ContactMessage, NewDevice};
use cardinal_identity::{KeyRequest, Power};
use cardinal_link::{CarrierKind, ExpectedPeer, Target};
use cardinal_space::account;

use crate::daemon::{Daemon, PairState};

fn local_device(d: &Daemon, identity: Option<[u8; 32]>, adds_at: Option<u64>) -> LocalDevice {
    // Over UDP where this device listens on it, else TCP (D360). An
    // unspecified address means "where my pairing packets come from".
    let udp = d.endpoint.udp_addr().map(|a| (CarrierKind::Udp, a));
    let tcp = || d.endpoint.tcp_addr().map(|a| (CarrierKind::Tcp, a));
    let nowhere = (CarrierKind::Udp, SocketAddr::from(([0, 0, 0, 0], 0)));
    let (carrier, addr) = udp.or_else(tcp).unwrap_or(nowhere);
    LocalDevice {
        identity,
        signing_key: d.keys.signing.clone(),
        link_key: d.keys.link.public_key().clone(),
        link_endpoint: EndpointAddr::new(carrier, addr),
        name: d.config().name.clone(),
        adds_at,
        // a device pairing again names its removed key (D270)
        removed_key: identity.is_none().then(|| removed_key(&d.paths)).flatten(),
    }
}

/// The fingerprint of this device's removed key, kept while it pairs
/// again and until its new device node arrives (D270,
/// [`crate::Paths::removed_key`]); none where it is not pairing again.
pub fn removed_key(paths: &crate::Paths) -> Option<[u8; 32]> {
    let b = std::fs::read(paths.removed_key()).ok()?;
    <[u8; 32]>::try_from(&b[..]).ok()
}

/// Forgets the removed key once the device node written for the new one
/// is here (D270).
pub fn forget_removed_key(paths: &crate::Paths) {
    match std::fs::remove_file(paths.removed_key()) {
        Ok(()) => tracing::info!("paired again: this device's node is here"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!("{}: {e}", paths.removed_key().display()),
    }
}

/// What the new device shows.
pub struct Shown {
    /// The code.
    pub code: String,
    /// Addresses an admin device can use with `--at` if discovery fails.
    pub addrs: Vec<SocketAddr>,
}

/// The code on show (D315): the number its showing was given, which its
/// task checks before it writes anything, and how to end that task.
pub struct OnShow {
    id: u64,
    task: tokio::task::AbortHandle,
}

/// Ends the code on show, if any, with `pairing` held: its task is ended
/// (its socket closed, its LAN advertisement dropped) and Bluetooth stops
/// advertising its tag. What the state says is left to the caller.
pub(crate) fn end_shown(d: &Daemon) {
    if let Some(old) = lock(&d.shown).take() {
        old.task.abort();
        crate::bluetooth::stop_pairing(d);
    }
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ends the code on show, as a person who leaves the page means
/// (`contact.md#pairing`, D315): it is no longer listened for or
/// advertised, and pairing is idle. A pairing that failed is cleared, and
/// pairing is idle too (D317). Where neither is on show it does nothing;
/// once the device is being added it is refused.
pub fn stop(d: &Daemon) -> anyhow::Result<()> {
    let mut ps = lock(&d.pairing);
    match &*ps {
        PairState::Joining { admin_name, .. } => anyhow::bail!(
            "this device is being added to your devices by \"{admin_name}\"; it can no \
             longer be stopped here"
        ),
        PairState::Showing { .. } => {
            end_shown(d);
            *ps = PairState::Idle;
            tracing::info!("the pairing code shown was stopped");
        }
        PairState::Failed(_) => {
            *ps = PairState::Idle;
            tracing::info!("the pairing that failed was cleared");
        }
        PairState::Idle | PairState::Joined { .. } => {}
    }
    Ok(())
}

/// What a device that belongs to no one says when asked for what needs its
/// person. Like every reply's words, it names no command: the apps show it
/// as it is, and the command line adds its own.
pub const BELONGS_TO_NO_ONE: &str = "this device does not belong to anyone yet: make it \
     your first device, or show a code here to add it to your others";

/// Starts showing a pairing code on a device that belongs to no one. The
/// admin device that types it says at what power this one joins. A code
/// on show already is ended first: one code at a time (D315).
pub async fn show(d: &Arc<Daemon>) -> anyhow::Result<Shown> {
    if d.core().identity.is_some() {
        anyhow::bail!(
            "this device already belongs to you. To add another device, show a code on the \
             new device and type it here."
        );
    }
    {
        let mut ps = lock(&d.pairing);
        if matches!(*ps, PairState::Showing { .. }) {
            end_shown(d);
            *ps = PairState::Idle;
            tracing::info!("the pairing code shown before is ended for a new one");
        }
    }
    let local = local_device(d, None, None);
    // Where the service listens, and nowhere else.
    let ip = d.listen_ip().ok_or_else(|| {
        anyhow::anyhow!("this device listens nowhere, so no device can reach it to add it")
    })?;
    let shower = Shower::bind(local, SocketAddr::new(ip, 0), None).await?;
    let code = shower.code().clone();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let shower = shower.with_channels(rx);
    let port = shower.local_addr()?.port();
    let ad = d.mdns_config().and_then(|cfg| {
        advertise_pairing(cfg, code.channel, port, Duration::from_secs(1))
            .map_err(|e| tracing::warn!("cannot advertise the pairing code on the LAN: {e}"))
            .ok()
    });
    // Each local network's address and each VPN's, by the rule an
    // invitation's follows (D316): never loopback or a carrier's. None at
    // all leaves local discovery and Bluetooth to find the code.
    let addrs: Vec<SocketAddr> = if ip.is_unspecified() {
        crate::addresses::offered_now(d, port)
    } else {
        vec![SocketAddr::new(ip, port)]
    };
    static SHOWINGS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = SHOWINGS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Registered with `pairing` held: the task writes nothing before it
    // holds it too, and then only while this showing is still the one.
    let mut ps = lock(&d.pairing);
    let d2 = d.clone();
    let task = tokio::spawn(async move {
        let r = shower.run().await;
        drop(ad);
        shower_ended(&d2, id, code.channel, r);
    });
    // a showing that began beside this one is ended too
    end_shown(d);
    *lock(&d.shown) = Some(OnShow {
        id,
        task: task.abort_handle(),
    });
    // Over Bluetooth too, whenever it is on while the code shows.
    crate::bluetooth::show_pairing(d, code.channel, tx);
    *ps = PairState::Showing {
        code: code.to_string(),
        addrs: addrs.iter().map(|a| a.to_string()).collect(),
    };
    drop(ps);
    Ok(Shown {
        code: code.to_string(),
        addrs,
    })
}

/// A showing's pairing ended, joined or failed: said only while it is still
/// the code on show. One ended or replaced touches nothing (D315).
fn shower_ended(
    d: &Arc<Daemon>,
    id: u64,
    channel: u16,
    r: Result<Paired, cardinal_contact::ContactError>,
) {
    let mut ps = lock(&d.pairing);
    {
        let mut shown = lock(&d.shown);
        let still_on_show =
            shown.as_ref().is_some_and(|s| s.id == id) && matches!(*ps, PairState::Showing { .. });
        if !still_on_show {
            tracing::info!("a pairing code no longer on show ended; nothing is changed");
            return;
        }
        *shown = None;
    }
    crate::bluetooth::stop_pairing(d);
    let mut p = match r {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("pairing failed: {e}");
            *ps = PairState::Failed(match e {
                cardinal_contact::ContactError::TooManyAttempts => {
                    "the code was typed wrong too often: show a new code".into()
                }
                cardinal_contact::ContactError::Timeout => {
                    "no device typed the code in time: show a new code".into()
                }
                // never "update", "newer" or "older" (D132)
                cardinal_contact::ContactError::Malformed(w) => format!(
                    "the device that typed the code sent a {w}: it may speak something \
                     this app doesn't. Show a new code to try again"
                ),
                e => e.to_string(),
            });
            return;
        }
    };
    let Some(identity) = p.peer.identity else {
        *ps = PairState::Failed("the other device is not set up as anyone yet".into());
        return;
    };
    let mut entry = p.secret_entry();
    // Over Bluetooth the admin device may need more than one
    // session to reach this one with the log (`dial_again`)
    if p.channel.is_some() {
        entry.uses = Some(DIAL_AGAIN_USES);
    }
    d.endpoint.add_secret(entry);
    let power = p.joins_at.and_then(Power::from_u64);
    tracing::info!(
        "paired with {}; waiting for it to add this device as {}",
        p.peer.name,
        power_words(power)
    );
    *ps = PairState::Joining {
        identity,
        admin_static: *p.peer.link_key.x25519(),
        admin_name: p.peer.name.clone(),
        // from the session's device claim
        admin_key: None,
        admin_addr: p.peer.endpoint.socket_addr(),
        power,
    };
    drop(ps);
    // Over Bluetooth, the link session follows on the channel.
    if let Some(ch) = p.channel.take() {
        // Tests stand in for a radio that stalls the session.
        if std::env::var_os("CARDINAL2_TEST_BLE_DROP_PAIRING_CHANNEL").is_some() {
            drop(ch);
        } else {
            crate::bluetooth::carry(d, ch, "bluetooth pairing".into());
        }
        // and the admin device finds this one again by the
        // code's tag, until it has the log that adds it
        crate::bluetooth::wait_joining(d, channel);
    }
}

/// Types a code shown by a new device and adds that device, named `device`
/// if given and else as it names itself. Returns the new device's name.
/// Neither changes the name the person suggests for themselves.
pub async fn type_code(
    d: &Arc<Daemon>,
    code: &str,
    at: Option<SocketAddr>,
    admin: bool,
    words: Option<&str>,
    device: Option<&str>,
) -> anyhow::Result<String> {
    let identity = d
        .core()
        .identity
        .as_ref()
        .map(|i| i.id())
        .ok_or_else(|| anyhow::anyhow!(BELONGS_TO_NO_ONE))?;
    // Only an admin device adds devices, or the recovery words.
    let root = crate::recovery::signer(
        d,
        words,
        |mine| mine >= Some(Power::Admin),
        || "this device cannot add devices (it is not an admin device)".to_owned(),
    )?;
    let code = PairingCode::parse(code).map_err(|_| {
        anyhow::anyhow!("{code:?} is not a pairing code; it looks like 4-anchor-harbor-quit")
    })?;
    let power = if admin { Power::Admin } else { Power::Device };
    let adds_at = if admin { POWER_ADMIN } else { POWER_DEVICE };
    let local = local_device(d, Some(identity), Some(adds_at));
    let (paired, over) = match at {
        Some(addr) => (pair_on_lan(&local, &code, addr).await?, Over::Lan(addr)),
        None => find_and_pair(d, &local, &code).await?,
    };
    let mut adds = paired.adds.clone().ok_or_else(|| {
        anyhow::anyhow!("that device already belongs to someone; it cannot be added")
    })?;
    if let Some(name) = device {
        adds.name = name.to_owned();
    }
    // the power sent in field 7, which the new device signs for
    debug_assert_eq!(adds.power, adds_at);
    let signer: &dyn cardinal_crypto::IdentitySigner = match &root {
        Some(r) => r,
        None => &d.keys.device.signing,
    };
    let s = match over {
        Over::Lan(addr) => {
            let secret = zeroize::Zeroizing::new(paired.link_secret.to_vec());
            let endpoint = &paired.peer.endpoint;
            let (s, reached) = link_on_lan(d, endpoint, &secret, &adds.link_key, addr).await?;
            let nd = enroll(d, &s, &adds, signer, power).await?;
            d.learn_addr(&nd.key(), reached);
            d.on_session(s.clone());
            tokio::spawn(reach_once_closed(
                d.clone(),
                s,
                nd.key(),
                adds.link_key.clone(),
            ));
            nd
        }
        Over::Ble(seen, ch) => {
            let on = crate::bluetooth::carry(d, ch, format!("bluetooth pairing {}", seen.addr));
            let s = d
                .endpoint
                .connect_on(&on, paired.target_on(CarrierKind::Ble))
                .await;
            let target = paired.target_on(CarrierKind::Ble);
            // Its key and proof come in the session (D201): where the first
            // fails, as a radio may stall it, the new device is found again
            // by the code's tag, which it shows until it has the log.
            let s = match s {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(
                        "the session over Bluetooth with the new device failed ({e}); \
                         finding it again"
                    );
                    reach_again(d, code.channel, &target).await?
                }
            };
            let nd = enroll(d, &s, &adds, signer, power).await?;
            d.on_session(s.clone());
            tokio::spawn(dial_again(
                d.clone(),
                Some(s),
                code.channel,
                adds.link_key.clone(),
                target,
            ));
            nd
        }
    };
    tracing::info!("added {} as a {:?} device", s.name, power);
    Ok(s.name)
}

/// Over Bluetooth, a session with a new device found again by the code's
/// tag, after the first failed: before it is added, for it to send its key
/// in (D201). Gives up after [`REACH_AGAIN_FOR`].
async fn reach_again(
    d: &Arc<Daemon>,
    channel: u16,
    target: &Target,
) -> anyhow::Result<cardinal_link::Session> {
    let until = tokio::time::Instant::now() + REACH_AGAIN_FOR;
    let mut last = String::from("not found");
    while tokio::time::Instant::now() < until {
        let Some(seen) = crate::bluetooth::find_pairing(d, channel).await else {
            continue;
        };
        let again = async {
            let ch = crate::bluetooth::open_channel(&seen).await?;
            let on = crate::bluetooth::carry(d, ch, format!("bluetooth pairing {}", seen.addr));
            let s = d.endpoint.connect_on(&on, target.clone()).await?;
            anyhow::Ok(s)
        };
        match again.await {
            Ok(s) => {
                tracing::info!("Bluetooth: reached the new device again at {}", seen.addr);
                return Ok(s);
            }
            Err(e) => {
                last = format!("{e:#}");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    anyhow::bail!(
        "could not reach the new device over Bluetooth ({last}), and nothing was added; show \
         a new code on it to try again"
    )
}

/// How long an admin device looks for a new device again over Bluetooth
/// before it is added.
const REACH_AGAIN_FOR: Duration = Duration::from_secs(60);

/// How long the new device has to send its key and proof in the session.
const DEVICE_WITHIN: Duration = Duration::from_secs(20);

/// In the session of pairing's step 6, the new device's `device` message
/// first, on the `contact` service: its whole key and proof, checked
/// against the power and link key of step 5. A bad one ends the session
/// with nothing written (`contact.md#pairing`, D201). A good one is added
/// to the identity log, with a wrap of the encryption key, and named in
/// the account space.
async fn enroll(
    d: &Arc<Daemon>,
    s: &cardinal_link::Session,
    adds: &Adds,
    signer: &dyn cardinal_crypto::IdentitySigner,
    power: Power,
) -> anyhow::Result<NewDevice> {
    let first = async {
        let mut st = s
            .accept_stream()
            .await
            .ok_or_else(|| anyhow::anyhow!("the new device closed the connection"))?;
        anyhow::ensure!(
            st.service() == cardinal_link::Service::CONTACT,
            "the new device sent something else first"
        );
        let v = st
            .recv_message_max(8 * 1024)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the new device sent nothing"))?;
        let r = v
            .as_record()
            .ok_or_else(|| anyhow::anyhow!("the new device sent no record"))?;
        match ContactMessage::from_record(r).map_err(|e| anyhow::anyhow!("{e}"))? {
            ContactMessage::Device { key, proof } => Ok((key, proof)),
            _ => anyhow::bail!("the new device sent something else first"),
        }
    };
    let sent = tokio::time::timeout(DEVICE_WITHIN, first)
        .await
        .map_err(|_| anyhow::anyhow!("the new device did not send its key"))
        .and_then(|r| r);
    let nd = match sent.and_then(|(key, proof)| {
        adds.device(&key, &proof)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }) {
        Ok(nd) => nd,
        Err(e) => {
            s.close("the new device's key or proof does not hold");
            return Err(e.context(
                "the new device did not agree to join at the power this device chose; \
                 nothing was added",
            ));
        }
    };
    // Add it to the identity log, with a wrap of the encryption key.
    let entry = {
        let mut core = d.core();
        let ident = core.identity.as_mut().expect("identity");
        let enc = ident
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("cannot open this identity's encryption key"))?;
        let enc = cardinal_crypto::HybridKeyPair::from_secret_bytes(&enc.secret_bytes());
        let req = KeyRequest {
            key: nd.key(),
            public: nd.public.clone(),
            power,
            link_key: nd.link_key.clone(),
            proof: nd.proof.clone(),
        };
        let e = ident.log.add_key(signer, &req, Some(&enc))?;
        ident.record_own(&e)?;
        e
    };
    d.identity_changed();
    d.push_identity(vec![entry.encode()]);
    // Name it in the account space, by a name none of the person's other
    // devices has: a device is also found by its name. A device paired
    // again in place of one whose key the log removed (D268), which it
    // names in field 6 (D270), gets that one's node's name and host
    // settings instead.
    let (acc, others, again) = {
        let core = d.core();
        let removed: Vec<[u8; 32]> = core
            .identity
            .as_ref()
            .map(|i| i.state().removed().copied().collect())
            .unwrap_or_default();
        let st = core
            .account()
            .and_then(|h| h.space.as_ref())
            .map(|sp| sp.state());
        let devices = st.map(account::devices).unwrap_or_default();
        let again = replaced_node(&devices, &removed, adds.replaces).map(|old| {
            let restore = st.is_some_and(|st| account::is_restore_point(st, &old.key));
            (old, restore)
        });
        let others: Vec<String> = devices.into_iter().map(|r| r.name).collect();
        (core.account_id(), others, again)
    };
    let mut nd = nd;
    if let Some(acc) = acc {
        match again {
            Some((old, restore)) => {
                carry_device_node(d, &acc, &nd.key(), &old, restore)?;
                tracing::info!("{} paired again, in place of its removed key", old.name);
                nd.name = old.name;
            }
            None => {
                let name = crate::daemon::unique_name(&nd.name, &others);
                d.write_and_push(
                    &acc,
                    vec![account::create_device(&nd.key(), &name, false, false)],
                )?;
                nd.name = name;
            }
        }
    }
    Ok(nd)
}

/// The device node a device paired again replaces (D268, D270,
/// `contact.md#pairing`, "Pairing a device again"): the node of the removed
/// key it named in field 6, if the person's log has removed that key and
/// the account has a node for it; of several, the one with the lowest node
/// id (D311). Names play no part. Anything else, a key still in effect,
/// one with no node, or no field 6, replaces none: the device is added as
/// new.
fn replaced_node(
    devices: &[account::DeviceRecord],
    removed: &[[u8; 32]],
    replaces: Option<[u8; 32]>,
) -> Option<account::DeviceRecord> {
    let key = replaces.filter(|k| removed.contains(k))?;
    devices
        .iter()
        .filter(|r| r.key == key)
        .min_by_key(|r| r.node)
        .cloned()
}

/// The admin device's part in pairing a device again (D268): a device node
/// for the new key with what the old one's said of the device, its name,
/// whether it is a host, keeps a mailbox, its endpoints, and its restore
/// point setting; and the old node, and its restore point setting,
/// deleted. Not field 3, whether it helps others: only the device itself
/// writes that, as it says so when its conditions are next read
/// (`hosting::say_always_on`; `contact.md#pairing`, `profiles.md#account`).
fn carry_device_node(
    d: &Arc<Daemon>,
    acc: &[u8; 32],
    new: &[u8; 32],
    old: &account::DeviceRecord,
    restore: bool,
) -> anyhow::Result<()> {
    d.write_and_push(
        acc,
        vec![account::create_device(new, &old.name, false, old.is_host)],
    )?;
    let ops = {
        let core = d.core();
        let st = core
            .account()
            .and_then(|h| h.space.as_ref())
            .map(|sp| sp.state())
            .ok_or_else(|| anyhow::anyhow!("the account space is not open here"))?;
        let mut ops =
            account::own_host_ops(st, new, old.is_host, old.mailbox, &old.endpoints, restore);
        // the old one's restore point setting, then its node
        ops.extend(account::own_host_ops(
            st,
            &old.key,
            old.is_host,
            old.mailbox,
            &old.endpoints,
            false,
        ));
        // every node of the old key, should there be more than one
        ops.extend(
            account::devices(st)
                .into_iter()
                .filter(|r| r.key == old.key)
                .map(|r| cardinal_space::SpaceOp::delete(r.node)),
        );
        ops
    };
    d.write_and_push(acc, ops)?;
    Ok(())
}

/// On the new device, once the admin device's session opens: its whole key
/// and its proof of possession for joining `identity` at `power`, sent
/// first, on the `contact` service (`contact.md#pairing`, D201).
pub async fn send_device(
    d: &Arc<Daemon>,
    s: &cardinal_link::Session,
    identity: [u8; 32],
    power: u64,
) -> anyhow::Result<()> {
    let local = local_device(d, None, None);
    let m = cardinal_contact::device_message(&local, &identity, power)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut st = s.open_stream(
        cardinal_link::Service::CONTACT,
        cardinal_link::Priority::Interactive,
    )?;
    st.send_message(&cardinal_encoding::Value::Record(m.to_record()))
        .await?;
    tokio::io::AsyncWriteExt::shutdown(&mut st).await?;
    Ok(())
}

/// Where a pairing ran.
enum Over {
    Lan(SocketAddr),
    Ble(crate::bluetooth::Seen, cardinal_contact::ble::BoxChannel),
}

fn power_words(p: Option<Power>) -> &'static str {
    match p {
        Some(Power::Admin) => "an admin device",
        _ => "a device",
    }
}

/// What a person is told when the other device runs Cardinal 0.1, the
/// line before the fresh start (0.1.31 or earlier), whose identities and
/// proofs this one does not verify (D116, D126): a pairing code it shows,
/// or an invitation it made, taken up here. The author's words
/// (2026-12-18; D132: never "update", "newer" or "older").
pub const BEFORE_FRESH_START: &str =
    "That is from Cardinal 0.1. Both devices need Cardinal Contact.";

fn pair_error(e: cardinal_contact::ContactError) -> anyhow::Error {
    match e {
        cardinal_contact::ContactError::WrongCode => {
            anyhow::anyhow!("the code does not match the one shown; check it and try again")
        }
        cardinal_contact::ContactError::Timeout => {
            anyhow::anyhow!("the new device did not answer; is it still showing the code?")
        }
        cardinal_contact::ContactError::BadProof => anyhow::anyhow!(
            "the new device did not agree to join at the power this device chose: it may \
             speak something this app doesn't"
        ),
        cardinal_contact::ContactError::BeforeFreshStart => anyhow::anyhow!("{BEFORE_FRESH_START}"),
        cardinal_contact::ContactError::OtherLabels => {
            anyhow::anyhow!("the device showing the code speaks something this app doesn't")
        }
        e => anyhow::anyhow!("pairing failed: {e}"),
    }
}

async fn pair_on_lan(
    local: &LocalDevice,
    code: &PairingCode,
    addr: SocketAddr,
) -> anyhow::Result<Paired> {
    pair_typer(local, code, addr, Duration::from_secs(30))
        .await
        .map_err(pair_error)
}

/// Finds the device showing `code` on the LAN and, where Bluetooth is on,
/// nearby, whichever answers first, and pairs with it there.
async fn find_and_pair(
    d: &Arc<Daemon>,
    local: &LocalDevice,
    code: &PairingCode,
) -> anyhow::Result<(Paired, Over)> {
    // With discovery off the network is not searched, and it is said so.
    let mdns = d.mdns_config();
    let search = || async move {
        match mdns {
            Some(cfg) => find_pairing(cfg, code.channel, Duration::from_secs(20))
                .await
                .ok(),
            None => None,
        }
    };
    let lan = search();
    let ble = crate::bluetooth::find_pairing(d, code.channel);
    tokio::pin!(lan, ble);
    let (mut lan_done, mut ble_done) = (false, false);
    let mut ble_failed: Option<anyhow::Error> = None;
    loop {
        tokio::select! {
            r = &mut lan, if !lan_done => {
                lan_done = true;
                if let Some(addr) = r {
                    return Ok((pair_on_lan(local, code, addr).await?, Over::Lan(addr)));
                }
            }
            r = &mut ble, if !ble_done => {
                ble_done = true;
                let Some(seen) = r else { continue };
                let tried = async {
                    let mut ch = crate::bluetooth::open_channel(&seen).await?;
                    match pair_typer_on(local, code, &mut ch, Duration::from_secs(30)).await {
                        Ok(p) => Ok(Ok((p, ch))),
                        Err(e) => Ok(Err(e)),
                    }
                };
                let e = match tried.await {
                    Ok(Ok((p, ch))) => return Ok((p, Over::Ble(seen, ch))),
                    // what the code or the other device decided is the
                    // same over any carrier
                    Ok(Err(
                        e @ (cardinal_contact::ContactError::WrongCode
                        | cardinal_contact::ContactError::TooManyAttempts
                        | cardinal_contact::ContactError::BadProof
                        | cardinal_contact::ContactError::BeforeFreshStart
                        | cardinal_contact::ContactError::OtherLabels
                        | cardinal_contact::ContactError::NoIdentity),
                    )) => return Err(pair_error(e)),
                    Ok(Err(e)) => pair_error(e),
                    Err(e) => e,
                };
                // The radio failed it: the local network may still find
                // the device, looked for again if it gave up meanwhile.
                tracing::info!("pairing over Bluetooth failed: {e:#}; trying the local network");
                ble_failed = Some(e);
                if lan_done {
                    lan.set(search());
                    lan_done = false;
                }
            }
            else => break,
        }
    }
    if let Some(e) = ble_failed {
        return Err(e.context(match mdns {
            Some(_) => "not found on the local network either",
            None => {
                "this device does not look on the local network: give it the address shown \
                 with the code on the other device"
            }
        }));
    }
    if mdns.is_none() {
        anyhow::bail!(
            "{}this device does not look for others on the local network: give it the \
             address shown with the code on the other device",
            if crate::bluetooth::is_running(d) {
                "could not find the device showing that code over Bluetooth, and "
            } else {
                ""
            }
        );
    }
    anyhow::bail!(
        "could not find the device showing that code on the local network{}. Are both on the \
         same network? You can also give it the address shown with the code on the other device",
        if crate::bluetooth::is_running(d) {
            " or over Bluetooth"
        } else {
            ""
        }
    )
}

/// Over Bluetooth the new device knows no address of this one's: once the
/// pairing session ends, as it does when the new device has joined, or as
/// it may before, if the radio stalls it, this device dials it again,
/// found by the code's tag, which the new device advertises for as long as
/// it waits for the log that adds it. Done when it no longer shows the tag
/// (it joined, or gave up), when it reached this device itself, or after
/// [`DIAL_AGAIN_FOR`].
async fn dial_again(
    d: Arc<Daemon>,
    pairing: Option<cardinal_link::Session>,
    channel: u16,
    link_key: cardinal_crypto::HybridPublicKey,
    target: Target,
) {
    let until = tokio::time::Instant::now() + DIAL_AGAIN_FOR;
    let mut current = pairing;
    let mut missed = 0;
    while tokio::time::Instant::now() < until {
        if let Some(s) = current.take() {
            s.closed().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if d.is_online(link_key.x25519()) {
            return;
        }
        let Some(seen) = crate::bluetooth::find_pairing(&d, channel).await else {
            // not showing it any more, twice: it joined, or stopped waiting
            missed += 1;
            if missed >= 2 {
                return;
            }
            continue;
        };
        missed = 0;
        // with the pairing's secret, the one thing it knows of this device
        // until it has the log
        let again = async {
            let ch = crate::bluetooth::open_channel(&seen).await?;
            let on = crate::bluetooth::carry(&d, ch, format!("bluetooth pairing {}", seen.addr));
            let s = d.endpoint.connect_on(&on, target.clone()).await?;
            anyhow::Ok(s)
        };
        match again.await {
            Ok(s) => {
                tracing::info!("Bluetooth: reached the new device again at {}", seen.addr);
                d.on_session(s.clone());
                current = Some(s);
            }
            Err(e) => {
                tracing::debug!("Bluetooth: the new device at {}: {e:#}", seen.addr);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// D312 (`contact.md#pairing`): the new device may not be able to reach
/// this one once the pairing session closes, as when this one is a phone
/// behind its carrier's router, so as soon as it closes this device opens
/// a session to the new one, whatever its conditions (unplugged, metered),
/// and does not wait for its next round. A few tries, a moment apart,
/// until either side has a session open.
async fn reach_once_closed(
    d: Arc<Daemon>,
    pairing: cardinal_link::Session,
    key: [u8; 32],
    link_key: cardinal_crypto::HybridPublicKey,
) {
    pairing.closed().await;
    for _ in 0..REACH_ONCE_CLOSED_TRIES {
        if d.is_online(link_key.x25519()) {
            return;
        }
        if d.try_device(key, link_key.clone()).await {
            tracing::info!("reached the new device once pairing closed");
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// How often [`reach_once_closed`] tries.
const REACH_ONCE_CLOSED_TRIES: u32 = 5;

/// How long an admin device keeps finding a new device paired over
/// Bluetooth that has not joined yet.
const DIAL_AGAIN_FOR: Duration = Duration::from_secs(600);
/// How many sessions the pairing's secret opens, over Bluetooth.
const DIAL_AGAIN_USES: u32 = 16;

/// The link session with a device paired on the LAN: over the carrier and
/// at the port of the endpoint it sent, at its address or the one reached
/// (`contact.md#pairing`, D360). Returns the session and the address it
/// was reached at.
async fn link_on_lan(
    d: &Arc<Daemon>,
    endpoint: &EndpointAddr,
    secret: &[u8],
    link_key: &cardinal_crypto::HybridPublicKey,
    addr: SocketAddr,
) -> anyhow::Result<(cardinal_link::Session, SocketAddr)> {
    // Where it listens: its advertised endpoint, at the address we reached.
    let (Some(carrier), Some(mut link_addr)) = (endpoint.carrier(), endpoint.socket_addr()) else {
        anyhow::bail!(
            "the new device says to reach it in a way this app doesn't know, and nothing was added"
        );
    };
    if link_addr.ip().is_unspecified() {
        link_addr.set_ip(addr.ip());
    }
    let mut candidates = vec![link_addr];
    let alt = SocketAddr::new(addr.ip(), link_addr.port());
    if alt != link_addr {
        candidates.push(alt);
    }
    let mut last = String::new();
    let mut session = None;
    'outer: for _ in 0..10 {
        for a in &candidates {
            let target = Target::new(*a, carrier, link_key)
                .with_secret(secret)
                .expect(ExpectedPeer {
                    identity: None,
                    signing_key: None,
                    no_identity: true,
                });
            match d.endpoint.connect(target).await {
                Ok(s) => {
                    tracing::info!("pairing: reached the new device over {carrier:?}");
                    session = Some((s, *a));
                    break 'outer;
                }
                Err(e) => last = format!("{a}: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    session.ok_or_else(|| {
        anyhow::anyhow!(
            "could not reach the new device ({last}), and nothing was added. Check that it \
             is running and reachable, then show a new code on it to try again."
        )
    })
}

/// `pair-again` (18, D268, D273, `contact.md#pairing`, "Pairing a device
/// again"): this device, its key removed from its person's log, as a
/// recovery by guardians removes every old device's, pairs again as a new
/// device, keeping the spaces it holds. Its person says so: it may not have
/// heard of the removal, since the person's devices no longer answer it.
/// It takes the name its device node had, to suggest when it pairs, and
/// keeps its key's fingerprint, which it sends in pairing's field 6 so
/// that the admin device finds that node (D270); marks itself to pair
/// again; and
/// stops, to start again ([`crate::start_again_if_asked`]) with new keys
/// and no identity ([`again_at_start`]), as a device that belongs to no
/// one, which then shows a code.
pub fn again(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let named = {
        let core = d.core();
        anyhow::ensure!(core.identity.is_some(), BELONGS_TO_NO_ONE);
        let me = d.keys.key();
        core.account()
            .and_then(|h| h.space.as_ref())
            .and_then(|sp| {
                account::devices(sp.state())
                    .into_iter()
                    .find(|r| r.key == me)
                    .map(|r| r.name)
            })
            .filter(|n| !n.is_empty())
    };
    if let Some(name) = named.filter(|n| *n != d.config().name) {
        d.config().name = name;
        d.save_config()?;
    }
    // The removed key's fingerprint, kept before the key is dropped, to
    // send in field 6 when it pairs (D270): the admin device finds the
    // node to carry across by it.
    // Housekeeping, which forgets it once this key's node is here, waits.
    let _one = crate::daemon::lock(&d.placement_lock);
    let kept = d.paths.removed_key();
    std::fs::write(&kept, d.keys.key())?;
    std::fs::File::open(&kept)?.sync_all()?;
    let marker = d.paths.pair_again();
    std::fs::write(&marker, b"pair again with new keys (D268)\n")?;
    std::fs::File::open(&marker)?.sync_all()?;
    crate::paths::flush_dir(&d.paths.home)?;
    tracing::info!("pairing again: stopping, to start again with new keys");
    let _ = d.stopping.send(true);
    Ok(())
}

/// At the start of a service marked to pair again ([`again`]), before
/// anything reads them: its identity log, its keys and its link counters
/// are dropped, so that it starts as a device with no identity, with new
/// device, link and space keys. Every space it holds, the logs of others
/// and everything else stay. Done again from the start if it stops
/// half-way: the mark goes last.
pub fn again_at_start(paths: &crate::Paths) -> anyhow::Result<()> {
    let marker = paths.pair_again();
    if !marker.exists() {
        return Ok(());
    }
    for gone in [paths.identity_log(), paths.device_key(), paths.link_state()] {
        match std::fs::remove_file(&gone) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::anyhow!("{}: {e}", gone.display())),
        }
    }
    crate::paths::flush_dir(&paths.home)?;
    std::fs::remove_file(&marker)?;
    crate::paths::flush_dir(&paths.home)?;
    tracing::info!(
        "dropped this device's removed keys and identity, keeping what it holds; \
         it pairs again with the code it shows"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(key: u8, name: &str) -> account::DeviceRecord {
        account::DeviceRecord {
            node: [key; 16],
            key: [key; 32],
            name: name.into(),
            always_on: false,
            is_host: false,
            mailbox: false,
            endpoints: Vec::new(),
        }
    }

    /// D270 (`contact.md#pairing`, "Pairing a device again"): a device
    /// paired again replaces the node of the removed key it names in field
    /// 6, whatever the names: of two removed devices of one name, the one
    /// it names; a device renamed since, by its node's name. A key still in
    /// effect, a removed key with no node, or no key at all replaces none.
    #[test]
    fn a_device_paired_again_replaces_the_node_of_the_removed_key_it_names() {
        let devices = [
            device(1, "nuc"),
            device(2, "phone"),
            device(3, "laptop"),
            device(4, "laptop"),
            device(5, "kitchen"),
        ];
        let removed = [[1; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        let of = |_suggests: &str, key: u8| replaced_node(&devices, &removed, Some([key; 32]));
        assert_eq!(of("nuc", 1), Some(device(1, "nuc")));
        // two removed devices of one name: the one it names
        assert_eq!(of("laptop", 4), Some(device(4, "laptop")), "two");
        assert_eq!(of("laptop", 3), Some(device(3, "laptop")), "two");
        // renamed since: it suggests the name it had
        assert_eq!(of("hall", 5), Some(device(5, "kitchen")), "renamed");
        // a key still in effect, even of its name
        assert_eq!(of("phone", 2), None, "in effect");
        // removed, with no node
        assert_eq!(of("tablet", 6), None, "no node");
        // no field 6: new, even with a removed one's name
        assert_eq!(replaced_node(&devices, &removed, None), None);
    }

    /// D311 (`contact.md#pairing`, "Pairing a device again"): where the
    /// removed key has more than one device node, the one with the lowest
    /// node id is carried, wherever it stands in the list.
    #[test]
    fn of_two_nodes_of_the_removed_key_the_lowest_is_carried() {
        let node = |n: u8, name: &str| account::DeviceRecord {
            node: [n; 16],
            ..device(7, name)
        };
        let devices = [node(9, "later"), device(2, "phone"), node(3, "lowest")];
        let carried = replaced_node(&devices, &[[7; 32]], Some([7; 32]));
        assert_eq!(carried, Some(node(3, "lowest")));
    }

    /// Review N5: pairing again carries the old node's name, host and
    /// mailbox, never field 3, whether it helps others, which only the
    /// device itself writes, when its conditions are next read.
    #[tokio::test(flavor = "multi_thread")]
    async fn pairing_again_leaves_out_whether_the_device_helps_others() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let acc = d.core().account_id().unwrap();
        let (old_key, new_key) = ([9u8; 32], [8u8; 32]);
        d.write_and_push(
            &acc,
            vec![account::create_device(&old_key, "kitchen", true, true)],
        )
        .unwrap();
        let of = |key: [u8; 32]| {
            let core = d.core();
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            account::devices(st).into_iter().find(|r| r.key == key)
        };
        let old = of(old_key).unwrap();
        assert!(old.always_on && old.is_host);
        carry_device_node(&d, &acc, &new_key, &old, false).unwrap();
        let new = of(new_key).unwrap();
        assert_eq!(new.name, "kitchen");
        assert!(new.is_host, "a host stays one");
        assert!(!new.always_on, "field 3 is the device's own to write");
        assert!(of(old_key).is_none(), "the old node is deleted");
    }

    /// A service started on `dir` with no identity, as a new device's is,
    /// listening on loopback alone and doing nothing by itself.
    async fn new_device(dir: &std::path::Path) -> Arc<Daemon> {
        let paths = crate::Paths::at(dir);
        let mut config = crate::Config {
            listen: "127.0.0.1:0".into(),
            ..Default::default()
        };
        config.this_run.no_mount = true;
        config.this_run.no_discovery = true;
        config.this_run.no_udp = true;
        Daemon::start(paths, config).await.unwrap()
    }

    fn state(d: &Daemon) -> PairState {
        lock(&d.pairing).clone()
    }

    fn on_show(d: &Daemon) -> u64 {
        lock(&d.shown).as_ref().unwrap().id
    }

    /// One code at a time (D315): a code replaced, or stopped, that comes
    /// to its end afterwards changes nothing of what pairing says; the
    /// code on show, at its end, still does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_code_ended_or_replaced_never_touches_a_later_ones_state() {
        let dir = tempfile::tempdir().unwrap();
        let d = new_device(dir.path()).await;
        let first = show(&d).await.unwrap();
        let first_id = on_show(&d);
        let second = show(&d).await.unwrap();
        let second_id = on_show(&d);
        assert_ne!(first.code, second.code);
        // the first comes to its end, joined or not: nothing is said
        shower_ended(
            &d,
            first_id,
            1,
            Err(cardinal_contact::ContactError::Timeout),
        );
        let addrs: Vec<String> = second.addrs.iter().map(|a| a.to_string()).collect();
        assert!(
            matches!(state(&d), PairState::Showing { code, addrs: a } if code == second.code && a == addrs),
            "{:?}",
            state(&d)
        );
        assert_eq!(
            on_show(&d),
            second_id,
            "the second is still the one on show"
        );
        // the second's end is said
        shower_ended(
            &d,
            on_show(&d),
            1,
            Err(cardinal_contact::ContactError::Timeout),
        );
        assert!(matches!(state(&d), PairState::Failed(_)), "{:?}", state(&d));
        assert!(lock(&d.shown).is_none());
        // a code stopped, then at its end, leaves pairing idle
        show(&d).await.unwrap();
        let id = on_show(&d);
        stop(&d).unwrap();
        assert!(matches!(state(&d), PairState::Idle), "{:?}", state(&d));
        assert!(lock(&d.shown).is_none());
        shower_ended(&d, id, 1, Err(cardinal_contact::ContactError::Timeout));
        assert!(matches!(state(&d), PairState::Idle), "{:?}", state(&d));
    }

    /// `pair-stop` (D315) does nothing where neither a code nor a failure
    /// is on show, clears a pairing that failed (D317), and is refused
    /// once the device is being added.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stopping_clears_a_failure_and_is_refused_while_joining() {
        let dir = tempfile::tempdir().unwrap();
        let d = new_device(dir.path()).await;
        stop(&d).unwrap();
        assert!(matches!(state(&d), PairState::Idle));
        *lock(&d.pairing) = PairState::Failed("no device typed the code in time".into());
        stop(&d).unwrap();
        assert!(matches!(state(&d), PairState::Idle), "{:?}", state(&d));
        *lock(&d.pairing) = PairState::Joined {
            admin_name: "Desk".into(),
            power: None,
        };
        stop(&d).unwrap();
        assert!(
            matches!(state(&d), PairState::Joined { .. }),
            "a device added stays so: {:?}",
            state(&d)
        );
        *lock(&d.pairing) = PairState::Joining {
            identity: [1; 32],
            admin_static: [2; 32],
            admin_name: "Desk".into(),
            admin_key: None,
            admin_addr: None,
            power: None,
        };
        let e = stop(&d).unwrap_err().to_string();
        assert!(e.contains("being added"), "{e}");
        assert!(matches!(state(&d), PairState::Joining { .. }));
    }

    /// A code stopped is no longer listened for: typed at the address it
    /// was shown with, it fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_code_stopped_typed_at_its_address_fails() {
        let dir = tempfile::tempdir().unwrap();
        let d = new_device(dir.path()).await;
        let shown = show(&d).await.unwrap();
        stop(&d).unwrap();
        let code = PairingCode::parse(&shown.code).unwrap();
        let typer = local_device(&d, Some([7; 32]), None);
        let at = shown.addrs[0];
        let r = tokio::time::timeout(Duration::from_secs(60), pair_on_lan(&typer, &code, at)).await;
        assert!(
            matches!(r, Ok(Err(_))),
            "typed a code stopped: {:?}",
            r.map(|r| r.is_ok())
        );
        assert!(matches!(state(&d), PairState::Idle));
    }
}
