//! Other people (`contact.md`): invitations, the relationship space two
//! people get from one, and the conversation in it.
//!
//! An invitation is a secret that lets one session through. The two devices
//! say who they are, take each other's identity logs, and the inviter creates
//! a space with both as writers and no owner. After that they are contacts.
//! If each trusts the other, their devices may open sessions with each
//! other, for what they share and nothing else. If not, the session ends
//! there, and a device answers the other's as it answers a stranger's.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use std::collections::HashSet;

use cardinal_blob::{BlobReader, BlobRef, BlobWriter, ConvergenceSecret};
use cardinal_contact::{ContactMessage, EndpointAddr, Invitation};
use cardinal_encoding::Value;
use cardinal_link::{CarrierKind, Priority, SecretEntry, Service, Session, Stream, Target};
use cardinal_space::account::{self, ContactRecord, Regard};
use cardinal_space::{relationship, NodeId, Space, SpaceId, SpaceOp};
use cardinal_sync::identity_log_label;
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};
use tokio::io::AsyncWriteExt;

use crate::api::table::{Attachment, ContactReply, Message, MessagesReply, Reaction};
use crate::api::Ref;
use crate::core::{now_ms, short, Core};
use crate::daemon::{Daemon, PeerKind};
use crate::net::Access;
use crate::{mailbox, net};

/// The longest message here: a sealed genesis wrapped for two.
const MAX_MESSAGE: usize = 64 * 1024;
/// How long an exchange may take.
const EXCHANGE_WITHIN: Duration = Duration::from_secs(20);
/// The most text that is sure to fit in an envelope, with all an entry holds
/// besides.
const LEFT_AT_A_HOST: usize = 400;
/// How long `done` may take to arrive, before a session that ends with it
/// goes.
const DONE_WITHIN: Duration = Duration::from_secs(3);
/// How many times to look for a session to confirm a message on. After that
/// the next session, or a host, does it.
const CONFIRM_TRIES: usize = 6;
const CONFIRM_AGAIN: Duration = Duration::from_millis(500);

pub(crate) fn identity(d: &Daemon) -> anyhow::Result<[u8; 32]> {
    d.core()
        .identity
        .as_ref()
        .map(|i| i.id())
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))
}

/// Makes an invitation. With `address`, it is to this device there. Without,
/// it is to this person's host if they have one, which is always on and which
/// anyone can reach, and to this device on its local network if not. It is
/// kept in the account space, so every device of this person answers it,
/// with whom it is `meant_for`, by the name this person gives them (D110).
pub fn invite(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
) -> anyhow::Result<crate::api::InviteReply> {
    let invitation = invite_with(d, address, name, regard, None, None, None, meant_for)?;
    Ok(crate::api::InviteReply {
        code: invitation.to_text(),
    })
}

/// Makes an invitation, for one identity alone if `for_identity` is given,
/// and noting how whoever uses it will have met this person.
pub(crate) fn invite_for(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    for_identity: Option<[u8; 32]>,
    met: Option<&account::Met>,
) -> anyhow::Result<Invitation> {
    invite_with(d, address, name, regard, for_identity, met, None, None)
}

/// An invitation between a recovery helper and a guardian of
/// `recovery_of` (`contact.md#invitations`, field 9), made by either. The
/// two trust each other for as long as the recovery takes, and introduce
/// nobody.
pub(crate) fn invite_recovery(
    d: &Arc<Daemon>,
    address: Option<&str>,
    recovery_of: [u8; 32],
) -> anyhow::Result<Invitation> {
    let regard = Regard {
        trusted: true,
        introductions: false,
    };
    invite_with(
        d,
        address,
        None,
        regard,
        None,
        None,
        Some(recovery_of),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn invite_with(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    for_identity: Option<[u8; 32]>,
    met: Option<&account::Met>,
    recovery_of: Option<[u8; 32]>,
    meant_for: Option<&str>,
) -> anyhow::Result<Invitation> {
    let me = identity(d)?;
    let here = *d.keys.link.public_key().x25519();
    let port = d
        .endpoint
        .udp_addr()
        .or(d.endpoint.tcp_addr())
        .map_or(0, |a| a.port());
    let (responder, addr): ([u8; 32], SocketAddr) = match address {
        Some(a) => (
            here,
            a.parse().map_err(|_| {
                anyhow::anyhow!("{a} is not an address; it looks like 203.0.113.9:7171")
            })?,
        ),
        None => match own_host(d) {
            Some(host) => host,
            None => {
                // A device that listens on one address gives that one.
                let bound = d.endpoint.udp_addr().or(d.endpoint.tcp_addr());
                let ip = bound
                    .map(|a| a.ip())
                    .filter(|ip| !ip.is_unspecified())
                    .or_else(|| crate::daemon::local_ips().into_iter().next())
                    .ok_or_else(|| anyhow::anyhow!("this device has no address to give"))?;
                (here, SocketAddr::new(ip, port))
            }
        },
    };
    let endpoint = EndpointAddr::new(CarrierKind::Udp, addr);
    let mut invitation = Invitation::new(me, responder, endpoint);
    // the name this person suggests for themselves, unless told another
    invitation.name = Some(name.map_or_else(|| crate::names::my_name(d), str::to_owned));
    invitation.for_identity = for_identity;
    invitation.recovery_of = recovery_of;
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let op = account::create_invitation_met(invitation.to_record(), regard, met, meant_for);
    d.write_and_push(&account, vec![op])?;
    admit_invitations(d);
    Ok(invitation)
}

/// This person's host, by static key, at an address that is not a name.
fn own_host(d: &Daemon) -> Option<([u8; 32], SocketAddr)> {
    let hosts = d.core().mailboxes();
    hosts.iter().find_map(|(grant, _)| {
        let at = grant.endpoints.iter().find_map(|e| e.socket_addr())?;
        Some((*grant.link_key.x25519(), at))
    })
}

/// How long an invitation lasts, by the clock of the device that made it:
/// expiry is each person's own policy (`contact.md#invitations`).
const INVITATION_LASTS: u64 = 30 * 24 * 60 * 60 * 1000;

/// An invitation this person made, and where it stands.
struct Made {
    record: account::InvitationRecord,
    invitation: Invitation,
    /// When, by the clock of the device that made it.
    at: Option<u64>,
}

impl Made {
    fn outstanding(&self) -> bool {
        let left = (self.record.used as u64) < self.invitation.uses;
        !self.record.cancelled && left && !self.expired()
    }

    fn expired(&self) -> bool {
        self.at
            .is_some_and(|at| now_ms().saturating_sub(at) > INVITATION_LASTS)
    }
}

/// The invitations this person made.
fn made(d: &Daemon) -> Vec<Made> {
    let core = d.core();
    let Some(space) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    let all = account::invitations(space.state()).into_iter();
    all.filter_map(|record| {
        let invitation = Invitation::from_record(&record.invitation).ok()?;
        let at = space.dag().get(&record.entry).and_then(|e| e.time());
        Some(Made {
            record,
            invitation,
            at,
        })
    })
    .collect()
}

/// The secrets of this person's outstanding invitations that this device
/// answers for, since it is the device they name: what it advertises as
/// one-time tags over Bluetooth (`carriers/ble.md`). An invitation naming
/// a host leads to the host, and a tag for it nearby would lead nowhere.
pub fn answered_here(d: &Daemon) -> Vec<[u8; 16]> {
    let here = *d.keys.link.public_key().x25519();
    made(d)
        .into_iter()
        .filter(|m| m.outstanding() && m.invitation.responder_static == here)
        .map(|m| m.invitation.secret)
        .collect()
}

/// The invitations this person made, on any device, as a window shows them.
pub fn invitations(d: &Daemon) -> crate::api::InvitationsReply {
    let invitations = made(d)
        .iter()
        .map(|m| crate::api::Invitation {
            cancelled: m.record.cancelled,
            expired: m.expired(),
            hosts_only: !m.record.regard.trusted,
            id: m.record.node,
            made: m.at,
            meant_for: m.record.meant_for.clone(),
            name: m.invitation.name.clone(),
            outstanding: m.outstanding(),
            used: m.record.used as u64,
            uses: m.invitation.uses,
        })
        .collect();
    crate::api::InvitationsReply {
        invitations,
        // the page says
        more: false,
        next: None,
    }
}

/// Cancels an invitation on every device of this person.
pub fn cancel_invitation(d: &Arc<Daemon>, id: Ref<'_>) -> anyhow::Result<crate::api::Done> {
    // an id whole, in hex as text, as `invitations` gives it
    let node = match id {
        Ref::Typed(t) => hex::decode(t).ok(),
        Ref::Id(given) => given.bytes().map(|b| b.into_owned()),
    };
    let node = node.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let node = node.ok_or_else(|| anyhow::anyhow!("that is not an invitation"))?;
    anyhow::ensure!(
        made(d).iter().any(|m| m.record.node == node),
        "there is no such invitation"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push(&account, vec![account::cancel_invitation(node)])?;
    admit_invitations(d);
    Ok(crate::api::Done {})
}

/// [`cancel_invitation`] as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn cancel_invitation_by_name(d: &Arc<Daemon>, id: &str) -> anyhow::Result<Json> {
    let node = hex::decode(crate::api::id_hex(id)).ok();
    let node = node.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let node = node.ok_or_else(|| anyhow::anyhow!("that is not an invitation"))?;
    anyhow::ensure!(
        made(d).iter().any(|m| m.record.node == node),
        "there is no such invitation"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push(&account, vec![account::cancel_invitation(node)])?;
    admit_invitations(d);
    Ok(json!({}))
}

/// Cancels every invitation this person has outstanding: a recovery
/// helper kept after the finish meets nobody new.
pub(crate) fn cancel_outstanding(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let ops: Vec<_> = made(d)
        .iter()
        .filter(|m| m.outstanding())
        .map(|m| account::cancel_invitation(m.record.node))
        .collect();
    if !ops.is_empty() {
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        d.write_and_push(&account, ops)?;
    }
    admit_invitations(d);
    Ok(())
}

/// Lets in whoever holds an invitation this person has outstanding, on this
/// device as on all their others, and stops for one that is used up,
/// cancelled or too old, wherever that happened.
pub fn admit_invitations(d: &Daemon) {
    let outstanding: Vec<(Invitation, Regard)> = made(d)
        .into_iter()
        .filter(Made::outstanding)
        .map(|m| (m.invitation, m.record.regard))
        .collect();
    let wanted: std::collections::HashSet<[u8; 16]> =
        outstanding.iter().map(|(i, _)| i.secret).collect();
    let mut admitted = d.admitted_invitations();
    admitted.retain(|secret, id| {
        let keep = wanted.contains(secret);
        if !keep {
            d.endpoint.remove_secret(*id);
            d.invitation_done(*id);
        }
        keep
    });
    for (invitation, regard) in outstanding {
        if admitted.contains_key(&invitation.secret) {
            continue;
        }
        // The link would count a use for any session that confirms, though
        // nothing came of it. The account counts what is done, and an
        // exchange holds a use while it runs (`take_a_use`).
        let mut entry = SecretEntry::new(&invitation.secret);
        entry.uses = None;
        let id = d.endpoint.add_secret(entry);
        d.invitation_made(id, regard);
        admitted.insert(invitation.secret, id);
    }
}

/// One of an invitation's uses, held by an exchange under way on this device.
/// It goes back when the exchange ends; if that went through, the account
/// counts the use by then.
struct Using<'a> {
    d: &'a Daemon,
    secret: u64,
}

impl Drop for Using<'_> {
    fn drop(&mut self) {
        let mut using = self.d.invitations_using();
        if let Some(n) = using.get_mut(&self.secret) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                using.remove(&self.secret);
            }
        }
    }
}

/// Takes one of the uses left on the invitation that let `s` in, if any is.
/// The link counts a use only once a session is confirmed, so two handshakes
/// at once would both get through to here.
fn take_a_use<'a>(d: &'a Daemon, s: &Session) -> Option<Using<'a>> {
    let cardinal_link::Admission::Secret { id, .. } = s.admission() else {
        return None;
    };
    let admitted = d.admitted_invitations();
    let secret = admitted.iter().find(|(_, i)| **i == id).map(|(s, _)| *s);
    drop(admitted);
    let secret = secret?;
    let invitation = made(d)
        .into_iter()
        .find(|m| m.invitation.secret == secret && m.outstanding())?;
    let left = invitation.invitation.uses - invitation.record.used as u64;
    let mut using = d.invitations_using();
    let under_way = using.entry(id).or_insert(0);
    if u64::from(*under_way) >= left {
        return None;
    }
    *under_way += 1;
    Some(Using { d, secret: id })
}

/// The invitation of this person's that let `s` in.
fn invitation_of_session(d: &Daemon, s: &Session) -> Option<Invitation> {
    let cardinal_link::Admission::Secret { id, .. } = s.admission() else {
        return None;
    };
    let admitted = d.admitted_invitations();
    let secret = admitted.iter().find(|(_, i)| **i == id).map(|(s, _)| *s)?;
    drop(admitted);
    made(d)
        .into_iter()
        .map(|m| m.invitation)
        .find(|i| i.secret == secret)
}

/// Records that `who` used the invitation that let `s` in, so that every
/// device of this person counts it.
fn invitation_used(d: &Arc<Daemon>, s: &Session, who: &[u8; 32]) -> anyhow::Result<()> {
    let cardinal_link::Admission::Secret { id, .. } = s.admission() else {
        return Ok(());
    };
    let secret = d
        .admitted_invitations()
        .iter()
        .find(|(_, i)| **i == id)
        .map(|(secret, _)| *secret);
    let Some(secret) = secret else {
        return Ok(());
    };
    let (account, node) = {
        let core = d.core();
        let Some(space) = core.account().and_then(|a| a.space.as_ref()) else {
            return Ok(());
        };
        let made = account::invitations(space.state());
        let mine = made
            .iter()
            .find(|i| Invitation::from_record(&i.invitation).is_ok_and(|inv| inv.secret == secret));
        let Some(i) = mine else {
            return Ok(());
        };
        (core.account_id(), i.node)
    };
    if let Some(account) = account {
        d.write_and_push(&account, vec![account::create_invitation_use(node, who)])?;
    }
    admit_invitations(d);
    Ok(())
}

/// A recovery invitation made for whomever the guardian names was taken up
/// without saying whom: the request is asked again with `for`.
#[derive(Debug)]
pub struct NeedsFor(pub String);

impl std::fmt::Display for NeedsFor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NeedsFor {}

/// Takes up an invitation, and becomes a contact of whoever gave it. A
/// recovery invitation (field 9) is taken only with `recovery`, which only
/// the person's own `accept` and a recovery helper set: nothing that runs
/// unasked, such as an introduction, ever uses one.
pub async fn accept(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
) -> anyhow::Result<crate::api::AcceptReply> {
    accept_for(d, code, name, regard, met, recovery, None).await
}

/// [`accept`], for a recovery invitation made for whomever the guardian
/// names: `whom` is the person, as this person's contacts know them
/// (`recovering::ANYONE`).
pub async fn accept_for(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
    whom: Option<[u8; 32]>,
) -> anyhow::Result<crate::api::AcceptReply> {
    let mut invitation = Invitation::from_text(code.trim())
        .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
    if invitation.recovery_of == Some(crate::recovering::ANYONE) {
        let whom = whom.ok_or_else(|| {
            anyhow::Error::new(NeedsFor(
                "That invitation is to help someone recover their identity: say whom, of \
                 those you guard"
                    .to_owned(),
            ))
        })?;
        invitation.recovery_of = Some(whom);
    }
    let me = identity(d)?;
    anyhow::ensure!(
        invitation.recovery_of.is_none() || recovery,
        "that is an invitation to help someone recover their identity; only you, using it \
         yourself, can take it up. Nothing was sent."
    );
    // Neither side of a recovery's relationship is the person recovered.
    anyhow::ensure!(
        invitation.recovery_of != Some(invitation.inviter) && invitation.recovery_of != Some(me),
        "that recovery invitation names its own maker or you; nothing was sent"
    );
    // A recovery invitation is answered only by a guardian of whoever it
    // names, or by a recovery helper; anyone else's device tells its
    // person so and sends nothing back (`identity.md#how-guardians-act`).
    // A guardian answers through their persona for that person (D79),
    // whose service takes it up from here.
    let inside = d.config().this_run.inside();
    match invitation.recovery_of {
        Some(p) if !inside => {
            crate::guardians::may_answer(d, &p)?;
            return crate::guardians::accept_recovery(d, code, &p).await;
        }
        None if inside => anyhow::bail!("that is not a recovery invitation"),
        _ => {}
    }
    // A helper and a guardian trust each other for the recovery's sake.
    let regard = match invitation.recovery_of {
        Some(_) => Regard {
            trusted: true,
            introductions: false,
        },
        None => regard,
    };
    anyhow::ensure!(invitation.inviter != me, "that invitation is your own");
    anyhow::ensure!(
        !is_refused(d, &invitation.inviter),
        "you have refused whoever made that invitation"
    );
    // A contact already: the session puts the two back in touch, and makes
    // nothing (D109, `contact.md#reaching-a-contact-again`).
    let dialled = match invitation.endpoint.socket_addr() {
        Some(addr) => d
            .dial(|c| Target::invitation(addr, c, invitation.responder_static, &invitation.secret))
            .await
            .map_err(|e| anyhow::anyhow!("could not reach them at {addr} ({e})")),
        None => Err(anyhow::anyhow!(
            "that invitation has no address this version can use"
        )),
    };
    // Nobody at the address: they may be in Bluetooth range, advertising
    // the tag the invitation's secret makes (`carriers/ble.md`).
    let s = match dialled {
        Ok(s) => s,
        Err(e) => match crate::bluetooth::find_invitation(d, &invitation).await {
            Some(Ok(s)) => s,
            Some(Err(b)) => anyhow::bail!("{e:#}, nor over Bluetooth ({b:#})"),
            None if crate::bluetooth::mode(d) != crate::bluetooth::Mode::Off
                && d.bluetooth.is_on() =>
            {
                anyhow::bail!("{e:#}, nor anyone nearby over Bluetooth")
            }
            None => return Err(e),
        },
    };
    d.on_session(s.clone());
    let petname = match invitation.recovery_of {
        Some(p) if !inside => crate::guardians::helper_petname(d, &p),
        _ => name
            .map(str::to_owned)
            .or(invitation.name.clone())
            .unwrap_or_else(|| account::short_key(&invitation.inviter)),
    };
    let exchange = accept_exchange(d, &s, me, &invitation, &petname, regard, &met);
    let done = tokio::time::timeout(EXCHANGE_WITHIN, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("they stopped answering"))
        .and_then(|done| done);
    if done.is_err() {
        s.abandon();
    }
    let again = done?;
    Ok(crate::api::AcceptReply {
        again: again.is_some().then_some(true),
        name: again.unwrap_or(petname),
        recovery_of: invitation.recovery_of,
    })
}

/// What the invitee's device does with the inviter's answer to its hello,
/// by the contact its person already has in the inviter, if any
/// (`contact.md#accepting`, `#reaching-a-contact-again`).
#[derive(Debug, PartialEq)]
enum Course {
    /// No contact record here: this genesis, checked, is taken. It is a
    /// new space, or the one the inviter's record names, which this device
    /// may hold already.
    Take(Vec<u8>),
    /// Two contacts reaching each other again, in the space they share:
    /// the inviter sent its genesis, and there is nothing to take.
    Again(SpaceId),
    /// This person has the inviter as a contact and was sent the genesis
    /// of another space: nothing new is taken, and the inviter is answered
    /// with the genesis of the space this person's record names.
    SendBack(SpaceId),
    /// Nothing is made, for this reason.
    Nothing(&'static str),
}

/// The genesis carries the answer (`contact.md#reaching-a-contact-again`):
/// a side with no contact record takes the genesis it is given; one with a
/// record takes nothing new, and answers a genesis of another space with
/// the genesis of its own record's space. `space_of` reads the space a
/// genesis begins. `done` in place of a genesis is what software from
/// before the genesis carried the answer sends a contact.
fn course(
    answer: Option<ContactMessage>,
    shared: Option<SpaceId>,
    space_of: impl Fn(&[u8]) -> Option<SpaceId>,
) -> Course {
    match (answer, shared) {
        (Some(ContactMessage::Genesis(genesis)), None) => Course::Take(genesis),
        (Some(ContactMessage::Genesis(genesis)), Some(space)) => {
            match space_of(&genesis) == Some(space) {
                true => Course::Again(space),
                false => Course::SendBack(space),
            }
        }
        (Some(ContactMessage::Done), Some(space)) => Course::Again(space),
        (Some(ContactMessage::Done), None) => Course::Nothing(
            "they already have you as a contact, though you do not have them; nothing was made",
        ),
        _ => Course::Nothing("they did not go on"),
    }
}

/// The exchange of an invitation, on the invitee's side: `Some` with the
/// name this person already had for them, when it reached a contact again.
async fn accept_exchange(
    d: &Arc<Daemon>,
    s: &Session,
    me: [u8; 32],
    invitation: &Invitation,
    petname: &str,
    regard: Regard,
    met: &account::Met,
) -> anyhow::Result<Option<String>> {
    let proven = s.peer_identity().map(|p| p.identity);
    anyhow::ensure!(
        proven == Some(invitation.inviter),
        "the device at that address is not the one who invited you"
    );
    let mut st = s.open_stream(Service::CONTACT, Priority::Interactive)?;
    let known = known(d, &invitation.inviter);
    let hello = ContactMessage::Hello {
        identity: me,
        name: crate::names::my_name(d),
    };
    send(&mut st, &hello).await?;
    let answer = receive(&mut st).await?;
    let shared = known.as_ref().map(|k| k.space);
    let genesis = match course(answer, shared, |g| d.core().space_of_genesis(g)) {
        Course::Take(genesis) => genesis,
        Course::Again(_) => {
            let known = known.expect("a contact");
            return again_as_invitee(d, s, st, &invitation.inviter, known)
                .await
                .map(Some);
        }
        Course::SendBack(_) => {
            let known = known.expect("a contact");
            return send_back_as_invitee(d, s, st, &invitation.inviter, known)
                .await
                .map(Some);
        }
        // Without `done`: after a genesis it would tell them the contact
        // was recorded here.
        Course::Nothing(why) => anyhow::bail!(why),
    };
    let label = identity_log_label(&invitation.inviter);
    net::reconcile_as(d, s, label, Access::Other(invitation.inviter)).await?;
    anyhow::ensure!(
        proven_by_log(d, s, &invitation.inviter),
        "the device at that address is not the one who invited you"
    );
    // A new space, or the one the inviter's record names, which this
    // device may hold already.
    let taken = d
        .core()
        .take_relationship_back(&genesis, &invitation.inviter)?;
    let (space, back) = (taken.space, taken.had_them());
    d.invited_to(s, space);
    set_reach(d, &space, taken.held).await?;
    net::reconcile(d, s, space).await?;
    let suggested = invitation.name.as_deref();
    record_contact(
        d,
        &invitation.inviter,
        petname,
        suggested,
        &space,
        regard,
        Some(met),
        invitation.recovery_of.as_ref(),
    )?;
    match back {
        false => made_contact(d, &invitation.inviter, petname, suggested, None),
        true => reached(d, &invitation.inviter, petname),
    }
    mailbox::met(d, &space, &invitation.inviter);
    send(&mut st, &ContactMessage::Done).await?;
    st.shutdown().await?;
    remember(d, s);
    d.identity_changed();
    catch_up(d, &space);
    if !regard.trusted {
        let _ = tokio::time::timeout(DONE_WITHIN, receive(&mut st)).await;
        s.abandon();
    }
    Ok(back.then(|| petname.to_owned()))
}

/// Sets this person's reach node in a relationship space this exchange
/// made or took back: as two people who just met do, or, in one held
/// already, as at any time (`contact.md`, step 5).
async fn set_reach(d: &Arc<Daemon>, space: &SpaceId, held: bool) -> anyhow::Result<()> {
    if !held {
        return mailbox::on_meeting(d, space).await.map(drop);
    }
    if let Err(e) = mailbox::write_reach(d, space).await {
        tracing::debug!("setting the reach node in a space taken back: {e:#}");
    }
    Ok(())
}

/// The genesis of a space this device holds, as sent.
fn genesis_of(d: &Daemon, space: &SpaceId) -> Option<Vec<u8>> {
    let core = d.core();
    let sp = core.spaces.get(space)?.space.as_ref()?;
    sp.sealed(space).map(|g| g.encode())
}

/// What this person's contact record says of someone they already have as
/// a contact.
struct Known {
    /// The relationship space the two share (field 3).
    space: SpaceId,
    /// The name this person sees them as.
    petname: String,
    /// Whether this person's devices open sessions with theirs.
    connects: bool,
}

/// Whether this person already has `who` as a contact, and if so what the
/// record says.
fn known(d: &Daemon, who: &[u8; 32]) -> Option<Known> {
    let contacts = d.core().contacts();
    let c = contacts.iter().find(|c| c.identity == *who)?;
    Some(Known {
        space: c.space,
        petname: c.petname.clone(),
        connects: account::connects(&contacts, who),
    })
}

/// The invitee reaches a contact again (`contact.md#reaching-a-contact-again`):
/// their log, this person's reach node in the space they share, as it is
/// set at any time, and that space reconciled; then `done`. Nothing is made
/// and nobody is asked for a name. Gives the name this person has for them.
async fn again_as_invitee(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
) -> anyhow::Result<String> {
    let label = identity_log_label(them);
    net::reconcile_as(d, s, label, Access::Other(*them)).await?;
    anyhow::ensure!(
        proven_by_log(d, s, them),
        "the device at that address is not the one who invited you"
    );
    d.invited_to(s, known.space);
    if let Err(e) = mailbox::write_reach(d, &known.space).await {
        tracing::debug!("setting the reach node to reach a contact again: {e:#}");
    }
    net::reconcile(d, s, known.space).await?;
    send(&mut st, &ContactMessage::Done).await?;
    st.shutdown().await?;
    remember(d, s);
    d.identity_changed();
    catch_up(d, &known.space);
    reached(d, them, &known.petname);
    if !known.connects {
        let _ = tokio::time::timeout(DONE_WITHIN, receive(&mut st)).await;
        s.abandon();
    }
    Ok(known.petname)
}

/// The invitee has the inviter as a contact, and the inviter sent the
/// genesis of another space, a new one where it has lost them
/// (`contact.md#reaching-a-contact-again`): nothing new is taken, and the
/// inviter is answered, as `genesis`, with the genesis of the space this
/// person's record names, with this person's reach node there set first.
/// Once they say `done`, the space is reconciled, as in
/// [`again_as_invitee`]. Gives the name this person has for them.
async fn send_back_as_invitee(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
) -> anyhow::Result<String> {
    let label = identity_log_label(them);
    net::reconcile_as(d, s, label, Access::Other(*them)).await?;
    anyhow::ensure!(
        proven_by_log(d, s, them),
        "the device at that address is not the one who invited you"
    );
    let genesis = genesis_of(d, &known.space).ok_or_else(|| {
        anyhow::anyhow!("the space you share with them is not open here yet; nothing was made")
    })?;
    d.invited_to(s, known.space);
    if let Err(e) = mailbox::write_reach(d, &known.space).await {
        tracing::debug!("setting the reach node to reach a contact again: {e:#}");
    }
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let done = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    anyhow::ensure!(
        matches!(done, Ok(Ok(Some(ContactMessage::Done)))),
        "they did not take back the space you share; nothing was made"
    );
    net::reconcile(d, s, known.space).await?;
    let _ = st.shutdown().await;
    remember(d, s);
    d.identity_changed();
    catch_up(d, &known.space);
    reached(d, them, &known.petname);
    if !known.connects {
        s.abandon();
    }
    Ok(known.petname)
}

/// The inviter reaches a contact again: as [`again_as_invitee`], with the
/// genesis of the space its record names sent in place of a new one, and
/// the use counted once they say `done` too
/// (`contact.md#reaching-a-contact-again`). They hold it, or take it back
/// where they have lost this person. Any other answer, their own space's
/// genesis above all, is not taken: nothing is made.
async fn again_as_inviter(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
    using: Using<'_>,
    genesis: Vec<u8>,
) -> anyhow::Result<()> {
    d.invited_to(s, known.space);
    if let Err(e) = mailbox::write_reach(d, &known.space).await {
        tracing::debug!("setting the reach node to reach a contact again: {e:#}");
    }
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let done = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    if !matches!(done, Ok(Ok(Some(ContactMessage::Done)))) {
        tracing::info!(
            "{} ({}) used an invitation and did not take the space the two share; nothing was \
             made",
            known.petname,
            short(them)
        );
        return Ok(());
    }
    if let Err(e) = net::reconcile(d, s, known.space).await {
        tracing::debug!("reconciling a relationship reached again: {e:#}");
    }
    if let Err(e) = invitation_used(d, s, them) {
        tracing::debug!("counting an invitation's use: {e:#}");
    }
    drop(using);
    d.invitation_finished(s);
    remember(d, s);
    d.identity_changed();
    catch_up(d, &known.space);
    reached(d, them, &known.petname);
    if !known.connects {
        let _ = st.shutdown().await;
        s.abandon();
    }
    Ok(())
}

/// Tells whoever watches on this device that this person reached `who`
/// again (`reached`), and the log.
fn reached(d: &Daemon, who: &[u8; 32], name: &str) {
    tracing::info!("reached {name} ({}) again", short(who));
    d.tell(crate::api::Event::Reached(crate::api::Reached {
        identity: crate::api::short_id(who),
        name: name.to_owned(),
    }));
}

/// Whether the device at the other end of `s` is one of `who`'s, by that
/// person's own log. Until it is, `who` is only what the device said.
fn proven_by_log(d: &Daemon, s: &Session, who: &[u8; 32]) -> bool {
    let key = s.peer_identity().map(|p| p.signing_key);
    key.is_some_and(|key| d.core().has_device(who, &key, &s.peer_static()))
}

/// Announces a new contact's space. A session counts as a contact's only
/// from here on, so anything written since the contact was recorded was
/// told to no one.
fn catch_up(d: &Arc<Daemon>, space: &SpaceId) {
    d.notify(*space, Vec::new(), &Default::default());
}

/// Keeps where a new contact's device is. Over UDP a session's address is the
/// one it listens on; over TCP it is a port of the moment, and says nothing.
fn remember(d: &Daemon, s: &Session) {
    let device = s.peer_identity().map(|p| p.signing_key);
    if let (Some(device), Some(CarrierKind::Udp), Some(addr)) =
        (device, s.carrier(), s.remote_addr())
    {
        d.learn_addr(&device, addr);
    }
}

/// Serves the `contact` service, for a session opened with an invitation.
pub async fn serve(d: &Arc<Daemon>, s: &Session, mut st: Stream) -> anyhow::Result<()> {
    let them = match d.classify(s) {
        PeerKind::Inviting(them, _) => them,
        // A contact's device their log already names, with an invitation
        // of this person's: reaching each other again (D109).
        PeerKind::Contact(them, _) if d.invitation_of(s).is_some() => them,
        _ => {
            st.reset(0);
            return Ok(());
        }
    };
    if !d.exchange_begins(s) {
        s.abandon();
        return Ok(());
    }
    let Some(regard) = d.invitation_of(s) else {
        st.reset(0);
        return Ok(());
    };
    // Held until the exchange ends: two at once cannot both use one use.
    let Some(using) = take_a_use(d, s) else {
        s.abandon();
        return Ok(());
    };
    // A use is held only while something comes of it.
    let hello = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    let Ok(Ok(Some(ContactMessage::Hello { identity, name }))) = hello else {
        s.abandon();
        return Ok(());
    };
    anyhow::ensure!(identity == them, "not who the session says");
    // One made for someone, as an introduction's is, is theirs alone.
    let made_for = invitation_of_session(d, s);
    let bound = made_for.as_ref().and_then(|i| i.for_identity);
    let recovery_of = made_for.as_ref().and_then(|i| i.recovery_of);
    // Neither side of a recovery's relationship is the person recovered.
    if recovery_of == Some(them) {
        s.abandon();
        return Ok(());
    }
    if bound.is_some_and(|f| f != them) {
        s.abandon();
        return Ok(());
    }
    let label = identity_log_label(&them);
    net::reconcile_as(d, s, label, Access::Other(them)).await?;
    if !proven_by_log(d, s, &them) {
        s.abandon();
        return Ok(());
    }
    // Never a second relationship with someone this person already has:
    // the genesis of the space the two share, in place of a new one
    // (`contact.md#reaching-a-contact-again`).
    if let Some(known) = known(d, &them) {
        let Some(genesis) = genesis_of(d, &known.space) else {
            tracing::info!(
                "{} ({}) used an invitation, and the space the two share is not open here \
                 yet; nothing was made",
                known.petname,
                short(&them)
            );
            s.abandon();
            return Ok(());
        };
        return again_as_inviter(d, s, st, &them, known, using, genesis).await;
    }
    let (space, genesis) = d.core().create_relationship(&them)?;
    d.invited_to(s, space);
    let tokens = mailbox::on_meeting(d, &space).await?;
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let done = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    if let Ok(Ok(Some(ContactMessage::Genesis(shared)))) = done {
        // They have this person as a contact, and this person has lost
        // them: they answer with the genesis of the space their record
        // names, which is taken, and the space made here is forgotten.
        let taken = match d.core().take_relationship_back(&shared, &them) {
            Ok(taken) if taken.space != space => taken,
            Ok(_) => {
                s.abandon();
                return Ok(());
            }
            Err(e) => {
                tracing::info!(
                    "{name} ({}) answered with a space that is not one between the two: {e:#}",
                    short(&them)
                );
                s.abandon();
                return Ok(());
            }
        };
        mailbox::unmeet(d, &tokens).await;
        d.core().forget_space(&space);
        let shared = taken.space;
        d.invited_to(s, shared);
        set_reach(d, &shared, taken.held).await?;
        let made_by = record_of_session(d, s);
        let met = made_by.as_ref().and_then(|r| r.met.clone());
        let met = met.unwrap_or(account::Met {
            how: account::MET_MY_INVITATION,
            ..Default::default()
        });
        if let Err(e) = invitation_used(d, s, &them) {
            tracing::debug!("counting an invitation's use: {e:#}");
        }
        // An exchange of a moment ago may have recorded them meanwhile:
        // never a second record.
        let meant_for = made_by.and_then(|r| r.meant_for);
        let petname = match known(d, &them) {
            Some(k) => k.petname,
            None => {
                let petname = meant_for.clone().unwrap_or_else(|| name.clone());
                record_contact(
                    d,
                    &them,
                    &petname,
                    Some(&name),
                    &shared,
                    regard,
                    Some(&met),
                    recovery_of.as_ref(),
                )?;
                petname
            }
        };
        drop(using);
        send(&mut st, &ContactMessage::Done).await?;
        if let Err(e) = net::reconcile(d, s, shared).await {
            tracing::debug!("reconciling a relationship taken back: {e:#}");
        }
        mailbox::met(d, &shared, &them);
        d.invitation_finished(s);
        remember(d, s);
        d.identity_changed();
        catch_up(d, &shared);
        match taken.had_them() {
            true => reached(d, &them, &petname),
            false => made_contact(d, &them, &petname, Some(&name), meant_for),
        }
        if !regard.trusted {
            let _ = st.shutdown().await;
            s.abandon();
        }
        return Ok(());
    }
    if matches!(done, Ok(Ok(Some(ContactMessage::Done)))) {
        // They have recorded this person by now: whatever becomes of this
        // reconcile, they are recorded here too, or one side would know the
        // other and not the other way round. What it misses comes with the
        // next sync.
        if let Err(e) = net::reconcile(d, s, space).await {
            tracing::debug!("reconciling a new relationship: {e:#}");
        }
        // Read before the use is counted, which may end the invitation.
        let made_by = record_of_session(d, s);
        let met = made_by.as_ref().and_then(|r| r.met.clone());
        let met = met.unwrap_or(account::Met {
            how: account::MET_MY_INVITATION,
            ..Default::default()
        });
        // The use first: whoever sees them listed sees it used.
        if let Err(e) = invitation_used(d, s, &them) {
            tracing::debug!("counting an invitation's use: {e:#}");
        }
        // The name it was meant for, where there was one (D110); else
        // the one they suggest.
        let meant_for = made_by.and_then(|r| r.meant_for);
        let petname = meant_for.clone().unwrap_or_else(|| name.clone());
        record_contact(
            d,
            &them,
            &petname,
            Some(&name),
            &space,
            regard,
            Some(&met),
            recovery_of.as_ref(),
        )?;
        made_contact(d, &them, &petname, Some(&name), meant_for);
        // The account counts it now.
        drop(using);
        mailbox::met(d, &space, &them);
        d.invitation_finished(s);
        remember(d, s);
        d.identity_changed();
        catch_up(d, &space);
        tracing::info!("{name} ({}) is a contact now", short(&them));
        if !regard.trusted {
            let _ = st.shutdown().await;
            s.abandon();
        }
    }
    Ok(())
}

fn is_refused(d: &Daemon, who: &[u8; 32]) -> bool {
    let contacts = d.core().contacts();
    contacts.iter().any(|c| c.identity == *who && c.refused)
}

/// The node of this person's invitation that let `s` in.
fn record_of_session(d: &Daemon, s: &Session) -> Option<account::InvitationRecord> {
    let inv = invitation_of_session(d, s)?;
    let core = d.core();
    let space = core.account().and_then(|a| a.space.as_ref())?;
    let made = account::invitations(space.state());
    made.into_iter()
        .find(|i| Invitation::from_record(&i.invitation).is_ok_and(|x| x.secret == inv.secret))
}

/// Tells whoever watches on this device that an invitation made `who` a
/// contact (`new contact`), by the name recorded, with the name they suggest
/// and, on the inviter's device, whom it was meant for (D110).
fn made_contact(
    d: &Daemon,
    who: &[u8; 32],
    name: &str,
    suggested: Option<&str>,
    meant_for: Option<String>,
) {
    d.tell(crate::api::Event::NewContact(crate::api::NewContact {
        identity: crate::api::short_id(who),
        name: name.to_owned(),
        suggested: suggested.map(str::to_owned),
        meant_for,
    }));
}

#[allow(clippy::too_many_arguments)]
fn record_contact(
    d: &Arc<Daemon>,
    who: &[u8; 32],
    petname: &str,
    suggested: Option<&str>,
    space: &SpaceId,
    regard: Regard,
    met: Option<&account::Met>,
    recovery_of: Option<&[u8; 32]>,
) -> anyhow::Result<()> {
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let op = account::create_contact_for(who, petname, suggested, space, regard, met, recovery_of);
    d.write_and_push(&account, vec![op])?;
    // Just met: they will want to talk.
    d.rendezvous.use_contact(who);
    Ok(())
}

/// Changes how this person regards a contact. Only their own devices hear of
/// it, and the contact is told nothing.
///
/// Refusing someone answers with `reach`: the groups they are in where
/// this person's reach node names their hosts, each with its `name` and
/// `what` they can see there. They still read it, and software asks about
/// that as part of refusing, on this device, and nowhere else afterwards
/// (`hosts.md#telling-others-where-to-reach-you`): `group-reach` with
/// `share` false stops it in a group.
pub fn set(d: &Arc<Daemon>, who: Ref<'_>, setting: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let (key, value) = match setting {
        "trust" => (account::TRUSTED, true),
        "hosts-only" => (account::TRUSTED, false),
        "introductions" => (account::INTRODUCTIONS, true),
        "no-introductions" => (account::INTRODUCTIONS, false),
        "refuse" => (account::REFUSED, true),
        "unrefuse" => (account::REFUSED, false),
        _ => anyhow::bail!("{setting:?} is not a setting"),
    };
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(key, Some(value.into()))]);
    d.write_and_push(&account, ops)?;
    d.peers_changed();
    let mut reply = ContactReply::new();
    if setting == "refuse" {
        reply.reach = Some(crate::groups::naming_hosts_shown(
            &d.core(),
            &contact.identity,
        ));
    }
    Ok(reply)
}

/// The person says, in their relationship with a contact, whether the
/// contact may have where their hosts are: `name-hosts` names each host
/// of theirs (a host that cannot be reached now is named once it can),
/// and `no-hosts` empties the list. Nothing else writes a yes where the
/// list is empty, so this is how a list emptied before is filled.
pub async fn name_hosts(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    share: bool,
) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // an id given as bytes is named as the way by name held it, NUL first.
    anyhow::ensure!(!contact.refused, "you have refused {}", held(who));
    let named = if !share {
        mailbox::say_reach(d, &contact.space, false).await?;
        "none"
    } else {
        match mailbox::share_reach(d, &contact.space).await? {
            mailbox::Shared::Named => "named",
            mailbox::Shared::NoHost => "no host",
            mailbox::Shared::Waiting => "waiting",
        }
    };
    let mut reply = ContactReply::new();
    reply.named = Some(named.into());
    Ok(reply)
}

/// The person takes one host of theirs out of the relationship with a
/// contact (`no-host`, D75): the account records "not this host here",
/// so it does not name itself there again until they say `name-hosts`.
pub async fn no_host(d: &Arc<Daemon>, who: Ref<'_>, host: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let key = mailbox::host_by_name(d, host)?;
    let named = mailbox::take_out_host(d, &contact.space, &key).await?;
    let mut reply = ContactReply::new();
    reply.named = Some(if named { "taken out" } else { "not named" }.into());
    Ok(reply)
}

/// Changes what this person calls a contact. Only their own devices hear of
/// it, and the contact is told nothing. An empty name clears the petname:
/// the contact is then shown by the name they suggest, as theirs.
pub fn rename(d: &Arc<Daemon>, who: Ref<'_>, name: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let name = name.trim();
    if name.is_empty() {
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        // Empty, not absent: a release before this one reads a contact
        // without a petname as no contact at all.
        let ops = d
            .core()
            .contact_ops(&contact.identity, &[(account::PETNAME, Some("".into()))]);
        d.write_and_push(&account, ops)?;
        let c = find_ref(d, Ref::Typed(&hex::encode(&contact.identity[..8])))?;
        let mut reply = ContactReply::new();
        reply.name = Some(c.petname.clone());
        reply.own = Some(c.own);
        reply.suggested = c.suggested.clone();
        reply.picture = crate::names::picture(d, &c);
        return Ok(reply);
    }
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    // Two people with one name could be told apart only by their ids.
    let taken =
        d.core().contacts().into_iter().any(|c| {
            c.identity != contact.identity && c.petname.to_lowercase() == name.to_lowercase()
        });
    anyhow::ensure!(!taken, "you already call someone else {name:?}");
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PETNAME, Some(name.into()))]);
    d.write_and_push(&account, ops)?;
    let mut reply = ContactReply::new();
    reply.name = Some(name.to_owned());
    Ok(reply)
}

/// Lists a contact under another category, such as `Family`, which is the
/// folder their shared folder appears in.
pub fn set_category(d: &Arc<Daemon>, who: Ref<'_>, category: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let category = category.trim();
    anyhow::ensure!(!category.is_empty(), "a category cannot be empty");
    anyhow::ensure!(
        !category.contains('/') && category != "." && category != "..",
        "a category is a folder's name, so it cannot be {category:?}"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d.core().contact_ops(
        &contact.identity,
        &[(account::CATEGORY, Some(category.into()))],
    );
    d.write_and_push(&account, ops)?;
    let mut reply = ContactReply::new();
    reply.category = Some(category.to_owned());
    Ok(reply)
}

/// A `ref` as the way by name held it: text as typed, an id given as
/// bytes NUL first and in hex. Only for words kept to the byte
/// (DEVIATIONS.md, Old oddities kept).
pub(crate) fn held(who: Ref<'_>) -> String {
    match who {
        Ref::Id(id) => format!("{}{}", crate::api::EXACT, id.hex()),
        Ref::Typed(t) => t.to_owned(),
    }
}

/// Changes how this person regards a contact. Only their own devices hear of
/// it, and the contact is told nothing.
///
/// Refusing someone answers with `reach`: the groups they are in where
/// this person's reach node names their hosts, each with its `name` and
/// `what` they can see there. They still read it, and software asks about
/// that as part of refusing, on this device, and nowhere else afterwards
/// (`hosts.md#telling-others-where-to-reach-you`): `group-reach` with
/// `share` false stops it in a group.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_by_name(d: &Arc<Daemon>, who: &str, setting: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let (key, value) = match setting {
        "trust" => (account::TRUSTED, true),
        "hosts-only" => (account::TRUSTED, false),
        "introductions" => (account::INTRODUCTIONS, true),
        "no-introductions" => (account::INTRODUCTIONS, false),
        "refuse" => (account::REFUSED, true),
        "unrefuse" => (account::REFUSED, false),
        _ => anyhow::bail!("{setting:?} is not a setting"),
    };
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(key, Some(value.into()))]);
    d.write_and_push(&account, ops)?;
    d.peers_changed();
    if setting == "refuse" {
        let reach = crate::groups::naming_hosts_to_by_name(&d.core(), &contact.identity);
        return Ok(json!({"reach": reach}));
    }
    Ok(json!({}))
}

/// The person says, in their relationship with a contact, whether the
/// contact may have where their hosts are: `name-hosts` names each host
/// of theirs (a host that cannot be reached now is named once it can),
/// and `no-hosts` empties the list. Nothing else writes a yes where the
/// list is empty, so this is how a list emptied before is filled.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn name_hosts_by_name(d: &Arc<Daemon>, who: &str, share: bool) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    anyhow::ensure!(!contact.refused, "you have refused {who}");
    if !share {
        mailbox::say_reach(d, &contact.space, false).await?;
        return Ok(json!({"named": "none"}));
    }
    let shared = mailbox::share_reach(d, &contact.space).await?;
    Ok(json!({"named": match shared {
        mailbox::Shared::Named => "named",
        mailbox::Shared::NoHost => "no host",
        mailbox::Shared::Waiting => "waiting",
    }}))
}

/// The person takes one host of theirs out of the relationship with a
/// contact (`no-host`, D75): the account records "not this host here",
/// so it does not name itself there again until they say `name-hosts`.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn no_host_by_name(d: &Arc<Daemon>, who: &str, host: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let key = mailbox::host_by_name(d, host)?;
    let named = mailbox::take_out_host(d, &contact.space, &key).await?;
    Ok(json!({"named": if named { "taken out" } else { "not named" }}))
}

/// Changes what this person calls a contact. Only their own devices hear of
/// it, and the contact is told nothing. An empty name clears the petname:
/// the contact is then shown by the name they suggest, as theirs.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn rename_by_name(d: &Arc<Daemon>, who: &str, name: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let name = name.trim();
    if name.is_empty() {
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        // Empty, not absent: a release before this one reads a contact
        // without a petname as no contact at all.
        let ops = d
            .core()
            .contact_ops(&contact.identity, &[(account::PETNAME, Some("".into()))]);
        d.write_and_push(&account, ops)?;
        let c = find_by_name(d, &hex::encode(&contact.identity[..8]))?;
        return Ok(Json::Object(crate::names::shown_by_name(d, &c)));
    }
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    // Two people with one name could be told apart only by their ids.
    let taken =
        d.core().contacts().into_iter().any(|c| {
            c.identity != contact.identity && c.petname.to_lowercase() == name.to_lowercase()
        });
    anyhow::ensure!(!taken, "you already call someone else {name:?}");
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PETNAME, Some(name.into()))]);
    d.write_and_push(&account, ops)?;
    Ok(json!({"name": name}))
}

/// Lists a contact under another category, such as `Family`, which is the
/// folder their shared folder appears in.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_category_by_name(d: &Arc<Daemon>, who: &str, category: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let category = category.trim();
    anyhow::ensure!(!category.is_empty(), "a category cannot be empty");
    anyhow::ensure!(
        !category.contains('/') && category != "." && category != "..",
        "a category is a folder's name, so it cannot be {category:?}"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d.core().contact_ops(
        &contact.identity,
        &[(account::CATEGORY, Some(category.into()))],
    );
    d.write_and_push(&account, ops)?;
    Ok(json!({"category": category}))
}

async fn send(st: &mut Stream, m: &ContactMessage) -> anyhow::Result<()> {
    st.send_message(&Value::Record(m.to_record())).await?;
    Ok(())
}

async fn receive(st: &mut Stream) -> anyhow::Result<Option<ContactMessage>> {
    let Some(v) = st.recv_message_max(MAX_MESSAGE).await? else {
        return Ok(None);
    };
    let r = v
        .as_record()
        .ok_or_else(|| anyhow::anyhow!("not a record"))?;
    ContactMessage::from_record(r)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("not a contact message"))
}

/// This person's contacts, as a window shows them; with `all`, those they
/// refused too.
pub fn list(d: &Daemon, all: bool) -> crate::api::ContactsReply {
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let everyone = d.core().contacts();
    let group_names: Vec<(SpaceId, String)> = {
        let core = d.core();
        let spaces = core.spaces.iter();
        spaces
            .filter_map(|(id, h)| {
                let sp = h.space.as_ref()?;
                (sp.profile() == cardinal_space::group::GROUP)
                    .then(|| (*id, cardinal_space::group::name(sp)))
            })
            .collect()
    };
    let contacts = everyone
        .iter()
        // a recovery's relationship is no contact (`guardians.rs`)
        .filter(|c| c.recovery_of.is_none())
        .filter(|c| all || !c.refused)
        .map(|c| {
            let recovered = recovered_note(d, &c.identity, &c.petname);
            crate::api::Contact {
                recovered_seen: recovered.as_ref().and_then(|r| r.seen),
                recovered_new_guardians: recovered.as_ref().map(|r| r.new_guardians),
                recovered_delay: recovered.as_ref().map(|r| r.delay),
                recovered: recovered.map(|r| r.text),
                met: c.met.as_ref().map(|m| met_of(m, &everyone, &group_names)),
                identity: crate::api::short_id(&c.identity),
                trusted: c.regard.trusted,
                introductions: c.regard.introductions,
                refused: c.refused,
                category: c.category.clone(),
                connected: connected.contains(&c.identity),
                relayed: relayed.contains(&c.identity),
                nearby: near.contains(&c.identity),
                unreadable: unreadable(d, c),
                name: c.petname.clone(),
                own: c.own,
                suggested: c.suggested.clone(),
                picture: crate::names::picture(d, c),
            }
        })
        .collect();
    crate::api::ContactsReply {
        contacts,
        // the page says
        more: false,
        next: None,
    }
}

/// That this software cannot check a contact's identity, where it cannot
/// (D112); else what is said of the first of a contact's devices that sent
/// what this device cannot read, or could not read it (`unreadable.rs`),
/// if one did.
fn unreadable(d: &Daemon, c: &ContactRecord) -> Option<String> {
    let keys: Vec<[u8; 32]> = {
        let core = d.core();
        let o = core.others.get(&c.identity)?;
        let st = o.log.state();
        // A log this software cannot check (D112): said so, by name.
        if st.unknown_base.is_some() {
            return Some(cannot_check(&c.petname));
        }
        st.keys.values().map(|k| k.key).collect()
    };
    let name = format!("One of {}'s devices", c.petname);
    keys.iter()
        .find_map(|k| d.unreadable.of(k, &name))
        .map(|u| u.says)
}

/// What is said of a contact whose identity log names a base this software
/// does not know (`evolution.md#a-base-a-device-does-not-know`).
pub(crate) fn cannot_check(name: &str) -> String {
    format!("Update to check {name}'s identity")
}

/// What a contact's software says of someone recovered by guardians
/// (`identity.md#what-a-recovery-does`, D79), if their log shows a recovery
/// in effect: the text, the day this device first saw the policy it was
/// decided under, and whether it first saw that policy together with the
/// recovery, when there is no day to give and the person is to be checked
/// with another way (designer, ASK 8 = b).
pub(crate) struct Recovered {
    pub text: String,
    pub seen: Option<u64>,
    pub new_guardians: bool,
    /// The guardians' delay, in seconds, as the policy gives it.
    pub delay: u64,
}

fn recovered_note(d: &Daemon, who: &[u8; 32], name: &str) -> Option<Recovered> {
    let core = d.core();
    let log = &core.others.get(who)?.log;
    let st = log.state();
    let r = log
        .recoveries()
        .into_iter()
        .find(|r| st.in_effect.contains(&r.entry))?;
    let p = log.policy(&r.policy)?;
    let secs = p.delay;
    let delay = crate::guardians::delay_text(secs);
    let seen = first_seen(d, &r.policy);
    Some(match seen {
        Some(Seen {
            at,
            with_recovery: false,
        }) => Recovered {
            text: format!(
                "was recovered by guardians they had chosen by {} (UTC), after {delay}. If \
                 in doubt, check with them in person.",
                day_text(at)
            ),
            seen: Some(at),
            new_guardians: false,
            delay: secs,
        },
        _ => Recovered {
            text: format!(
                "was recovered by guardians, after {delay}. These guardians were new to this \
                 device when the recovery came. Check with {name} another way."
            ),
            seen: None,
            new_guardians: true,
            delay: secs,
        },
    })
}

/// When this device first saw a recovery policy of a contact's, and
/// whether a recovery under it came with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Seen {
    at: u64,
    #[serde(default)]
    with_recovery: bool,
}

/// What `seen-policies.json` holds, by policy in hex: a record, or, as
/// written before, the time alone.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Kept {
    Seen(Seen),
    At(u64),
}

fn seen_policies(d: &Daemon) -> std::collections::BTreeMap<String, Seen> {
    let path = d.paths.home.join("seen-policies.json");
    read_seen(&std::fs::read(path).unwrap_or_default())
}

fn read_seen(bytes: &[u8]) -> std::collections::BTreeMap<String, Seen> {
    let read: std::collections::BTreeMap<String, Kept> =
        serde_json::from_slice(bytes).unwrap_or_default();
    read.into_iter()
        .map(|(k, v)| {
            let seen = match v {
                Kept::Seen(s) => s,
                Kept::At(at) => Seen {
                    at,
                    with_recovery: false,
                },
            };
            (k, seen)
        })
        .collect()
}

/// When this device first saw each recovery policy of its contacts
/// (`seen-policies.json`): identity entries carry no time, so this is the
/// date a contact's software can give for one (`identity.md`).
fn first_seen(d: &Daemon, policy: &[u8; 32]) -> Option<Seen> {
    seen_policies(d).get(&hex::encode(policy)).copied()
}

/// Notes when this device first saw `who`'s current recovery policy, and
/// those their recoveries act under; and, for each, whether a recovery
/// under it was in their log already then.
pub(crate) fn note_policies(d: &Daemon, who: &[u8; 32]) {
    let path = d.paths.home.join("seen-policies.json");
    let mut m = seen_policies(d);
    let (policies, recovered): (Vec<[u8; 32]>, Vec<[u8; 32]>) = {
        let core = d.core();
        let Some(o) = core.others.get(who) else {
            return;
        };
        let under: Vec<[u8; 32]> = o.log.recoveries().into_iter().map(|r| r.policy).collect();
        let all = o
            .log
            .current_policy()
            .map(|p| p.entry)
            .into_iter()
            .chain(under.iter().copied())
            .collect();
        (all, under)
    };
    let mut changed = false;
    for p in policies {
        if let std::collections::btree_map::Entry::Vacant(v) = m.entry(hex::encode(p)) {
            v.insert(Seen {
                at: now_ms(),
                with_recovery: recovered.contains(&p),
            });
            changed = true;
        }
    }
    if changed {
        let bytes = serde_json::to_vec(&m).unwrap_or_default();
        let _ = crate::paths::write_private(&path, &bytes, 0o600);
    }
}

/// A day, as `2026-11-21`, in UTC.
fn day_text(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}")
}

/// How two people met, as a window shows it.
fn met_of(
    m: &account::Met,
    contacts: &[ContactRecord],
    groups: &[(SpaceId, String)],
) -> crate::api::Met {
    let how = match m.how {
        account::MET_THEIR_INVITATION => "their invitation",
        account::MET_MY_INVITATION => "your invitation",
        account::MET_INTRODUCED => "introduced",
        // 4, their front door, is retired (D103)
        _ => "unknown",
    };
    let by = m.introducer.map(|i| {
        let c = contacts.iter().find(|c| c.identity == i);
        c.map_or_else(|| account::short_key(&i), |c| c.petname.clone())
    });
    let group = m.group.and_then(|g| {
        groups
            .iter()
            .find(|(id, _)| *id == g)
            .map(|(_, n)| n.clone())
    });
    crate::api::Met {
        by,
        group,
        how: how.into(),
        via: m.via.clone(),
    }
}

/// The contact `who` names: typed, by what this person calls them or the
/// id `contacts` gives them; as bytes, by that id or their identity whole,
/// and never by a name.
pub(crate) fn find(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    find_ref(d, crate::api::reference(who))
}

/// [`find`], by a `ref` as it came.
pub(crate) fn find_ref(d: &Daemon, asked: Ref<'_>) -> anyhow::Result<ContactRecord> {
    let w = match asked {
        Ref::Typed(t) => t.to_lowercase(),
        Ref::Id(_) => String::new(),
    };
    let mut contacts = d.core().contacts();
    // a recovery's relationship is no contact (`guardians.rs`)
    contacts.retain(|c| c.recovery_of.is_none());
    let named = |c: &ContactRecord| match asked {
        Ref::Id(_) => asked.is_id(&c.identity),
        Ref::Typed(_) => c.petname.to_lowercase() == w || hex::encode(&c.identity[..8]) == w,
    };
    let mut found = contacts.into_iter().filter(named);
    let who = asked.to_string();
    let contact = found
        .next()
        .ok_or_else(|| anyhow::anyhow!("no contact called {who:?}"))?;
    // A name is what someone suggested, and it may be a name already here.
    // Two nodes for one identity, made at once on two devices, are one
    // contact.
    anyhow::ensure!(
        found.all(|c| c.identity == contact.identity),
        "more than one contact is called {who:?}: give their id instead"
    );
    Ok(contact)
}

/// The contact called `who`, unless this person has refused them.
/// A contact this person turns to, by what they call them: they are in use
/// from now on (`sync.md#neighbours`), and so looked for.
pub(crate) fn listed(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    let contact = find(d, who)?;
    anyhow::ensure!(!contact.refused, "you have refused {who}");
    d.rendezvous.use_contact(&contact.identity);
    Ok(contact)
}

/// [`listed`], by a `ref` as it came.
pub(crate) fn listed_ref(d: &Daemon, who: Ref<'_>) -> anyhow::Result<ContactRecord> {
    let contact = find_ref(d, who)?;
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // an id given as bytes is named as the way by name held it, NUL first.
    let held = match who {
        Ref::Id(id) => format!("{}{}", crate::api::EXACT, id.hex()),
        Ref::Typed(t) => t.to_owned(),
    };
    anyhow::ensure!(!contact.refused, "you have refused {held}");
    d.rendezvous.use_contact(&contact.identity);
    Ok(contact)
}

/// Writes a message to a contact.
pub async fn say(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    text: &str,
    reply_to: Option<Ref<'_>>,
    attach: &[String],
) -> anyhow::Result<crate::api::SayReply> {
    let contact = listed_ref(d, who)?;
    let to = match reply_to {
        Some(id) => Some(message_in(d, &contact, id)?.id),
        None => None,
    };
    let attachments = encode_attachments(d, &contact.space, attach).await?;
    let space = contact.space;
    let conversation = {
        let core = d.core();
        core.spaces
            .get(&space)
            .and_then(|h| h.space.as_ref())
            .and_then(relationship::conversation)
    };
    let conversation = conversation.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let mut ops = vec![relationship::create_with(
        conversation,
        text,
        to,
        &attachments,
    )];
    ops.extend(relationship::shared_files(&attachments, Some(now_ms())));
    d.write_and_push(&space, ops)?;
    confirm(d, space, contact.identity);
    Ok(crate::api::SayReply {
        reachable: Some(reachable(d, &contact, text) && attachments.is_empty()),
    })
}

/// What kind of file a name says it is, by its ending.
pub(crate) fn media_type(name: &str) -> &'static str {
    let ending = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ending.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("heic") => "image/heic",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("ogg" | "opus") => "audio/ogg",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Encodes files to attach to a message, with the key of the space's current
/// epoch, so only those in the space can read them.
pub(crate) async fn encode_attachments(
    d: &Arc<Daemon>,
    space: &SpaceId,
    paths: &[String],
) -> anyhow::Result<Vec<relationship::Attachment>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let secret = {
        let core = d.core();
        let open = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
        let epoch = open.current_epoch();
        let key = epoch.and_then(|e| open.keyring().get(&e));
        let key = key.ok_or_else(|| anyhow::anyhow!("that space has no key yet"))?;
        ConvergenceSecret::from_epoch_key(key.bytes())
    };
    let (d, paths) = (d.clone(), paths.to_vec());
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for p in &paths {
            let path = std::path::Path::new(p);
            let mut file =
                std::fs::File::open(path).map_err(|e| anyhow::anyhow!("cannot read {p}: {e}"))?;
            anyhow::ensure!(file.metadata()?.is_file(), "{p} is not a file");
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let name = name.ok_or_else(|| anyhow::anyhow!("{p} has no name"))?;
            let mut w = BlobWriter::new(&secret, &*d.store);
            std::io::copy(&mut file, &mut w)?;
            let (blob, _) = w.finish()?;
            out.push(relationship::Attachment {
                media_type: media_type(&name).to_owned(),
                name,
                blob: blob.to_record(),
            });
        }
        Ok(out)
    })
    .await?
}

/// Writes a whole blob to `out`, and says how much.
pub(crate) fn write_out<S: cardinal_blob::ObjectStore, F: cardinal_blob::Fetch>(
    reader: &mut BlobReader<'_, S, F>,
    out: &mut std::fs::File,
) -> anyhow::Result<u64> {
    use std::io::Write;
    let size = reader.size();
    let mut at = 0u64;
    while at < size {
        let piece = match reader.read_range(at, 1 << 20) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                anyhow::bail!("part of it could not be fetched; try again when they are online")
            }
            Err(e) => {
                tracing::debug!("reading an attachment: {e}");
                anyhow::bail!("part of it could not be fetched; try again when they are online")
            }
        };
        out.write_all(&piece)?;
        at += piece.len() as u64;
    }
    Ok(size)
}

/// Saves a file attached to a message at `to`, fetching from this person's
/// devices and the contact's whatever is not here. Nothing is left at `to`
/// unless all of it arrived.
pub async fn save_attachment(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    id: Ref<'_>,
    index: usize,
    to: &str,
) -> anyhow::Result<crate::api::SaveReply> {
    let contact = listed_ref(d, who)?;
    let m = message_in(d, &contact, id)?;
    let a = m.attachments.get(index);
    let a = a.ok_or_else(|| anyhow::anyhow!("that message has no such attachment"))?;
    let blob = BlobRef::from_record(&a.blob)
        .map_err(|_| anyhow::anyhow!("that attachment cannot be read"))?;
    let shown = to.to_owned();
    let to = std::path::PathBuf::from(to);
    let (d, them) = (d.clone(), contact.identity);
    let written = to.clone();
    let size = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
        let fetch = crate::fetch::Fetcher::from_contact(&d, Priority::Interactive, them);
        let mut reader = BlobReader::new(&*d.store, &fetch, blob);
        write_new(&written, |out| write_out(&mut reader, out))
    })
    .await??;
    Ok(crate::api::SaveReply { path: shown, size })
}

/// Writes a new file at `to` with what `fill` writes. It is written beside,
/// as `to.part`, and gone again whatever happens: nothing that was there is
/// touched, and nothing is followed.
pub(crate) fn write_new(
    to: &std::path::Path,
    fill: impl FnOnce(&mut std::fs::File) -> anyhow::Result<u64>,
) -> anyhow::Result<u64> {
    anyhow::ensure!(!to.exists(), "{} is there already", to.display());
    let mut part = to.to_path_buf().into_os_string();
    part.push(".part");
    let part = std::path::PathBuf::from(part);
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part)?;
    let wrote = fill(&mut out).and_then(|size| {
        out.sync_all()?;
        // A link, unlike a rename, will not replace a file that came to
        // be there meanwhile.
        match std::fs::hard_link(&part, to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                anyhow::bail!("{} is there already", to.display())
            }
            // No hard links here (Android's app storage): a rename, if
            // nothing is in the way.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
                ) =>
            {
                anyhow::ensure!(!to.exists(), "{} is there already", to.display());
                std::fs::rename(&part, to)?;
            }
            Err(e) => anyhow::bail!("cannot save it at {}: {e}", to.display()),
        }
        Ok(size)
    });
    let _ = std::fs::remove_file(&part);
    wrote
}

/// The id of a message a `ref` names: 16 bytes, given as bytes or typed
/// in hex.
pub(crate) fn message_id(id: Ref<'_>) -> Option<[u8; 16]> {
    let b = match id {
        Ref::Typed(t) => hex::decode(t).ok()?,
        Ref::Id(given) => given.bytes()?.into_owned(),
    };
    b.try_into().ok()
}

/// A message in the conversation with a contact, by the id `messages` gives.
fn message_in(
    d: &Daemon,
    contact: &ContactRecord,
    id: Ref<'_>,
) -> anyhow::Result<relationship::Message> {
    let id = message_id(id).ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let core = d.core();
    let open = core
        .spaces
        .get(&contact.space)
        .and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let found = all.into_iter().find(|m| m.id == id);
    found.ok_or_else(|| anyhow::anyhow!("there is no such message"))
}

/// A message of this person's own in the conversation with `who`: only that
/// can be changed or taken back, which the space itself holds to as well.
fn own_message(
    d: &Daemon,
    who: Ref<'_>,
    id: Ref<'_>,
) -> anyhow::Result<(ContactRecord, relationship::Message)> {
    let contact = listed_ref(d, who)?;
    let m = message_in(d, &contact, id)?;
    anyhow::ensure!(
        Some(m.author) == d.core().identity.as_ref().map(|i| i.id()),
        "only what you wrote can be changed"
    );
    Ok((contact, m))
}

/// Changes what a message of this person's says.
pub fn edit_message(d: &Arc<Daemon>, who: Ref<'_>, id: Ref<'_>, text: &str) -> anyhow::Result<()> {
    let (contact, m) = own_message(d, who, id)?;
    anyhow::ensure!(!text.trim().is_empty(), "a message cannot be empty");
    let op = relationship::edit_message(m.id, text);
    d.write_and_push(&contact.space, vec![op])?;
    confirm(d, contact.space, contact.identity);
    Ok(())
}

/// Takes back a message of this person's. The other person may have read it
/// already, and the space's history keeps it.
pub fn delete_message(d: &Arc<Daemon>, who: Ref<'_>, id: Ref<'_>) -> anyhow::Result<()> {
    let (contact, m) = own_message(d, who, id)?;
    d.write_and_push(&contact.space, vec![SpaceOp::delete(m.id)])?;
    confirm(d, contact.space, contact.identity);
    Ok(())
}

/// The longest reaction: an emoji, or a few of them.
const MAX_REACTION: usize = 16;

/// Reacts to a message, replacing this person's reaction, or taking it away
/// with nothing.
pub fn react(d: &Arc<Daemon>, who: Ref<'_>, id: Ref<'_>, text: &str) -> anyhow::Result<()> {
    let contact = listed_ref(d, who)?;
    let m = message_in(d, &contact, id)?;
    let text = text.trim();
    anyhow::ensure!(
        text.chars().count() <= MAX_REACTION,
        "that is too long for a reaction"
    );
    let me = d.core().identity.as_ref().map(|i| i.id());
    // The one shown is the last of this person's (`reactions_of`); any
    // others, from devices apart, go when this one changes.
    let mine: Vec<&relationship::Reaction> = m
        .reactions
        .iter()
        .filter(|r| Some(r.author) == me)
        .collect();
    let mut ops: Vec<SpaceOp> = Vec::new();
    match (mine.last(), text.is_empty()) {
        (Some(_), true) => ops.extend(mine.iter().map(|r| SpaceOp::delete(r.id))),
        (Some(r), false) => {
            ops.extend(mine[..mine.len() - 1].iter().map(|r| SpaceOp::delete(r.id)));
            if r.text != text {
                ops.push(relationship::set_reaction(r.id, text));
            }
        }
        (None, true) => {}
        (None, false) => ops.push(relationship::create_reaction(m.id, text)),
    }
    if ops.is_empty() {
        return Ok(());
    }
    d.write_and_push(&contact.space, ops)?;
    confirm(d, contact.space, contact.identity);
    Ok(())
}

/// Reactions as a window shows them: each one once, with how many gave it
/// and whether this person did.
pub(crate) fn reactions_of(m: &relationship::Message, me: Option<[u8; 32]>) -> Vec<Reaction> {
    // One for each person, the last they gave, however many they wrote, and
    // no longer than this software lets anyone make one.
    let mut theirs: Vec<&relationship::Reaction> = Vec::new();
    for r in &m.reactions {
        match theirs.iter_mut().find(|x| x.author == r.author) {
            Some(x) => *x = r,
            None => theirs.push(r),
        }
    }
    let mut shown: Vec<(String, usize, bool)> = Vec::new();
    for r in theirs {
        let mine = Some(r.author) == me;
        let text: String = r.text.chars().take(MAX_REACTION).collect();
        match shown.iter_mut().find(|(t, ..)| *t == text) {
            Some((_, n, m)) => {
                *n += 1;
                *m |= mine;
            }
            None => shown.push((text, 1, mine)),
        }
    }
    shown
        .into_iter()
        .map(|(text, count, mine)| Reaction {
            text,
            count: count as u64,
            mine,
        })
        .collect()
}

/// A notice is not acknowledged, and a session that looks open may be gone, so
/// a message counts as with someone only once a reconcile with one of their
/// devices has gone through.
fn confirm(d: &Arc<Daemon>, space: SpaceId, member: [u8; 32]) {
    let d = d.clone();
    tokio::spawn(async move {
        // Just after two people meet, a session may still be settling.
        for _ in 0..CONFIRM_TRIES {
            for s in d.sessions_of(&member) {
                let mine = mailbox::written_here(&d, &space);
                if net::reconcile(&d, &s, space).await.is_ok() {
                    d.mailbox.mark_sent(&space, &member, &mine);
                    d.bump();
                    return;
                }
            }
            tokio::time::sleep(CONFIRM_AGAIN).await;
        }
    });
}

/// Whether something written now can get to a contact without the two
/// connecting: left at their host, or, if too long for that, fetched from
/// this person's.
fn reachable(d: &Daemon, contact: &ContactRecord, text: &str) -> bool {
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let hosted = me.is_some_and(|me| !core.reach_of(&contact.space, &me).is_empty());
    let theirs = !core.reach_of(&contact.space, &contact.identity).is_empty();
    contact.connects() || (theirs && (hosted || text.len() <= LEFT_AT_A_HOST))
}

/// The state of a message of this person's: `read` once their marker has
/// passed it, `waiting` until a reconcile or a deposit says it got somewhere,
/// else `sent`. Only what this device wrote can be waiting here: another
/// device of this person's is keeping count of its own.
fn state_of(read: bool, waiting: bool) -> &'static str {
    if read {
        "read"
    } else if waiting {
        "waiting"
    } else {
        "sent"
    }
}

/// How many of a conversation's messages, oldest first, come before the
/// message `before` names: its id, as bytes or typed in hex, or typed, the
/// start of one shown here (`interface.md`, Pages). One taken back since keeps
/// its place, so a page asked for after it is still the one before it.
pub(crate) fn upto(
    sp: &Space,
    all: &[relationship::Message],
    before: Option<Ref<'_>>,
) -> anyhow::Result<usize> {
    let Some(b) = before else {
        return Ok(all.len());
    };
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // text that is NUL and an id's hex once trimmed is taken as that id
    // given as bytes, as the way by name trimmed before it told them apart.
    let b = match b {
        Ref::Typed(t) => match t.trim().strip_prefix(crate::api::EXACT) {
            Some(h) => Ref::Id(crate::api::IdGiven::Hex(h)),
            None => b,
        },
        b => b,
    };
    let id: Option<NodeId> = match b {
        Ref::Id(given) => given.bytes().and_then(|v| <[u8; 16]>::try_from(&*v).ok()),
        Ref::Typed(t) => {
            let t = t.trim();
            let whole: Option<NodeId> = hex::decode(t).ok().and_then(|v| v.try_into().ok());
            whole.or_else(|| {
                let mut shown = all.iter().filter(|m| hex::encode(m.id).starts_with(t));
                match (shown.next(), shown.next()) {
                    (Some(m), None) if !t.is_empty() => Some(m.id),
                    _ => None,
                }
            })
        }
    };
    let place = id.and_then(|id| relationship::message_place(sp, &id));
    let place = place.ok_or_else(|| match b {
        Ref::Typed(t) => anyhow::anyhow!("there is no message {} here", t.trim()),
        Ref::Id(_) => anyhow::anyhow!("there is no message {b} here"),
    })?;
    Ok(relationship::before_place(sp, all, &place))
}

/// The conversation with a contact, oldest first: those before `before`,
/// if it names one. All of them: the request's page is cut from it.
pub fn messages(
    d: &Daemon,
    who: Ref<'_>,
    before: Option<Ref<'_>>,
) -> anyhow::Result<MessagesReply> {
    let contact = listed_ref(d, who)?;
    let (space, them) = (contact.space, contact.identity);
    let here = mailbox::written_here(d, &space);
    let unsent = d.mailbox.not_sent(&space, &them, here);
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let open = core.spaces.get(&space).and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let read = relationship::read_by(open, &them, &all);
    let upto = upto(open, &all, before)?;
    let messages: Vec<Message> = all
        .into_iter()
        .zip(read)
        .take(upto)
        .map(|(m, read)| {
            let mine = Some(m.author) == me;
            let state = mine.then(|| state_of(read, unsent.contains(&m.entry)).into());
            Message {
                id: m.id,
                mine,
                state,
                reply_to: m.reply_to,
                attachments: attachments_of(&m),
                edited: m.edited,
                reactions: reactions_of(&m, me),
                text: m.text,
                time: m.time,
                from: None,
                picture: None,
                read_by: None,
            }
        })
        .collect();
    Ok(MessagesReply {
        messages,
        group: None,
        name: None,
        // the page says
        more: false,
        next: None,
    })
}

/// The files that came with a message, as a conversation shows them.
pub(crate) fn attachments_of(m: &relationship::Message) -> Vec<Attachment> {
    m.attachments
        .iter()
        .map(|a| Attachment {
            name: a.name.clone(),
            r#type: a.media_type.clone(),
            size: BlobRef::from_record(&a.blob).map(|b| b.size).ok(),
        })
        .collect()
}

/// Whether one of a contact's devices is nearby: a direct session with it
/// runs on the local network now (D74). Never from a tag alone.
pub(crate) fn nearby(d: &Daemon, who: &[u8; 32]) -> bool {
    d.sessions_of(who).iter().any(|s| {
        !s.is_relayed()
            && s.remote_addr()
                .is_some_and(|a| crate::networks::on_local_link(a.ip()))
    })
}

/// What this person's reach node says in a relationship.
fn reach_summary(core: &Core, space: &SpaceId) -> crate::api::ContactReach {
    let t = core.telling(space);
    let names = core.device_names();
    let hosts = core.mailboxes();
    let named: Vec<String> = core
        .me()
        .map(|me| core.reach_of(space, &me))
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let device = hosts.iter().find(|(g, _)| *g.link_key.x25519() == r.host);
            match device {
                Some((_, key)) => names
                    .get(key)
                    .cloned()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| account::short_key(key)),
                None => hex::encode(&r.host[..4]),
            }
        })
        .collect();
    crate::api::ContactReach {
        shared: t.shared,
        waiting: t.waiting,
        said_no: t.said_no,
        named,
    }
}

/// Everyone this person talks to, the most recent first: what they last said
/// and how many messages from them are not yet read here.
pub fn conversations(d: &Daemon) -> crate::api::ConversationsReply {
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let contacts = core.contacts();
    let mut found: Vec<(Option<u64>, crate::api::Conversation)> = contacts
        .iter()
        .filter(|c| !c.refused && c.recovery_of.is_none())
        .map(|c| {
            let open = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
            let said = open.map(relationship::messages).unwrap_or_default();
            let read = core.read_here(&c.space, &said);
            let both = said.iter().zip(read);
            let unread = both.filter(|(m, read)| Some(m.author) != me && !read);
            let last = said.last();
            // The author's own clock: it may not pin them to the top.
            let when = last.and_then(|m| m.time).map(|t| t.min(now_ms()));
            let conversation = crate::api::Conversation {
                id: crate::api::short_id(&c.identity),
                trusted: c.regard.trusted,
                introductions: c.regard.introductions,
                connected: connected.contains(&c.identity),
                relayed: relayed.contains(&c.identity),
                nearby: near.contains(&c.identity),
                reach: reach_summary(&core, &c.space),
                unread: unread.count() as u64,
                last: last.map(|m| crate::api::Last {
                    from: None,
                    mine: Some(m.author) == me,
                    text: m.text.clone(),
                    time: m.time,
                }),
                name: c.petname.clone(),
                own: c.own,
                suggested: c.suggested.clone(),
                picture: crate::names::picture(d, c),
            };
            (when, conversation)
        })
        .collect();
    found.sort_by_key(|(when, _)| std::cmp::Reverse(*when));
    crate::api::ConversationsReply {
        conversations: found.into_iter().map(|(_, c)| c).collect(),
        // the page says
        more: false,
        next: None,
    }
}

/// Marks a conversation read up to its last message from the contact. Their
/// devices see the marker too (`profiles.md#relationship`), unless read
/// markers are off.
pub fn mark_read(d: &Arc<Daemon>, who: Ref<'_>) -> anyhow::Result<crate::api::MarkReadReply> {
    let contact = listed_ref(d, who)?;
    mark_read_in(d, &contact.space, &contact.petname)
}

/// Marks a space's conversation read up to its last message from anyone
/// else. With read markers on, that moves this person's marker, which
/// every member sees; off, it moves the position the account keeps,
/// which only their own devices see. Answers `marked` (a marker moved)
/// and `kept` (the private position moved).
pub(crate) fn mark_read_in(
    d: &Arc<Daemon>,
    space: &SpaceId,
    name: &str,
) -> anyhow::Result<crate::api::MarkReadReply> {
    let me = identity(d)?;
    let markers = crate::settings::read_markers_on(&d.core());
    let (op, account) = {
        let core = d.core();
        let open = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
        let all = relationship::messages(open);
        let read = core.read_here(space, &all);
        let new = all
            .iter()
            .zip(&read)
            .any(|(m, read)| m.author != me && !read);
        let theirs = all.iter().rposition(|m| m.author != me);
        match theirs {
            Some(at) if new && markers => {
                let last = all[at].id;
                let op = match relationship::read_marker(open, &me) {
                    Some(marker) => Some(relationship::set_read_marker(marker, last)),
                    None => relationship::conversation(open)
                        .map(|c| relationship::create_read_marker(c, last)),
                };
                (op.map(|op| (*space, vec![op])), false)
            }
            Some(at) if new => {
                let acc = core.account();
                let st = acc.and_then(|a| Some((a.id, a.space.as_ref()?.state())));
                let ops =
                    st.map(|(id, st)| (id, account::read_up_to_ops(st, space, name, &all[at].id)));
                (ops, true)
            }
            _ => (None, !markers),
        }
    };
    let moved = op.is_some();
    if let Some((target, ops)) = op {
        d.write_and_push(&target, ops)?;
    }
    if account {
        return Ok(crate::api::MarkReadReply {
            kept: moved,
            marked: false,
            why: Some("read markers are off: others do not see what you have read".into()),
        });
    }
    Ok(cardinal_interface::new!(crate::api::MarkReadReply {
        kept: false,
        marked: moved
    }))
}

/// A length of time in words, to the largest unit that matters.
pub(crate) fn span(t: Duration) -> String {
    let s = t.as_secs();
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min", s / 60),
        3600..=86_399 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} days", s / 86_400),
    }
}

/// What a reach node entry's endpoint is good for here: `None` if it is
/// tried, or else why not.
fn not_tried(e: &cardinal_space::grant::Endpoint) -> Option<&'static str> {
    match e.socket_addr() {
        Some(_) => None,
        None if e
            .host()
            .is_some_and(|h| h.parse::<std::net::IpAddr>().is_err()) =>
        {
            Some("a name: names are for the recovery sheet, and are not looked up")
        }
        None => Some("an address this version cannot use"),
    }
}

/// Whether an address works only on the network it belongs to.
fn local_only(a: &SocketAddr) -> bool {
    match a.ip() {
        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// What a reach node names, as this device sees it: each host, whose
/// device it is where it is theirs, and each address and whether it was
/// tried.
fn reach_seen(
    d: &Daemon,
    reach: &[relationship::Reach],
    theirs: &[([u8; 32], [u8; 32])],
) -> Vec<crate::api::ReachSeen> {
    let me = *d.keys.link.public_key().x25519();
    reach
        .iter()
        .map(|r| {
            let device = theirs
                .iter()
                .find(|(x, _)| *x == r.host)
                .map(|(_, k)| crate::api::short_id(k));
            let endpoints = r
                .endpoints
                .iter()
                .map(|e| {
                    let why = not_tried(e);
                    let local = e.socket_addr().is_some_and(|a| local_only(&a));
                    crate::api::EndpointSeen {
                        endpoint: e.to_string(),
                        tried: why.is_none(),
                        why_not: why.map(Into::into),
                        local,
                    }
                })
                .collect();
            crate::api::ReachSeen {
                host: crate::api::short_id(&r.host),
                device,
                this_device: r.host == me,
                session: d.session_kind(&r.host).is_some(),
                endpoints,
            }
        })
        .collect()
}

fn step(s: &crate::rendezvous::Step) -> crate::api::Step {
    crate::api::Step {
        at: s.at,
        ok: s.ok,
        text: s.text.clone(),
    }
}

/// Everything this device knows of reaching one contact, as
/// `contact-status` gives it: their devices and the sessions with them,
/// what their reach node says and what became of each address, how they
/// were last looked for, and what this person's own reach node tells them.
/// With `look`, looks for them first; with `at`, tries them there first.
/// `held` is `who` as an error names it.
pub async fn reaching(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    held: &str,
    look: bool,
    at: Option<SocketAddr>,
) -> anyhow::Result<crate::api::ContactStatusReply> {
    let c = find_ref(d, who)?;
    if let Some(addr) = at {
        // the ref as it was held by name: an id given as bytes, NUL first
        anyhow::ensure!(
            c.connects(),
            "you do not trust {held}, so your devices do not connect to theirs"
        );
        crate::rendezvous::try_at(d, c.identity, addr).await;
    } else if look && c.connects() {
        crate::rendezvous::reach_now(d, c.identity, c.space).await;
    }
    let (theirs, reach, mine, name_of, nearby) = {
        let core = d.core();
        let theirs: Vec<([u8; 32], [u8; 32])> = core
            .others
            .get(&c.identity)
            .map(|o| {
                let st = o.log.state();
                st.keys
                    .values()
                    .filter_map(|k| Some((*k.link_key.as_ref()?.x25519(), k.key)))
                    .collect()
            })
            .unwrap_or_default();
        let reach = core.reach_of(&c.space, &c.identity);
        let mine = core
            .me()
            .map(|me| core.reach_of(&c.space, &me))
            .unwrap_or_default();
        // Whether each gave the other a presence secret here (D74).
        let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
        let gives = |who: &[u8; 32]| {
            sp.is_some_and(|sp| !relationship::presence_of(sp.state(), who).is_empty())
        };
        let nearby = crate::api::Nearby {
            they_give_secret: gives(&c.identity),
            you_give_secret: core.me().is_some_and(|me| gives(&me)),
        };
        (theirs, reach, mine, core.device_names(), nearby)
    };
    let label = |x: &[u8; 32]| -> String {
        if let Some(k) = d.core().is_own_device(x) {
            return format!(
                "your {}",
                name_of
                    .get(&k)
                    .cloned()
                    .unwrap_or_else(|| account::short_key(&k))
            );
        }
        if reach.iter().any(|r| r.host == *x) {
            return "their host".into();
        }
        short(x)
    };
    let standing: HashSet<[u8; 32]> = crate::rendezvous::standing(d)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let their_device = d.unreadable_name(&PeerKind::Contact(c.identity, [0; 32]));
    let devices = theirs
        .iter()
        .map(|(x, k)| {
            let unreadable = d.unreadable.of(k, &their_device);
            let off = crate::api::SessionDevice {
                addr: None,
                bytes_received: None,
                bytes_sent: None,
                carrier: None,
                heard_ms_ago: None,
                kept_in_touch: standing.contains(k),
                key: crate::api::short_id(k),
                online: false,
                open_for_s: None,
                opened_by: None,
                packets_dropped: None,
                packets_lost: None,
                route: None,
                rtt_ms: None,
                they_see_you_at: None,
                through: None,
                unreadable,
                kept_alive_s: None,
                path: d.known.shown(k),
                neighbour: d.neighbours.is(k),
            };
            let Some((s, open_for)) = d.session_since(x) else {
                return off;
            };
            let st = s.stats();
            let relayed = s.is_relayed();
            crate::api::SessionDevice {
                online: true,
                route: Some(if relayed { "relay" } else { "direct" }.into()),
                carrier: d.session_carrier(x).map(Into::into),
                addr: (!relayed)
                    .then(|| s.remote_addr())
                    .flatten()
                    .map(|a| a.to_string()),
                through: d.relayed_through(x).map(|h| label(&h)),
                opened_by: Some(
                    if s.role() == cardinal_link::Role::Initiator {
                        "you"
                    } else {
                        "them"
                    }
                    .into(),
                ),
                open_for_s: Some(open_for.as_secs()),
                heard_ms_ago: Some(crate::control::clock::since(s.last_heard()).as_millis() as u64),
                rtt_ms: st.srtt.map(|t| t.as_millis() as u64),
                bytes_sent: Some(st.bytes_sent),
                bytes_received: Some(st.bytes_received),
                packets_lost: Some(st.packets_lost),
                packets_dropped: Some(st.packets_dropped),
                they_see_you_at: s.observed_addr().map(|a| a.to_string()),
                kept_alive_s: s.keepalive().map(|t| t.as_secs()),
                ..off
            }
        })
        .collect();
    let (looked, looking) = d.rendezvous.looked(&c.identity);
    let trail = d.rendezvous.trail(&c.identity);
    let in_use = d.rendezvous.in_use_left(&c.identity);
    let looked_for = if !c.connects() {
        "never: you do not trust them, so your devices reach them only through hosts"
    } else if in_use.is_some() {
        "while in use, every 30 s, until each of their devices has a session"
    } else {
        "now and then at the last address that worked, and every 30 s once you message or call them"
    };
    Ok(crate::api::ContactStatusReply {
        identity: crate::api::short_id(&c.identity),
        trusted: c.regard.trusted,
        introductions: c.regard.introductions,
        refused: c.refused,
        direct_sessions: c.connects(),
        devices,
        their_reach: reach_seen(d, &reach, &theirs),
        nearby,
        your_reach: reach_seen(d, &mine, &[]),
        in_use_for_s: in_use.map(|t| t.as_secs()),
        looked_for: looked_for.into(),
        look_every_s: crate::rendezvous::Rendezvous::look_every().as_secs(),
        looked_s_ago: looked.map(|t| t.as_secs()),
        looking,
        looks_without_session: trail.looks,
        looking_since: trail.looking_since,
        last_look: trail.look.iter().map(step).collect(),
        sessions: trail.events.iter().map(step).collect(),
        nearby_tries: trail.nearby.iter().map(step).collect(),
        router: crate::portmap::router(d),
        // who they are, as everywhere, but not their picture: this reply
        // is about reaching them and has no field for it
        name: c.petname.clone(),
        own: c.own,
        suggested: c.suggested.clone(),
        // the page says
        more: false,
        next: None,
    })
}

#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn reach_json(
    d: &Daemon,
    reach: &[relationship::Reach],
    theirs: &[([u8; 32], [u8; 32])],
) -> Vec<Json> {
    let me = *d.keys.link.public_key().x25519();
    reach
        .iter()
        .map(|r| {
            let device = theirs
                .iter()
                .find(|(x, _)| *x == r.host)
                .map(|(_, k)| hex::encode(&k[..8]));
            let endpoints: Vec<Json> = r
                .endpoints
                .iter()
                .map(|e| {
                    let why = not_tried(e);
                    let local = e.socket_addr().is_some_and(|a| local_only(&a));
                    json!({
                        "endpoint": e.to_string(),
                        "tried": why.is_none(),
                        "why_not": why,
                        "local": local,
                    })
                })
                .collect();
            json!({
                "host": hex::encode(&r.host[..8]),
                "device": device,
                "this_device": r.host == me,
                "session": d.session_kind(&r.host).is_some(),
                "endpoints": endpoints,
            })
        })
        .collect()
}

#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn step_json(s: &crate::rendezvous::Step) -> Json {
    json!({"at": s.at, "ok": s.ok, "text": s.text})
}

/// Everything this device knows of reaching one contact: their devices and
/// the sessions with them, what their reach node says and what became of
/// each address, how they were last looked for, and what this person's own
/// reach node tells them. With `look`, looks for them first. As main had
/// it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub async fn status(
    d: &Arc<Daemon>,
    who: &str,
    look: bool,
    at: Option<SocketAddr>,
) -> anyhow::Result<Json> {
    let c = find(d, who)?;
    if let Some(addr) = at {
        anyhow::ensure!(
            c.connects(),
            "you do not trust {who}, so your devices do not connect to theirs"
        );
        crate::rendezvous::try_at(d, c.identity, addr).await;
    } else if look && c.connects() {
        crate::rendezvous::reach_now(d, c.identity, c.space).await;
    }
    let (theirs, reach, mine, name_of, nearby) = {
        let core = d.core();
        let theirs: Vec<([u8; 32], [u8; 32])> = core
            .others
            .get(&c.identity)
            .map(|o| {
                let st = o.log.state();
                st.keys
                    .values()
                    .filter_map(|k| Some((*k.link_key.as_ref()?.x25519(), k.key)))
                    .collect()
            })
            .unwrap_or_default();
        let reach = core.reach_of(&c.space, &c.identity);
        let mine = core
            .me()
            .map(|me| core.reach_of(&c.space, &me))
            .unwrap_or_default();
        // Whether each gave the other a presence secret here (D74).
        let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
        let gives = |who: &[u8; 32]| {
            sp.is_some_and(|sp| !relationship::presence_of(sp.state(), who).is_empty())
        };
        let nearby = json!({
            "they_give_secret": gives(&c.identity),
            "you_give_secret": core.me().is_some_and(|me| gives(&me)),
        });
        (theirs, reach, mine, core.device_names(), nearby)
    };
    let label = |x: &[u8; 32]| -> String {
        if let Some(k) = d.core().is_own_device(x) {
            return format!(
                "your {}",
                name_of
                    .get(&k)
                    .cloned()
                    .unwrap_or_else(|| account::short_key(&k))
            );
        }
        if reach.iter().any(|r| r.host == *x) {
            return "their host".into();
        }
        short(x)
    };
    let standing: HashSet<[u8; 32]> = crate::rendezvous::standing(d)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let their_device = d.unreadable_name(&PeerKind::Contact(c.identity, [0; 32]));
    let devices: Vec<Json> = theirs
        .iter()
        .map(|(x, k)| {
            let unreadable = d.unreadable.json(k, &their_device);
            let Some((s, open_for)) = d.session_since(x) else {
                return json!({
                    "key": hex::encode(&k[..8]),
                    "online": false,
                    "kept_in_touch": standing.contains(k),
                    "neighbour": d.neighbours.is(k),
                    "path": d.known.json(k),
                    "unreadable": unreadable,
                });
            };
            let st = s.stats();
            let relayed = s.is_relayed();
            json!({
                "key": hex::encode(&k[..8]),
                "online": true,
                "kept_in_touch": standing.contains(k),
                "route": if relayed { "relay" } else { "direct" },
                "carrier": d.session_carrier(x),
                "addr": (!relayed).then(|| s.remote_addr()).flatten().map(|a| a.to_string()),
                "through": d.relayed_through(x).map(|h| label(&h)),
                "opened_by": if s.role() == cardinal_link::Role::Initiator { "you" } else { "them" },
                "open_for_s": open_for.as_secs(),
                "heard_ms_ago": crate::control::clock::since(s.last_heard()).as_millis() as u64,
                "rtt_ms": st.srtt.map(|t| t.as_millis() as u64),
                "bytes_sent": st.bytes_sent,
                "bytes_received": st.bytes_received,
                "packets_lost": st.packets_lost,
                "packets_dropped": st.packets_dropped,
                "they_see_you_at": s.observed_addr().map(|a| a.to_string()),
                "kept_alive_s": s.keepalive().map(|t| t.as_secs()),
                "neighbour": d.neighbours.is(k),
                "path": d.known.json(k),
                "unreadable": unreadable,
            })
        })
        .collect();
    let (looked, looking) = d.rendezvous.looked(&c.identity);
    let trail = d.rendezvous.trail(&c.identity);
    let in_use = d.rendezvous.in_use_left(&c.identity);
    let looked_for = if !c.connects() {
        "never: you do not trust them, so your devices reach them only through hosts"
    } else if in_use.is_some() {
        "while in use, every 30 s, until each of their devices has a session"
    } else {
        "now and then at the last address that worked, and every 30 s once you message or call them"
    };
    let mut v = json!({
        "identity": hex::encode(&c.identity[..8]),
        "trusted": c.regard.trusted,
        "introductions": c.regard.introductions,
        "refused": c.refused,
        "direct_sessions": c.connects(),
        "devices": devices,
        "their_reach": reach_json(d, &reach, &theirs),
        "nearby": nearby,
        "your_reach": reach_json(d, &mine, &[]),
        "in_use_for_s": in_use.map(|t| t.as_secs()),
        "looked_for": looked_for,
        "look_every_s": crate::rendezvous::Rendezvous::look_every().as_secs(),
        "looked_s_ago": looked.map(|t| t.as_secs()),
        "looking": looking,
        "looks_without_session": trail.looks,
        "looking_since": trail.looking_since,
        "last_look": trail.look.iter().map(step_json).collect::<Vec<_>>(),
        "sessions": trail.events.iter().map(step_json).collect::<Vec<_>>(),
        "nearby_tries": trail.nearby.iter().map(step_json).collect::<Vec<_>>(),
        "router": crate::portmap::status(d),
    });
    // Who they are, as everywhere, but not their picture: this reply is
    // about reaching them and has no field for it.
    let mut shown = crate::names::shown(d, &c);
    shown.remove("picture");
    if let Some(o) = v.as_object_mut() {
        o.extend(shown);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(at: Option<u64>, used: usize, cancelled: bool) -> Made {
        let addr: SocketAddr = "127.0.0.1:7171".parse().unwrap();
        let invitation =
            Invitation::new([1; 32], [2; 32], EndpointAddr::new(CarrierKind::Udp, addr));
        Made {
            record: account::InvitationRecord {
                met: None,
                node: [3; 16],
                entry: [4; 32],
                invitation: invitation.to_record(),
                regard: Regard::default(),
                cancelled,
                used,
                meant_for: None,
            },
            invitation,
            at,
        }
    }

    /// What `seen-policies.json` held before (the time alone) reads as a
    /// policy seen before any recovery; what it holds now says.
    #[test]
    fn seen_policies_read_as_written_before_and_now() {
        let m = read_seen(br#"{"aa": 5, "bb": {"at": 6, "with_recovery": true}}"#);
        assert_eq!(
            m["aa"],
            Seen {
                at: 5,
                with_recovery: false
            }
        );
        assert_eq!(
            m["bb"],
            Seen {
                at: 6,
                with_recovery: true
            }
        );
    }

    #[test]
    fn an_invitation_ends_when_used_cancelled_or_old() {
        let now = now_ms();
        assert!(made(Some(now), 0, false).outstanding());
        assert!(
            made(None, 0, false).outstanding(),
            "no clock is no reason to end it"
        );
        assert!(!made(Some(now), 1, false).outstanding());
        assert!(!made(Some(now), 0, true).outstanding());
        let old = now - INVITATION_LASTS - 1000;
        assert!(made(Some(old), 0, false).expired());
        assert!(!made(Some(old), 0, false).outstanding());
    }

    /// The genesis carries the answer (`contact.md#reaching-a-contact-again`):
    /// a side with no contact record takes it; one with a record takes
    /// nothing new, and answers another space's genesis with its own.
    #[test]
    fn a_contact_is_reached_again_and_never_made_twice() {
        let shared = [7; 32];
        let space_of = |g: &[u8]| Some([g[0]; 32]);
        let genesis = |n: u8| Some(ContactMessage::Genesis(vec![n, 2, 3]));
        assert_eq!(
            course(genesis(1), None, space_of),
            Course::Take(vec![1, 2, 3])
        );
        assert_eq!(
            course(genesis(7), None, space_of),
            Course::Take(vec![7, 2, 3])
        );
        assert_eq!(
            course(genesis(1), Some(shared), space_of),
            Course::SendBack(shared)
        );
        assert_eq!(
            course(genesis(7), Some(shared), space_of),
            Course::Again(shared)
        );
        assert_eq!(
            course(genesis(7), Some(shared), |_| None),
            Course::SendBack(shared),
            "a genesis this device cannot open is not of its space"
        );
        let done = || Some(ContactMessage::Done);
        assert_eq!(
            course(done(), Some(shared), space_of),
            Course::Again(shared)
        );
        assert!(matches!(
            course(done(), None, space_of),
            Course::Nothing(w) if w.contains("already have you")
        ));
        assert!(matches!(course(None, None, space_of), Course::Nothing(_)));
        assert!(matches!(
            course(None, Some(shared), space_of),
            Course::Nothing(_)
        ));
    }

    /// The next `reached` told on this device.
    async fn reached_by(
        told: &mut tokio::sync::broadcast::Receiver<crate::api::Event>,
    ) -> crate::api::Reached {
        loop {
            if let Ok(crate::api::Event::Reached(r)) = told.recv().await {
                return r;
            }
        }
    }

    /// Two people who are already each other's contacts take up a fresh
    /// invitation: they reach each other again, in the space they share,
    /// with no second one; both are told, and the use is counted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_contacts_reach_each_other_again_by_an_invitation() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo) = (&d[0], &d[1]);
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let first = accept(bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        assert_eq!((first.name.as_str(), first.again), ("Ana", None));
        let bo_id = bo.core().identity.as_ref().unwrap().id();
        let ana_id = ana.core().identity.as_ref().unwrap().id();
        for _ in 0..100 {
            if known(ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let shared = known(ana, &bo_id).expect("ana lists bo").space;
        assert_eq!(known(bo, &ana_id).unwrap().space, shared);
        let spaces = |x: &Arc<Daemon>| x.core().spaces.len();
        let before = (spaces(ana), spaces(bo));

        let (mut told_ana, mut told_bo) = (ana.notices.subscribe(), bo.notices.subscribe());
        let code = invite(ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let again = accept(bo, &code, Some("Other"), Regard::default(), met(), true)
            .await
            .unwrap();
        assert_eq!(
            (again.name.as_str(), again.again),
            ("Ana", Some(true)),
            "the name bo had for ana, and nothing asked"
        );
        let by_bo = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_bo))
            .await
            .expect("bo is told");
        assert_eq!(
            (by_bo.identity, by_bo.name.as_str()),
            (crate::api::short_id(&ana_id), "Ana")
        );
        let by_ana = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_ana))
            .await
            .expect("ana is told");
        assert_eq!(
            (by_ana.identity, by_ana.name.as_str()),
            (crate::api::short_id(&bo_id), "Me")
        );
        // one contact each, in the space they had, and no other made
        for (x, other) in [(ana, bo_id), (bo, ana_id)] {
            let contacts = x.core().contacts();
            let nodes: Vec<_> = contacts.iter().filter(|c| c.identity == other).collect();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].space, shared);
        }
        assert_eq!((spaces(ana), spaces(bo)), before, "no space was made");
        let used = invitations(ana).invitations;
        let fresh = used.iter().find(|i| i.name.as_deref() == Some("Someone"));
        assert_eq!(fresh.unwrap().used, 1, "the use is counted as any use is");
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// Two daemons that have met by an invitation, Ana's, and the space
    /// they share.
    async fn met_once() -> (Vec<tempfile::TempDir>, Arc<Daemon>, Arc<Daemon>, SpaceId) {
        let dirs = vec![tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo) = (d[0].clone(), d[1].clone());
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(
            &bo,
            &code,
            None,
            Regard::default(),
            their_invitation(),
            true,
        )
        .await
        .unwrap();
        let bo_id = bo.core().identity.as_ref().unwrap().id();
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let shared = known(&ana, &bo_id).expect("ana lists bo").space;
        (dirs, ana, bo, shared)
    }

    fn their_invitation() -> account::Met {
        account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        }
    }

    /// Opens an ordinary session from `from` to `to`, as a device dials a
    /// contact's, and waits until each has it as its session with the
    /// other. A session the other opened moments before, or an
    /// invitation's, may outlive it by the link's rule for two at once;
    /// it is dialled again until it is the one they keep.
    async fn open_ordinary(from: &Arc<Daemon>, to: &Arc<Daemon>) {
        use cardinal_link::{Admission, Role};
        let addr = to.endpoint.tcp_addr().unwrap();
        let link = to.endpoint.link_key().clone();
        let (from_key, to_key) = (*from.endpoint.link_key().x25519(), *link.x25519());
        for _ in 0..30 {
            if let Ok(s) = from.dial(|c| Target::new(addr, c, &link)).await {
                from.on_session(s.clone());
                for _ in 0..100 {
                    let theirs = to.session(&from_key).is_some_and(|t| {
                        t.handshake_hash() == s.handshake_hash()
                            && t.role() == Role::Responder
                            && t.admission() == Admission::Known
                    });
                    let ours = from
                        .session(&to_key)
                        .is_some_and(|m| m.handshake_hash() == s.handshake_hash());
                    if theirs && ours {
                        return;
                    }
                    if s.is_closed() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("no ordinary session from one to the other");
    }

    /// D109 with a session open between the two, opened moments before:
    /// the invitation's session is a second one between the same two
    /// devices, and it reaches the other again whoever invites, whatever
    /// the order of their keys, whether the open one is an ordinary
    /// session that either opened or the session of an invitation just
    /// taken up the other way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn contacts_with_a_session_open_reach_each_other_again() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let key = |x: &Arc<Daemon>| *x.endpoint.link_key().x25519();
        let (low, high) = match key(&ana) < key(&bo) {
            true => (&ana, &bo),
            false => (&bo, &ana),
        };
        let id = |x: &Arc<Daemon>| x.core().identity.as_ref().unwrap().id();
        let spaces = |x: &Arc<Daemon>| x.core().spaces.len();
        let before = (spaces(&ana), spaces(&bo));
        // (inviter, invitee, who opens an ordinary session first, if
        // anyone: without, the one open is the last case's invitation's,
        // the other way)
        let cases = [
            (low, high, Some(low)),
            (low, high, Some(high)),
            (high, low, Some(high)),
            (high, low, Some(low)),
            (low, high, None),
            (high, low, None),
            (low, high, None),
            (high, low, None),
        ];
        for (n, (inviter, invitee, opener)) in cases.into_iter().enumerate() {
            if let Some(opener) = opener {
                let other = if Arc::ptr_eq(opener, inviter) {
                    invitee
                } else {
                    inviter
                };
                open_ordinary(opener, other).await;
            }
            let code = invite(inviter, None, Some("Again"), Regard::default(), None)
                .unwrap()
                .code;
            let again = accept(
                invitee,
                &code,
                None,
                Regard::default(),
                their_invitation(),
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("case {n}: {e:#}"));
            assert_eq!(again.again, Some(true), "case {n}");
            for (x, y) in [(inviter, invitee), (invitee, inviter)] {
                let contacts = x.core().contacts();
                let nodes: Vec<_> = contacts.iter().filter(|c| c.identity == id(y)).collect();
                assert_eq!(nodes.len(), 1, "case {n}");
                assert_eq!(nodes[0].space, shared, "case {n}");
            }
        }
        assert_eq!((spaces(&ana), spaces(&bo)), before, "no space was made");
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// Takes out `x`'s contact record for `who`, as a lost account would
    /// have it.
    fn take_out(x: &Arc<Daemon>, who: &[u8; 32]) {
        let node = {
            let contacts = x.core().contacts();
            contacts.iter().find(|c| c.identity == *who).unwrap().node
        };
        let account = x.core().account_id().unwrap();
        x.write_and_push(&account, vec![cardinal_space::SpaceOp::delete(node)])
            .unwrap();
        assert!(known(x, who).is_none());
    }

    /// D109, where only the inviter still has the other as a contact
    /// (`contact.md#reaching-a-contact-again`): Ana's device sends the
    /// genesis of the space they share, and Bo's, which still holds it,
    /// takes it back with the name Bo gives, makes nothing new, and both
    /// are told they reached each other again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_inviter_alone_has_the_contact_and_it_is_taken_back() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let (ana_id, bo_id) = (
            ana.core().identity.as_ref().unwrap().id(),
            bo.core().identity.as_ref().unwrap().id(),
        );
        take_out(&bo, &ana_id);
        let spaces = |x: &Arc<Daemon>| x.core().spaces.len();
        let before = (spaces(&ana), spaces(&bo));
        let (mut told_ana, mut told_bo) = (ana.notices.subscribe(), bo.notices.subscribe());
        let code = invite(&ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let again = accept(
            &bo,
            &code,
            Some("Ana again"),
            Regard::default(),
            their_invitation(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            (again.name.as_str(), again.again),
            ("Ana again", Some(true))
        );
        let by_bo = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_bo))
            .await
            .expect("bo is told");
        assert_eq!(
            (by_bo.identity, by_bo.name.as_str()),
            (crate::api::short_id(&ana_id), "Ana again")
        );
        let by_ana = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_ana))
            .await
            .expect("ana is told");
        assert_eq!(by_ana.identity, crate::api::short_id(&bo_id));
        let c = known(&bo, &ana_id).expect("bo has ana again");
        assert_eq!((c.space, c.petname.as_str()), (shared, "Ana again"));
        assert_eq!(known(&ana, &bo_id).unwrap().space, shared);
        assert_eq!((spaces(&ana), spaces(&bo)), before, "no space was made");
        let used = invitations(&ana).invitations;
        let fresh = used.iter().find(|i| i.name.as_deref() == Some("Someone"));
        assert_eq!(fresh.unwrap().used, 1);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D109, where only the invitee still has the other as a contact: Ana's
    /// device sends a new genesis, as to anyone it does not know; Bo's
    /// takes nothing new and answers with the genesis of the space they
    /// share, which Ana's device takes back, forgetting the one it made,
    /// and naming Bo as he suggests.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_invitee_alone_has_the_contact_and_it_is_taken_back() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let (ana_id, bo_id) = (
            ana.core().identity.as_ref().unwrap().id(),
            bo.core().identity.as_ref().unwrap().id(),
        );
        take_out(&ana, &bo_id);
        let bo_spaces = bo.core().spaces.len();
        let ana_spaces = ana.core().spaces.len();
        let (mut told_ana, mut told_bo) = (ana.notices.subscribe(), bo.notices.subscribe());
        let code = invite(&ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let again = accept(
            &bo,
            &code,
            Some("Other"),
            Regard::default(),
            their_invitation(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            (again.name.as_str(), again.again),
            ("Ana", Some(true)),
            "the name bo had for ana, and nothing asked"
        );
        let by_bo = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_bo))
            .await
            .expect("bo is told");
        assert_eq!(
            (by_bo.identity, by_bo.name.as_str()),
            (crate::api::short_id(&ana_id), "Ana")
        );
        let by_ana = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_ana))
            .await
            .expect("ana is told");
        assert_eq!(
            (by_ana.identity, by_ana.name.as_str()),
            (crate::api::short_id(&bo_id), "Me")
        );
        let c = known(&ana, &bo_id).expect("ana has bo again");
        assert_eq!(c.space, shared, "the space they share, and not the new one");
        assert_eq!(known(&bo, &ana_id).unwrap().space, shared);
        assert_eq!(bo.core().spaces.len(), bo_spaces, "bo takes nothing new");
        assert_eq!(
            ana.core().spaces.len(),
            ana_spaces,
            "ana forgets the space it made for bo"
        );
        let used = invitations(&ana).invitations;
        let fresh = used.iter().find(|i| i.name.as_deref() == Some("Someone"));
        assert_eq!(fresh.unwrap().used, 1);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// `reached` and `new contact` told while no window watched are kept
    /// for the next window that watches, then forgotten; one told while a
    /// window watches is not kept (`interface.md`, Watching).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_no_window_heard_is_kept_for_the_next() {
        use crate::api::{Event, NewContact, Reached};
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let reached = |name: &str| {
            Event::Reached(Reached {
                identity: [1; 8],
                name: name.into(),
            })
        };
        let names = |events: &[Event]| -> Vec<String> {
            events
                .iter()
                .map(|e| match e {
                    Event::Reached(r) => r.name.clone(),
                    Event::NewContact(c) => c.name.clone(),
                    _ => String::new(),
                })
                .collect()
        };
        // a watch that is no window hears it, and it is still kept
        let mut plain = d.notices.subscribe();
        d.tell(reached("Ana"));
        d.tell(Event::NewContact(NewContact {
            identity: [2; 8],
            name: "Bob".into(),
            suggested: None,
            meant_for: None,
        }));
        assert!(matches!(plain.try_recv(), Ok(Event::Reached(_))));

        let (first, mut hears, kept) = d.window();
        assert_eq!(names(&kept), ["Ana", "Bob"], "in the order told");
        // told while a window watches: heard, and not kept
        d.tell(reached("Cy"));
        assert!(matches!(hears.try_recv(), Ok(Event::Reached(r)) if r.name == "Cy"));
        let (second, _, kept) = d.window();
        assert!(kept.is_empty(), "forgotten once a window had them");
        drop((first, second));

        // with no window again, kept again, and no more than the most
        for n in 0..100 {
            d.tell(reached(&n.to_string()));
        }
        let (_third, _, kept) = d.window();
        assert_eq!(kept.len(), 64);
        assert_eq!(names(&kept)[0], "36", "the oldest forgotten first");
        let _ = d.stopping.send(true);
    }

    /// An invitation meant for someone (D110): the inviter's device keeps
    /// whom, records them by that name when it is used, and tells the name
    /// they suggest beside it. The invitee is not told.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_meant_for_someone_names_them_so() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo) = (&d[0], &d[1]);
        let code = invite(ana, None, Some("Ana"), Regard::default(), Some("Bob"))
            .unwrap()
            .code;
        // never sent: the code is what it would be without
        let sent = Invitation::from_text(&code).unwrap().to_record().encode();
        assert!(!sent.windows(3).any(|w| w == b"Bob"));
        let listed = invitations(ana).invitations;
        assert_eq!(listed[0].meant_for.as_deref(), Some("Bob"));

        let mut told = ana.notices.subscribe();
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        accept(bo, &code, None, Regard::default(), met, true)
            .await
            .unwrap();
        let heard = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(crate::api::Event::NewContact(c)) = told.recv().await {
                    return c;
                }
            }
        })
        .await
        .expect("ana is told");
        let bo_id = bo.core().identity.as_ref().unwrap().id();
        // named as `contacts` names them, so a window can match the two
        assert_eq!(heard.identity, crate::api::short_id(&bo_id));
        assert_eq!(heard.name, "Bob");
        assert_eq!(heard.meant_for.as_deref(), Some("Bob"));
        assert_eq!(
            heard.suggested.as_deref(),
            Some("Me"),
            "what bo calls itself"
        );
        let c = known(ana, &bo_id).expect("ana lists bo");
        assert_eq!(c.petname, "Bob");
        let record = ana.core().contacts();
        let record = record.iter().find(|c| c.identity == bo_id).unwrap();
        assert!(record.own);
        assert_eq!(record.suggested.as_deref(), Some("Me"));
        for x in d {
            let _ = x.stopping.send(true);
        }
    }
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`control::typed::answering`, `api/same_bytes.rs`), and to
// measure the two. They go with the way by name.

/// `list` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_by_name(d: &Daemon, all: bool) -> Json {
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let everyone = d.core().contacts();
    let group_names: Vec<(SpaceId, String)> = {
        let core = d.core();
        let spaces = core.spaces.iter();
        spaces
            .filter_map(|(id, h)| {
                let sp = h.space.as_ref()?;
                (sp.profile() == cardinal_space::group::GROUP)
                    .then(|| (*id, cardinal_space::group::name(sp)))
            })
            .collect()
    };
    let contacts: Vec<Json> = everyone
        .iter()
        // a recovery's relationship is no contact (`guardians.rs`)
        .filter(|c| c.recovery_of.is_none())
        .filter(|c| all || !c.refused)
        .map(|c| {
            let recovered = recovered_note(d, &c.identity, &c.petname);
            let v = json!({
                "recovered": recovered.as_ref().map(|r| r.text.clone()),
                "recovered_seen": recovered.as_ref().and_then(|r| r.seen),
                "recovered_new_guardians": recovered.as_ref().map(|r| r.new_guardians),
                "recovered_delay": recovered.as_ref().map(|r| r.delay),
                "met": c.met.as_ref().map(|m| met_json_by_name(m, &everyone, &group_names)),
                "identity": hex::encode(&c.identity[..8]),
                "trusted": c.regard.trusted,
                "introductions": c.regard.introductions,
                "refused": c.refused,
                "category": c.category,
                "connected": connected.contains(&c.identity),
                "relayed": relayed.contains(&c.identity),
                "nearby": near.contains(&c.identity),
                "unreadable": unreadable_by_name(d, c),
            });
            {
                let mut v = v;
                if let Some(o) = v.as_object_mut() {
                    o.extend(crate::names::shown_by_name(d, c));
                }
                v
            }
        })
        .collect();
    json!({"contacts": contacts})
}

/// `unreadable` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn unreadable_by_name(d: &Daemon, c: &ContactRecord) -> Option<String> {
    let keys: Vec<[u8; 32]> = {
        let core = d.core();
        let o = core.others.get(&c.identity)?;
        let st = o.log.state();
        // A log this software cannot check (D112): said so, by name.
        if st.unknown_base.is_some() {
            return Some(cannot_check(&c.petname));
        }
        st.keys.values().map(|k| k.key).collect()
    };
    let name = format!("One of {}'s devices", c.petname);
    keys.iter()
        .find_map(|k| d.unreadable.json(k, &name))
        .and_then(|v| v["says"].as_str().map(str::to_owned))
}

/// `met_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn met_json_by_name(
    m: &account::Met,
    contacts: &[ContactRecord],
    groups: &[(SpaceId, String)],
) -> Json {
    let how = match m.how {
        account::MET_THEIR_INVITATION => "their invitation",
        account::MET_MY_INVITATION => "your invitation",
        account::MET_INTRODUCED => "introduced",
        // 4, their front door, is retired (D103)
        _ => "unknown",
    };
    let by = m.introducer.map(|i| {
        let c = contacts.iter().find(|c| c.identity == i);
        c.map_or_else(|| account::short_key(&i), |c| c.petname.clone())
    });
    let group = m.group.and_then(|g| {
        groups
            .iter()
            .find(|(id, _)| *id == g)
            .map(|(_, n)| n.clone())
    });
    json!({"how": how, "by": by, "group": group, "via": m.via})
}

/// `reach_summary` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn reach_summary_by_name(core: &Core, space: &SpaceId) -> Json {
    let t = core.telling(space);
    let names = core.device_names();
    let hosts = core.mailboxes();
    let named: Vec<String> = core
        .me()
        .map(|me| core.reach_of(space, &me))
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let device = hosts.iter().find(|(g, _)| *g.link_key.x25519() == r.host);
            match device {
                Some((_, key)) => names
                    .get(key)
                    .cloned()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| account::short_key(key)),
                None => hex::encode(&r.host[..4]),
            }
        })
        .collect();
    json!({
        "shared": t.shared,
        "waiting": t.waiting,
        "said_no": t.said_no,
        "named": named,
    })
}

/// `conversations` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn conversations_by_name(d: &Daemon) -> Json {
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let contacts = core.contacts();
    let mut found: Vec<(Option<u64>, Json)> = contacts
        .iter()
        .filter(|c| !c.refused && c.recovery_of.is_none())
        .map(|c| {
            let open = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
            let said = open.map(relationship::messages).unwrap_or_default();
            let read = core.read_here(&c.space, &said);
            let both = said.iter().zip(read);
            let unread = both.filter(|(m, read)| Some(m.author) != me && !read);
            let last = said.last();
            // The author's own clock: it may not pin them to the top.
            let when = last.and_then(|m| m.time).map(|t| t.min(now_ms()));
            let conversation = json!({
                "id": hex::encode(&c.identity[..8]),
                "trusted": c.regard.trusted,
                "introductions": c.regard.introductions,
                "connected": connected.contains(&c.identity),
                "relayed": relayed.contains(&c.identity),
                "nearby": near.contains(&c.identity),
                "reach": reach_summary_by_name(&core, &c.space),
                "unread": unread.count(),
                "last": last.map(|m| json!({
                    "mine": Some(m.author) == me,
                    "text": m.text,
                    "time": m.time,
                })),
            });
            (when, {
                let mut v = conversation;
                if let Some(o) = v.as_object_mut() {
                    o.extend(crate::names::shown_by_name(d, c));
                }
                v
            })
        })
        .collect();
    found.sort_by_key(|(when, _)| std::cmp::Reverse(*when));
    let conversations: Vec<Json> = found.into_iter().map(|(_, c)| c).collect();
    json!({"conversations": conversations})
}

/// `invite` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn invite_by_name(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
) -> anyhow::Result<Json> {
    let invitation = invite_with(d, address, name, regard, None, None, None, meant_for)?;
    Ok(json!({"code": invitation.to_text()}))
}

/// `accept` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn accept_by_name(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
) -> anyhow::Result<Json> {
    accept_for_by_name(d, code, name, regard, met, recovery, None).await
}

/// `accept_for` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn accept_for_by_name(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
    whom: Option<[u8; 32]>,
) -> anyhow::Result<Json> {
    let mut invitation = Invitation::from_text(code.trim())
        .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
    if invitation.recovery_of == Some(crate::recovering::ANYONE) {
        let whom = whom.ok_or_else(|| {
            anyhow::Error::new(NeedsFor(
                "That invitation is to help someone recover their identity: say whom, of \
                 those you guard"
                    .to_owned(),
            ))
        })?;
        invitation.recovery_of = Some(whom);
    }
    let me = identity(d)?;
    anyhow::ensure!(
        invitation.recovery_of.is_none() || recovery,
        "that is an invitation to help someone recover their identity; only you, using it \
         yourself, can take it up. Nothing was sent."
    );
    // Neither side of a recovery's relationship is the person recovered.
    anyhow::ensure!(
        invitation.recovery_of != Some(invitation.inviter) && invitation.recovery_of != Some(me),
        "that recovery invitation names its own maker or you; nothing was sent"
    );
    // A recovery invitation is answered only by a guardian of whoever it
    // names, or by a recovery helper; anyone else's device tells its
    // person so and sends nothing back (`identity.md#how-guardians-act`).
    // A guardian answers through their persona for that person (D79),
    // whose service takes it up from here.
    let inside = d.config().this_run.inside();
    match invitation.recovery_of {
        Some(p) if !inside => {
            crate::guardians::may_answer(d, &p)?;
            return crate::guardians::accept_recovery_by_name(d, code, &p).await;
        }
        None if inside => anyhow::bail!("that is not a recovery invitation"),
        _ => {}
    }
    // A helper and a guardian trust each other for the recovery's sake.
    let regard = match invitation.recovery_of {
        Some(_) => Regard {
            trusted: true,
            introductions: false,
        },
        None => regard,
    };
    anyhow::ensure!(invitation.inviter != me, "that invitation is your own");
    anyhow::ensure!(
        !is_refused(d, &invitation.inviter),
        "you have refused whoever made that invitation"
    );
    // A contact already: the session puts the two back in touch, and makes
    // nothing (D109, `contact.md#reaching-a-contact-again`).
    let dialled = match invitation.endpoint.socket_addr() {
        Some(addr) => d
            .dial(|c| Target::invitation(addr, c, invitation.responder_static, &invitation.secret))
            .await
            .map_err(|e| anyhow::anyhow!("could not reach them at {addr} ({e})")),
        None => Err(anyhow::anyhow!(
            "that invitation has no address this version can use"
        )),
    };
    // Nobody at the address: they may be in Bluetooth range, advertising
    // the tag the invitation's secret makes (`carriers/ble.md`).
    let s = match dialled {
        Ok(s) => s,
        Err(e) => match crate::bluetooth::find_invitation(d, &invitation).await {
            Some(Ok(s)) => s,
            Some(Err(b)) => anyhow::bail!("{e:#}, nor over Bluetooth ({b:#})"),
            None if crate::bluetooth::mode(d) != crate::bluetooth::Mode::Off
                && d.bluetooth.is_on() =>
            {
                anyhow::bail!("{e:#}, nor anyone nearby over Bluetooth")
            }
            None => return Err(e),
        },
    };
    d.on_session(s.clone());
    let petname = match invitation.recovery_of {
        Some(p) if !inside => crate::guardians::helper_petname(d, &p),
        _ => name
            .map(str::to_owned)
            .or(invitation.name.clone())
            .unwrap_or_else(|| account::short_key(&invitation.inviter)),
    };
    let exchange = accept_exchange(d, &s, me, &invitation, &petname, regard, &met);
    let done = tokio::time::timeout(EXCHANGE_WITHIN, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("they stopped answering"))
        .and_then(|done| done);
    if done.is_err() {
        s.abandon();
    }
    let again = done?;
    Ok(json!({
        "again": again.is_some().then_some(true),
        "name": again.unwrap_or(petname),
        "recovery_of": invitation.recovery_of.map(hex::encode),
    }))
}

/// `find` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn find_by_name(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    let asked = crate::api::reference(who);
    let w = who.to_lowercase();
    let mut contacts = d.core().contacts();
    // a recovery's relationship is no contact (`guardians.rs`)
    contacts.retain(|c| c.recovery_of.is_none());
    let named = |c: &ContactRecord| match asked {
        crate::api::Ref::Id(_) => asked.is_id(&c.identity),
        crate::api::Ref::Typed(_) => {
            c.petname.to_lowercase() == w || hex::encode(&c.identity[..8]) == w
        }
    };
    let mut found = contacts.into_iter().filter(named);
    let who = crate::api::shown(who);
    let contact = found
        .next()
        .ok_or_else(|| anyhow::anyhow!("no contact called {who:?}"))?;
    // A name is what someone suggested, and it may be a name already here.
    // Two nodes for one identity, made at once on two devices, are one
    // contact.
    anyhow::ensure!(
        found.all(|c| c.identity == contact.identity),
        "more than one contact is called {who:?}: give their id instead"
    );
    Ok(contact)
}

/// `listed` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn listed_by_name(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    let contact = find_by_name(d, who)?;
    anyhow::ensure!(!contact.refused, "you have refused {who}");
    d.rendezvous.use_contact(&contact.identity);
    Ok(contact)
}

/// `reactions_of` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn reactions_of_by_name(m: &relationship::Message, me: Option<[u8; 32]>) -> Vec<Json> {
    // One for each person, the last they gave, however many they wrote, and
    // no longer than this software lets anyone make one.
    let mut theirs: Vec<&relationship::Reaction> = Vec::new();
    for r in &m.reactions {
        match theirs.iter_mut().find(|x| x.author == r.author) {
            Some(x) => *x = r,
            None => theirs.push(r),
        }
    }
    let mut shown: Vec<(String, usize, bool)> = Vec::new();
    for r in theirs {
        let mine = Some(r.author) == me;
        let text: String = r.text.chars().take(MAX_REACTION).collect();
        match shown.iter_mut().find(|(t, ..)| *t == text) {
            Some((_, n, m)) => {
                *n += 1;
                *m |= mine;
            }
            None => shown.push((text, 1, mine)),
        }
    }
    shown
        .into_iter()
        .map(|(text, count, mine)| json!({"text": text, "count": count, "mine": mine}))
        .collect()
}

/// `upto` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn upto_by_name(
    sp: &Space,
    all: &[relationship::Message],
    before: Option<&str>,
) -> anyhow::Result<usize> {
    let Some(b) = before.map(str::trim) else {
        return Ok(all.len());
    };
    let given = matches!(crate::api::reference(b), crate::api::Ref::Id(_));
    let b = crate::api::id_hex(b);
    let id: Option<NodeId> = hex::decode(b).ok().and_then(|v| v.try_into().ok());
    let id = id.or_else(|| {
        if given {
            return None;
        }
        let mut shown = all.iter().filter(|m| hex::encode(m.id).starts_with(b));
        match (shown.next(), shown.next()) {
            (Some(m), None) if !b.is_empty() => Some(m.id),
            _ => None,
        }
    });
    let place = id.and_then(|id| relationship::message_place(sp, &id));
    let place = place.ok_or_else(|| anyhow::anyhow!("there is no message {b} here"))?;
    Ok(relationship::before_place(sp, all, &place))
}

/// `messages` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn messages_by_name(d: &Daemon, who: &str, before: Option<&str>) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let (space, them) = (contact.space, contact.identity);
    let here = mailbox::written_here(d, &space);
    let unsent = d.mailbox.not_sent(&space, &them, here);
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let open = core.spaces.get(&space).and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let read = relationship::read_by(open, &them, &all);
    let upto = upto_by_name(open, &all, before)?;
    let said: Vec<Json> = all
        .iter()
        .zip(read)
        .take(upto)
        .map(|(m, read)| {
            let mine = Some(m.author) == me;
            json!({
                "id": hex::encode(m.id),
                "mine": mine,
                "text": m.text,
                "time": m.time,
                "state": mine.then(|| state_of(read, unsent.contains(&m.entry))),
                "reply_to": m.reply_to.map(hex::encode),
                "attachments": m.attachments.iter().map(|a| json!({
                    "name": a.name,
                    "type": a.media_type,
                    "size": BlobRef::from_record(&a.blob).map(|b| b.size).ok(),
                })).collect::<Vec<_>>(),
                "edited": m.edited,
                "reactions": reactions_of_by_name(m, me),
            })
        })
        .collect();
    Ok(json!({"messages": said}))
}

/// `say` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn say_by_name(
    d: &Arc<Daemon>,
    who: &str,
    text: &str,
    reply_to: Option<&str>,
    attach: &[String],
) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let to = match reply_to {
        Some(id) => Some(message_in_by_name(d, &contact, id)?.id),
        None => None,
    };
    let attachments = encode_attachments(d, &contact.space, attach).await?;
    let space = contact.space;
    let conversation = {
        let core = d.core();
        core.spaces
            .get(&space)
            .and_then(|h| h.space.as_ref())
            .and_then(relationship::conversation)
    };
    let conversation = conversation.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let mut ops = vec![relationship::create_with(
        conversation,
        text,
        to,
        &attachments,
    )];
    ops.extend(relationship::shared_files(&attachments, Some(now_ms())));
    d.write_and_push(&space, ops)?;
    confirm(d, space, contact.identity);
    Ok(json!({"reachable": reachable(d, &contact, text) && attachments.is_empty()}))
}

/// `save_attachment` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn save_attachment_by_name(
    d: &Arc<Daemon>,
    who: &str,
    id: &str,
    index: usize,
    to: &str,
) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let m = message_in_by_name(d, &contact, id)?;
    let a = m.attachments.get(index);
    let a = a.ok_or_else(|| anyhow::anyhow!("that message has no such attachment"))?;
    let blob = BlobRef::from_record(&a.blob)
        .map_err(|_| anyhow::anyhow!("that attachment cannot be read"))?;
    let to = std::path::PathBuf::from(to);
    let (d, them) = (d.clone(), contact.identity);
    let written = to.clone();
    let size = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
        let fetch = crate::fetch::Fetcher::from_contact(&d, Priority::Interactive, them);
        let mut reader = BlobReader::new(&*d.store, &fetch, blob);
        write_new(&written, |out| write_out(&mut reader, out))
    })
    .await??;
    Ok(json!({"path": to, "size": size}))
}

/// `message_in` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn message_in_by_name(
    d: &Daemon,
    contact: &ContactRecord,
    id: &str,
) -> anyhow::Result<relationship::Message> {
    let id = hex::decode(crate::api::id_hex(id)).ok();
    let id = id.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let id = id.ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let core = d.core();
    let open = core
        .spaces
        .get(&contact.space)
        .and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let found = all.into_iter().find(|m| m.id == id);
    found.ok_or_else(|| anyhow::anyhow!("there is no such message"))
}

/// `own_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn own_message_by_name(
    d: &Daemon,
    who: &str,
    id: &str,
) -> anyhow::Result<(ContactRecord, relationship::Message)> {
    let contact = listed_by_name(d, who)?;
    let m = message_in_by_name(d, &contact, id)?;
    anyhow::ensure!(
        Some(m.author) == d.core().identity.as_ref().map(|i| i.id()),
        "only what you wrote can be changed"
    );
    Ok((contact, m))
}

/// `edit_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn edit_message_by_name(
    d: &Arc<Daemon>,
    who: &str,
    id: &str,
    text: &str,
) -> anyhow::Result<Json> {
    let (contact, m) = own_message_by_name(d, who, id)?;
    anyhow::ensure!(!text.trim().is_empty(), "a message cannot be empty");
    let op = relationship::edit_message(m.id, text);
    d.write_and_push(&contact.space, vec![op])?;
    confirm(d, contact.space, contact.identity);
    Ok(json!({}))
}

/// `delete_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn delete_message_by_name(d: &Arc<Daemon>, who: &str, id: &str) -> anyhow::Result<Json> {
    let (contact, m) = own_message_by_name(d, who, id)?;
    d.write_and_push(&contact.space, vec![SpaceOp::delete(m.id)])?;
    confirm(d, contact.space, contact.identity);
    Ok(json!({}))
}

/// `react` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn react_by_name(d: &Arc<Daemon>, who: &str, id: &str, text: &str) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let m = message_in_by_name(d, &contact, id)?;
    let text = text.trim();
    anyhow::ensure!(
        text.chars().count() <= MAX_REACTION,
        "that is too long for a reaction"
    );
    let me = d.core().identity.as_ref().map(|i| i.id());
    // The one shown is the last of this person's (`reactions_of`); any
    // others, from devices apart, go when this one changes.
    let mine: Vec<&relationship::Reaction> = m
        .reactions
        .iter()
        .filter(|r| Some(r.author) == me)
        .collect();
    let mut ops: Vec<SpaceOp> = Vec::new();
    match (mine.last(), text.is_empty()) {
        (Some(_), true) => ops.extend(mine.iter().map(|r| SpaceOp::delete(r.id))),
        (Some(r), false) => {
            ops.extend(mine[..mine.len() - 1].iter().map(|r| SpaceOp::delete(r.id)));
            if r.text != text {
                ops.push(relationship::set_reaction(r.id, text));
            }
        }
        (None, true) => {}
        (None, false) => ops.push(relationship::create_reaction(m.id, text)),
    }
    if ops.is_empty() {
        return Ok(json!({}));
    }
    d.write_and_push(&contact.space, ops)?;
    confirm(d, contact.space, contact.identity);
    Ok(json!({}))
}

/// `mark_read` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn mark_read_by_name(d: &Arc<Daemon>, who: &str) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    mark_read_in_by_name(d, &contact.space, &contact.petname)
}

/// `mark_read_in` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn mark_read_in_by_name(
    d: &Arc<Daemon>,
    space: &SpaceId,
    name: &str,
) -> anyhow::Result<Json> {
    let me = identity(d)?;
    let markers = crate::settings::read_markers_on(&d.core());
    let (op, account) = {
        let core = d.core();
        let open = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
        let all = relationship::messages(open);
        let read = core.read_here(space, &all);
        let new = all
            .iter()
            .zip(&read)
            .any(|(m, read)| m.author != me && !read);
        let theirs = all.iter().rposition(|m| m.author != me);
        match theirs {
            Some(at) if new && markers => {
                let last = all[at].id;
                let op = match relationship::read_marker(open, &me) {
                    Some(marker) => Some(relationship::set_read_marker(marker, last)),
                    None => relationship::conversation(open)
                        .map(|c| relationship::create_read_marker(c, last)),
                };
                (op.map(|op| (*space, vec![op])), false)
            }
            Some(at) if new => {
                let acc = core.account();
                let st = acc.and_then(|a| Some((a.id, a.space.as_ref()?.state())));
                let ops =
                    st.map(|(id, st)| (id, account::read_up_to_ops(st, space, name, &all[at].id)));
                (ops, true)
            }
            _ => (None, !markers),
        }
    };
    let moved = op.is_some();
    if let Some((target, ops)) = op {
        d.write_and_push(&target, ops)?;
    }
    if account {
        return Ok(json!({
            "marked": false,
            "kept": moved,
            "why": "read markers are off: others do not see what you have read",
        }));
    }
    Ok(json!({"marked": moved, "kept": false}))
}

/// `invitations` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn invitations_by_name(d: &Daemon) -> Json {
    let all: Vec<Json> = made(d)
        .iter()
        .map(|m| {
            json!({
                "id": hex::encode(m.record.node),
                "meant_for": m.record.meant_for,
                "name": m.invitation.name,
                "made": m.at,
                "used": m.record.used,
                "uses": m.invitation.uses,
                "hosts_only": !m.record.regard.trusted,
                "outstanding": m.outstanding(),
                "cancelled": m.record.cancelled,
                "expired": m.expired(),
            })
        })
        .collect();
    json!({"invitations": all})
}
