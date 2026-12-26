//! Sessions with this person's other devices, and the `sync` and `blob`
//! services over them (`sync.md`).
//!
//! Every request opens its own stream. The opener's first message names
//! the conversation:
//!
//! - `symbols` (op 6): an exchange of rateless reconciliation with push
//!   (`exchange.rs`); each side fetches what it lacks with `want` as soon
//!   as it learns of it, spread across the peers reconciling the set at
//!   once.
//! - `want`: answered with `objects` messages, then the stream ends.
//! - `objects`: pushed after a write (entries under 900 bytes).
//! - `heads`: pushed after a write; the receiver wants what it lacks.
//! - anything else, the retired ops 1 and 5 among them: ignored.
//!
//! On the `blob` service, one request and one reply per stream.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cardinal_blob::ObjectStore as _;
use cardinal_encoding::Value;
use cardinal_link::{Priority, Service, Session, Stream};
use cardinal_space::SpaceId;
use cardinal_sync::{
    identity_log_label, proof, want_messages, BlobAsk, BlobReply, BlobRequest, HeldReply, Label,
    MemSet, Message, ProofItem, ProveReply, Standing,
};
use tokio::io::AsyncWriteExt;

use crate::core::{short, SetExt};
use crate::daemon::{Daemon, PeerKind};
use crate::sched::{PeerStats, Scheduler};

/// Pushed entries larger than this travel as `heads` (`sync.md#when-to-sync`).
const PUSH_LIMIT: usize = 900;
/// Largest message accepted on a stream.
pub(crate) const MAX_MESSAGE: usize = 48 * 1024 * 1024;
/// How many ids a reconcile with someone else's device may learn before this
/// side fetches them. The rest come with the next reconcile.
pub(crate) const MAX_WANTED: usize = 64 * 1024;
/// How many of a contact's streams are served at once. The rest wait their
/// turn, unread, so too many slow only that session.
const CONTACT_STREAMS: usize = 32;
/// The most a `fetch_objects` holds at once. What is left comes with the next
/// reconcile.
const MAX_FETCHED: usize = 64 * 1024 * 1024;
/// How long one request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) fn to_value(m: &Message) -> Value {
    Value::Record(m.to_record())
}

pub(crate) fn from_value(v: Value) -> anyhow::Result<Message> {
    // A `SyncError` stays one, for whoever reads it to tell an op it does
    // not know from a malformed message.
    match v {
        Value::Record(r) => Ok(Message::from_record(&r)?),
        _ => anyhow::bail!("a sync message must be a record"),
    }
}

/// What a peer may do with a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// One of this person's devices: everything.
    Full,
    /// The admin device this device just paired with: only its identity
    /// log, which this device is about to join.
    Join([u8; 32]),
    /// A contact's identity log: to be kept, not joined.
    Other([u8; 32]),
    /// What a delivery token is for, its owner's identity log, and for a
    /// current member the one space (D150): to fetch, and nothing more,
    /// since only the owner's devices may send a host objects.
    Read,
    /// A space a contact offered this person, not open here yet: what they
    /// send is taken, and nothing is given (`spaces.md#holding-a-space`).
    Offered,
    /// Nothing; answer as if the set were empty.
    None,
}

impl Access {
    /// Whether a peer may fetch objects of the set from this device.
    pub(crate) fn may_fetch(self) -> bool {
        matches!(self, Access::Full | Access::Other(_) | Access::Read)
    }

    /// Whether this device takes objects of the set from a peer.
    pub(crate) fn takes_objects(self) -> bool {
        !matches!(self, Access::None | Access::Read)
    }
}

/// What a token holder may do with `label`, if the token was given out in
/// `space` and the session's device proof names a current member there
/// (D150; otherwise `space` is `None`): fetch that space, and the log of
/// the identity it belongs to, without which what is written there cannot
/// be judged, and which is no secret. Nothing else.
fn token_access(space: Option<SpaceId>, owner_log: Option<Label>, label: &Label) -> Access {
    if space == Some(*label) || owner_log == Some(*label) {
        Access::Read
    } else {
        Access::None
    }
}

impl Daemon {
    /// What `kind` may do with `label`.
    pub fn access(&self, kind: PeerKind, label: &Label) -> Access {
        // whoever has it still, a deleted space is not taken again (D369)
        if self.core().refuses(label) {
            return Access::None;
        }
        match kind {
            PeerKind::Own(_) => {
                if self.core().identity.is_some() {
                    Access::Full
                } else {
                    Access::None
                }
            }
            PeerKind::PairingAdmin(identity) => {
                if *label == identity_log_label(&identity) {
                    Access::Join(identity)
                } else {
                    Access::None
                }
            }
            PeerKind::Proven => {
                if self.core().identity_label() == Some(*label) {
                    Access::Full
                } else {
                    Access::None
                }
            }
            // their log alone, until the new device is in it
            PeerKind::Returning(who) if *label == identity_log_label(&who) => Access::Other(who),
            // the same, only to read: what it adds comes once it is that
            // person's, by the invitation (D341)
            PeerKind::Helped(who) if *label == identity_log_label(&who) => Access::Read,
            PeerKind::Contact(identity, device) => {
                let core = self.core();
                if *label == identity_log_label(&identity) {
                    Access::Other(identity)
                } else if Some(*label) == core.identity_label()
                    || core.shares(&identity, label)
                    || core.recovered_owns(&identity, &device, label)
                    || core.own_fallen_with(label).contains(&identity)
                {
                    Access::Full
                } else if core.held_given(&identity).contains(label) {
                    // a copy this person gives them to hold (D80)
                    Access::Read
                } else if core.held_taken(&identity).contains(label) {
                    // one they give this person to hold
                    Access::Offered
                } else if core.offered_here(&identity, label) || core.left_member(&identity, label)
                {
                    // and from a member who left, what they send: an
                    // owner who left comes back so (D89)
                    Access::Offered
                } else if let Some(m) = core
                    .members_shared_with(&identity)
                    .into_iter()
                    .find(|m| identity_log_label(m) == *label)
                {
                    // Another member's log, for what they write to be judged.
                    Access::Other(m)
                } else if let Some(m) = core
                    .offer_logs(&identity)
                    .into_iter()
                    .find(|m| identity_log_label(m) == *label)
                {
                    // With a group only offered, the log of someone it
                    // names: without the owner's it cannot be judged.
                    Access::Other(m)
                } else {
                    Access::None
                }
            }
            // Not a contact yet, and possibly not who they say: this log to
            // read, and the one space made for this invitation. Theirs this
            // device fetches for itself, and nothing is taken unasked.
            PeerKind::Inviting(_, space) => {
                if Some(*label) == self.core().identity_label() {
                    Access::Read
                } else if space == Some(*label) {
                    Access::Full
                } else {
                    Access::None
                }
            }
            // a contact's token, at a device that hosts them: their
            // mailbox, rendezvous and relay (D87), and their log, without
            // which what they write cannot be judged (`hosts.md#storage`);
            // what is stored for them besides is `stored.rs`'s to say
            PeerKind::Token(token, _) if crate::hosting::is_hosted_token(self, &token) => {
                let owner = crate::hosting::token_owner(self, &token);
                match owner.is_some_and(|o| *label == identity_log_label(&o.who)) {
                    true => Access::Read,
                    false => Access::None,
                }
            }
            // Two members' devices, one reached through the other's
            // token, with the person here joined (round 1220d,
            // `crate::members`): the space both ways, and the asker's log
            // to judge what they write; this person's log they may read.
            // A session reached with more than one token carries each
            // one's space (round 1220f).
            PeerKind::Token(token, Some(asker))
                if !self.member_spaces(&token, &asker).is_empty() =>
            {
                let spaces = self.member_spaces(&token, &asker);
                let core = self.core();
                if spaces.contains(&core.current(label)) {
                    Access::Full
                } else if *label == identity_log_label(&asker.identity) {
                    Access::Other(asker.identity)
                } else if Some(*label) == core.identity_label() {
                    Access::Read
                } else {
                    Access::None
                }
            }
            PeerKind::Token(token, asker) => {
                let core = self.core();
                // a token serves what stands in place of its space, and
                // the space it was given in, to a current member alone,
                // judged on each request (D150)
                let space = core.space_of_token(&token);
                let space = space.filter(|s| core.token_member(s, asker.as_ref()));
                let serves = space.is_some_and(|s| core.current(label) == s);
                let space = if serves { Some(*label) } else { space };
                token_access(space, core.identity_label(), label)
            }
            PeerKind::Restoring
            | PeerKind::Returning(_)
            | PeerKind::Helped(_)
            | PeerKind::Stranger => Access::None,
        }
    }
}

/// Serves the streams a peer opens, until the session closes.
pub async fn serve(d: Arc<Daemon>, s: Session, gen: u64) {
    let mut periodic = tokio::time::interval(Duration::from_secs(180));
    periodic.tick().await;
    let token_streams = Arc::new(tokio::sync::Semaphore::new(crate::mailbox::TOKEN_STREAMS));
    let contact_streams = Arc::new(tokio::sync::Semaphore::new(CONTACT_STREAMS));
    loop {
        tokio::select! {
            st = s.accept_stream() => {
                let Some(mut st) = st else { break };
                let permit = if d.mailbox.token_of(&s).is_some() {
                    let Ok(permit) = token_streams.clone().try_acquire_owned() else {
                        st.reset(0);
                        continue;
                    };
                    Some(permit)
                } else {
                    None
                };
                let turns = matches!(
                    d.session_kind(&s.peer_static()),
                    Some(PeerKind::Contact(..) | PeerKind::Inviting(..))
                )
                .then(|| contact_streams.clone());
                let d2 = d.clone();
                let s2 = s.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _turn = match turns {
                        Some(turns) => turns.acquire_owned().await.ok(),
                        None => None,
                    };
                    if let Err(e) = handle_stream(&d2, &s2, st).await {
                        tracing::debug!("stream from {}: {e:#}", short(&s2.peer_static()));
                    }
                });
            }
            _ = periodic.tick() => {
                let d2 = d.clone();
                let s2 = s.clone();
                tokio::spawn(async move { sync_again(&d2, &s2).await });
            }
        }
    }
    d.session_closed(&s.peer_static(), gen);
}

/// Reconciles every set with a peer: identity log first, then spaces.
pub async fn sync_all(d: &Arc<Daemon>, s: &Session) {
    sync(d, s, false).await
}

/// [`sync_all`], again in the same session: but for deleted spaces, which
/// a device that erased them says it has nothing of, and would be sent
/// whole each time (D369).
async fn sync_again(d: &Arc<Daemon>, s: &Session) {
    sync(d, s, true).await
}

async fn sync(d: &Arc<Daemon>, s: &Session, again: bool) {
    let (mut labels, member) = match d.classify(s) {
        PeerKind::Contact(identity, device) => {
            let core = d.core();
            let mut labels = core.labels_with(&identity);
            // after their recovery, what they started, for their keeps
            let theirs: Vec<Label> = core
                .spaces
                .keys()
                .filter(|l| !labels.contains(*l) && core.recovered_owns(&identity, &device, l))
                .copied()
                .collect();
            labels.extend(theirs);
            (labels, Some(identity))
        }
        // Two members' devices linked for a space through a token: that
        // space, and the other's log (round 1220d, `crate::members`).
        // Every space it was reached for, where it was reached with more
        // than one token (round 1220f).
        PeerKind::Token(token, Some(asker)) => {
            let spaces = d.member_spaces(&token, &asker);
            if spaces.is_empty() {
                return;
            }
            let mut labels = vec![identity_log_label(&asker.identity)];
            labels.extend(spaces);
            (labels, None)
        }
        PeerKind::Token(..) | PeerKind::Stranger | PeerKind::Returning(_) | PeerKind::Helped(_) => {
            return
        }
        PeerKind::Own(_) => {
            // and the logs of this person's personas, which their own
            // devices carry between them (`personas.rs`)
            let core = d.core();
            let mut labels = core.labels();
            for p in core.own_personas() {
                let l = identity_log_label(&p);
                if !labels.contains(&l) {
                    labels.push(l);
                }
            }
            (labels, None)
        }
        _ => (d.core().labels(), None),
    };
    let device = match d.classify(s) {
        PeerKind::Own(k) | PeerKind::Contact(_, k) => Some(k),
        _ => None,
    };
    if again {
        let core = d.core();
        labels.retain(|l| !core.is_deleted(l));
    }
    let mut read = false;
    let account = d.core().account_id();
    // whose device it is, and so who has what this one wrote afterwards
    let whose = match d.classify(s) {
        PeerKind::Own(_) => d.core().me(),
        PeerKind::Token(_, Some(asker)) => Some(asker.identity),
        _ => member,
    };
    let relationship = member.and_then(|m| {
        let contacts = d.core().contacts();
        contacts.iter().find(|c| c.identity == m).map(|c| c.space)
    });
    for label in labels {
        let mine = crate::mailbox::written_here(d, &label);
        let done = reconcile(d, s, label).await;
        if let Some(pause) = crate::core::account_first_pause() {
            if member.is_none() && Some(label) == account {
                tokio::time::sleep(pause).await;
            }
        }
        // One set reconciled with no protocol error: whatever could not be
        // read before can be now (`unreadable.rs`). Another set failing
        // for its own reasons, such as access, says nothing of that.
        if let Some(k) = device.filter(|_| !read && done.is_ok()) {
            if crate::unreadable::reads_again(s.close_reason().as_ref()) {
                read = true;
                if d.unreadable.synced(&k) {
                    tracing::info!("{} reads this device again", short(&s.peer_static()));
                }
            }
        }
        match done {
            Ok(()) => {
                if relationship == Some(label) {
                    // what it stores counts from here on (`filling.rs`)
                    d.storing.caught_up(s);
                }
                // Of this person's own devices only what their windows ask.
                let noted = member.is_some() || crate::apps::is_seen(d, &label);
                if let Some(whose) = whose.filter(|_| noted) {
                    if d.mailbox.mark_sent(&label, &whose, &mine) {
                        d.bump();
                    }
                }
            }
            Err(e) => tracing::debug!(
                "reconcile {} with {}: {e:#}",
                short(&label),
                short(&s.peer_static())
            ),
        }
    }
    // After this person's recovery: what they started and offered this
    // contact, and their relationship, not here yet, asked of them alone,
    // taken only in answer and served to nobody (`hosts.md#restore`, D81).
    // Each contact is asked until they answer, for a while after the
    // finish, and nothing that came once is asked for again.
    let Some(member) = member else {
        return;
    };
    if let Some(asks) = crate::recovering::asks_of(d, &member) {
        let mut through = true;
        for label in &asks {
            if let Err(e) = reconcile_as(d, s, *label, Access::Offered).await {
                through = false;
                tracing::debug!(
                    "asking {} for {}: {e:#}",
                    short(&s.peer_static()),
                    short(label)
                );
            }
        }
        crate::recovering::asked(d, &member, &asks, through);
    }
    // An undo after the recovery that added them back owes them its offer
    // until their relationship came, as it may just have.
    crate::recovering::offer_owed(d, &member);
}

/// A stream's first message, of at most `max` bytes. One longer, or that
/// is no record, is malformed, and the stream is reset saying so
/// (`link.md#streams`, D158).
async fn first_message(st: &mut Stream, max: usize) -> anyhow::Result<Option<Value>> {
    match st.recv_message_max(max).await {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            st.reset(cardinal_link::reset::MALFORMED);
            Err(e.into())
        }
        r => Ok(r?),
    }
}

async fn handle_stream(d: &Arc<Daemon>, s: &Session, mut st: Stream) -> anyhow::Result<()> {
    if st.service() == Service::STORAGE {
        return crate::host::serve(d, s, st).await;
    }
    if crate::host::is_unproven(d, s) {
        s.close(crate::host::PROVE_FIRST);
        return Ok(());
    }
    if st.service() == Service::RENDEZVOUS || st.service() == Service::RELAY {
        return crate::rendezvous::serve(d, s, st).await;
    }
    if st.service() == Service::CONTACT {
        return crate::contacts::serve(d, s, st).await;
    }
    if st.service() == Service::EPHEMERAL {
        // One message: a clipboard's or a program's, named by its first
        // field, or a call's.
        // Who sends it decides how much is read, before any of it is: only
        // this person's own devices may send a copy, and to anyone else a
        // call's signal is all there is. A stranger's is not read at all.
        let kind = d.classify(s);
        let most = match kind {
            PeerKind::Own(_) => crate::calls::most_ephemeral(true),
            PeerKind::Contact(..) | PeerKind::Inviting(_, Some(_)) => {
                crate::calls::MOST_READ_FROM_A_CONTACT
            }
            // another member's device linked for a space through a token:
            // a program's live message for that space, and nothing else
            // (round 1220d, `crate::members`)
            PeerKind::Token(token, Some(asker)) if !d.member_spaces(&token, &asker).is_empty() => {
                crate::calls::MOST_READ_FROM_A_CONTACT
            }
            _ => {
                st.reset(0);
                return Ok(());
            }
        };
        let Some(v) = first_message(&mut st, most).await? else {
            return Ok(());
        };
        if matches!(kind, PeerKind::Token(..)) && !crate::apps::is_live(&v) {
            st.reset(0);
            return Ok(());
        }
        if crate::clipboard::is_clip(&v) {
            crate::clipboard::take(d, s, &v);
            return Ok(());
        }
        // a program's live message, named by its application (D322)
        if crate::apps::is_live(&v) {
            if !crate::apps::live_came(d, s, &v) {
                st.reset(cardinal_link::reset::MALFORMED);
            }
            return Ok(());
        }
        return crate::calls::serve(d, s, st, v).await;
    }
    if st.service() == Service::MAILBOX {
        return crate::mailbox::serve(d, s, st).await;
    }
    if st.service() == Service::BLOB {
        // Who it is now: an invitation's session is a contact's once the
        // two have met, and goes on as theirs.
        let kind = match d.session_kind(&s.peer_static()) {
            k if may_fetch_blobs(k) => k,
            _ => Some(d.classify(s)),
        };
        let stored = |k| crate::stored::gives_pieces(d, k);
        if !may_fetch_blobs(kind) && !kind.is_some_and(stored) {
            tracing::debug!("no blobs for {} ({kind:?})", short(&s.peer_static()));
            st.reset(0);
            return Ok(());
        }
        tracing::trace!("blob stream {} accepted", st.id());
        let kind = kind.unwrap_or(PeerKind::Stranger);
        return serve_blob(d, kind, st).await;
    }
    if st.service() == crate::speedtest::service() && crate::speedtest::offered() {
        return crate::speedtest::serve(d, s, st).await;
    }
    let kind = d.classify(s);
    if st.service() != Service::SYNC {
        // W2: said, not guessed (`link.md#streams`, D158)
        st.reset(cardinal_link::reset::SERVICE_NOT_KNOWN);
        return Ok(());
    }
    let longest = match crate::stored::takes_from(d, kind) {
        true => MAX_STORED_MESSAGE,
        false => longest_from(kind),
    };
    let Some(v) = first_message(&mut st, longest).await? else {
        return Ok(());
    };
    let m = match from_value(v) {
        Ok(m) => m,
        Err(e) => {
            if let Some(cardinal_sync::SyncError::UnknownOp(op)) =
                e.downcast_ref::<cardinal_sync::SyncError>()
            {
                crate::exchange::ignore(d, s, st, *op).await;
                return Ok(());
            }
            st.reset(cardinal_link::reset::MALFORMED);
            return Err(e);
        }
    };
    // a set this device stores for whoever asks, and holds as no member
    // (`stored.rs`, D331)
    let access = d.access(kind, m.label());
    if let Some(right) = crate::stored::right(d, kind, access, m.label()) {
        return crate::stored::serve(d, s, st, right, m).await;
    }
    match m {
        m @ Message::Symbols(_) => {
            // it speaks D113
            d.exchanges.note_new(s.peer_static());
            crate::exchange::answer(d, s, st, kind, m).await?
        }
        Message::Answer(_) => {
            // An answer opens nothing: a message out of its place is
            // malformed (`sync.md#malformed-exchanges`, D170).
            st.reset(cardinal_link::reset::MALFORMED);
        }
        Message::Want { label, ids } => {
            if access.may_fetch() || crate::filling::may_want(d, kind, s, &label) {
                let msgs = {
                    let core = d.core();
                    cardinal_sync::answer_want(label, &ids, |id| core.get(&label, id))
                };
                for m in msgs {
                    st.send_message(&to_value(&m)).await?;
                }
            }
            let _ = st.shutdown().await;
        }
        Message::Objects { label, objects } => {
            let access = d.access(kind, &label);
            if access.takes_objects() {
                ingest(d, s, label, objects, access).await?;
            }
        }
        Message::Heads { label, ids } => {
            let access = d.access(kind, &label);
            if matches!(access, Access::Full | Access::Other(_) | Access::Offered) {
                let (missing, waiting): (Vec<[u8; 32]>, bool) = {
                    let core = d.core();
                    let missing = ids
                        .into_iter()
                        .filter(|i| !core.has_or_refused(&label, i))
                        .collect();
                    (missing, core.is_waiting(&label))
                };
                if !missing.is_empty() {
                    fetch_objects(d, s, label, missing, access).await?;
                } else if waiting {
                    // this peer may have what was missing by now
                    reconcile(d, s, label).await?;
                }
            }
        }
    }
    Ok(())
}

/// Whether a peer is someone else's device, and so is not trusted with this
/// device's memory.
pub(crate) fn is_someone_else(kind: PeerKind) -> bool {
    matches!(
        kind,
        PeerKind::Token(..) | PeerKind::Contact(..) | PeerKind::Inviting(..) | PeerKind::Stranger
    )
}

/// The longest message a peer may send unasked. Someone else has no need of
/// much: what opens a stream is short, a reconcile 64 KiB at most.
fn longest_from(kind: PeerKind) -> usize {
    if is_someone_else(kind) {
        crate::mailbox::TOKEN_MESSAGE
    } else {
        MAX_MESSAGE
    }
}

/// The longest message a device takes from one it stores for: an object may
/// be a whole piece, in a message with nothing else in it.
const MAX_STORED_MESSAGE: usize = cardinal_sync::MAX_CIPHERTEXT + 1024;

/// How often a device looks for the identity logs a new epoch waits for.
const LOGS_WANTED_EVERY: Duration = Duration::from_secs(2);
/// How long before one peer is asked again for one log.
const LOG_ASKED_AGAIN: Duration = Duration::from_secs(20);

/// Fetches the identity logs of members a new epoch waits for
/// ([`crate::core::WaitsForLogs`]) from the devices this one is in touch
/// with that hold the space: its own, and the members' that are its
/// contacts, of whom one gave it the space, and who hold the logs of
/// everyone in it (`spaces.md#holding-a-space`). Each peer is asked for
/// each log now and then, not at every look.
pub fn fetch_logs_wanted(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut asked: HashMap<([u8; 32], Label), Instant> = HashMap::new();
        let mut stopping = d.stopping.subscribe();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(LOGS_WANTED_EVERY) => {}
                _ = stopping.changed() => return,
            }
            asked.retain(|_, t| t.elapsed() < LOG_ASKED_AGAIN);
            let wanted = d.core().logs_wanted();
            for (space, members) in wanted {
                let mut sessions = d.own_sessions();
                sessions.extend(d.contact_sessions(&space));
                for s in sessions {
                    for m in &members {
                        let label = cardinal_sync::identity_log_label(m);
                        let key = (s.peer_static(), label);
                        if asked.contains_key(&key) {
                            continue;
                        }
                        asked.insert(key, Instant::now());
                        let (d2, s2) = (d.clone(), s.clone());
                        tokio::spawn(async move {
                            if let Err(e) = reconcile(&d2, &s2, label).await {
                                tracing::debug!(
                                    "asking {} for a log an epoch waits for: {e:#}",
                                    short(&s2.peer_static())
                                );
                            }
                        });
                    }
                }
            }
        }
    });
}

/// Runs a reconciliation of `label` with a peer and fetches what this
/// side lacks. (Boxed: fetching can lead to another reconciliation.)
pub fn reconcile<'a>(
    d: &'a Arc<Daemon>,
    s: &'a Session,
    label: Label,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let access = d.access(d.classify(s), &label);
        reconcile_inner(d, s, label, access).await
    })
}

/// [`reconcile`] on a session this device opened for one purpose, which says
/// what it is for: the other end's say does not come into it.
pub async fn reconcile_as(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    access: Access,
) -> anyhow::Result<()> {
    Box::pin(reconcile_inner(d, s, label, access)).await
}

async fn reconcile_inner(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    access: Access,
) -> anyhow::Result<()> {
    let kind = d.classify(s);
    if !access.takes_objects() {
        return Ok(());
    }
    Box::pin(crate::exchange::open(d, s, label, access, kind)).await?;
    // What a peer holds of a space is here now: whether this device is
    // locked out of an epoch of it (`spaces.md#a-member-who-cannot-open-an-epoch`).
    crate::locked_out::settled(d, s, &label);
    Ok(())
}

/// How long to wait for a peer's next message: [`REQUEST_TIMEOUT`], or
/// four round trips on a link slower than that.
pub(crate) fn patience(s: &Session) -> Duration {
    let rtt = s.stats().srtt.unwrap_or_default();
    REQUEST_TIMEOUT.max(rtt * 4)
}

/// How many bytes of objects that came together are taken in at once: what
/// each lot calls for is done once for it, so not one message at a time.
pub(crate) const INGEST_BATCH: usize = 16 << 20;

/// Fetches what one reconciliation learns this side lacks, as it learns it
/// (`sync.md#fetching-objects`). The ids go to the daemon's [`Spread`]:
/// a worker for this peer takes batches nobody else is being asked for, so
/// a set reconciled with several peers at once comes from all of them. A
/// fetcher dropped unfinished lets its worker run out on its own.
///
/// [`Spread`]: cardinal_sync::Spread
pub(crate) struct Fetcher {
    d: Arc<Daemon>,
    label: Label,
    peer: [u8; 32],
    wake: Arc<tokio::sync::Notify>,
    ended: Arc<std::sync::atomic::AtomicBool>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    /// How many ids it was told of.
    learned: usize,
    /// Whether the peer is someone else's device, which is told of at most
    /// [`MAX_WANTED`].
    limited: bool,
}

impl Fetcher {
    pub(crate) fn start(d: &Arc<Daemon>, s: &Session, label: Label, access: Access) -> Fetcher {
        let wake = Arc::new(tokio::sync::Notify::new());
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = access.takes_objects().then(|| {
            d.spread.lock().unwrap().join(label, s.peer_static());
            let (d, s, wake, ended) = (d.clone(), s.clone(), wake.clone(), ended.clone());
            tokio::spawn(async move { fetch_worker(&d, &s, label, access, &wake, &ended).await })
        });
        Fetcher {
            d: d.clone(),
            label,
            peer: s.peer_static(),
            wake,
            ended,
            task,
            learned: 0,
            limited: is_someone_else(d.classify(s)),
        }
    }

    /// The peer holds `ids`, which this side lacked when it learned them.
    /// From someone else's device, at most [`MAX_WANTED`] in all: the rest
    /// come with the next exchange.
    pub(crate) fn learn(&mut self, ids: Vec<[u8; 32]>) {
        if self.task.is_none() || ids.is_empty() {
            return;
        }
        let mut ids = ids;
        if self.limited {
            ids.truncate(MAX_WANTED.saturating_sub(self.learned));
        }
        let ids: Vec<[u8; 32]> = {
            let core = self.d.core();
            ids.into_iter()
                .filter(|id| !core.has_or_refused(&self.label, id))
                .collect()
        };
        self.learned += ids.len();
        self.d
            .spread
            .lock()
            .unwrap()
            .learn(self.label, self.peer, ids);
        self.wake.notify_one();
    }

    /// The reconciliation has ended: waits until everything learned has
    /// come, from this peer or another.
    pub(crate) async fn finish(mut self) -> anyhow::Result<()> {
        self.end();
        match self.task.take() {
            Some(t) => t.await?,
            None => Ok(()),
        }
    }

    fn end(&self) {
        self.ended.store(true, std::sync::atomic::Ordering::Release);
        self.wake.notify_one();
    }
}

impl Drop for Fetcher {
    fn drop(&mut self) {
        self.end();
    }
}

/// `want` batches in flight to one peer. One at a time costs a round trip
/// per 256 objects, which on a long path is most of the time a large
/// difference takes (`benchmarks/reconcile.md` on branch `iblt`): eight
/// keep a path of a few Mbit/s busy at an 80 ms round trip and cut a new
/// device's fetch on a 20-minute one eightfold. A contact's device serves 32
/// of a session's streams at once and own devices any number; a session
/// opened with a token is served 8 streams at once and resets the rest
/// (`mailbox::TOKEN_STREAMS`), so with any peer that is neither, four, which
/// leave room for the reconciliation's own stream.
const WANTS_IN_FLIGHT: usize = 8;
const WANTS_IN_FLIGHT_OTHERS: usize = 4;

/// The most one peer's fetcher holds or expects, in bytes: what has come and
/// not been taken in, and an estimate of what the batches in flight bring,
/// from the objects seen so far. A batch of 256 large entries (up to 256 KiB
/// each) is let out alone however large; 32 MiB keeps eight batches of
/// ordinary entries in flight, and a phone fetching from several peers at
/// once within a few hundred MiB at worst.
const FETCH_BUDGET: usize = 32 << 20;

/// An object's size before any has been seen, for the estimate.
const FIRST_GUESS: usize = 4096;

/// Whether one more batch may go out, with `inflight` out already and
/// `held` bytes come or expected; and if so, the size expected of each of
/// its objects, from the `seen` objects of `seen_bytes` so far.
fn room_for_a_batch(inflight: usize, held: usize, seen: usize, seen_bytes: usize) -> Option<usize> {
    let each = seen_bytes.checked_div(seen).unwrap_or(FIRST_GUESS);
    let next = each * cardinal_sync::MAX_WANT;
    (inflight == 0 || held + next <= FETCH_BUDGET).then_some(each)
}

/// How many `want` batches to keep in flight to a peer of this kind.
fn wants_in_flight(kind: PeerKind) -> usize {
    match kind {
        PeerKind::Own(_) | PeerKind::Contact(..) => WANTS_IN_FLIGHT,
        _ => WANTS_IN_FLIGHT_OTHERS,
    }
}

/// What one `want` batch brought: its ids, the bytes it was expected to
/// bring, and the objects.
type Fetched = (Vec<[u8; 32]>, usize, anyhow::Result<Vec<Vec<u8>>>);

/// Takes batches of what `s`'s peer holds and this side lacks, asks for
/// them, several at a time, and takes the objects in, until the
/// reconciliation has ended and nothing it learned is left: nothing for
/// this peer, and nothing it holds that is being fetched already, from
/// another peer or by another reconciliation with this one. Whoever waits
/// for the reconciliation has what the peer held then, or an error.
async fn fetch_worker(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    access: Access,
    wake: &tokio::sync::Notify,
    ended: &std::sync::atomic::AtomicBool,
) -> anyhow::Result<()> {
    let peer = s.peer_static();
    let window = wants_in_flight(d.classify(s));
    let mut got: Vec<Vec<u8>> = Vec::new();
    let mut bytes = 0usize;
    let mut asked: Vec<[u8; 32]> = Vec::new();
    let mut inflight: tokio::task::JoinSet<Fetched> = tokio::task::JoinSet::new();
    let mut expected = 0usize;
    let (mut seen, mut seen_bytes) = (0usize, 0usize);
    // What was asked for and not settled: given back if this ends early.
    let mut out: HashSet<[u8; 32]> = HashSet::new();
    let done = |ids: &[[u8; 32]], out: &mut HashSet<[u8; 32]>| {
        settle(d, &label, peer, ids);
        ids.iter().for_each(|id| {
            out.remove(id);
        });
    };
    let r: anyhow::Result<()> = async {
        loop {
            let over = ended.load(std::sync::atomic::Ordering::Acquire);
            // Ask for more while there is room, in batches and in bytes:
            // as much as this peer's answers have shown it takes.
            loop {
                let (each_batch, room) = d.exchanges.flow(&peer, window);
                if inflight.len() >= room {
                    break;
                }
                let Some(each) =
                    room_for_a_batch(inflight.len(), expected + bytes, seen, seen_bytes)
                else {
                    break;
                };
                let batch = d.spread.lock().unwrap().take(&label, peer, each_batch);
                if batch.is_empty() {
                    break;
                }
                // What came meanwhile from someone else is not asked for.
                let (held, batch): (Vec<[u8; 32]>, Vec<[u8; 32]>) = {
                    let core = d.core();
                    batch
                        .into_iter()
                        .partition(|id| core.has_or_refused(&label, id))
                };
                if !held.is_empty() {
                    settle(d, &label, peer, &held);
                }
                if batch.is_empty() {
                    continue;
                }
                let guess = each * batch.len();
                expected += guess;
                out.extend(&batch);
                let (d2, s2) = (d.clone(), s.clone());
                inflight.spawn(async move {
                    if let Some(t) = crate::news::late() {
                        tokio::time::sleep(t).await;
                    }
                    let start = Instant::now();
                    #[cfg(test)]
                    let r = match d2.fetch_trouble.meet(&label).await {
                        true => Err(anyhow::anyhow!("a fetch that fails")),
                        false => fetch_raw(&d2, &s2, label, &batch, access).await,
                    };
                    #[cfg(not(test))]
                    let r = fetch_raw(&d2, &s2, label, &batch, access).await;
                    let rtt = s2.stats().srtt.unwrap_or_default();
                    let n = r.as_ref().ok().map(|o| o.iter().map(Vec::len).sum());
                    d2.exchanges
                        .answered(s2.peer_static(), n, start.elapsed(), rtt, window);
                    (batch, guess, r)
                });
            }
            if inflight.is_empty() {
                if !got.is_empty() {
                    // Nothing more to ask for now: take in what came.
                    bytes = 0;
                    let objects = std::mem::take(&mut got);
                    let ids = std::mem::take(&mut asked);
                    let r = ingest_from(d, s, label, objects, access, over).await;
                    done(&ids, &mut out);
                    r?;
                    continue;
                }
                if !over {
                    wake.notified().await;
                    continue;
                }
                // Something this peer holds is on its way already: it is
                // not here yet, and if it does not come, this one is asked
                // next.
                let moved = d.spread_moved.notified();
                if !d.spread.lock().unwrap().being_fetched(&label, peer) {
                    return Ok(());
                }
                let _ = tokio::time::timeout(Duration::from_millis(200), moved).await;
                continue;
            }
            // An answer, or news of more to ask for while there is room.
            let room = inflight.len() < window;
            let joined = tokio::select! {
                j = inflight.join_next() => j,
                _ = wake.notified(), if room => None,
            };
            let Some(joined) = joined else { continue };
            let (batch, guess, r) = joined?;
            expected -= guess;
            match r {
                Ok(objects) => {
                    asked.extend_from_slice(&batch);
                    let n = objects.iter().map(Vec::len).sum::<usize>();
                    seen += objects.len();
                    seen_bytes += n;
                    bytes += n;
                    got.extend(objects);
                }
                Err(e) => {
                    // What this one and the others were asked for goes back
                    // to other holders, and to this peer where another
                    // reconciliation with it is under way.
                    inflight.abort_all();
                    let objects = std::mem::take(&mut got);
                    let _ = ingest_from(d, s, label, objects, access, true).await;
                    done(&std::mem::take(&mut asked), &mut out);
                    return Err(e);
                }
            }
            if bytes >= INGEST_BATCH {
                bytes = 0;
                let objects = std::mem::take(&mut got);
                let ids = std::mem::take(&mut asked);
                let r = ingest_from(d, s, label, objects, access, false).await;
                done(&ids, &mut out);
                r?;
            }
        }
    }
    .await;
    inflight.abort_all();
    {
        let mut spread = d.spread.lock().unwrap();
        let out: Vec<[u8; 32]> = out.into_iter().collect();
        spread.give_back(&label, peer, &out);
        spread.leave(&label, peer);
    }
    d.spread_moved.notify_waiters();
    if r.is_ok() && d.spread.lock().unwrap().len(&label) == 0 {
        tracing::trace!("reconcile {}: all fetched", short(&label));
    }
    r
}

/// The answer for `ids` has come and been taken in: what is held now is
/// done with, the rest goes to another holder.
fn settle(d: &Daemon, label: &Label, peer: [u8; 32], ids: &[[u8; 32]]) {
    let core = d.core();
    d.spread
        .lock()
        .unwrap()
        .settle(label, peer, ids, |id| core.has_or_refused(label, id));
    drop(core);
    d.spread_moved.notify_waiters();
}

/// Tests: what befalls the next `want`s of a set.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FetchTrouble {
    /// How long each waits before it goes.
    pub late: std::sync::Mutex<Option<(Label, Duration)>>,
    /// How many of them fail, after that wait.
    pub fail: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl FetchTrouble {
    /// Waits as told; whether the fetch is to fail.
    // `fetch_update` is `try_update` in the newest Rust only.
    #[allow(deprecated)]
    async fn meet(&self, label: &Label) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let Some((_, late)) = self.late.lock().unwrap().filter(|(l, _)| l == label) else {
            return false;
        };
        tokio::time::sleep(late).await;
        let less = |n: usize| n.checked_sub(1);
        self.fail.fetch_update(SeqCst, SeqCst, less).is_ok()
    }
}

/// Fetches objects of a set by id with `want`, and ingests them.
pub async fn fetch_objects(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    ids: Vec<[u8; 32]>,
    access: Access,
) -> anyhow::Result<()> {
    if !access.takes_objects() {
        return Ok(());
    }
    let got = fetch_raw(d, s, label, &ids, access).await?;
    if !got.is_empty() {
        ingest(d, s, label, got, access).await?;
    }
    Ok(())
}

/// Asks for objects of a set by id with `want`, and gives what came that
/// is one of them.
async fn fetch_raw(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    ids: &[[u8; 32]],
    access: Access,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let wanted: HashSet<[u8; 32]> = ids.iter().copied().collect();
    let mut got: Vec<Vec<u8>> = Vec::new();
    let mut bytes = 0;
    let wait = patience(s);
    'asking: for msg in want_messages(label, ids) {
        let mut st = s.open_stream(Service::SYNC, Priority::Background)?;
        st.send_message(&to_value(&msg)).await?;
        let _ = st.shutdown().await;
        loop {
            let v = tokio::time::timeout(wait, st.recv_message_max(MAX_MESSAGE))
                .await
                .map_err(|_| anyhow::anyhow!("timed out"))??;
            let Some(v) = v else { break };
            if let Message::Objects { objects, .. } = from_value(v)? {
                bytes += objects.iter().map(Vec::len).sum::<usize>();
                got.extend(objects);
                if bytes > MAX_FETCHED {
                    break 'asking;
                }
            }
        }
    }
    // Check every object against the ids asked for.
    let found = object_ids(d, label, access, &got);
    let mut found = found.into_iter();
    got.retain(|_| {
        found
            .next()
            .flatten()
            .is_some_and(|id| wanted.contains(&id))
    });
    Ok(got)
}

/// The identity whose log `label` is, of someone other than this person,
/// as objects of it that came from a peer with `access` are taken: the one
/// the access names, one this device keeps or knows of, or, from one of
/// this person's own devices, a log under its own label that this device
/// does not know of yet. A device just paired gets its contacts' logs, and
/// its personas', from the device it paired with, and they can come before
/// the account space that names them (`sync.md#sets`,
/// `identity.md#distribution`, `personas.rs`). Never a space held here.
pub(crate) fn log_owner(
    core: &crate::core::Core,
    label: &Label,
    access: Access,
    objects: &[Vec<u8>],
) -> Option<[u8; 32]> {
    let known = match access {
        Access::Other(identity) => Some(identity),
        _ => core.other_of_label(label),
    };
    known.or_else(|| {
        (access == Access::Full
            && Some(*label) != core.identity_label()
            && !core.spaces.contains_key(label))
        .then(|| crate::personas::log_of_label(objects, label))
        .flatten()
    })
}

/// The id of each object of a set, as the layer that owns the set makes
/// it: an identity entry's, or the BLAKE3 of the bytes. `None` for one
/// that is not even an entry. Which a set is, is read as
/// [`Daemon::ingest`] reads it, so that what is checked against the ids
/// an exchange named is what is then taken in.
pub(crate) fn object_ids(
    d: &Daemon,
    label: Label,
    access: Access,
    objects: &[Vec<u8>],
) -> Vec<Option<[u8; 32]>> {
    let log = is_log(&d.core(), label, access, objects);
    ids_as(log, objects)
}

/// Whether objects of `label` from a peer with `access` are identity
/// entries: of this person's log, or of another's as [`log_owner`] reads it.
pub(crate) fn is_log(
    core: &crate::core::Core,
    label: Label,
    access: Access,
    objects: &[Vec<u8>],
) -> bool {
    matches!(access, Access::Join(_) | Access::Other(_))
        || Some(label) == core.identity_label()
        || log_owner(core, &label, access, objects).is_some()
}

/// The ids of `objects`: identity entries' ids where they are entries of a
/// `log`, else the BLAKE3 of the bytes.
pub(crate) fn ids_as(log: bool, objects: &[Vec<u8>]) -> Vec<Option<[u8; 32]>> {
    objects
        .iter()
        .map(|b| {
            if log {
                cardinal_identity::IdentityEntry::decode(b)
                    .ok()
                    .map(|e| e.id())
            } else {
                Some(*blake3::hash(b).as_bytes())
            }
        })
        .collect()
}

/// Ingests objects of a set from a peer.
async fn ingest(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    objects: Vec<Vec<u8>>,
    access: Access,
) -> anyhow::Result<()> {
    ingest_from(d, s, label, objects, access, true).await
}

/// [`ingest`], reconciling again with the peer for missing parents only if
/// `follow`: not while more of the same set is still coming.
pub(crate) async fn ingest_from(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    objects: Vec<Vec<u8>>,
    access: Access,
    follow: bool,
) -> anyhow::Result<()> {
    if objects.is_empty() || crate::locked_out::test_keeps_back(d, &label) {
        return Ok(());
    }
    let d2 = d.clone();
    let outcome = tokio::task::spawn_blocking(move || d2.ingest(label, objects, access)).await??;
    d.pass_on(label, outcome.complete, outcome.objects, s.peer_static());
    // A contact this device just learned of: it needs their log to tell
    // which of their writes count, whatever came in the same reconcile.
    let missing = d.core().missing_logs();
    for label in missing {
        let (d2, s2) = (d.clone(), s.clone());
        tokio::spawn(async move {
            if let Err(e) = reconcile(&d2, &s2, label).await {
                tracing::debug!("reconcile {}: {e:#}", short(&label));
            }
        });
    }
    // Entries not stored because their authors' logs as held here do not
    // list their keys (D207): those logs are fetched, and where one has
    // more than it had, the space is reconciled again, which brings the
    // entries again. Where none has more, nothing is asked again, so a
    // peer offering entries no log will list cannot keep this going.
    if !outcome.unlisted.is_empty() {
        let (d2, s2) = (d.clone(), s.clone());
        let unlisted = outcome.unlisted;
        tokio::spawn(async move {
            let mut more = false;
            for (log, before) in unlisted {
                if let Err(e) = reconcile(&d2, &s2, log).await {
                    tracing::debug!("reconcile {}: {e:#}", short(&log));
                }
                more |= d2.core().heads(&log) != before;
            }
            if more {
                if let Err(e) = reconcile(&d2, &s2, label).await {
                    tracing::debug!("reconcile {} again: {e:#}", short(&label));
                }
            }
        });
    }
    if outcome.missing_parents && follow {
        let d2 = d.clone();
        let s2 = s.clone();
        tokio::spawn(async move {
            if let Err(e) = reconcile(&d2, &s2, label).await {
                tracing::debug!("reconcile for missing parents: {e:#}");
            }
        });
    }
    Ok(())
}

/// Sends one peer a notice (`sync.md#notices`): the objects, if there are
/// any and they are small, else the heads.
pub async fn notice(
    s: &Session,
    label: Label,
    objects: &[Vec<u8>],
    heads: Vec<[u8; 32]>,
) -> anyhow::Result<()> {
    let total: usize = objects.iter().map(|e| e.len()).sum();
    let msg = if !objects.is_empty() && total <= PUSH_LIMIT {
        Message::Objects {
            label,
            objects: objects.to_vec(),
        }
    } else {
        Message::Heads { label, ids: heads }
    };
    let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
    st.send_message(&to_value(&msg)).await?;
    st.shutdown().await?;
    Ok(())
}

/// Sends objects of a set to a peer unasked, in one message, in the order
/// given: entries that belong together, such as a guardian's log up to what
/// it did (`identity.md#distribution`).
pub async fn send_objects(s: &Session, label: Label, objects: Vec<Vec<u8>>) -> anyhow::Result<()> {
    let msg = Message::Objects { label, objects };
    let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
    st.send_message(&to_value(&msg)).await?;
    st.shutdown().await?;
    Ok(())
}

/// Which of a space's entries `ids` (sealed ids) a peer holds: it serves
/// only what it has stored.
pub async fn held_by(
    s: &Session,
    space: Label,
    ids: &[[u8; 32]],
) -> anyhow::Result<std::collections::HashSet<[u8; 32]>> {
    let mut held = std::collections::HashSet::new();
    for chunk in ids.chunks(1024) {
        let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
        let want = Message::Want {
            label: space,
            ids: chunk.to_vec(),
        };
        st.send_message(&to_value(&want)).await?;
        let _ = st.shutdown().await;
        while let Some(v) = st.recv_message_max(MAX_MESSAGE).await? {
            if let Message::Objects { objects, .. } = from_value(v)? {
                for o in objects {
                    if let Ok(e) = cardinal_space::SealedEntry::decode(&o) {
                        held.insert(e.sealed_id());
                    }
                }
            }
        }
    }
    Ok(held)
}

/// How long a removed device gets to take its removal (D287).
const TELL_REMOVED_WITHIN: Duration = Duration::from_secs(10);

/// A device whose claim names a key its identity's log, as this device
/// holds it, removed (`link.md#identity-binding`, D287): sent that log as
/// far as its removal, with what the removal rests on, a recovery's
/// guardians' confirmations too (D296), before the session closes. Never
/// what was written after it, and no secret. Nothing else is done with the
/// session: no stream it opens is served.
pub async fn tell_removed(d: Arc<Daemon>, s: Session) {
    let Some(pi) = s.peer_identity() else {
        s.close("removed");
        return;
    };
    let label = identity_log_label(&pi.identity);
    let (objects, removals) = d.core().removal_objects(&pi.identity, &pi.signing_key);
    tracing::info!(
        "telling a removed device, {}, of its removal: {} entries",
        short(&s.peer_static()),
        objects.len()
    );
    let tell = async {
        let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
        st.send_message(&to_value(&Message::Objects { label, objects }))
            .await?;
        st.shutdown().await?;
        // until it holds its removal: a peer serves only what it stored
        let Some(head) = removals.first().copied() else {
            return anyhow::Ok(());
        };
        loop {
            let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
            let want = Message::Want {
                label,
                ids: vec![head],
            };
            st.send_message(&to_value(&want)).await?;
            let _ = st.shutdown().await;
            while let Some(v) = st.recv_message_max(MAX_MESSAGE).await? {
                if matches!(from_value(v)?, Message::Objects { objects, .. } if !objects.is_empty())
                {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    match tokio::time::timeout(TELL_REMOVED_WITHIN, tell).await {
        Ok(Ok(())) => tracing::info!("the removed device took its removal"),
        Ok(Err(e)) => tracing::debug!("telling a removed device of its removal: {e:#}"),
        Err(_) => tracing::debug!("telling a removed device of its removal took too long"),
    }
    s.close("removed");
}

/// Sends one object to a peer and waits until it holds it: a peer serves
/// only what it has stored.
pub async fn deliver(
    s: &Session,
    label: Label,
    object: Vec<u8>,
    id: [u8; 32],
) -> anyhow::Result<()> {
    let msg = Message::Objects {
        label,
        objects: vec![object],
    };
    let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
    st.send_message(&to_value(&msg)).await?;
    st.shutdown().await?;
    for _ in 0..100 {
        let mut st = s.open_stream(Service::SYNC, Priority::Interactive)?;
        let want = Message::Want {
            label,
            ids: vec![id],
        };
        st.send_message(&to_value(&want)).await?;
        let _ = st.shutdown().await;
        while let Some(v) = st.recv_message_max(MAX_MESSAGE).await? {
            if matches!(from_value(v)?, Message::Objects { objects, .. } if !objects.is_empty()) {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("that device did not take the entry")
}

/// For tests: `CARDINAL2_TEST_BLOB_DELAY_MS` delays every blob reply this
/// daemon sends, one reply at a time and in proportion to its size, to
/// stand in for a slow link (the delay is per MiB; a reply is typically
/// about 1 MiB, an index or a "not held" much less).
fn test_blob_delay() -> Option<u64> {
    static DELAY: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *DELAY.get_or_init(|| {
        std::env::var("CARDINAL2_TEST_BLOB_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|ms| *ms > 0)
    })
}

/// Whether a peer may ask for objects by id (`sync.md#blob-transfer`):
/// chunk ids are unguessable and chunks useless without the key in a
/// reference, so knowing an id is the right to fetch it, from a device with
/// a session: the person's own devices, and contacts, whatever space the
/// reference came in or none ("send this file to Ben"). Not a token's
/// session, which reaches this device as a host: a host serves token
/// holders only the stored sets the owner allowed, and this one keeps none
/// for anyone. Nor someone not a contact yet.
fn may_fetch_blobs(kind: Option<PeerKind>) -> bool {
    matches!(
        kind,
        Some(PeerKind::Own(_) | PeerKind::Proven | PeerKind::Contact(..))
    )
}

/// What this device answers to `req`: each object it holds, flushed
/// first, since an answer may be counted as a copy, and none of those
/// `leaving` names, which it is dropping (`blobs.md#dropping-a-chunk`).
/// Each is checked against its id as it is read (`blobs.md#storing`): one
/// damaged on disk is not given but deleted, so that nothing counts it as
/// held and the fetching that keeps what this device holds gets it again.
fn answer_blobs<S: cardinal_blob::ObjectStore + ?Sized>(
    store: &S,
    leaving: &std::sync::Mutex<HashSet<[u8; 32]>>,
    damaged: &dyn Fn(),
    req: &BlobRequest,
) -> BlobReply {
    if !flushed(store, &req.ids) {
        return cardinal_sync::BlobRequest { ids: Vec::new() }.serve(|_| None);
    }
    req.serve(|id| whole(store, leaving, damaged, id))
}

/// Whether what is held of `ids` is on the disk, flushing it if not. An
/// answer may be counted as a copy (`blobs.md#dropping-a-chunk`): only what
/// is flushed is given.
fn flushed<S: cardinal_blob::ObjectStore + ?Sized>(store: &S, ids: &[[u8; 32]]) -> bool {
    if !ids.iter().any(|id| store.pending(id)) {
        return true;
    }
    let done = store.sync();
    if let Err(e) = &done {
        tracing::warn!("cannot flush stored objects: {e}");
    }
    done.is_ok()
}

/// A piece this device holds, whole, and is not dropping. One that is not
/// whole is deleted, and `damaged` told.
fn whole<S: cardinal_blob::ObjectStore + ?Sized>(
    store: &S,
    leaving: &std::sync::Mutex<HashSet<[u8; 32]>>,
    damaged: &dyn Fn(),
    id: &[u8; 32],
) -> Option<Vec<u8>> {
    // being dropped: not counted as a copy by whoever asks
    if leaving
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(id)
    {
        return None;
    }
    let bytes = store.get(id).ok().flatten()?;
    if cardinal_blob::object_id(&bytes) == *id {
        return Some(bytes);
    }
    tracing::warn!("a stored object is damaged: {}", hex::encode(id));
    if let Err(e) = store.delete(id) {
        tracing::warn!("cannot delete a damaged object: {e}");
    }
    damaged();
    None
}

/// Answers a request on the `blob` service from what this device holds:
/// its person's, and what it stores for whoever asks (`stored.rs`).
pub(crate) fn answer_ask(d: &Daemon, kind: PeerKind, ask: &BlobAsk) -> Vec<u8> {
    // a token holder gets what its owner stores here, and nothing else
    let mine = may_fetch_blobs(Some(kind));
    let stored = |id: &[u8; 32]| crate::stored::piece(d, kind, id);
    let (store, leaving) = (&*d.store, &*d.leaving);
    let damaged = &|| d.keeping.lost_some();
    match ask {
        BlobAsk::Fetch(req) => {
            let mut reply = match mine {
                true => answer_blobs(store, leaving, damaged, req),
                false => req.serve(|_| None),
            };
            for i in &mut reply.items {
                if let cardinal_sync::BlobItem::NotHeld(id) = *i {
                    if let Some(ciphertext) = stored(&id) {
                        *i = cardinal_sync::BlobItem::Held { id, ciphertext };
                    }
                }
            }
            reply.encode()
        }
        BlobAsk::Held(ids) => {
            let mine = mine && flushed(store, ids);
            let mut left = crate::keeping::looked_at();
            let of = |id: &[u8; 32]| {
                let dropping = leaving
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(id);
                let own = match mine && !dropping && store.has(id).unwrap_or(false) {
                    true => crate::keeping::told_within(d, kind, id, &mut left),
                    false => Standing::NotHeld,
                };
                (*id, own.max(crate::stored::told(d, kind, id)))
            };
            HeldReply(ids.iter().map(of).collect()).encode()
        }
        BlobAsk::Prove { nonce, ids } => {
            let mine = mine && flushed(store, ids);
            let of = |id: &[u8; 32]| {
                let own = mine.then(|| whole(store, leaving, damaged, id)).flatten();
                let own = own
                    .map(|bytes| (crate::keeping::proving(d, kind, id), bytes))
                    .filter(|(s, _)| *s != Standing::NotHeld);
                let best = match own {
                    Some((s, bytes)) if s.keeps() => Some((s, bytes)),
                    // a keeper's word over a viewer's
                    own => crate::stored::counted(d, kind, id)
                        .map(|b| (Standing::Keeper, b))
                        .or(own),
                };
                match best {
                    Some((s, bytes)) => ProofItem::Proved {
                        id: *id,
                        proof: proof(nonce, &bytes),
                        viewer: !s.keeps(),
                    },
                    None => ProofItem::NotHeld(*id),
                }
            };
            ProveReply(ids.iter().map(of).collect()).encode()
        }
    }
}

/// Serves blob objects: whatever this device holds of those asked for.
async fn serve_blob(d: &Arc<Daemon>, kind: PeerKind, mut st: Stream) -> anyhow::Result<()> {
    let Some(v) = st.recv_message_max(1 << 20).await? else {
        return Ok(());
    };
    // more than 64 ids, or not a request, is malformed, and said so (D168)
    let ask = match BlobAsk::from_value(&v) {
        Ok(ask) => ask,
        Err(e) => {
            if !matches!(e, cardinal_sync::SyncError::UnknownOp(_)) {
                st.reset(cardinal_link::reset::MALFORMED);
            }
            return Err(e.into());
        }
    };
    let answering = d.clone();
    let bytes = tokio::task::spawn_blocking(move || answer_ask(&answering, kind, &ask)).await?;
    if let Some(ms) = test_blob_delay() {
        static SLOW_LINK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _one_at_a_time = SLOW_LINK.lock().await;
        let mib = bytes.len() as f64 / (1 << 20) as f64;
        tokio::time::sleep(Duration::from_secs_f64(ms as f64 / 1000.0 * mib)).await;
    }
    st.send_message_bytes(&bytes).await?;
    st.shutdown().await?;
    tracing::trace!("blob stream {} served {} bytes", st.id(), bytes.len());
    Ok(())
}

/// Asks one device for objects on the `blob` service: one request, one
/// reply. Used by fetches and by copy checks alike. It waits as long as
/// the session lasts: there is no reply for busy, and no fixed time;
/// the caller moves on by what it learned of the device
/// ([`crate::sched::PeerStats::expect`]).
pub(crate) async fn blob_request(
    s: &Session,
    ids: Vec<[u8; 32]>,
    priority: Priority,
) -> anyhow::Result<BlobReply> {
    let ask = BlobAsk::Fetch(BlobRequest { ids });
    Ok(BlobReply::decode(&ask_blob(s, &ask, priority).await?)?)
}

/// One request and its reply on the `blob` service.
async fn ask_blob(s: &Session, ask: &BlobAsk, priority: Priority) -> anyhow::Result<Vec<u8>> {
    let mut st = s.open_stream(Service::BLOB, priority)?;
    st.send_message(&ask.to_record().into()).await?;
    st.shutdown().await?;
    tracing::trace!("blob request on stream {}", st.id());
    st.recv_message_bytes_max(MAX_MESSAGE)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no reply"))
}

/// Asks a device which of these pieces it holds, moving none: at most 64
/// (`sync.md#asking-without-moving`). A claim, never enough to drop on. A
/// device from before this fails it, and has then said nothing.
pub(crate) async fn held_request(s: &Session, ids: Vec<[u8; 32]>) -> anyhow::Result<HeldReply> {
    let ask = BlobAsk::Held(ids);
    Ok(HeldReply::decode(
        &ask_blob(s, &ask, Priority::Background).await?,
    )?)
}

/// Has a device prove it holds these pieces, at most 64, over a new nonce,
/// which is returned with the reply: check each against this device's own
/// copy with [`ProveReply::checked`].
#[allow(dead_code)] // used by dropping (D330)
pub(crate) async fn prove_request(
    s: &Session,
    ids: Vec<[u8; 32]>,
) -> anyhow::Result<([u8; 32], ProveReply)> {
    let nonce = cardinal_crypto::random_bytes();
    let ask = BlobAsk::Prove { nonce, ids };
    let reply = ask_blob(s, &ask, Priority::Background).await?;
    Ok((nonce, ProveReply::decode(&reply)?))
}

/// Fetches chunks and indexes from this person's online devices. Returns
/// what was found; ids no device holds are left out.
pub async fn fetch_blobs(
    d: &Arc<Daemon>,
    ids: &[[u8; 32]],
    priority: Priority,
) -> Vec<([u8; 32], Vec<u8>)> {
    fetch_blobs_from(d, ids, priority, None).await
}

/// The same, asking a contact's devices too.
pub async fn fetch_blobs_from(
    d: &Arc<Daemon>,
    ids: &[[u8; 32]],
    priority: Priority,
    contact: Option<[u8; 32]>,
) -> Vec<([u8; 32], Vec<u8>)> {
    let mut out = Vec::new();
    let mut left: HashSet<[u8; 32]> = ids.iter().copied().collect();
    loop {
        let mut f = BlobFetch::new(d.clone(), priority);
        if let Some(who) = contact {
            f = f.from_contact(who);
        }
        let mut seen = HashSet::new();
        for id in ids.iter().filter(|id| left.contains(*id)) {
            if seen.insert(*id) {
                f.push(*id);
            }
        }
        while let Some(ev) = f.next().await {
            if let BlobEvent::Got(items) = ev {
                for (id, _) in &items {
                    left.remove(id);
                }
                out.extend(items);
            }
        }
        // nobody in session holds the rest: a member's host may
        if left.is_empty() || !crate::through::look_for(d).await {
            return out;
        }
    }
}

/// What [`BlobFetch::next`] reports.
#[derive(Debug)]
pub enum BlobEvent {
    /// Objects received, verified against their ids.
    Got(Vec<([u8; 32], Vec<u8>)>),
    /// Ids that no online device holds (or that every device holding them
    /// failed to send).
    Unavailable(Vec<[u8; 32]>),
}

/// A finished request.
struct BlobDone {
    request: u64,
    peer: [u8; 32],
    /// Whether a newer session has replaced the one it was asked over.
    replaced: bool,
    result: anyhow::Result<BlobReply>,
}

/// Fetches blob objects from all online devices at once, following
/// [`crate::sched::Scheduler`]: work goes to the devices that are fast
/// now, objects one device lacks are asked of the others at once, and
/// slow requests are hedged. Ids can be added while it runs, so a caller
/// can keep the link busy across files. Per-device estimates live in the
/// daemon and carry over between fetches.
pub struct BlobFetch {
    d: Arc<Daemon>,
    priority: Priority,
    sched: Scheduler,
    sessions: HashMap<[u8; 32], Session>,
    peers_checked: Option<Instant>,
    inflight: tokio::task::JoinSet<BlobDone>,
    /// The requests in flight, to drop one whose objects all came from
    /// elsewhere.
    handles: HashMap<u64, tokio::task::AbortHandle>,
    ready: VecDeque<BlobEvent>,
    /// A contact whose devices may hold what is wanted too.
    from: Option<[u8; 32]>,
}

impl BlobFetch {
    /// An empty fetch at `priority`.
    pub fn new(d: Arc<Daemon>, priority: Priority) -> BlobFetch {
        BlobFetch {
            d,
            priority,
            sched: Scheduler::new(),
            sessions: HashMap::new(),
            peers_checked: None,
            inflight: tokio::task::JoinSet::new(),
            handles: HashMap::new(),
            ready: VecDeque::new(),
            from: None,
        }
    }

    /// Asks a contact's devices as well as this person's.
    pub fn from_contact(mut self, who: [u8; 32]) -> BlobFetch {
        self.from = Some(who);
        self
    }

    /// Adds an id to fetch, after those added before.
    pub fn push(&mut self, id: [u8; 32]) {
        self.sched.push(id);
    }

    /// Adds an id to fetch, before those of a higher rank.
    pub fn push_ranked(&mut self, id: [u8; 32], rank: crate::sched::Rank) {
        self.sched.push_ranked(id, rank);
    }

    /// Ids wanted and not received yet.
    pub fn wanted(&self) -> usize {
        self.sched.wanted()
    }

    /// Requests in flight.
    pub fn in_flight(&self) -> usize {
        self.inflight.len()
    }

    /// Whether [`next`](Self::next) has nothing left to report.
    pub fn is_idle(&self) -> bool {
        self.sched.is_idle() && self.inflight.is_empty() && self.ready.is_empty()
    }

    fn refresh_peers(&mut self) {
        if self
            .peers_checked
            .is_some_and(|t| t.elapsed() < Duration::from_millis(500))
        {
            return;
        }
        self.peers_checked = Some(Instant::now());
        let mut sessions = self.d.own_sessions();
        if let Some(who) = self.from {
            let theirs = self.d.sessions_of(&who);
            tracing::debug!(
                "fetching from {} of {}'s devices too",
                theirs.len(),
                short(&who)
            );
            sessions.extend(theirs);
        }
        // the contacts' devices that store for this person, which hold
        // what no device of theirs may have now (`filling.rs`)
        let have: HashSet<[u8; 32]> = sessions.iter().map(Session::peer_static).collect();
        let storing = crate::filling::sessions(&self.d).into_iter();
        // and hosts that members of this person's spaces name (`through.rs`)
        let storing = storing.chain(crate::through::sessions(&self.d));
        sessions.extend(storing.filter(|s| !have.contains(&s.peer_static())));
        let stats = self.d.blob_stats.lock().unwrap_or_else(|e| e.into_inner());
        let peers: Vec<([u8; 32], PeerStats)> = sessions
            .iter()
            .map(|s| {
                let k = s.peer_static();
                (k, stats.get(&k).copied().unwrap_or_default())
            })
            .collect();
        drop(stats);
        self.sched.set_peers(&peers);
        self.sessions = sessions.into_iter().map(|s| (s.peer_static(), s)).collect();
    }

    fn start_requests(&mut self) {
        self.refresh_peers();
        for r in self.sched.poll(Instant::now()) {
            let Some(s) = self.sessions.get(&r.peer).cloned() else {
                self.sched.failed(r.id, Instant::now());
                continue;
            };
            if r.hedge {
                tracing::debug!(
                    "asking {} too for {} objects (slow request)",
                    short(&r.peer),
                    r.ids.len()
                );
            }
            let priority = self.priority;
            let h = self.inflight.spawn(async move {
                let result = blob_request(&s, r.ids, priority).await;
                BlobDone {
                    request: r.id,
                    peer: r.peer,
                    replaced: s.close_reason().is_some_and(|r| r.is_replaced()),
                    result,
                }
            });
            self.handles.insert(r.id, h);
        }
        // A late request whose objects all came from another holder: its
        // stream is dropped, and its device's room freed.
        for rid in self.sched.moot() {
            if let Some(h) = self.handles.remove(&rid) {
                h.abort();
            }
            self.sched.cancel(rid, Instant::now());
        }
        let gone = self.sched.take_unavailable();
        if !gone.is_empty() {
            crate::through::wanted(&self.d);
            self.ready.push_back(BlobEvent::Unavailable(gone));
        }
    }

    fn done(&mut self, r: BlobDone) {
        self.handles.remove(&r.request);
        let now = Instant::now();
        let mut received = 0;
        match r.result {
            Ok(reply) => {
                let got = reply.verified();
                let ids: Vec<[u8; 32]> = got.iter().map(|(i, _)| *i).collect();
                let bytes: u64 = got.iter().map(|(_, b)| b.len() as u64).sum();
                received = bytes;
                let out = self.sched.reply(r.request, &ids, bytes, now);
                let keep: HashSet<[u8; 32]> = out.accepted.into_iter().collect();
                let got: Vec<_> = got.into_iter().filter(|(i, _)| keep.contains(i)).collect();
                if !got.is_empty() {
                    self.ready.push_back(BlobEvent::Got(got));
                }
            }
            Err(e) => {
                tracing::debug!("blob request to {}: {e:#}", short(&r.peer));
                match r.replaced {
                    true => {
                        // it is here over the newer one: looked for now
                        self.sched.replaced(r.request, now);
                        self.peers_checked = None;
                    }
                    false => self.sched.failed(r.request, now),
                }
            }
        }
        if let Some(mut st) = self.sched.stats(&r.peer) {
            let mut all = self.d.blob_stats.lock().unwrap_or_else(|e| e.into_inner());
            // Estimates are this fetch's latest; the total adds up every
            // fetch's replies (several run at once, each with its own copy).
            st.bytes_total = all.get(&r.peer).map_or(0, |s| s.bytes_total) + received;
            all.insert(r.peer, st);
        }
    }

    /// The next objects received, or ids found unavailable; `None` once
    /// everything pushed has been reported.
    pub async fn next(&mut self) -> Option<BlobEvent> {
        loop {
            if let Some(ev) = self.ready.pop_front() {
                return Some(ev);
            }
            self.start_requests();
            if let Some(ev) = self.ready.pop_front() {
                return Some(ev);
            }
            if self.inflight.is_empty() {
                if self.sched.is_idle() {
                    return None;
                }
                // Devices that may have the rest are busy or gone: look
                // again shortly.
                self.peers_checked = None;
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            let deadline = self
                .sched
                .next_deadline()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(1))
                .max(Instant::now() + Duration::from_millis(5));
            tokio::select! {
                r = self.inflight.join_next() => match r {
                    Some(Ok(r)) => self.done(r),
                    Some(Err(e)) => tracing::debug!("blob request task: {e}"),
                    None => {}
                },
                _ = tokio::time::sleep_until(deadline.into()) => {}
            }
        }
    }
}

/// Whether a set holds every id.
pub fn holds_all(set: &MemSet, ids: &[[u8; 32]]) -> bool {
    ids.iter().all(|i| set.contains_id(i))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `blobs.md#dropping-a-chunk`, step 1, Lock: while a device is
    /// dropping a chunk it stops answering for it, replying that it is not
    /// held, so that no one checking for copies counts this one; once it
    /// unlocks, it answers again. And `blobs.md#storing`: it answers for a
    /// chunk only once the chunk is flushed.
    #[test]
    fn a_chunk_being_dropped_or_not_yet_flushed_is_not_answered_for_so() {
        use cardinal_blob::{FsStore, Fsync, ObjectStore};
        use cardinal_sync::BlobItem;
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::open(dir.path(), Fsync::Deferred).unwrap();
        let (a, b) = (b"a chunk".to_vec(), b"another".to_vec());
        let (ia, ib) = (cardinal_blob::object_id(&a), cardinal_blob::object_id(&b));
        store.put(&ia, &a).unwrap();
        store.put(&ib, &b).unwrap();
        let leaving = std::sync::Mutex::new(HashSet::new());
        let ask = || BlobRequest { ids: vec![ia, ib] };
        // written, not yet flushed: flushed before the answer
        assert!(store.pending(&ia) && store.pending(&ib));
        let reply = answer_blobs(&store, &leaving, &|| {}, &ask());
        assert!(!store.pending(&ia) && !store.pending(&ib), "flushed first");
        assert_eq!(
            reply.items,
            vec![
                BlobItem::Held {
                    id: ia,
                    ciphertext: a.clone()
                },
                BlobItem::Held {
                    id: ib,
                    ciphertext: b.clone()
                },
            ]
        );
        // locked: not held, though it is
        leaving.lock().unwrap().insert(ia);
        let reply = answer_blobs(&store, &leaving, &|| {}, &ask());
        assert_eq!(reply.items[0], BlobItem::NotHeld(ia));
        assert!(matches!(&reply.items[1], BlobItem::Held { id, .. } if *id == ib));
        assert_eq!(store.get(&ia).unwrap(), Some(a.clone()), "still held");
        // unlocked: answered again
        leaving.lock().unwrap().remove(&ia);
        let reply = answer_blobs(&store, &leaving, &|| {}, &ask());
        assert!(matches!(&reply.items[0], BlobItem::Held { id, .. } if *id == ia));
    }

    /// `blobs.md#storing`: whenever a device reads a chunk it holds, it
    /// checks it against its id, and fetches again one that fails. Read
    /// to answer a peer, one damaged on disk is not sent: it is answered
    /// not held, and deleted, so it is no longer held, to be fetched again.
    #[test]
    fn a_chunk_damaged_on_disk_is_not_served() {
        use cardinal_blob::{FsStore, Fsync, ObjectStore};
        use cardinal_sync::BlobItem;
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::open(dir.path(), Fsync::Always).unwrap();
        let (a, b) = (b"a chunk".to_vec(), b"another".to_vec());
        let (ia, ib) = (cardinal_blob::object_id(&a), cardinal_blob::object_id(&b));
        store.put(&ia, &a).unwrap();
        store.put(&ib, &b).unwrap();
        // damage of the same length
        let path = store.path_of(&ia);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let leaving = std::sync::Mutex::new(HashSet::new());
        let reply = answer_blobs(&store, &leaving, &|| {}, &BlobRequest { ids: vec![ia, ib] });
        assert_eq!(
            reply.items,
            vec![
                BlobItem::NotHeld(ia),
                BlobItem::Held {
                    id: ib,
                    ciphertext: b.clone()
                },
            ]
        );
        assert!(!store.has(&ia).unwrap(), "no longer held");
        assert_eq!(store.usage().objects, 1);
        assert!(store.has(&ib).unwrap());
    }

    #[test]
    fn wants_in_flight_follow_who_serves_them() {
        assert_eq!(wants_in_flight(PeerKind::Own([1; 32])), WANTS_IN_FLIGHT);
        assert_eq!(
            wants_in_flight(PeerKind::Contact([2; 32], [3; 32])),
            WANTS_IN_FLIGHT
        );
        assert_eq!(wants_in_flight(PeerKind::Stranger), WANTS_IN_FLIGHT_OTHERS);
        // With the reconciliation's own stream, inside what a session
        // opened with a token is served at once.
        const { assert!(WANTS_IN_FLIGHT_OTHERS < crate::mailbox::TOKEN_STREAMS) };
    }

    #[test]
    fn batches_in_flight_stay_within_the_budget() {
        // Nothing seen yet: a guess, and room for several batches.
        let each = room_for_a_batch(0, 0, 0, 0).unwrap();
        assert_eq!(each, FIRST_GUESS);
        let batch = each * cardinal_sync::MAX_WANT;
        let mut held = 0;
        let mut n = 0;
        while let Some(e) = room_for_a_batch(n, held, 0, 0) {
            held += e * cardinal_sync::MAX_WANT;
            n += 1;
            assert!(n <= 1000);
        }
        assert_eq!(n, FETCH_BUDGET / batch);
        // Ordinary entries: the whole window fits.
        const { assert!(FETCH_BUDGET / (1200 * cardinal_sync::MAX_WANT) >= WANTS_IN_FLIGHT) };
        // The largest entries: one batch at a time, but always one.
        let big = 256 * 1024;
        assert_eq!(room_for_a_batch(0, 0, 10, 10 * big), Some(big));
        assert_eq!(room_for_a_batch(1, 0, 10, 10 * big), None);
        // What has come and not been taken in counts too.
        assert_eq!(room_for_a_batch(1, FETCH_BUDGET, 10, 10_000), None);
    }

    #[test]
    fn a_token_fetches_one_space_and_sends_nothing() {
        let (space, log, private) = ([1; 32], [2; 32], [3; 32]);
        for label in [space, log] {
            let granted = token_access(Some(space), Some(log), &label);
            assert!(granted.may_fetch());
            assert!(
                !granted.takes_objects(),
                "only owner devices send a host objects"
            );
        }
        let elsewhere = token_access(Some(space), Some(log), &private);
        assert!(!elsewhere.may_fetch(), "any other set looks empty");
        assert!(!elsewhere.takes_objects());
        assert_eq!(token_access(None, None, &private), Access::None);
    }

    #[test]
    fn own_devices_and_contacts_may_fetch_blobs() {
        let someone = [1u8; 32];
        assert!(may_fetch_blobs(Some(PeerKind::Own(someone))));
        assert!(may_fetch_blobs(Some(PeerKind::Proven)));
        assert!(may_fetch_blobs(Some(PeerKind::Contact(someone, someone))));
        assert!(!may_fetch_blobs(Some(PeerKind::Inviting(someone, None))));
        assert!(!may_fetch_blobs(Some(PeerKind::Token([1; 16], None))));
        assert!(!may_fetch_blobs(Some(PeerKind::Restoring)));
        assert!(!may_fetch_blobs(Some(PeerKind::Stranger)));
        assert!(!may_fetch_blobs(None));
    }
}
