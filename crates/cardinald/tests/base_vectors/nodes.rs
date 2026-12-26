//! `account.json`, `journal.json` and `relationship.json` (D303): the
//! nodes of the account, of the journal, of a relationship and of a group,
//! and the reach node's fields 2 and 3, that guardians.json does not pin.
//! Each is the `create` or `set` the reference service writes, in an entry
//! of a space made as `made_space` makes one, so that every node id is
//! fixed; read back by writing the ops again, from the file, and reading
//! the space with the profiles' own readers.

use cardinal_space::account::{self as acc, Met, Regard, Retention};
use cardinal_space::entry::NodeId;
use cardinal_space::files::{Content, Kinds};
use cardinal_space::group::{self, GROUP, WRITER};
use cardinal_space::journal::{self, SeenGroup, SeenName, Sighting};
use cardinal_space::relationship::Attachment;

use super::*;

type EntryId = [u8; 32];

/// One op of an entry, by the name the file gives it and what it is.
struct Named(&'static str, &'static str, SpaceOp);

/// Writes `named` in one entry of `sp`, by `log`'s `device`, at `time`,
/// and puts each op, as the entry holds it, in `d` under its name, then
/// the entry's id. The entry is accepted for state.
fn write_named(
    d: &mut Doc,
    sp: &mut Space,
    (log, device): (&IdentityLog, &DeviceKeys),
    named: Vec<Named>,
    time: Option<u64>,
) -> EntryId {
    let ops = named.iter().map(|n| n.2.clone()).collect();
    let (id, _) = sp.write_entry(log, &device.space, ops, time).unwrap();
    assert!(sp.state().is_accepted(&id), "{}", hex::encode(id));
    for (n, r) in named.iter().zip(ops_of(sp, &id)) {
        d.record(n.0, n.1, &r);
    }
    d.hex("entry id", "the id of the entry that holds them", &id);
    id
}

/// Writes again, in one entry of `sp`, the ops the file gives under
/// `heading` by `names`, as `write_named` wrote them: the entry has the id
/// the file gives, and holds the ops byte for byte.
fn write_back(
    v: &Vectors,
    sp: &mut Space,
    (log, device): (&IdentityLog, &DeviceKeys),
    heading: &str,
    names: &[&str],
    time: Option<u64>,
) -> EntryId {
    let records: Vec<Record> = names
        .iter()
        .map(|n| Record::decode(&v.bytes(heading, n)).unwrap())
        .collect();
    let ops = records.iter().cloned().map(SpaceOp::from_record).collect();
    let (id, _) = sp.write_entry(log, &device.space, ops, time).unwrap();
    assert_eq!(id, v.b32(heading, "entry id"), "{heading}");
    assert!(sp.state().is_accepted(&id), "{heading}");
    assert_eq!(ops_of(sp, &id), records, "{heading}");
    id
}

/// The one op `ops` holds.
fn one(mut ops: Vec<SpaceOp>) -> SpaceOp {
    assert_eq!(ops.len(), 1, "{ops:?}");
    ops.remove(0)
}

fn ids(label: &str) -> [u8; 32] {
    fixed32(label)
}

// ---- the account ----------------------------------------------------------

const A1: &str = "Made at once";
const A2: &str = "Changes and nodes under others";
const A3: &str = "A successor followed";
const A4: &str = "A program let have an application";
const A1_NAMES: &[&str] = &[
    "contact",
    "space",
    "placement",
    "host",
    "device",
    "secret",
    "setting",
    "invitation",
    "moving invitation",
    "self",
    "network",
    "approval",
    "journal",
    "declined space",
];
const A2_NAMES: &[&str] = &[
    "contact public name",
    "invitation use",
    "moving invitation cancelled",
    "not this host here",
    "no hosts here",
    "introduce unasked",
    "device is a host",
    "device mailbox",
    "device endpoints",
];
const A3_NAMES: &[&str] = &[
    "successor space",
    "successor not this host here",
    "successor placement",
];
const A4_NAMES: &[&str] = &[
    "approval of all",
    "approval of the chosen",
    "malformed approval",
];

/// What the account's entries name, each drawn from a label.
struct AccountIds {
    relationship: [u8; 32],
    garden: [u8; 32],
    garden2: [u8; 32],
    book_club: [u8; 32],
    moved: [u8; 32],
    journal: [u8; 32],
    cy: [u8; 32],
    host_x25519: [u8; 32],
    router: [u8; 6],
}

fn account_ids() -> AccountIds {
    AccountIds {
        relationship: ids("account relationship space"),
        garden: ids("account group"),
        garden2: ids("account group successor"),
        book_club: ids("account declined group"),
        moved: ids("account moved relationship space"),
        journal: ids("account journal space"),
        cy: ids("account invitation user"),
        host_x25519: ids("account host static key"),
        router: fixed("account network gateway", 6).try_into().unwrap(),
    }
}

fn invitation(a: &Ana, label: &str) -> Invitation {
    Invitation {
        inviter: a.log.id(),
        responder_static: *a.admin.link.public_key().x25519(),
        endpoint: Some(EndpointAddr::new(
            CarrierKind::Udp,
            "192.0.2.7:7171".parse().unwrap(),
        )),
        secret: fixed(label, 16).try_into().unwrap(),
        name: Some("Ana".into()),
        for_identity: None,
        recovery_of: None,
        restore: false,
        through: None,
        also: Vec::new(),
    }
}

#[test]
fn account_nodes() {
    let a = ana();
    let ben = person("ben");
    let (_, grant, _) = the_grant(&a);
    let x = account_ids();
    let me = (&a.log, &a.admin);
    let genesis = vec![SpaceOp::add_member(a.log.id(), OWNER)];
    let mut m = made_space(
        &a.log,
        &a.admin,
        "account",
        Profile::ACCOUNT,
        genesis.clone(),
        &[("ana", a.enc2.public_key())],
        &a.enc2,
    );
    let sp = &mut m.space;
    let suite = cardinal_identity::suites::space_suite_1();
    let introduced = Met {
        how: acc::MET_INTRODUCED,
        introducer: Some(ben.id()),
        group: Some(x.garden),
        via: None,
    };
    // as `apps.rs` `record_approval` writes it
    let approval = cardinald::approvals::approval_op(
        &a.admin.key(),
        "/usr/bin/cardinal-calendar",
        "Calendar",
        &x.garden,
        true,
    );
    let network = cardinald::networks::mark_ops(sp.state(), &x.router, true, Some("Home"));
    // as `approvals.rs` writes them for the one question (D366)
    let application = fixed32("account application");
    let let_have = |program: &str, named: &str, change, chosen| {
        cardinald::approvals::application_op(
            &a.admin.key(),
            program,
            named,
            &application,
            "Recipes",
            change,
            chosen,
        )
    };

    let mut d = Doc::new(
        "account.json",
        "the account's nodes",
        "Ana's account ([profiles.md](../spec/profiles.md#account)): a node of \
         every kind of base 1 that guardians.json does not pin, as her admin \
         device writes them, in four entries. Each op is a `create` (32) or \
         a `set` (33) ([state.md](../spec/state.md#operations)); every node \
         has the empty name. A node's id is the first 16 bytes of \
         `BLAKE3(entry id || varint(i))`, `i` the op's place in its entry. \
         Kinds 8 and 9 are not in base 1; 12, 19 and 20 are retired.",
    );
    d.heading(
        "Inputs",
        "The account is a space of the account profile (1), made by Ana's \
         admin device as space.json's files space is, naming Ana as owner, \
         its epoch key `fixed(\"account epoch key\")` wrapped to her \
         encryption key 2 as `account wrap ana`. Every other id is drawn \
         from its label. The grant is grant.json's.",
    );
    d.hex("account", "the account's space id", &sp.id());
    d.hex("ben", "Ben's identity id, as in succession.json", &ben.id());
    for (name, label, b) in [
        (
            "relationship",
            "account relationship space",
            &x.relationship,
        ),
        ("group", "account group", &x.garden),
        ("successor", "account group successor", &x.garden2),
        ("declined group", "account declined group", &x.book_club),
        (
            "moved relationship",
            "account moved relationship space",
            &x.moved,
        ),
        ("journal", "account journal space", &x.journal),
        ("invitation user", "account invitation user", &x.cy),
        ("host static key", "account host static key", &x.host_x25519),
        ("application", "account application", &application),
    ] {
        d.input(name, "drawn from its label", label, b);
    }
    d.input(
        "gateway",
        "a network gateway's hardware address, 6 bytes",
        "account network gateway",
        &x.router,
    );
    d.record(
        "invitation record",
        "an invitation of Ana's, its secret `fixed(\"account invitation\")`, 16 bytes",
        &invitation(&a, "account invitation").to_record(),
    );
    d.record(
        "moving invitation record",
        "another, its secret `fixed(\"account moving invitation\")`, 16 bytes",
        &invitation(&a, "account moving invitation").to_record(),
    );

    d.heading(
        A1,
        "One entry, time 1765000001000 ms. A contact for Ben: petname \
         `Benny`, the relationship, fields 6 and 7 true, met by Ana's own \
         invitation sent as a QR code, and field 12, the name he suggests, \
         `Ben`. A space node for the group, `Garden club`, with a placement \
         under it, by index, for the admin device: retention 3, light holder \
         false, 30 days (field 5). A host node with the grant. A device node \
         for the phone: its fingerprint, its name, field 3 true (it helps \
         others), field 4 false. The discovery secret. The setting `read \
         markers` = false. An invitation node with fields 6 and 7, met by an \
         introduction of Ben's through the group (field 10), meant for `Cy` \
         (field 3), and field 12, space suite 1. A move invitation (field 11: \
         Ben, the new relationship space), which writes no met and no suite. \
         The self node, `Ana`. A network node: the gateway, mine, `Home`. An \
         approval by the admin device, of a program for one space, which may \
         change it; the service writes no field 6 or 7 when it makes one. \
         The journal node. A space node for an offer Ana declined (field 3).",
    );
    let a1 = write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "contact",
                "kind 1",
                acc::create_contact_suggesting(
                    &ben.id(),
                    "Benny",
                    Some("Ben"),
                    &x.relationship,
                    Regard {
                        trusted: true,
                        introductions: true,
                    },
                    Some(&Met {
                        how: acc::MET_MY_INVITATION,
                        via: Some("QR code".into()),
                        ..Default::default()
                    }),
                ),
            ),
            Named(
                "space",
                "kind 2",
                acc::create_space(&x.garden, "Garden club"),
            ),
            Named(
                "placement",
                "kind 7, under the space node by index 1",
                acc::create_placement_under(
                    1,
                    &a.admin.key(),
                    Retention::HistoryFor,
                    Some(30),
                    false,
                ),
            ),
            Named("host", "kind 3", acc::create_host(&grant)),
            Named(
                "device",
                "kind 4",
                acc::create_device(&a.phone.key(), "Ana's phone", true, false),
            ),
            Named(
                "secret",
                "kind 5",
                cardinald::core::create_secret(
                    cardinald::core::DISCOVERY_PURPOSE,
                    &fixed32("account discovery secret"),
                ),
            ),
            Named(
                "setting",
                "kind 6",
                acc::create_setting("read markers", false),
            ),
            Named(
                "invitation",
                "kind 10, with fields 3, 10 and 12",
                acc::create_invitation_met(
                    invitation(&a, "account invitation").to_record(),
                    Regard {
                        trusted: true,
                        introductions: false,
                    },
                    Some(&introduced),
                    Some("Cy"),
                    Some(&suite),
                ),
            ),
            Named(
                "moving invitation",
                "kind 10, with field 11",
                acc::create_invitation_moving(
                    invitation(&a, "account moving invitation").to_record(),
                    Regard {
                        trusted: true,
                        introductions: true,
                    },
                    &ben.id(),
                    &x.moved,
                ),
            ),
            Named("self", "kind 13", acc::create_self("Ana")),
            Named("network", "kind 15", one(network)),
            Named(
                "approval",
                "kind 18, as `apps.rs` `record_approval` writes it",
                approval,
            ),
            Named("journal", "kind 21", acc::create_journal(&x.journal)),
            Named(
                "declined space",
                "kind 2, with field 3",
                acc::create_declined(&x.book_club, "Book club"),
            ),
        ],
        Some(SPACE_TIME + 1000),
    );
    let node = |i: usize| cardinal_space::files::created_node(&a1, i);
    let st = sp.state();
    let endpoint = Endpoint::parse("198.51.100.4:7171").unwrap();
    let mut device = acc::own_host_ops(st, &a.phone.key(), true, true, &[endpoint], false);
    assert_eq!(device.len(), 3);
    d.heading(
        A2,
        "One entry, time 1765000002000 ms: field 14 of the contact, the \
         name Ana gives Ben to others, a `set`; a use of the invitation by \
         the invitation user (kind 11, under it); the move invitation \
         cancelled (field 2); \"not this host here\" (kind 14, under the \
         space node) for a host by its static key; the space node's \"no \
         hosts here\" (field 5) and \"introduce unasked\" (field 7) set; and \
         the device node's fields 4, 5 and 6 as the phone becomes Ana's own \
         host: a host, with a mailbox, at one endpoint.",
    );
    let a2 = write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "contact public name",
                "a `set` of contact field 14",
                one(acc::contact_change(
                    sp,
                    &ben.id(),
                    &[(acc::PUBLIC_NAME, Some(Value::from("Ben from the garden")))],
                )),
            ),
            Named(
                "invitation use",
                "kind 11",
                acc::create_invitation_use(node(7), &x.cy),
            ),
            Named(
                "moving invitation cancelled",
                "a `set` of invitation field 2",
                acc::cancel_invitation(node(8)),
            ),
            Named(
                "not this host here",
                "kind 14",
                one(acc::not_this_host_ops(
                    st,
                    &[x.garden],
                    "Garden club",
                    &x.host_x25519,
                )),
            ),
            Named(
                "no hosts here",
                "a `set` of space field 5",
                one(acc::say_no_ops(st, &x.garden, "Garden club")),
            ),
            Named(
                "introduce unasked",
                "a `set` of space field 7",
                one(acc::introduce_unasked_ops(
                    st,
                    &x.garden,
                    "Garden club",
                    false,
                )),
            ),
            Named(
                "device is a host",
                "a `set` of device field 4",
                device.remove(0),
            ),
            Named(
                "device mailbox",
                "a `set` of device field 5",
                device.remove(0),
            ),
            Named(
                "device endpoints",
                "a `set` of device field 6",
                device.remove(0),
            ),
        ],
        Some(SPACE_TIME + 2000),
    );
    let _ = a2;
    let succeeded = acc::successor_ops(sp.state(), &x.garden, &x.garden2, "Garden club");
    assert_eq!(succeeded.len(), 3, "{succeeded:?}");
    let mut succeeded = succeeded.into_iter();
    d.heading(
        A3,
        "One entry, time 1765000003000 ms: the group succeeded, a device \
         follows it and writes a space node for the successor, field 4 the \
         group it succeeded, with what Ana said no to there, field 5, and \
         \"not this host here\" under it by index; and the admin device's \
         placement, carried over, under it by index.",
    );
    write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "successor space",
                "kind 2, with fields 4 and 5",
                succeeded.next().unwrap(),
            ),
            Named(
                "successor not this host here",
                "kind 14, under it by index 0",
                succeeded.next().unwrap(),
            ),
            Named(
                "successor placement",
                "kind 7, under it by index 0",
                succeeded.next().unwrap(),
            ),
        ],
        Some(SPACE_TIME + 3000),
    );
    d.heading(
        A4,
        "One entry, time 1765000004000 ms: approvals by the admin device for \
         an application (kind 18, field 8, with its title in field 10). One \
         program may have every space of it, now and later, and change them; \
         another may only see, and only those chosen (field 9). The third \
         has both field 4 and field 8: it is malformed and counts for \
         nothing, though its entry is valid.",
    );
    write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "approval of all",
                "kind 18, with field 8",
                let_have("/usr/bin/cardinal-lists", "Lists", true, false),
            ),
            Named(
                "approval of the chosen",
                "kind 18, with fields 8 and 9",
                let_have("/usr/bin/cardinal-meals", "Meals", false, true),
            ),
            Named(
                "malformed approval",
                "kind 18, with fields 4 and 8",
                SpaceOp::create(
                    NodeKind::Uint(cardinald::apps::APPROVAL),
                    ROOT,
                    "approval",
                    Record::new()
                        .with(1, a.admin.key())
                        .with(2, "/usr/bin/cardinal-odd")
                        .with(3, "Odd")
                        .with(4, x.garden)
                        .with(5, true)
                        .with(8, application),
                ),
            ),
        ],
        Some(SPACE_TIME + 4000),
    );

    // read back: the ops again, from the file, in a new copy of the
    // account, read by the account's readers
    let v = d.check();
    let mut back = made_space(
        &a.log,
        &a.admin,
        "account",
        Profile::ACCOUNT,
        genesis,
        &[("ana", a.enc2.public_key())],
        &a.enc2,
    );
    assert_eq!(back.space.id(), v.b32("Inputs", "account"));
    let sp = &mut back.space;
    let a1 = write_back(&v, sp, me, A1, A1_NAMES, Some(SPACE_TIME + 1000));
    write_back(&v, sp, me, A2, A2_NAMES, Some(SPACE_TIME + 2000));
    write_back(&v, sp, me, A3, A3_NAMES, Some(SPACE_TIME + 3000));
    write_back(&v, sp, me, A4, A4_NAMES, Some(SPACE_TIME + 4000));
    let node = |i: usize| cardinal_space::files::created_node(&a1, i);
    let st = sp.state();
    for n in st.children(&ROOT) {
        assert_eq!(n.name, "", "{n:?}");
    }
    let c = acc::contacts(st);
    assert_eq!(c.len(), 1);
    let c = &c[0];
    assert_eq!(c.identity, v.b32("Inputs", "ben"));
    assert_eq!((c.petname.as_str(), c.own), ("Benny", true));
    assert_eq!(c.suggested.as_deref(), Some("Ben"));
    assert_eq!(c.public_name.as_deref(), Some("Ben from the garden"));
    assert_eq!(c.space, v.b32("Inputs", "relationship"));
    assert!(c.regard.trusted && c.regard.introductions);
    let met = c.met.as_ref().unwrap();
    assert_eq!(
        (met.how, met.via.as_deref()),
        (acc::MET_MY_INVITATION, Some("QR code"))
    );
    let spaces = acc::spaces(st);
    let of = |id: &[u8; 32]| spaces.iter().find(|s| s.space == *id).unwrap();
    let garden = of(&v.b32("Inputs", "group"));
    assert_eq!(garden.name, "Garden club");
    assert_eq!(garden.placements.len(), 1);
    let p = &garden.placements[0];
    assert_eq!(
        (p.device, p.retention, p.days, p.light),
        (a.admin.key(), Retention::HistoryFor, Some(30), false)
    );
    assert!(of(&v.b32("Inputs", "declined group")).declined);
    let succeeded = of(&v.b32("Inputs", "successor"));
    assert_eq!(succeeded.succeeded, Some(v.b32("Inputs", "group")));
    let no = acc::hosts_no(st, &v.b32("Inputs", "group"));
    assert!(no.no_hosts && no.not_this(&v.b32("Inputs", "host static key")));
    let no = acc::hosts_no_in(st, &[v.b32("Inputs", "successor")]);
    assert!(no.no_hosts && no.not_this(&v.b32("Inputs", "host static key")));
    assert!(!acc::introduces_unasked_in(st, &[v.b32("Inputs", "group")]));
    let hosts = acc::hosts(st);
    assert_eq!(hosts.len(), 1);
    let host_bytes = hosts[0].grant.clone();
    let key = DeviceKey::from_seed(&fixed32("grant host device"));
    let (g, _) = Grant::open(&host_bytes, |_| {
        Some((Algorithm::MlDsa44, key.public_key().to_vec()))
    })
    .unwrap();
    assert_eq!(g.served, a.log.id());
    let devices = acc::devices(st);
    assert_eq!(devices.len(), 1);
    let dv = &devices[0];
    assert_eq!(
        (
            dv.key,
            dv.name.as_str(),
            dv.always_on,
            dv.is_host,
            dv.mailbox
        ),
        (a.phone.key(), "Ana's phone", true, true, true)
    );
    assert_eq!(
        dv.endpoints,
        vec![Endpoint::parse("198.51.100.4:7171").unwrap()]
    );
    let secret = st.node(&node(5)).unwrap();
    assert_eq!(secret.field(1).and_then(Value::as_text), Some("discovery"));
    assert_eq!(
        secret.field(2).and_then(Value::as_bytes),
        Some(&fixed32("account discovery secret")[..])
    );
    assert!(acc::settings(st)
        .iter()
        .any(|(n, val)| n == "read markers" && val.as_bool() == Some(false)));
    let inv = acc::invitations(st);
    assert_eq!(inv.len(), 2);
    let one_inv = inv.iter().find(|i| i.node == node(7)).unwrap();
    assert_eq!(one_inv.suite, Some(suite));
    assert_eq!(one_inv.meant_for.as_deref(), Some("Cy"));
    assert_eq!(one_inv.met.as_ref(), Some(&introduced));
    assert_eq!(one_inv.used, 1);
    assert!(!one_inv.regard.introductions && one_inv.regard.trusted);
    assert_eq!(
        one_inv.invitation.encode(),
        v.bytes("Inputs", "invitation record")
    );
    let moving = inv.iter().find(|i| i.node == node(8)).unwrap();
    assert_eq!(
        moving.moves,
        Some((
            v.b32("Inputs", "ben"),
            v.b32("Inputs", "moved relationship")
        ))
    );
    assert!(moving.cancelled && moving.suite.is_none());
    assert_eq!(acc::self_node(st), Some((node(9), "Ana".to_owned())));
    let router: [u8; 6] = v.bytes("Inputs", "gateway").try_into().unwrap();
    let marked = cardinald::networks::marked(st, &router);
    assert!(marked.answered && marked.mine);
    assert_eq!(marked.name.as_deref(), Some("Home"));
    let ap = st.node(&node(11)).unwrap();
    assert_eq!(ap.kind, NodeKind::Uint(cardinald::apps::APPROVAL));
    assert_eq!(
        ap.field(1).and_then(Value::as_bytes),
        Some(&a.admin.key()[..])
    );
    assert_eq!(
        ap.field(4).and_then(Value::as_bytes),
        Some(&v.b32("Inputs", "group")[..])
    );
    assert_eq!(ap.field(5).and_then(Value::as_bool), Some(true));
    // the three that count, the malformed one not among them
    use cardinald::approvals::Covers;
    let read: Vec<_> = cardinald::approvals::approvals_in(st)
        .into_iter()
        .map(|a| (a.named, a.covers, a.change, a.revoked))
        .collect();
    let application = |chosen| Covers::Application {
        root: v.b32("Inputs", "application"),
        chosen,
        title: "Recipes".into(),
    };
    let garden = Covers::Space(v.b32("Inputs", "group"));
    assert_eq!(read.len(), 3, "{read:?}");
    for one in [
        ("Calendar", garden, true),
        ("Lists", application(false), true),
        ("Meals", application(true), false),
    ] {
        let one = (one.0.to_owned(), one.1, one.2, false);
        assert!(read.contains(&one), "{one:?} in {read:?}");
    }
    assert_eq!(
        acc::journals(st),
        vec![(node(12), vec![v.b32("Inputs", "journal")])]
    );
}

// ---- the journal ----------------------------------------------------------

const J1: &str = "Someone seen, and more";
const J1_NAMES: &[&str] = &[
    "person seen",
    "seen as",
    "seen in",
    "read position",
    "read position, all read",
    "recovery steps",
    "introduction dismissed",
];
const J2: &str = "Seen again";
const J2_NAMES: &[&str] = &["last seen", "seen as, by an invitation"];
const J3: &str = "A take-on declined";
const J3_NAMES: &[&str] = &["take on declined"];
const J4: &str = "Settings not of their shape";
const J4_NAMES: &[&str] = &[
    "take on declined, in upper case",
    "introduction dismissed, not a boolean",
    "recovery steps, a step outside 5 to 7",
    "recovery steps, no begun",
];
const DAY: u64 = 24 * 60 * 60 * 1000;

#[test]
fn journal_nodes() {
    let a = ana();
    let ben = person("ben");
    let me = (&a.log, &a.admin);
    let genesis = vec![SpaceOp::add_member(a.log.id(), OWNER)];
    let mut m = made_space(
        &a.log,
        &a.admin,
        "journal",
        Profile::JOURNAL,
        genesis.clone(),
        &[("ana", a.enc2.public_key())],
        &a.enc2,
    );
    let sp = &mut m.space;
    let garden = ids("journal group");
    let message: NodeId = fixed("journal message read", 16).try_into().unwrap();
    let moved_from = ids("journal moved relationship space");
    let request: NodeId = fixed("journal introduction request", 16)
        .try_into()
        .unwrap();
    let t1 = SPACE_TIME + 1000;
    let seen = Sighting {
        identity: ben.id(),
        first_seen: t1,
        last_seen: t1,
        seen_now: true,
        names: vec![SeenName {
            name: "Ben".into(),
            first_seen: t1,
            how: journal::SEEN_HELLO,
        }],
        groups: vec![SeenGroup {
            space: garden,
            added_by: Some(a.log.id()),
            first_seen: t1,
        }],
    };
    let mut first = journal::seen_entries(sp.state(), std::slice::from_ref(&seen), t1, 60_000);
    assert_eq!(first.len(), 1);
    let mut first = first.remove(0).into_iter();
    // `recovery steps` as `recovering.rs` `Steps` writes it, after a
    // recovery by guardians: begun, not by the sheet, the device that came
    // back, step 6 set aside, the phone no longer had, the admin device
    // still had
    let steps = cardinald::recovering::Steps {
        begun: t1,
        sheet: false,
        device: Some(a.admin.key()),
        set_aside: vec![6],
        no_longer_had: vec![a.phone.key()],
        still_had: vec![a.admin.key()],
    }
    .to_value();
    let dismissed = format!("{}{}", journal::DISMISSED, hex::encode(request));
    let ask: [u8; 32] = fixed32("journal take on ask");
    let declined = format!("{}{}", journal::TAKE_ON_DECLINED, hex::encode(ask));

    let mut d = Doc::new(
        "journal.json",
        "the journal's nodes",
        "Ana's journal ([profiles.md](../spec/profiles.md#journal)): a node \
         of each of its five kinds, as her admin device writes them, in two \
         entries; then a take-on declined, and settings not of their \
         shape, read as not written (D311), in two more. Every node has \
         the empty name.",
    );
    d.heading(
        "Inputs",
        "A space of the journal profile (6), made by Ana's admin device as \
         the account in account.json is, naming her as owner, its epoch key \
         `fixed(\"journal epoch key\")` wrapped as `journal wrap ana`. Ben is \
         succession.json's.",
    );
    d.hex("journal", "the journal's space id", &sp.id());
    d.hex("ben", "Ben's identity id", &ben.id());
    d.input("group", "a group Ben was seen in", "journal group", &garden);
    d.input(
        "message",
        "a message node, read",
        "journal message read",
        &message,
    );
    d.input(
        "moved relationship",
        "a relationship space moved from",
        "journal moved relationship space",
        &moved_from,
    );
    d.input(
        "introduction request",
        "an introduction request's node",
        "journal introduction request",
        &request,
    );
    d.text("dismissed name", "the setting's name", &dismissed);
    d.input(
        "take on ask",
        "the entry that set the ask to take a group on",
        "journal take on ask",
        &ask,
    );
    d.text("declined name", "the take-on setting's name", &declined);

    d.heading(
        J1,
        "One entry, time 1765000001000 ms. Ben seen: a person seen node \
         (kind 1), first and last seen 1765000001000; under it, by index 0, \
         the name he gave himself in the hello of a session (kind 2, how 1), \
         and the group he was seen in, added by Ana (kind 3). A read position \
         (kind 4) at a message of the group, and one with no field 2 for a \
         relationship moved from: all of it shown is read. The setting \
         (kind 5) `recovery steps`, `{1: begun, 2: false, 3: the admin \
         device, 4: [6], 5: [the phone], 6: [the admin device]}`, written \
         as `recovering.rs` writes it; and `introductions: dismissed <id>` = \
         true.",
    );
    let j1 = write_named(
        &mut d,
        sp,
        me,
        vec![
            Named("person seen", "kind 1", first.next().unwrap()),
            Named("seen as", "kind 2, under index 0", first.next().unwrap()),
            Named("seen in", "kind 3, under index 0", first.next().unwrap()),
            Named(
                "read position",
                "kind 4",
                journal::create_position(&garden, Some(message)),
            ),
            Named(
                "read position, all read",
                "kind 4, no field 2",
                journal::create_position(&moved_from, None),
            ),
            Named(
                "recovery steps",
                "kind 5",
                journal::create_setting(journal::RECOVERY_STEPS, steps.clone()),
            ),
            Named(
                "introduction dismissed",
                "kind 5",
                journal::create_setting(&dismissed, true),
            ),
        ],
        Some(t1),
    );
    assert!(first.next().is_none());
    let t2 = t1 + DAY + 1000;
    let again = Sighting {
        last_seen: t2,
        names: vec![SeenName {
            name: "Benjamin".into(),
            first_seen: t2,
            how: journal::SEEN_INVITATION,
        }],
        groups: vec![],
        ..seen
    };
    let mut second = journal::seen_entries(sp.state(), &[again], t2, 60_000);
    assert_eq!(second.len(), 1);
    let mut second = second.remove(0).into_iter();
    d.heading(
        J2,
        "One entry, time 1765086402000 ms, more than 24 hours on: Ben seen \
         again, a `set` of last seen (field 3) on his node, and a name he \
         gave in an invitation, under his node by its id (how 2).",
    );
    write_named(
        &mut d,
        sp,
        me,
        vec![
            Named("last seen", "a `set` of field 3", second.next().unwrap()),
            Named(
                "seen as, by an invitation",
                "kind 2",
                second.next().unwrap(),
            ),
        ],
        Some(t2),
    );
    assert!(second.next().is_none());
    let _ = j1;
    let t3 = t2 + 1000;
    d.heading(
        J3,
        "One entry, time 1765086403000 ms: the setting (kind 5) `take on: \
         declined <id>` = true, `<id>` the ask's entry id in lower-case hex \
         ([profiles.md](../spec/profiles.md#journal-settings), D311): Ana \
         said no to taking a group on, and none of her devices asks again.",
    );
    write_named(
        &mut d,
        sp,
        me,
        vec![Named(
            "take on declined",
            "kind 5",
            journal::create_setting(&declined, true),
        )],
        Some(t3),
    );
    // not of their shape: each counts as not written (D311)
    let shouted = format!(
        "{}{}",
        journal::TAKE_ON_DECLINED,
        hex::encode(fixed32("journal take on ask, again")).to_uppercase()
    );
    let other_request = format!(
        "{}{}",
        journal::DISMISSED,
        hex::encode(fixed("journal introduction request, again", 16))
    );
    let outside = cardinald::recovering::Steps {
        begun: t3,
        set_aside: vec![8],
        ..cardinald::recovering::Steps::default()
    }
    .to_value();
    let no_begun = Value::Record(Record::new().with(2, true));
    let t4 = t3 + 1000;
    d.heading(
        J4,
        "One entry, time 1765086404000 ms: four settings not of their \
         setting's shape, each malformed, and counted as not written \
         ([profiles.md](../spec/profiles.md#journal-settings), D311): \
         `take on: declined` with its id in upper case \
         (`fixed(\"journal take on ask, again\")`); `introductions: \
         dismissed <id>` (`fixed(\"journal introduction request, again\", 16)`) \
         = 2, not a boolean; `recovery steps` begun later than the first, with \
         step 8 set aside; and `recovery steps` `{2: true}`, with no begun. \
         Read, the journal holds one take-on declined, one introduction \
         dismissed, and the recovery steps of the first entry.",
    );
    write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "take on declined, in upper case",
                "kind 5",
                journal::create_setting(&shouted, true),
            ),
            Named(
                "introduction dismissed, not a boolean",
                "kind 5",
                journal::create_setting(&other_request, 2u64),
            ),
            Named(
                "recovery steps, a step outside 5 to 7",
                "kind 5",
                journal::create_setting(journal::RECOVERY_STEPS, outside),
            ),
            Named(
                "recovery steps, no begun",
                "kind 5",
                journal::create_setting(journal::RECOVERY_STEPS, no_begun),
            ),
        ],
        Some(t4),
    );

    // read back
    let v = d.check();
    let mut back = made_space(
        &a.log,
        &a.admin,
        "journal",
        Profile::JOURNAL,
        genesis,
        &[("ana", a.enc2.public_key())],
        &a.enc2,
    );
    let sp = &mut back.space;
    write_back(&v, sp, me, J1, J1_NAMES, Some(t1));
    write_back(&v, sp, me, J2, J2_NAMES, Some(t2));
    write_back(&v, sp, me, J3, J3_NAMES, Some(t3));
    write_back(&v, sp, me, J4, J4_NAMES, Some(t4));
    let st = sp.state();
    let people = journal::people_seen(st);
    let p = &people[&v.b32("Inputs", "ben")];
    assert_eq!((p.first_seen, p.last_seen), (t1, t2));
    let names: Vec<(&str, u64)> = p.names.iter().map(|n| (n.name.as_str(), n.how)).collect();
    assert_eq!(names, vec![("Ben", 1), ("Benjamin", 2)]);
    assert_eq!(p.groups.len(), 1);
    assert_eq!(p.groups[0].space, v.b32("Inputs", "group"));
    assert_eq!(p.groups[0].added_by, Some(a.log.id()));
    let message: NodeId = v.bytes("Inputs", "message").try_into().unwrap();
    assert_eq!(
        journal::read_positions(st, &v.b32("Inputs", "group")),
        vec![Some(message)]
    );
    assert_eq!(
        journal::read_positions(st, &v.b32("Inputs", "moved relationship")),
        vec![None]
    );
    // of three `recovery steps`, only the first is of its shape (D311)
    let s = journal::settings_starting(st, journal::RECOVERY_STEPS);
    assert_eq!(s.len(), 3);
    let read: Vec<_> = s
        .iter()
        .filter_map(|(_, _, v)| cardinald::recovering::Steps::read(v))
        .collect();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].to_value(), steps);
    assert_eq!(read[0].begun, t1);
    let all = |p: &str| {
        let s = journal::settings_starting(st, p);
        s.into_iter().map(|(_, n, v)| (n, v)).collect::<Vec<_>>()
    };
    let s = all(journal::DISMISSED);
    assert_eq!(s.len(), 2);
    assert!(s.contains(&(
        v.string("Inputs", "dismissed name").to_owned(),
        Value::from(true)
    )));
    let request: [u8; 16] = v
        .bytes("Inputs", "introduction request")
        .try_into()
        .unwrap();
    assert_eq!(
        journal::flagged::<16>(s, journal::DISMISSED),
        [request].into()
    );
    let s = all(journal::TAKE_ON_DECLINED);
    assert_eq!(s.len(), 2);
    assert!(s.contains(&(
        v.string("Inputs", "declined name").to_owned(),
        Value::from(true)
    )));
    assert_eq!(
        journal::flagged::<32>(s, journal::TAKE_ON_DECLINED),
        [v.b32("Inputs", "take on ask")].into()
    );
}

// ---- a relationship, a group ----------------------------------------------

const R1: &str = "Ana writes";
const R1_NAMES: &[&str] = &[
    "message",
    "file of the message",
    "folder",
    "file",
    "link",
    "introduction",
    "offer",
    "message with an invitation",
    "presence secret",
    "locked out",
];
const R2: &str = "Ana offers to host";
const R2_NAMES: &[&str] = &["host offer", "host serving"];
const R3: &str = "Ben answers";
const R3_NAMES: &[&str] = &[
    "reply",
    "reaction",
    "read marker",
    "host accepted",
    "introduction request",
];
const R4: &str = "Ana ends the hosting";
const R4_NAMES: &[&str] = &["host ended", "read marker, all read"];
const G0: &str = "A group's genesis";
const G0_NAMES: &[&str] = &["conversation", "member", "member asked to take it on"];
const G1: &str = "The group changed";
const G1_NAMES: &[&str] = &["introductions", "keep this group"];

#[test]
fn relationship_nodes() {
    let a = ana();
    let ben = person("ben");
    let (_, grant, _) = the_grant(&a);
    let me = (&a.log, &a.admin);
    let him = (&ben.log, &ben.device);
    let cy = ids("relationship introduced");
    let garden = ids("relationship group");
    let locked: [u8; 16] = fixed("relationship locked out epoch", 16)
        .try_into()
        .unwrap();
    let presence = fixed32("relationship presence secret");
    let genesis = relationship::genesis_ops(a.log.id(), ben.id());
    let to = [("ana", a.enc2.public_key()), ("ben", ben.enc.public_key())];
    let mut m = made_space(
        &a.log,
        &a.admin,
        "relationship",
        Profile::RELATIONSHIP,
        genesis.clone(),
        &to,
        &a.enc2,
    );
    m.space.set_identity(ben.log.state());
    let sp = &mut m.space;
    let conv = relationship::the_conversation(sp).unwrap();
    // an attachment, one blob under the space's epoch
    let chunks = MemStore::new();
    let photo = cardinal_blob::encode_bytes(
        &fixed("relationship photo", 600),
        &ConvergenceSecret::from_epoch_key(m.epoch.bytes()),
        &chunks,
    )
    .unwrap();
    let att = Attachment {
        name: "garden.jpg".into(),
        blob: photo.to_record(),
        media_type: "image/jpeg".into(),
    };
    let t1 = SPACE_TIME + 1000;
    let introduced = invitation(&a, "relationship introduction invitation");
    let moving = invitation(&a, "relationship moving invitation");

    let mut d = Doc::new(
        "relationship.json",
        "a relationship's and a group's nodes",
        "Ana's relationship with Ben ([profiles.md](../spec/profiles.md#relationship)): \
         a node of every kind of the relationship profile but 12 to 17, which \
         guardians.json pins, and 9, not used; reach node fields 2 and 3 \
         ([profiles.md](../spec/profiles.md#reach)); and a group's \
         conversation and member nodes ([profiles.md](../spec/profiles.md#group)). \
         Each as its writer's device writes it. A node's id is the first 16 \
         bytes of `BLAKE3(entry id || varint(i))`. Only a folder, a file and \
         a link have a name.",
    );
    d.heading(
        "Inputs",
        "A space of the relationship profile (3), made by Ana's admin \
         device: `add_member` of Ana and of Ben as writers (1), and the \
         conversation (kind 1), its epoch key `fixed(\"relationship epoch \
         key\")` wrapped to both as `relationship wrap ana` and `relationship \
         wrap ben`. Ben is succession.json's. The grant is grant.json's.",
    );
    d.hex("relationship", "the space id", &sp.id());
    d.hex("ben", "Ben's identity id", &ben.id());
    d.input(
        "introduced",
        "whom Ana introduces",
        "relationship introduced",
        &cy,
    );
    d.input("group", "the group offered", "relationship group", &garden);
    d.hex(
        "photo",
        "the attachment's bytes, the first 600 of `fixed(\"relationship photo\")`",
        &fixed("relationship photo", 600),
    );
    d.hex(
        "photo chunk",
        "its one chunk, sealed under the epoch's convergence secret",
        &chunks.get(&photo.id).unwrap().unwrap(),
    );
    d.record(
        "introduction invitation",
        "an invitation of Ana's, secret `fixed(\"relationship introduction invitation\")`, 16 bytes",
        &introduced.to_record(),
    );
    d.record(
        "moving invitation",
        "another, secret `fixed(\"relationship moving invitation\")`, 16 bytes",
        &moving.to_record(),
    );
    d.input(
        "presence secret",
        "Ana's presence secret for Ben",
        "relationship presence secret",
        &presence,
    );
    d.input(
        "locked out epoch",
        "an epoch id",
        "relationship locked out epoch",
        &locked,
    );

    d.heading(
        R1,
        "By Ana's admin device, time 1765000001000 ms: a message (kind 2) \
         with an attachment, `{1: name, 2: blob reference, 3: media type}`, \
         and in the same entry the attachment's file (kind 6) in the shared \
         folder; a folder (kind 5), a file (kind 6) in it by index with its \
         content inline, mode 0o644 and modified time, and a link (kind 7); \
         an introduction (kind 8) of `introduced` with Ana's claim `Cy`, the \
         name they give themselves `Cyrus`, a note, an invitation, through \
         the group; an offer (kind 10) of the group, profile 4; a message \
         with an invitation in field 4 and no text, as a move sends one; and \
         `set`s of Ana's reach node, field 2 the presence secret and field 3 \
         the epoch she is locked out of.",
    );
    let r1 = write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "message",
                "kind 2, with field 2",
                relationship::create_with(
                    conv,
                    "Photos from Saturday",
                    None,
                    std::slice::from_ref(&att),
                ),
            ),
            Named(
                "file of the message",
                "kind 6",
                one(relationship::shared_files(
                    std::slice::from_ref(&att),
                    Some(t1),
                )),
            ),
            Named(
                "folder",
                "kind 5",
                Kinds::SHARED.create_folder(ROOT, "Plans"),
            ),
            Named(
                "file",
                "kind 6, under index 2",
                Kinds::SHARED
                    .create_file(
                        ROOT,
                        "list.txt",
                        &Content::Inline(b"seeds\n".to_vec()),
                        0o644,
                        Some(t1),
                    )
                    .with_parent(2u32),
            ),
            Named(
                "link",
                "kind 7",
                Kinds::SHARED.create_link(ROOT, "plans", "Plans/list.txt"),
            ),
            Named(
                "introduction",
                "kind 8",
                relationship::create_introduction(
                    &a.log.id(),
                    &cy,
                    Some("Cy"),
                    Some("Cyrus"),
                    Some("You both grow roses"),
                    Some(&garden),
                    Some(introduced.to_record()),
                ),
            ),
            Named(
                "offer",
                "kind 10",
                group::create_offer_of(&garden, "Garden club", GROUP),
            ),
            Named(
                "message with an invitation",
                "kind 2, with field 4",
                relationship::create_invitation_message(conv, moving.to_record()),
            ),
            Named(
                "presence secret",
                "a `set` of reach node field 2",
                relationship::set_presence(&a.log.id(), Some(presence)),
            ),
            Named(
                "locked out",
                "a `set` of reach node field 3",
                relationship::set_locked_out(&a.log.id(), Some(locked)),
            ),
        ],
        Some(t1),
    );
    let message = cardinal_space::files::created_node(&r1, 0);
    let mut offer_ops = relationship::create_host_offer(std::slice::from_ref(&grant)).into_iter();
    d.heading(
        R2,
        "By Ana's admin device, time 1765000002000 ms: an offer to host Ben \
         (kind 18), and under it by index 0 the device that serves, with its \
         grant (kind 21).",
    );
    let r2 = write_named(
        &mut d,
        sp,
        me,
        vec![
            Named("host offer", "kind 18", offer_ops.next().unwrap()),
            Named("host serving", "kind 21", offer_ops.next().unwrap()),
        ],
        Some(SPACE_TIME + 2000),
    );
    let offer = cardinal_space::files::created_node(&r2, 0);
    d.heading(
        R3,
        "By Ben's device, time 1765000003000 ms: a reply to Ana's message \
         (field 3), a reaction to it (kind 3), his read marker at it (kind \
         4), his yes to the hosting (kind 19), and a request that Ana \
         introduce `introduced`, field 3 his name for whom he means.",
    );
    write_named(
        &mut d,
        sp,
        him,
        vec![
            Named(
                "reply",
                "kind 2, with field 3",
                relationship::create_reply(conv, "Lovely", Some(message)),
            ),
            Named(
                "reaction",
                "kind 3",
                relationship::create_reaction(message, "\u{1F331}"),
            ),
            Named(
                "read marker",
                "kind 4",
                relationship::create_read_marker(conv, message),
            ),
            Named(
                "host accepted",
                "kind 19",
                relationship::create_host_accept(offer),
            ),
            Named(
                "introduction request",
                "kind 8, by someone other than the introducer",
                relationship::create_introduction(
                    &a.log.id(),
                    &cy,
                    Some("Cy from the club"),
                    None,
                    None,
                    Some(&garden),
                    None,
                ),
            ),
        ],
        Some(SPACE_TIME + 3000),
    );
    d.heading(
        R4,
        "By Ana's admin device, time 1765000004000 ms: the hosting ended \
         (kind 20), and her read marker with no field 1: everything shown is \
         read.",
    );
    write_named(
        &mut d,
        sp,
        me,
        vec![
            Named(
                "host ended",
                "kind 20",
                relationship::create_host_end(offer),
            ),
            Named(
                "read marker, all read",
                "kind 4, no field 1",
                relationship::create_read_marker_none(conv),
            ),
        ],
        Some(SPACE_TIME + 4000),
    );

    // a group made for a call, with two member nodes, then kept
    let gops = {
        let mut o = group::genesis_ops_for(a.log.id(), "Supper", true);
        o.push(SpaceOp::add_member(ben.id(), WRITER));
        o.push(SpaceOp::add_member(cy, WRITER));
        o.push(group::create_member(&ben.id(), "Ben", false));
        o.push(group::create_member_asked(&cy, "Cy"));
        o
    };
    let gto = [("ana", a.enc2.public_key())];
    let mut gm = made_space(
        &a.log,
        &a.admin,
        "group",
        GROUP,
        gops.clone(),
        &gto,
        &a.enc2,
    );
    let gs = &mut gm.space;
    assert!(group::for_call(gs));
    let gconv = relationship::the_conversation(gs).unwrap();
    d.heading(
        G0,
        "A group's genesis by Ana's admin device, as `made_space` makes it \
         (`group epoch key`, wrapped as `group wrap ana`): `start`, \
         `add_member` of Ana as owner, the conversation (kind 1) with field \
         1 its name `Supper` and field 3 true, made for a call; `add_member` \
         of Ben and of `introduced` as writers; Ben's member node (kind 11) \
         with field 3 false, not introduced through the group; and one for \
         `introduced` with field 4 true, the owner asks them to take the \
         group on. Each op as the genesis holds it.",
    );
    d.hex("group", "the group's space id", &gs.id());
    let written = ops_of(gs, &gs.id());
    d.record(G0_NAMES[0], "kind 1, op 2 of the genesis", &written[2]);
    d.record(G0_NAMES[1], "kind 11, op 5", &written[5]);
    d.record(G0_NAMES[2], "kind 11, op 6", &written[6]);
    d.heading(
        G1,
        "By Ana's admin device, time 1765000001000 ms: `set`s of the \
         conversation's field 2 false, members are not introduced through \
         the group, and of field 3 false, \"keep this group\".",
    );
    write_named(
        &mut d,
        gs,
        me,
        vec![
            Named(
                "introductions",
                "a `set` of field 2",
                group::set_introductions(gconv, false),
            ),
            Named(
                "keep this group",
                "a `set` of field 3",
                group::keep_group(gconv),
            ),
        ],
        Some(t1),
    );
    assert!(!group::for_call(gs));

    // read back
    let v = d.check();
    let mut back = made_space(
        &a.log,
        &a.admin,
        "relationship",
        Profile::RELATIONSHIP,
        genesis,
        &to,
        &a.enc2,
    );
    back.space.set_identity(ben.log.state());
    let sp = &mut back.space;
    assert_eq!(sp.id(), v.b32("Inputs", "relationship"));
    let r1 = write_back(&v, sp, me, R1, R1_NAMES, Some(t1));
    write_back(&v, sp, me, R2, R2_NAMES, Some(SPACE_TIME + 2000));
    write_back(&v, sp, him, R3, R3_NAMES, Some(SPACE_TIME + 3000));
    write_back(&v, sp, me, R4, R4_NAMES, Some(SPACE_TIME + 4000));
    let node = |i: usize| cardinal_space::files::created_node(&r1, i);
    let ben_id = v.b32("Inputs", "ben");
    let msgs = relationship::messages(sp);
    let texts: Vec<&str> = msgs.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(texts, vec!["Photos from Saturday", "Lovely"]);
    assert_eq!(msgs[0].attachments, vec![att]);
    assert_eq!(msgs[0].reactions.len(), 1);
    assert_eq!(msgs[0].reactions[0].author, ben_id);
    assert_eq!(msgs[1].reply_to, Some(node(0)));
    let sent = relationship::invitations_sent(sp);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.encode(), v.bytes("Inputs", "moving invitation"));
    let files = cardinal_space::files::Files::new(sp);
    let mut names: Vec<String> = files.list(&ROOT).into_iter().map(|e| e.name).collect();
    names.sort();
    assert_eq!(names, vec!["Plans", "garden.jpg", "plans"]);
    assert_eq!(files.list(&node(2)).len(), 1);
    let intro = relationship::introductions(sp);
    assert_eq!(intro.len(), 2);
    let i = intro.iter().find(|i| i.creator == a.log.id()).unwrap();
    assert_eq!(
        (
            i.claim.as_deref(),
            i.self_given.as_deref(),
            i.note.as_deref()
        ),
        (Some("Cy"), Some("Cyrus"), Some("You both grow roses"))
    );
    assert_eq!(i.group, Some(v.b32("Inputs", "group")));
    assert_eq!(
        i.invitation.as_ref().map(Record::encode),
        Some(v.bytes("Inputs", "introduction invitation"))
    );
    let req = intro.iter().find(|i| i.creator == ben_id).unwrap();
    assert_eq!(req.introducer, a.log.id());
    assert_eq!(req.claim.as_deref(), Some("Cy from the club"));
    let offers = group::offers(sp.state());
    assert_eq!(offers.len(), 1);
    assert_eq!(
        (offers[0].space, offers[0].name.as_str()),
        (v.b32("Inputs", "group"), "Garden club")
    );
    let h = relationship::hostings(sp);
    assert_eq!(h.len(), 1);
    assert!(h[0].accepted && h[0].ended);
    assert_eq!(h[0].host, a.log.id());
    assert_eq!(h[0].serving.len(), 1);
    assert_eq!(h[0].serving[0].1, grant);
    assert!(relationship::read_marker(sp, &ben_id).is_some());
    assert!(relationship::has_read_marker(sp, &a.log.id()));
    assert_eq!(
        relationship::presence_of(sp.state(), &a.log.id()),
        vec![v.b32("Inputs", "presence secret")]
    );
    let locked: [u8; 16] = v.bytes("Inputs", "locked out epoch").try_into().unwrap();
    let lo = relationship::locked_out_of(sp.state(), &a.log.id());
    assert_eq!(lo.iter().map(|x| x.0).collect::<Vec<_>>(), vec![locked]);

    let gcopy = made_space(&a.log, &a.admin, "group", GROUP, gops, &gto, &a.enc2);
    let mut gs = gcopy.space;
    assert_eq!(gs.id(), v.b32(G0, "group"));
    let written = ops_of(&gs, &gs.id());
    for (i, n) in [(2, G0_NAMES[0]), (5, G0_NAMES[1]), (6, G0_NAMES[2])] {
        assert_eq!(written[i].encode(), v.bytes(G0, n), "{n}");
    }
    assert!(group::for_call(&gs));
    assert_eq!(group::name(&gs), "Supper");
    let members = group::members(&gs);
    let ben_m = members.iter().find(|m| m.identity == ben_id).unwrap();
    assert_eq!(
        (ben_m.name.as_deref(), ben_m.introduce),
        (Some("Ben"), false)
    );
    let cy_m = members.iter().find(|m| m.identity == cy).unwrap();
    assert!(cy_m.asked_to_take_on.is_some() && cy_m.introduce);
    write_back(&v, &mut gs, me, G1, G1_NAMES, Some(t1));
    assert!(!group::for_call(&gs));
    assert!(!group::introductions(&gs));
}
