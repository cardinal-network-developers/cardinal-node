//! People who do not connect directly, reaching each other through their
//! hosts (`hosts.md#mailbox`, `contact.md#who-a-person-knows`).
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use common::*;

/// Someone with one device, which is their host.
fn hosted(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    let at = format!("127.0.0.1:{}", d.port);
    d.cli(&["host", "--address", &at]);
    d
}

/// Bo accepts Ana's invitation, and each keeps the other to hosts.
fn through_hosts(ana: &Dev, bo: &Dev) {
    let at = format!("127.0.0.1:{}", ana.port);
    let args = ["invite", "--address", &at, "--name", "Ana", "--hosts-only"];
    let code = ana.cli(&args).trim().to_owned();
    bo.cli(&["accept", &code, "--hosts-only"]);
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));
}

fn connected(from: &Dev) -> bool {
    from.cli(&["contacts"]).contains("  connected")
}

fn has_read(from: &Dev, who: &str, text: &str) -> bool {
    from.cli(&["messages", who]).contains(text)
}

#[test]
fn people_through_hosts_only_can_talk() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    through_hosts(&ana, &bo);

    let said = bo.cli(&["say", "Ana", "hello"]);
    assert!(said.trim().is_empty(), "{said}");
    wait("ana reads it", 20, || has_read(&ana, "bo", "bo: hello"));
    ana.cli(&["say", "bo", "hello yourself"]);
    wait("bo reads it", 20, || {
        has_read(&bo, "Ana", "Ana: hello yourself")
    });

    // They never had a session of their own for any of it.
    assert!(!connected(&ana), "{}", ana.cli(&["contacts"]));
    assert!(!connected(&bo), "{}", bo.cli(&["contacts"]));
    let (a, b) = (ana.cli(&["messages", "bo"]), bo.cli(&["messages", "Ana"]));
    assert_eq!(a.lines().count(), 2, "{a}");
    assert_eq!(b.lines().count(), 2, "{b}");

    // A depositor says nothing of who it is: a host learns how many
    // envelopes come under each token, not who left them (D156).
    for host in [&ana, &bo] {
        let log = host.log();
        assert!(
            log.contains("an envelope from a depositor that said nothing of who it is"),
            "{} took no envelope from someone unnamed",
            host.name
        );
        assert!(
            !log.contains("an envelope from a depositor that said who it is"),
            "{} learned who left an envelope",
            host.name
        );
    }
}

/// A message waits for the host it is going to, and survives a restart.
#[test]
fn a_message_goes_when_a_host_comes_back() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = hosted(root.path(), "ana");
    let mut bo = hosted(root.path(), "bo");
    through_hosts(&ana, &bo);

    ana.stop();
    bo.cli(&["say", "Ana", "while you were out"]);
    bo.stop();
    ana.start();
    ana.wait_mounted();
    bo.start();
    bo.wait_mounted();
    wait("ana reads it", 45, || {
        has_read(&ana, "bo", "while you were out")
    });

    // Once: it is not sent again on the next look.
    ana.cli(&["say", "bo", "got it"]);
    wait("bo reads it", 45, || has_read(&bo, "Ana", "got it"));
    let lines = ana.cli(&["messages", "bo"]);
    assert_eq!(lines.lines().count(), 2, "{lines}");
}

/// What reaches a host reaches all of its person's devices.
#[test]
fn a_persons_other_devices_get_what_reached_their_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    through_hosts(&ana, &bo);
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&ana, &phone);
    phone.wait_mounted();

    bo.cli(&["say", "Ana", "for all of you"]);
    wait("the phone reads it", 30, || {
        phone
            .try_cli(&["messages", "bo"])
            .stdout
            .windows(14)
            .any(|w| w == b"for all of you")
    });
}

/// Devices are usually paired long before anyone is met, so a contact comes
/// to them in the account space, with a space they have no log to judge.
fn already_paired_devices_join_the_conversation(extra: &[&str]) {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&ana, &phone);
    phone.wait_mounted();

    let at = format!("127.0.0.1:{}", ana.port);
    let mut invite = vec!["invite", "--address", &at, "--name", "Ana"];
    invite.extend(extra);
    let code = ana.cli(&invite);
    let mut accept = vec!["accept", code.trim()];
    accept.extend(extra);
    bo.cli(&accept);
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    wait("the phone lists bo", 20, || {
        phone.cli(&["contacts"]).contains("bo")
    });
    wait("the phone can speak", 20, || {
        phone
            .try_cli(&["say", "bo", "from my phone"])
            .status
            .success()
    });
    wait("bo reads it", 30, || has_read(&bo, "Ana", "from my phone"));
    bo.cli(&["say", "Ana", "for all of you"]);
    wait("the phone reads it", 30, || {
        has_read(&phone, "bo", "for all of you")
    });
}

#[test]
fn an_already_paired_device_joins_a_conversation_through_hosts() {
    already_paired_devices_join_the_conversation(&["--hosts-only"]);
}

#[test]
fn an_already_paired_device_joins_a_conversation_with_a_contact() {
    already_paired_devices_join_the_conversation(&[]);
}

/// Refusing someone ends their token too, and taking it back gives them a
/// new one.
#[test]
fn a_refused_persons_token_stops_working() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    through_hosts(&ana, &bo);
    bo.cli(&["say", "Ana", "first"]);
    wait("ana reads it", 20, || has_read(&ana, "bo", "first"));

    ana.cli(&["contact", "bo", "refuse"]);
    bo.cli(&["say", "Ana", "second"]);
    std::thread::sleep(std::time::Duration::from_secs(5));
    ana.cli(&["contact", "bo", "unrefuse"]);
    assert!(!has_read(&ana, "bo", "second"), "it got through");

    wait("it arrives once they may", 60, || {
        has_read(&ana, "bo", "second")
    });
}

/// A message too long for an envelope is fetched from the writer's host, on
/// the strength of a notice.
#[test]
fn a_long_message_is_fetched_from_the_writers_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    through_hosts(&ana, &bo);
    let text = "x".repeat(3000);
    bo.cli(&["say", "Ana", &text]);
    wait("ana reads it", 20, || has_read(&ana, "bo", &text));
    assert!(!connected(&ana), "{}", ana.cli(&["contacts"]));
}

/// Someone with no host cannot be told anything, so they look at their
/// contact's. What they write can only be short, and they are told so.
#[test]
fn someone_with_no_host_fetches_from_a_contacts() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.env.push(("CARDINAL2_TEST_PULL_SECS".into(), "1".into()));
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    through_hosts(&ana, &bo);

    ana.cli(&["say", "bo", "are you there?"]);
    wait("bo reads it", 20, || has_read(&bo, "Ana", "are you there?"));
    bo.cli(&["say", "Ana", "I am"]);
    wait("ana reads it", 20, || has_read(&ana, "bo", "I am"));

    let told = bo.cli(&["say", "Ana", &"x".repeat(3000)]);
    assert!(told.contains("Kept here"), "{told}");
    assert!(!connected(&ana), "{}", ana.cli(&["contacts"]));
}

/// Fetching from someone's host brings what the two share and nothing else.
#[test]
fn fetching_from_a_host_brings_only_what_is_shared() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.env.push(("CARDINAL2_TEST_PULL_SECS".into(), "1".into()));
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    std::fs::write(ana.p("private.txt"), "ana's\n").unwrap();
    ana.cli(&["flush"]);
    through_hosts(&ana, &bo);
    ana.cli(&["say", "bo", "hello"]);
    wait("bo reads it", 20, || has_read(&bo, "Ana", "hello"));

    // Bo fetched from ana's host time and again, and holds only what they
    // share: bo's own three spaces (account, files, journal) and that one.
    let spaces = std::fs::read_dir(bo.home.join("spaces")).unwrap().count();
    assert_eq!(spaces, 4);
    assert!(!bo.p("private.txt").exists());
}

/// Trust runs one way. Ana trusts Bo, Bo does not trust Ana, and each still
/// gets what the other writes. A deposit must not pass for a contact's session.
#[test]
fn trust_that_runs_one_way_still_delivers() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let at = format!("127.0.0.1:{}", ana.port);
    let args = ["invite", "--address", &at, "--name", "Ana"];
    let code = ana.cli(&args).trim().to_owned();
    bo.cli(&["accept", &code, "--hosts-only"]);
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));

    for n in 0..3 {
        let from_bo = format!("from bo {n}");
        bo.cli(&["say", "Ana", &from_bo]);
        wait("ana reads it", 40, || has_read(&ana, "bo", &from_bo));
        let from_ana = format!("from ana {n}");
        ana.cli(&["say", "bo", &from_ana]);
        wait("bo reads it", 40, || has_read(&bo, "Ana", &from_ana));
    }
}

/// A new epoch's key travels in an entry too long for an envelope, and what
/// follows is sealed under it, so what arrives first has to wait for the key.
#[test]
fn a_new_epoch_reaches_someone_through_hosts() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&ana, &phone);
    phone.wait_mounted();
    through_hosts(&ana, &bo);
    bo.cli(&["say", "Ana", "before"]);
    wait("ana reads it", 20, || has_read(&ana, "bo", "before"));

    phone.stop();
    ana.cli(&["remove-device", "phone", "--lost"]);
    ana.cli(&["say", "bo", "after"]);
    wait("bo reads it", 90, || has_read(&bo, "Ana", "after"));
    bo.cli(&["say", "Ana", "and back"]);
    wait("ana reads that", 40, || has_read(&ana, "bo", "and back"));
}

/// P2. A device whose person has a host it cannot reach now has no token
/// to give, so all it could set in a reach node is an empty list. It says
/// that once, where nothing was set, and then waits for the host: it does
/// not write the same empty list again each time it looks.
#[test]
fn a_device_that_cannot_reach_its_host_does_not_keep_saying_so() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = hosted(root.path(), "ana");
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&ana, &phone);
    phone.wait_mounted();
    let entries = |d: &Dev, kind: &str| -> u64 {
        let status = d.status();
        let all = status["spaces"].as_array().cloned().unwrap_or_default();
        let of_kind = all.iter().filter(|s| s["kind"] == kind);
        of_kind.map(|s| s["entries"].as_u64().unwrap_or(0)).sum()
    };
    wait(
        "the phone has the account, which names the host",
        30,
        || entries(&phone, "account") > 0 && entries(&phone, "account") == entries(&ana, "account"),
    );
    ana.stop();

    let mut cy = Dev::new(root.path(), "cy", free_port());
    cy.start();
    cy.cli(&["init", "--yes", "--name", "cy"]);
    let at = format!("127.0.0.1:{}", cy.port);
    let code = cy.cli(&["invite", "--address", &at, "--name", "Cy"]);
    phone.cli(&["accept", code.trim()]);
    wait("the phone lists cy", 20, || {
        phone.cli(&["contacts"]).contains("Cy")
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    let before = entries(&phone, "other");
    std::thread::sleep(std::time::Duration::from_secs(5));
    let after = entries(&phone, "other");
    assert!(before > 0, "the relationship is there");
    assert!(
        after <= before + 1,
        "{} entries written in five seconds with nothing to say",
        after - before
    );
}

/// Someone whose one device is their host, given only by a host name:
/// `localhost`, which the machine's own resolver answers.
fn hosted_by_name(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    let at = format!("localhost:{}", d.port);
    let said = d.cli(&["host", "--address", &at]);
    // written with the address it stands for (D142)
    assert!(said.contains(&at), "{said}");
    assert!(said.contains(&format!("127.0.0.1:{}", d.port)), "{said}");
    d
}

/// A host given by a host name is written with the addresses the name
/// stands for (`hosts.md#grants`, D142), and the hosts carry messages at
/// those addresses: neither side looks the other's name up, since an
/// address answered.
#[test]
fn a_host_given_by_name_is_reached_at_its_addresses_with_no_lookup() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted_by_name(root.path(), "ana");
    let bo = hosted_by_name(root.path(), "bo");
    through_hosts(&ana, &bo);

    bo.cli(&["say", "Ana", "by address"]);
    wait("ana reads it", 30, || {
        has_read(&ana, "bo", "bo: by address")
    });
    ana.cli(&["say", "bo", "by address too"]);
    wait("bo reads it", 30, || {
        has_read(&bo, "Ana", "Ana: by address too")
    });
    assert!(!connected(&ana), "{}", ana.cli(&["contacts"]));
    assert!(!connected(&bo), "{}", bo.cli(&["contacts"]));
    let (looked_up_ana, looked_up_bo) = (
        format!("looking up localhost:{}", ana.port),
        format!("looking up localhost:{}", bo.port),
    );
    assert!(
        !bo.log().contains(&looked_up_ana),
        "bo looked ana's host up"
    );
    assert!(
        !ana.log().contains(&looked_up_bo),
        "ana looked bo's host up"
    );
}

/// D387. A host is named at its address outside, and many routers do not
/// lead back in from inside: whoever takes the invitation up in the same
/// house finds the host at the other address the invitation gives.
#[test]
fn an_invitation_works_where_the_address_outside_does_not() {
    use cardinal_contact::Invitation;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    // nobody answers at the first (RFC 5737)
    let (out, inside) = (
        format!("203.0.113.5:{}", ana.port),
        format!("127.0.0.1:{}", ana.port),
    );
    ana.cli(&["host", "--address", &out, "--address", &inside]);
    let code = ana.cli(&["invite", "--name", "Ana"]);
    let invitation = Invitation::from_text(code.trim()).unwrap();
    let at = |e: &cardinal_contact::EndpointAddr| e.socket_addr().unwrap().to_string();
    assert_eq!(at(invitation.endpoint.as_ref().unwrap()), out);
    assert!(
        invitation.also.iter().any(|e| at(e) == inside),
        "{invitation:?}"
    );
    let began = std::time::Instant::now();
    bo.cli(&["accept", code.trim()]);
    let took = began.elapsed();
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));

    // an address given by hand is the only one
    let code = ana.cli(&["invite", "--address", &inside, "--name", "Ana"]);
    let invitation = Invitation::from_text(code.trim()).unwrap();
    assert!(invitation.also.is_empty(), "{invitation:?}");
}

/// An invitation names a host by an address, never
/// by a name alone (D142), even where the host was given only a name. One
/// written before D142 that names it by a name is still taken up: the
/// name is looked up (`implementing.md#a-host-named-by-dns`).
#[test]
fn an_invitation_names_a_host_by_its_address() {
    use cardinal_contact::{Address, EndpointAddr, Invitation};
    use cardinal_link::CarrierKind;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted_by_name(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let cy = hosted(root.path(), "cy");
    let code = ana.cli(&["invite", "--name", "Ana"]);
    let invitation = Invitation::from_text(code.trim()).unwrap();
    assert_eq!(
        invitation.endpoint.as_ref().unwrap().address(),
        Some(Address::Ip("127.0.0.1".parse().unwrap())),
        "{:?}",
        invitation.endpoint
    );
    assert_eq!(invitation.endpoint.as_ref().unwrap().port(), Some(ana.port));
    bo.cli(&["accept", code.trim()]);
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));

    // One carried by a name, as one written before D142 may be.
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let mut invitation = Invitation::from_text(code.trim()).unwrap();
    invitation.endpoint = Some(EndpointAddr::named(CarrierKind::Udp, "localhost", ana.port));
    cy.cli(&["accept", &invitation.to_text()]);
    wait("ana lists cy", 20, || ana.cli(&["contacts"]).contains("cy"));
}
