//! `cardinal`: one folder, the same on every device you own.
//!
//! `cardinal2 daemon` runs the daemon (crate `cardinald`); every other
//! command talks to it over its local socket, except `init`, which can
//! also set up a device while the daemon is stopped, and the deployment
//! commands (`install`, `update`, `uninstall`, `version`), which come from
//! `cardinal-update`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
mod import;
mod output;
mod overview;

use cardinal_interface as api;
use cardinald::{control, setup, Config, Paths};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cardinal2",
    version = cardinal_update::VERSION,
    about = "One folder, the same on every device you own.",
    after_help = "Start here: `cardinal2 init` on your first device, then `cardinal2 pair` on each \
                  other device."
)]
struct Cli {
    /// Use this data directory instead of ~/.local/share/cardinal2 (also
    /// CARDINAL2_HOME). Lets two devices run on one machine, each on its own
    /// port.
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Show each request this command sends the daemon, and its reply, on
    /// standard error, in the text rendering with field names.
    #[arg(long, global = true)]
    trace: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up this device as your first device: creates who you are, shows
    /// your 24 recovery words, and creates your synced folder.
    Init {
        /// Your name: the one you suggest to the people you invite. Asked
        /// for if not given (with --yes, your login's name).
        #[arg(long)]
        name: Option<String>,
        /// This device's name, shown on your other devices (default: the
        /// machine's name).
        #[arg(long, value_name = "NAME")]
        device_name: Option<String>,
        /// Do not ask to confirm the recovery words were written down.
        #[arg(long)]
        yes: bool,
        /// Fetch file content only when opened, instead of keeping
        /// everything on this device.
        #[arg(long)]
        on_demand: bool,
        /// Where your files appear (default "~/Cardinal Dev").
        #[arg(long, value_name = "DIR")]
        mount: Option<PathBuf>,
    },
    /// Run the daemon in the foreground (normally started by the service).
    Daemon {
        /// Listen for your other devices on this address (default
        /// 0.0.0.0:7172; saved for next time).
        #[arg(long, value_name = "IP:PORT")]
        listen: Option<String>,
        /// Mount your files here (saved for next time).
        #[arg(long, value_name = "DIR")]
        mount: Option<PathBuf>,
        /// Do not mount your files this time.
        #[arg(long)]
        no_mount: bool,
        /// Do not look for your devices on the local network.
        #[arg(long)]
        no_discovery: bool,
        /// Multicast DNS port (for testing).
        #[arg(long, hide = true)]
        mdns_port: Option<u16>,
        /// Do not listen on UDP this time (for testing).
        #[arg(long, hide = true)]
        no_udp: bool,
        /// This device's name (saved for next time).
        #[arg(long)]
        name: Option<String>,
    },
    /// Show this device, your devices, sync progress, and conflicts.
    Status {
        /// Print the raw status as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add a device. On the NEW device run `cardinal2 pair` and it shows a
    /// code; on a device you already use, run `cardinal2 pair <code>`.
    #[command(visible_alias = "add-device")]
    Pair {
        /// The code the new device shows (type it on an existing device).
        code: Option<String>,
        /// The new device's address, if it cannot be found on the local
        /// network (shown next to the code).
        #[arg(long, value_name = "IP:PORT")]
        at: Option<String>,
        /// Add the new device as an admin device (it can add and remove
        /// devices). Give it where you type the code: the new device is
        /// told, and agrees to exactly that.
        #[arg(long)]
        admin: bool,
        /// What to call the new device (default: its machine's name). Your
        /// own name stays as it is.
        #[arg(long, value_name = "NAME")]
        device_name: Option<String>,
        /// On a device your others removed (after a recovery by guardians,
        /// for one): pair it again as a new device, keeping what it holds.
        /// Its old keys are dropped and new ones made.
        #[arg(long, conflicts_with_all = ["code", "admin"])]
        again: bool,
        /// Stop showing the code this device shows: it is no longer
        /// listened for, and a device that types it finds nothing. After
        /// a pairing that failed, clears the failure.
        #[arg(long, conflicts_with_all = ["code", "at", "admin", "device_name", "again"])]
        stop: bool,
    },
    /// The name you suggest for yourself to your contacts, to the people
    /// you invite, and to groups, and your picture; with NAME, change it, on
    /// all your devices. Your devices' names are separate (`cardinal2
    /// rename-device`).
    Me {
        /// Your new name.
        name: Option<String>,
        /// The picture your contacts see for you: a JPEG or PNG on this
        /// computer or in your Cardinal folder, at most 512 by 512 and
        /// 16 KB; "" takes it away. Nothing in the file but the picture is
        /// sent: not where or when it was taken.
        #[arg(long, value_name = "FILE")]
        picture: Option<String>,
    },
    /// List your devices.
    Devices,
    /// Measure the encrypted link to your other devices: about 10 seconds
    /// receiving and 10 sending, without touching the disk, and the round
    /// trip time.
    Speedtest {
        /// The device (name or key); default: each online device in turn.
        device: Option<String>,
        /// Print the results as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Rename one of your devices. Your other devices show the new name;
    /// the name you suggest for yourself (`cardinal2 me`) does not change.
    RenameDevice {
        /// The device's name or key, as `cardinal2 devices` shows.
        device: String,
        /// Its new name.
        name: String,
    },
    /// Remove a device you no longer use, or lost (it is cut off from your
    /// files). Could somebody else have used a lost one? Then add --lost.
    /// Removing an admin device, or removing from a device that is not an
    /// admin, asks for your recovery words.
    RemoveDevice {
        /// The device's name or key, as `cardinal2 devices` shows.
        who: String,
        /// It was lost or stolen, and somebody else could have used it, or
        /// you are not sure: the last things it wrote are set aside until
        /// you say it was you. Without this, everything it wrote is kept,
        /// for good, and you are asked about what arrives only later.
        #[arg(long)]
        lost: bool,
        /// Show what removing it would leave, and remove nothing.
        #[arg(long)]
        preview: bool,
    },
    /// Make an invitation for someone else. Send it the way you would send
    /// a house key: whoever uses it becomes your contact.
    Invite {
        /// Where they can reach this device (ip:port); by default its
        /// address on the local network.
        #[arg(long)]
        address: Option<String>,
        /// The name to suggest they know you by, this once (default: yours,
        /// as `cardinal2 me` shows).
        #[arg(long)]
        name: Option<String>,
        /// Do not trust them with your devices' addresses: reach them only
        /// through a host.
        #[arg(long)]
        hosts_only: bool,
        /// Let nothing reach you through them, though you still see what
        /// they write.
        #[arg(long)]
        no_introductions: bool,
        /// Whom you mean it for, by the name you give them: kept with the
        /// invitation and never sent. Whoever uses it is listed by this
        /// name; if they are not whom you meant, `cardinal2 contact THEM
        /// name ""` clears it.
        #[arg(long = "for", value_name = "NAME")]
        meant_for: Option<String>,
        /// The format of the conversation it makes, by the number of its
        /// suite (1, or 2, which a quantum computer cannot break); left
        /// out, the service chooses.
        #[arg(long)]
        suite: Option<u64>,
        /// Make it work from far away: a friend whose device hosts you
        /// passes them on to yours. Whoever you give this to learns that
        /// friend's address. Not needed where a device of your own can be
        /// reached from anywhere.
        #[arg(long)]
        from_afar: bool,
    },
    /// Use an invitation someone gave you. Where they are far away and none
    /// of their devices is on, it waits for them; Ctrl-C stops it.
    Accept {
        /// The invitation, starting `cardinal:`.
        code: String,
        /// What to call them. Without it they have no name of yours, and are
        /// shown by the name they give themselves, marked as theirs. A name
        /// you already call someone else is refused; one someone else goes
        /// by is noted, and kept.
        #[arg(long)]
        name: Option<String>,
        /// Do not trust them with your devices' addresses: reach them only
        /// through a host.
        #[arg(long)]
        hosts_only: bool,
        /// Let nothing reach you through them, though you still see what
        /// they write.
        #[arg(long)]
        no_introductions: bool,
        /// For a recovery invitation made for whomever you name: whom it
        /// is for, of those you guard.
        #[arg(long = "for")]
        for_whom: Option<String>,
    },
    /// Every name someone is known by here, each with whose it is: yours,
    /// theirs, the ones they gave themselves before, and those others give
    /// them, introducers and groups
    Names {
        /// A contact, as the list names them, or the start of their id.
        who: String,
        /// For someone in a group who is not a contact: the group.
        #[arg(long)]
        group: Option<String>,
    },
    /// The people you are connected to. With a name: how your devices reach
    /// theirs, what each address did, and what you tell them
    Contacts {
        /// One contact to show in detail, as the list names them.
        who: Option<String>,
        /// Show those you have refused too.
        #[arg(long)]
        all: bool,
        /// Show everyone else this device has seen too, after your
        /// contacts, each marked as not a contact, with where they were
        /// seen: the groups, who introduced them, the names they gave.
        #[arg(long)]
        seen: bool,
        /// With a name: look for them now (up to 12 s), then show.
        #[arg(long)]
        look: bool,
        /// With a name: try each of their devices at this address
        /// (ip:port) first, for when neither of you names anything the
        /// other can use.
        #[arg(long, value_name = "ADDRESS")]
        at: Option<String>,
        /// With a name: print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Change how you regard a contact. It stays on your own devices, and
    /// they are told nothing.
    Contact {
        /// Who, as `cardinal2 contacts` shows.
        who: String,
        /// `trust` connects your devices directly if they trust you too.
        /// `hosts-only` stops that. `no-introductions` lets nothing reach
        /// you through them. `refuse` ends everything with them and hides
        /// them. `name` changes what you call them ("" goes back to the name
        /// they suggest; a name you already call someone else is refused,
        /// one someone else goes by is noted), `public-name` what you call them to others, the
        /// name your introductions of them give ("" clears it; your own name
        /// for them is never sent), `picture` the picture you see for them
        /// (a file in your Cardinal folder or on this computer; "" clears
        /// it), and `category` the folder they are listed in (People unless
        /// you say).
        /// `name-hosts` lets them have where your hosts are, so their
        /// devices can find yours; `no-hosts` takes that back, and your
        /// hosts stay out until you say `name-hosts` again; `no-host
        /// DEVICE` takes out one host of yours, which stays out likewise.
        /// `move SUITE` moves your conversation with them to a stronger
        /// format, such as suite 2: the invitation goes to them as a
        /// message, and their device takes it on its own.
        #[arg(value_parser = ["trust", "hosts-only", "introductions", "no-introductions", "refuse", "unrefuse", "name", "public-name", "picture", "category", "name-hosts", "no-hosts", "no-host", "move"])]
        setting: String,
        /// The new name, after `name` or `public-name`; the picture, after
        /// `picture`; the category, after `category`; or the host, after
        /// `no-host`.
        new_name: Option<String>,
    },
    /// What is in a folder of your Cardinal folder: your files, and beside
    /// them a folder for each person you know, shared with them.
    Files {
        /// The folder, such as `People/Ana` (the top if left out).
        path: Option<String>,
    },
    /// Bring a recipe or a pattern in from a PDF or photos, with the help of
    /// any AI you like: `import text` gives the words to give it, and
    /// `import add` takes what it answers.
    #[cfg(unix)]
    #[command(subcommand)]
    Import(import::ImportCmd),
    /// Put files of your Cardinal folder in the folder you share with
    /// someone, or with a group. With --message they go in a message too;
    /// without, the conversation shows nothing.
    Share {
        /// Who, as `cardinal2 contacts` shows, or a group, as `cardinal2
        /// groups` shows, then what, as `cardinal2 files` shows it, such as
        /// `Photos/beach.jpg`. With --group, all of them are what.
        #[arg(required = true, value_name = "WHO PATHS")]
        items: Vec<String>,
        /// The group to share with, by name or id: needed where a contact
        /// has the same name.
        #[arg(long)]
        group: Option<String>,
        /// A message to send with it, in the conversation.
        #[arg(long)]
        message: Option<String>,
    },
    /// Copy a file or folder from this computer into your Cardinal folder.
    Put {
        /// The file or folder on this computer.
        from: PathBuf,
        /// The folder it goes in, such as `People/Ana` (the top if left out).
        to: Option<String>,
    },
    /// Copy a file of your Cardinal folder onto this computer.
    Get {
        /// The file, as `cardinal2 files` shows it.
        path: String,
        /// Where it goes on this computer.
        to: PathBuf,
        /// An earlier version, as `cardinal2 history` numbers it, in place
        /// of the one shown. The folder is left as it is.
        #[arg(long)]
        version: Option<u64>,
    },
    /// The invitations you made, and whether each can still be used. `cancel ID`
    /// ends one on all your devices. An invitation lasts 30 days.
    Invitations {
        /// `cancel` ends the invitation given next.
        #[arg(value_parser = ["cancel"])]
        action: Option<String>,
        /// The invitation, as `cardinal2 invitations` shows it.
        id: Option<String>,
    },
    /// Send a message to a contact.
    Say {
        /// Who, as `cardinal2 contacts` shows.
        who: String,
        /// What to say.
        text: String,
        /// A file to send with it; give it again for more.
        #[arg(long)]
        attach: Vec<PathBuf>,
    },
    /// Save a file someone sent you, as `cardinal2 messages` shows it.
    Save {
        /// Who, as `cardinal2 contacts` shows.
        who: String,
        /// The message, as `cardinal2 messages` shows it.
        message: String,
        /// Which of its files, from 1.
        n: usize,
        /// Where to save it.
        to: PathBuf,
    },
    /// Your conversation with a contact; with nobody named, all of them:
    /// what is new, newest first.
    Messages {
        /// Who, as `cardinal2 contacts` shows. Without it: every conversation,
        /// newest first, with what is new.
        who: Option<String>,
    },
    /// The groups you are in, and those offered to you.
    Groups,
    /// Introduce one contact to another. The introduction carries the name
    /// they give themselves, and yours for them if you give one here or
    /// saved one (`cardinal2 contact WHO public-name NAME`); what you call
    /// them yourself is never sent.
    Introduce {
        /// Who to introduce, as `cardinal2 contacts` shows.
        who: String,
        /// To whom.
        to: String,
        /// Something to say to them.
        #[arg(long)]
        note: Option<String>,
        /// What you call them to the other, such as "Robert from
        /// accounting": your own claim, shown as yours.
        #[arg(long)]
        name: Option<String>,
    },
    /// Introductions waiting for you, or say yes or no to one.
    Introductions {
        /// `yes` or `no`.
        answer: Option<String>,
        /// The introduction, as listed.
        id: Option<String>,
    },
    /// Make, join, talk in, or change a group.
    Group {
        #[command(subcommand)]
        cmd: GroupCmd,
    },
    /// The call under way, or ring, answer or end one. Only the signalling:
    /// sound and video go through a window (`call-media`).
    Call {
        #[command(subcommand)]
        cmd: Option<CallCmd>,
    },
    /// Answer what a program asks of you: whether it may keep your things
    /// in Cardinal, whom to share something with, or where to send
    /// something. With nothing, lists what is waiting; with its number,
    /// says yes, or no with --no.
    Approve {
        id: Option<u64>,
        /// Say no.
        #[arg(long)]
        no: bool,
        /// Let the program have only these, by name or the start of their
        /// ids, of those the question lists; with none named, only what it
        /// starts itself. Without this, a yes is to all of them, now and
        /// later.
        #[arg(long, num_args = 0.., value_name = "NAME", conflicts_with = "no")]
        only: Option<Vec<String>>,
        /// Where to send what a program proposes, by its name or the start
        /// of its id, of those the question lists.
        #[arg(long)]
        space: Option<String>,
        /// Whom to share with, by what you call them.
        #[arg(long = "with", num_args = 1..)]
        with: Vec<String>,
        /// What those you share with may do: reader or writer.
        #[arg(long)]
        role: Option<String>,
        /// Who looks after what a program asks you to leave, as you leave.
        /// Repeat it for more than one.
        #[arg(long = "admin", value_name = "MEMBER", conflicts_with = "no")]
        admins: Vec<String>,
        /// Leave although others reach each other only through you.
        #[arg(long)]
        anyway: bool,
        /// Send a copy of what a program asks to share, to --space, and
        /// share nothing: theirs to keep, and changes either of you makes
        /// later stay your own.
        #[arg(long, requires = "space", conflicts_with_all = ["no", "with"])]
        copy: bool,
    },
    /// Keep a copy someone sent you of a list or another thing of a
    /// program's, or of one thing in it: it is yours, and what they change
    /// later stays theirs.
    Keep {
        /// The contact or group it came from.
        who: String,
        /// The message, as `cardinal2 messages` shows it.
        message: String,
        /// Of one thing: what of yours to add it to, by name or the start
        /// of its id. Needed only where you have several.
        #[arg(long, value_name = "NAME")]
        into: Option<String>,
        /// Of one thing: as something of its own.
        #[arg(long, conflicts_with = "into")]
        new: bool,
    },
    /// Programs and the applications they may use: approvals on all your
    /// devices, and spaces of applications offered to you.
    Apps {
        #[command(subcommand)]
        cmd: AppsCmd,
    },
    /// A clipboard shared by your own devices: copy on one, paste on
    /// another, for ten minutes. Nobody else is sent it, and it is not kept.
    Clip {
        #[command(subcommand)]
        cmd: ClipCmd,
    },
    /// Whether your devices ask the router for a port (PCP, NAT-PMP or
    /// UPnP), and name themselves where your trusted contacts can find
    /// them at the address it gives. They do so only on networks you said
    /// are yours (`cardinal2 network`). `off` turns it off on every device
    /// of yours; with `--this-device`, on this one alone. With nothing,
    /// says what this device does now.
    Router {
        #[arg(value_parser = ["on", "off"])]
        setting: Option<String>,
        /// Only this device.
        #[arg(long)]
        this_device: bool,
    },
    /// Bluetooth on this device, so that people in range find each other
    /// with no network at all: your own devices, your trusted contacts, and
    /// whoever holds an invitation you made. `off` (the default), `open`
    /// (while a Cardinal window is open) or `always` (while it is closed
    /// too). With nothing, says where it stands.
    Bluetooth {
        #[arg(value_parser = ["off", "open", "always"])]
        setting: Option<String>,
    },
    /// Whether this device is set to start before anyone signs in, and to
    /// go on when you log out. On Linux, `on` has systemd keep your login's
    /// services running (`loginctl enable-linger`), and `off` turns that off
    /// again if this turned it on. Neither needs `sudo`. Such a device keeps
    /// its secrets as owner-only files, since the keyring stays locked until
    /// someone signs in: `on` moves them out of it now, and `off` moves them
    /// back where a keyring answers.
    /// With nothing, says where it stands.
    StartsAtBoot {
        #[arg(value_parser = ["on", "off"])]
        setting: Option<String>,
    },
    /// Which network this device is on, known by its router, and whether
    /// it is yours. Only on your own networks do your devices ask the
    /// router for a port and name themselves at the address it gives: a
    /// router at someone else's house is left alone. Your answer holds on
    /// all your devices.
    Network {
        /// `mine` or `not-mine`.
        #[arg(value_parser = ["mine", "not-mine"])]
        setting: Option<String>,
        /// What to call it, such as its Wi-Fi name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Make this device a host for your own devices: it keeps a full copy
    /// of your files, and can bring them back if every other device is lost.
    Host {
        /// Where your devices can reach this one (host:port, the port this
        /// device listens on). Needed to become a host. Give it more than
        /// once for more than one address.
        #[arg(long = "address")]
        addresses: Vec<String>,
        /// Stop being a host.
        #[arg(long)]
        off: bool,
    },
    /// Hosting trusted contacts, and being hosted by one: their mailbox,
    /// and a way to reach their devices, on your devices that can be
    /// reached from outside your network. With nothing after it, lists
    /// whom you host, who hosts you, and the offers between.
    Hosting {
        #[command(subcommand)]
        cmd: Option<HostingCmd>,
    },
    /// Keeping a trusted contact's things for them, locked, on your devices
    /// that are on at home, and theirs keeping yours. With nothing after
    /// it, lists whom you store for, who stores for you, and the offers
    /// between.
    Storing {
        #[command(subcommand)]
        cmd: Option<StoringCmd>,
    },
    /// Your 24 recovery words.
    Recovery {
        #[command(subcommand)]
        cmd: RecoveryCmd,
    },
    /// Your guardians: people you trust who, together, can give your
    /// identity back to you if you lose every device and your words.
    Guardians {
        #[command(subcommand)]
        cmd: Option<GuardiansCmd>,
    },
    /// Print what the service tells as it happens, until stopped: someone
    /// reached again, a new contact, a renamed one, a refused invitation or
    /// space key, two moves of a conversation at once.
    Watch,
    /// After you lost a device, or your guardians recovered you: what your
    /// old devices wrote that is not kept yet, space by space, with the
    /// latest of it. Nothing is kept until you say so for a space. With
    /// --keep, keep all of it there; with --not-me too, leave out that
    /// message or change and everything your old devices wrote after it
    /// (a thief's, say). Either way the space is then reviewed.
    Review {
        /// The space to keep, by the start of its id as listed.
        #[arg(long)]
        keep: Option<String>,
        /// With --keep: the first message or change that was not yours, by
        /// its id as listed or as `messages` shows it; once for each.
        #[arg(long = "not-me", requires = "keep")]
        not_me: Vec<String>,
    },
    /// The people you guard, and any recovery of theirs under way.
    Guarding {
        #[command(subcommand)]
        cmd: Option<GuardingCmd>,
    },
    /// Lost every device and your words: get your identity back on this
    /// new device through your guardians.
    Recover {
        #[command(subcommand)]
        cmd: Option<RecoverCmd>,
    },
    /// Devices reached over the internet, by address.
    Peer {
        #[command(subcommand)]
        cmd: PeerCmd,
    },
    /// Show your files in a folder (default "~/Cardinal Dev").
    Mount {
        /// The folder.
        path: Option<PathBuf>,
    },
    /// Stop showing your files in a folder, for good (also on later
    /// starts, until `cardinal2 mount`): for hosts without FUSE, such as
    /// containers.
    Unmount,
    /// Free the space this device uses for deleted files and old versions
    /// now, instead of when they are older than `keep-old` allows. They
    /// can then be restored only from your other devices.
    FreeSpace {
        /// Do not ask to confirm.
        #[arg(long)]
        yes: bool,
        /// Instead, count what this device stores that nothing it holds
        /// names: what a space it no longer holds left behind, or a save
        /// that never finished.
        #[arg(long)]
        unnamed: bool,
        /// With `--unnamed`: delete what it counted.
        #[arg(long, requires = "unnamed")]
        delete: bool,
    },
    /// Remove everything Cardinal keeps on this device, to start again in
    /// the same place: this device's keys, who you are on it, your spaces
    /// and their content. Your settings stay, and so do the files kept on
    /// this device only. The daemon must be stopped first.
    Clear {
        /// Say what is there and what would go, and remove nothing.
        #[arg(long)]
        dry_run: bool,
        /// Do not ask to type `clear`.
        #[arg(long)]
        yes: bool,
        /// Also remove the files kept on this device only
        /// (`.cardinalignore`, and the lock files programs write, which
        /// stay on the device they are made on). They are your own files
        /// and exist nowhere else.
        #[arg(long)]
        including_local: bool,
    },
    /// How long this device keeps deleted files and old versions so you
    /// can restore them: a number of days (30 unless set), or `forever`.
    KeepOld {
        /// Days, or `forever`.
        keep: String,
        /// For this space alone (its id, as `space-usage` gives it), in
        /// place of the device's period.
        #[arg(long)]
        space: Option<String>,
    },
    /// How many copies you want of what you wrote, in all, on your devices
    /// and on others' that keep files for you: says it, or with a number
    /// sets it, for every device of yours.
    Copies {
        /// How many copies, at least 1.
        copies: Option<u64>,
        /// How many of them on other people's devices.
        #[arg(long)]
        away: Option<u64>,
        /// Of everything in this space alone (its id, as `space-usage`
        /// gives it), whoever wrote it.
        #[arg(long)]
        space: Option<String>,
        /// Take back what you set: the software chooses.
        #[arg(long)]
        unset: bool,
    },
    /// Keep less of a space's history on this device: it starts from a
    /// checkpoint of its own and holds what came before by id only,
    /// fetching it back when it must (a light holder). `off` makes it hold
    /// everything again. With neither, what it is there now.
    Light {
        /// The space: its id, or the start of it.
        space: String,
        /// `on` or `off`.
        state: Option<String>,
    },
    /// Who says they cannot read a space they are in, and which spaces
    /// this device cannot read: a writer left them out of its newest key.
    /// Everyone in the space sees it; only a writer's yes answers it
    /// (`cardinal2 refresh`).
    LockedOut {
        /// One space: a group's name, or a space's id or the start of it.
        space: Option<String>,
        /// Print the reply as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Give everyone in a space a new key, so that whoever says they cannot
    /// read it reads it again; where you are the one who cannot, a key of
    /// your own on what you can read, you included. You may do it at any
    /// time you write there, notice or not, for a reason of your own, such
    /// as a lost device you are unsure of. Nobody you know to be frozen or
    /// contested is given it. Nothing does it by itself.
    Refresh {
        /// The space: a group's name, or a space's id or the start of it.
        space: String,
    },
    /// List the versions of a file, yours or in a folder you share, such
    /// as `People/Ana/notes.txt`.
    History {
        /// The file (in your Cardinal folder).
        path: PathBuf,
    },
    /// List what was deleted from a folder, the most recent first. Names
    /// starting with `.`, such as a program's lock files, are left out
    /// unless asked for; `undelete` brings one back by its name.
    Deleted {
        /// The folder, such as `People/Ana` (the top if left out).
        path: Option<PathBuf>,
        /// Also list names starting with `.`.
        #[arg(long)]
        hidden: bool,
    },
    /// Bring back a deleted file or folder, with what was in it.
    Undelete {
        /// The folder and the name it had, such as `Photos/beach.jpg`.
        path: PathBuf,
        /// Which, where more than one of that name was deleted there: its
        /// id, as `cardinal2 deleted` shows it.
        #[arg(long)]
        id: Option<String>,
    },
    /// Start your journal again: a new one, holding only what the old one
    /// says now of the people you have seen and where you have read to,
    /// named in its place; the old one is dropped.
    JournalReplace,
    /// Bring back an earlier version of a file.
    Restore {
        /// The file.
        path: PathBuf,
        /// The version number, as `cardinal2 history` shows.
        #[arg(long)]
        version: u64,
    },
    /// List files that have two versions.
    Conflicts,
    /// Keep a file or folder on this device even with on-demand fetching.
    Pin {
        /// The file or folder.
        path: PathBuf,
    },
    /// Stop keeping a pinned file or folder.
    Unpin {
        /// The file or folder.
        path: PathBuf,
    },
    /// Keep all files on this device (`full`) or fetch them when opened
    /// (`on-demand`).
    Retention {
        /// `full` or `on-demand`.
        mode: String,
    },
    /// Show the daemon's log.
    Log {
        /// Keep following it.
        #[arg(short, long)]
        follow: bool,
    },
    /// Save pending changes in the folder now.
    #[command(hide = true)]
    Flush,
    /// Show what a client and the daemon say to each other: listens at
    /// PATH, passes every message on to the daemon and back, and prints each
    /// in the text rendering with field names. Point a client's
    /// CARDINAL2_SOCKET at PATH.
    ApiTrace {
        /// Where to listen (a socket path; on Windows a pipe name).
        #[arg(long, value_name = "PATH")]
        listen: PathBuf,
    },
    /// Let a program you choose look at everything this device holds, keys
    /// aside, for designing Cardinal's data structures: `on` prints a token
    /// to give it, `off` ends it at once.
    Inspect {
        #[command(subcommand)]
        cmd: InspectCmd,
    },
    /// Stop the daemon.
    Stop,
    /// Say which Cardinal data is on this device, and change nothing: the
    /// record `cardinald --store` writes, for a window to read when the
    /// daemon does not answer, or to a terminal its text rendering.
    #[command(hide = true)]
    Store,
    #[command(flatten)]
    Deploy(cardinal_update::DeployCommand),
}

#[derive(Subcommand)]
enum InspectCmd {
    /// Turn inspection on, and print the token a program needs for it.
    On {
        /// For how long, in minutes (at most a day).
        #[arg(long, default_value_t = 60)]
        minutes: u64,
        /// Do not ask first.
        #[arg(long)]
        yes: bool,
        /// Print the token alone, for a script.
        #[arg(long)]
        quiet: bool,
    },
    /// Turn inspection off: the token stops working.
    Off,
    /// Say whether inspection is on.
    Status,
}

#[derive(Subcommand)]
enum CallCmd {
    /// Ring a contact, or with --group a group: its whole membership, or
    /// with --ring only those named, who nobody else's ring reaches. On a
    /// group's call already, --ring rings those named into it.
    Start {
        /// The contact, as `cardinal2 contacts` shows them.
        #[arg(required_unless_present = "group", conflicts_with = "group")]
        who: Option<String>,
        /// The group, by name or id.
        #[arg(long)]
        group: Option<String>,
        /// Ring only this member of the group, as its members show them.
        /// Repeat it for more than one.
        #[arg(long = "ring", value_name = "MEMBER", requires = "group")]
        ring: Vec<String>,
    },
    /// Answer the call ringing. In a group you were only offered,
    /// answering joins it: say so with --join, and --share-host or
    /// --keep-host where you are asked about your host.
    Answer {
        /// Join the group the call rings in, which answering it does where
        /// it was only offered to you.
        #[arg(long)]
        join: bool,
        /// Let the group's members have where your host is.
        #[arg(long, conflicts_with = "keep_host")]
        share_host: bool,
        /// Do not: they reach you only through someone in touch with both.
        #[arg(long)]
        keep_host: bool,
    },
    /// Hang up, or say no to the call ringing.
    End,
}

#[derive(Subcommand)]
enum ClipCmd {
    /// Copy text to your other devices: the text given, or what comes on
    /// standard input (`some-command | cardinal2 clip copy`).
    Copy { text: Option<String> },
    /// Print what was last copied on any of your devices.
    Paste,
}

#[derive(Subcommand)]
enum AppsCmd {
    /// What each program may have of yours, on every device.
    Approvals,
    /// Turn a program off for an application, or take back the approval of
    /// one thing, by the start of its id.
    Revoke { id: String },
    /// Change what a program may have of an application, by the start of
    /// its id as `apps approvals` shows it: --all, or --only and which.
    /// With neither, turns it on again as it was.
    Allow {
        id: String,
        /// Everything of yours, now and later.
        #[arg(long, conflicts_with = "only")]
        all: bool,
        /// Only these, by name or the start of their ids; with none named,
        /// only what the program starts itself.
        #[arg(long, num_args = 0.., value_name = "NAME")]
        only: Option<Vec<String>>,
    },
    /// Spaces of applications offered to you, such as a calendar.
    Offers,
    /// Take a space offered to you, by its id or name.
    Join {
        space: String,
        /// Let its members have where your host is.
        #[arg(long, conflicts_with = "keep_host")]
        share_host: bool,
        /// Do not (the default): they reach you only through someone in
        /// touch with both.
        #[arg(long)]
        keep_host: bool,
    },
    /// Say no to a space offered to you, by its id or name: it is not
    /// offered again.
    Decline { space: String },
    /// The spaces you took for your programs, and the programs each is
    /// given to on this device.
    Taken,
    /// Give a space you took to no program, by the start of its id as
    /// `apps taken` shows it.
    Untake { id: String },
    /// Call an application's space something else, by its id or by the
    /// start of the id `apps taken` shows: on all your devices, and for
    /// nobody else in it.
    Rename { space: String, name: String },
    /// Delete a space of an application, by its id or by the start of the id
    /// `apps taken` shows: one only you are in, one you leave to the others
    /// in it, or one that ended. `apps deleted` lists it.
    Leave {
        space: String,
        /// Who to make admins as you leave, so that someone looks after it.
        #[arg(long = "admin")]
        admins: Vec<String>,
        /// Leave even where people you pass messages between may lose touch.
        #[arg(long)]
        anyway: bool,
    },
    /// The spaces of applications you deleted, with the days left on this
    /// device before each is erased.
    Deleted,
    /// Bring a deleted space back, by the start of its id.
    BringBack { space: String },
    /// Erase a deleted space now, by the start of its id, on all your
    /// devices. It asks for your recovery words.
    Erase { space: String },
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Make a group with contacts, each of whom is offered it.
    Create {
        /// What to call it.
        name: String,
        /// Who to offer it to, as `cardinal2 contacts` shows them.
        people: Vec<String>,
        /// Make it for a call: listed with calls, not with groups.
        #[arg(long)]
        for_call: bool,
        /// Let its members have where your host is.
        #[arg(long, conflicts_with = "keep_host")]
        share_host: bool,
        /// Do not (the default): they reach you only through someone in
        /// touch with both. `cardinal2 group reach` changes it later.
        #[arg(long)]
        keep_host: bool,
        /// Its format, by the number of its suite (1, or 2, which a
        /// quantum computer cannot break); left out, the service chooses.
        #[arg(long)]
        suite: Option<u64>,
    },
    /// Move a group you own to a stronger format: a new group in that
    /// suite, with everyone in it as they are.
    Move {
        /// The group, by name or id.
        group: String,
        /// The suite to move it to, such as 2.
        suite: u64,
    },
    /// Keep a group made for a call as an ordinary group, for everyone in
    /// it. It cannot be made one for a call again.
    Keep {
        /// The group, by name or id.
        group: String,
    },
    /// Join a group offered to you.
    Join {
        /// The group, by name or id.
        group: String,
        /// Let its members have where your host is. Asked for only when
        /// someone in the group is not a contact of yours.
        #[arg(long, conflicts_with = "keep_host")]
        share_host: bool,
        /// Do not: they reach you only through someone in touch with both.
        #[arg(long)]
        keep_host: bool,
    },
    /// Whether a group's members have where your host is: `share` or `keep`.
    /// `keep` stays until you say `share` again.
    Reach {
        /// The group, by name or id.
        group: String,
        /// `share` or `keep`.
        setting: String,
        /// With `keep`: only this host of yours, by device name.
        #[arg(long, value_name = "DEVICE")]
        host: Option<String>,
    },
    /// Say no to a group offered to you.
    Decline {
        /// The group, by name or id.
        group: String,
    },
    /// Leave a group. If you own it and nobody else in it is an admin, say
    /// who looks after it with --admin. If two others reach each other only
    /// through you, you are told who, and leave only with --anyway.
    Leave {
        /// The group, by name or id.
        group: String,
        /// Make this member an admin as you leave, as the group's members
        /// show them. Repeat it for more than one.
        #[arg(long = "admin", value_name = "MEMBER")]
        admins: Vec<String>,
        /// Leave although others reach each other only through you.
        #[arg(long)]
        anyway: bool,
    },
    /// Come back to a group you own, or were an admin of, and left.
    Rejoin {
        /// The group, by name or id.
        group: String,
    },
    /// Add contacts to a group you are an admin of. Whoever you add reads
    /// everything the group ever held, what was changed or deleted too.
    Add {
        /// The group, by name or id.
        group: String,
        /// Who, as `cardinal2 contacts` shows them.
        people: Vec<String>,
        /// The name the others see, for one person: yours for them if not given.
        #[arg(long = "as")]
        shown: Option<String>,
    },
    /// Take someone out of a group you own: the group is replaced by one
    /// that leaves them out, and everyone else's devices move to it.
    Remove {
        /// The group, by name or id.
        group: String,
        /// Who, as the group's members show them.
        who: String,
    },
    /// Give someone in a group a role: reader, member or admin. A higher
    /// one is given by an admin; a lower one replaces the group with one
    /// that names them with it, and only its owner does that.
    Role {
        /// The group, by name or id.
        group: String,
        /// Who, as the group's members show them.
        who: String,
        /// reader, member or admin.
        role: String,
    },
    /// Send again in a group what you wrote, on this device, that it did
    /// not carry when it moved on: nothing is sent again on its own.
    PostAgain {
        /// The group, by name or id.
        group: String,
    },
    /// Who is in a group.
    Members {
        /// The group, by name or id.
        group: String,
    },
    /// Send a message to a group.
    Say {
        /// The group, by name or id.
        group: String,
        /// What to say.
        text: String,
    },
    /// A group's conversation.
    Messages {
        /// The group, by name or id.
        group: String,
    },
    /// Rename a group you are an admin of.
    Rename {
        /// The group, by name or id.
        group: String,
        /// Its new name.
        name: String,
    },
    /// Whether a group you are an admin of introduces its members: on or off.
    Introductions {
        /// The group, by name or id.
        group: String,
        /// `on` or `off`.
        setting: String,
    },
    /// How the others see a member of a group you are an admin of.
    Member {
        /// The group, by name or id.
        group: String,
        /// Who, as the group's members show them.
        who: String,
        /// The name the others see.
        #[arg(long = "as")]
        shown: Option<String>,
        /// Not introduced through the group.
        #[arg(long)]
        no_introductions: bool,
        /// Introduced through the group again.
        #[arg(long, conflicts_with = "no_introductions")]
        introductions: bool,
    },
}

#[derive(Subcommand)]
enum HostingCmd {
    /// Offer to host a trusted contact, or, where you have, add devices and
    /// change how much they may use.
    Offer {
        /// The contact.
        who: String,
        /// A device of yours to host them on; all that can if none is given.
        /// Give it more than once for more than one.
        #[arg(long = "on")]
        devices: Vec<String>,
        /// Envelopes that may wait for them, and be left in a day, all
        /// their tokens together (256 if not given).
        #[arg(long)]
        envelopes: Option<u64>,
        /// Megabytes a day relayed for them, all their tokens together (50
        /// if not given).
        #[arg(long)]
        relay_mb: Option<u64>,
    },
    /// Say yes to a contact's offer to host you.
    Accept {
        /// The contact.
        who: String,
    },
    /// End hosting a contact, being hosted by one, or an offer between you.
    End {
        /// The contact.
        who: String,
    },
}

/// Keeping a contact's things for them, and theirs keeping yours.
#[derive(Subcommand)]
enum StoringCmd {
    /// Offer to keep a trusted contact's things, locked, on your devices,
    /// or change an offer you made: they need not say yes again.
    Offer {
        /// The contact.
        who: String,
        /// A device of yours to keep them on; all that can if none is
        /// given. Give it more than once for more than one.
        #[arg(long = "on")]
        devices: Vec<String>,
        /// The most each device keeps for them, such as 100GB. Needed the
        /// first time.
        #[arg(long)]
        room: Option<String>,
        /// Days a device goes on keeping what they let go of, or what is
        /// left when storing ends (30 if not given).
        #[arg(long)]
        days: Option<u64>,
        /// Megabytes a day each device gives the members of their spaces
        /// (1000 if not given).
        #[arg(long)]
        serve_mb: Option<u64>,
    },
    /// Say yes to a contact's offer to keep your things.
    Accept {
        /// The contact.
        who: String,
    },
    /// Help a contact who lost every device come back: show the address and
    /// key of your devices that keep their things. They type them on their
    /// new device, with their own 24 words.
    Sheet {
        /// The contact.
        who: String,
    },
    /// End what you store for a contact, or they for you, or an offer
    /// between you.
    End {
        /// The contact.
        who: String,
        /// End what you store for them; needed only where each of you
        /// stores for the other.
        #[arg(long, conflicts_with = "theirs")]
        mine: bool,
        /// End what they store for you.
        #[arg(long)]
        theirs: bool,
        /// Delete what this device keeps for them now, not when its days
        /// are up.
        #[arg(long, conflicts_with = "theirs")]
        delete: bool,
    },
}

/// Reads an amount of room as a person writes it: `100GB`, `1.5 TB`, `500
/// MB`, or bytes.
fn read_size(s: &str) -> anyhow::Result<u64> {
    let t = s.trim().to_ascii_lowercase();
    let at = t
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(t.len());
    let (n, unit) = t.split_at(at);
    let by = match unit.trim() {
        "" | "b" => 1.0,
        "kb" | "k" => 1e3,
        "mb" | "m" => 1e6,
        "gb" | "g" => 1e9,
        "tb" | "t" => 1e12,
        _ => f64::NAN,
    };
    let n = n.parse::<f64>().unwrap_or(f64::NAN) * by;
    anyhow::ensure!(
        n.is_finite() && (1.0..1e18).contains(&n),
        "{s:?} is not an amount of room; it looks like 100GB"
    );
    Ok(n as u64)
}

/// One device that stores for someone, on a line.
fn storing_line(d: &api::StoringDevice) -> String {
    let held = d.held.map(|n| format!(", {} kept", human_size(n)));
    let how = match d.outside {
        true => "reachable from outside its network",
        false => "reached only through its own sessions",
    };
    format!("{} ({how}{})", d.name, held.unwrap_or_default())
}

/// What a device gives someone hosted, as `hosting` and `host-offer` say.
fn services_of(d: &api::Hostable) -> String {
    d.services.join(", ")
}

/// One device that can host someone, on a line: what it gives, and how it
/// is reached.
fn hostable_line(d: &api::Hostable) -> String {
    let how = if d.outside {
        "reachable from outside its network"
    } else {
        "reached only through its own sessions: no mailbox"
    };
    format!("{}: {} ({how})", d.name, services_of(d))
}

#[derive(Subcommand)]
enum RecoveryCmd {
    /// Check the words you wrote down: type them, and this says whether
    /// they are yours. Nothing is changed or kept.
    Check,
    /// Show what to add to your recovery sheet: where your always-on device
    /// is, and its key.
    Sheet,
    /// Lost every device: come back on this one, with your 24 words and
    /// either a code any of your contacts shows (`cardinal2 recovery
    /// help-back YOUR-NAME`, on theirs), or the address and key on your recovery
    /// sheet.
    Restore {
        /// The code your contact shows.
        #[arg(long, conflicts_with_all = ["host", "key"])]
        code: Option<String>,
        /// None of your other devices is left: where nobody has your list
        /// of people and your files, remove those devices and start a new
        /// one.
        #[arg(long, requires = "code")]
        all_gone: bool,
        /// What you call yourself, if it starts a new one.
        #[arg(long, requires = "code")]
        name: Option<String>,
        /// The address of your always-on device (host:port).
        #[arg(long, requires = "key", required_unless_present = "code")]
        host: Option<String>,
        /// Its key.
        #[arg(long, requires = "host")]
        key: Option<String>,
    },
    /// Help a contact who lost every device come back: shows a code for
    /// their new device. Do this only if you are sure it is them, in person
    /// or by voice.
    HelpBack {
        /// Who, as `cardinal2 contacts` shows them.
        who: String,
        /// Where their new device reaches this one (host:port), if this
        /// device cannot tell.
        #[arg(long)]
        address: Option<String>,
        /// Print the code and leave it open, until it is used or an hour
        /// has passed.
        #[arg(long)]
        leave_open: bool,
    },
}

#[derive(Subcommand)]
enum GuardiansCmd {
    /// Ask a contact you trust to be your guardian. Their device shows it,
    /// and they answer with `cardinal2 guarding accept YOUR-NAME`.
    Ask {
        /// Whom.
        who: String,
    },
    /// Name your guardians, from the people you trust. Your first
    /// guardians are named with your recovery words. `--none` drops them
    /// all, once they confirm it.
    Set {
        /// Who, as `cardinal2 contacts` shows them.
        #[arg(required_unless_present = "none", conflicts_with = "none")]
        names: Vec<String>,
        /// Name no guardians: your recovery words alone control your
        /// identity afterwards. Your guardians in office confirm it.
        #[arg(long, conflicts_with_all = ["threshold", "delay"])]
        none: bool,
        /// How many of them must agree: more than half (the default is the
        /// smallest majority).
        #[arg(long)]
        threshold: Option<u64>,
        /// How long they wait before a recovery takes effect, so that you
        /// can object: 7d (the default), 12h, 30m, or seconds.
        #[arg(long)]
        delay: Option<String>,
    },
    /// Object to a recovery of your identity under way that is not yours:
    /// your guardians then wait twice as long.
    Object {
        /// Its fingerprint, five words, if more than one is under way.
        fingerprint: Vec<String>,
    },
}

#[derive(Subcommand)]
enum GuardingCmd {
    /// After the wait, and checking with them: confirm the change of
    /// guardians that someone you guard asked for.
    ConfirmChange {
        /// Whom.
        who: String,
        /// The change's fingerprint they read you: five words. Needed when
        /// more than one is under way.
        fingerprint: Vec<String>,
        /// Do not ask again: you have read the warning.
        #[arg(long)]
        yes: bool,
    },
    /// Accept being someone's guardian, when they ask: your device makes a
    /// persona for guarding them alone, which they then name.
    Accept {
        /// Whom.
        who: String,
    },
    /// An invitation for the new device of someone you guard, who lost
    /// every device: they use it there (`cardinal2 recover start CODE`),
    /// and their device meets yours for the recovery alone.
    Invite {
        /// Whom it is for.
        who: String,
        /// Where their device can reach yours (host:port), if not your
        /// host or this network.
        #[arg(long = "address")]
        address: Option<String>,
    },
    /// Say that someone you guard really is asking for their identity
    /// back, after checking with them the fingerprint their new device
    /// shows.
    Endorse {
        /// Whom.
        who: String,
        /// The fingerprint they read you from their new device: five words.
        #[arg(num_args = 1.., required = true)]
        fingerprint: Vec<String>,
        /// Do not ask again: you have read the warning.
        #[arg(long)]
        yes: bool,
    },
    /// After the wait, and checking the fingerprint with them again: give
    /// their identity back to their new device.
    Confirm {
        /// Whom.
        who: String,
        /// The fingerprint they read you from their new device: five words.
        #[arg(num_args = 1.., required = true)]
        fingerprint: Vec<String>,
        /// Do not ask again: you have read the warning.
        #[arg(long)]
        yes: bool,
    },
    /// Never endorse or confirm this recovery, on any of your devices: the
    /// person started over, because the new device was lost, or it is not
    /// theirs.
    Never {
        /// Whom.
        who: String,
        /// The fingerprint of the recovery: five words.
        #[arg(num_args = 1.., required = true)]
        fingerprint: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RecoverCmd {
    /// Start getting your identity back on this device, and with a
    /// guardian's invitation meet that guardian. Bring each guardian's
    /// invitation the same way, and read each of them the fingerprint
    /// shown.
    Start {
        /// The invitation from `cardinal2 guarding invite` on the guardian's
        /// device.
        code: Option<String>,
        /// Whom you recover (the id a guardian's device shows), to make an
        /// invitation for a guardian before using any of theirs.
        #[arg(long)]
        identity: Option<String>,
    },
    /// An invitation for a guardian who is with you to take up on their
    /// device (`cardinal2 accept CODE`).
    Invite {
        /// Where their device can reach this one (host:port), if not this
        /// network.
        #[arg(long)]
        address: Option<String>,
    },
    /// Give up the recovery under way on this device. Tell each guardian
    /// not to confirm it (`cardinal2 guarding never`).
    Cancel,
    /// Once your guardians have confirmed: become your identity's device,
    /// from what your guardians hold. The recovery keeps none of your old
    /// devices; pair them again afterwards.
    Finish {
        /// Go on without your account, if no guardian holds it: you start
        /// with an empty one, for good.
        #[arg(long)]
        without_account: bool,
    },
    /// After a recovery: you wrote the new recovery words down. Until you
    /// say so, `cardinal2 recover finish` shows them again; then this device
    /// forgets them.
    WordsWritten,
    /// After a recovery: stop waiting for a guardian who has not heard of
    /// this device (`cardinal2 recover` names them). Their devices will not
    /// answer this one until they learn of it some other way.
    StopWaiting {
        /// The guardian, as `cardinal2 recover` names them.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        who: Option<String>,
        /// Every guardian who has not heard of this device yet.
        #[arg(long)]
        all: bool,
        /// Do not ask first.
        #[arg(long)]
        yes: bool,
    },
}

/// A delay as typed: 7d, 12h, 30m, 45s, or seconds.
fn parse_delay(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    let (n, unit) = match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&s[..i], c.to_ascii_lowercase()),
        _ => (s, 's'),
    };
    let n: u64 = n
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("{s} is not a delay; it looks like 7d, 12h or 30m"))?;
    let per = match unit {
        'd' => 86_400,
        'h' => 3600,
        'm' => 60,
        's' => 1,
        _ => anyhow::bail!("{s} is not a delay; it looks like 7d, 12h or 30m"),
    };
    Ok(n * per)
}

/// Prints new recovery words, as `cardinal2 init` does.
fn show_words(words: &str) {
    let list: Vec<&str> = words.split(' ').collect();
    for row in 0..8 {
        let mut line = String::from("   ");
        for col in 0..3 {
            let i = row + col * 8;
            line.push_str(&format!("{:>2}. {:<12}", i + 1, list.get(i).unwrap_or(&"")));
        }
        println!("{line}");
    }
}

fn print_guardians(v: &api::GuardiansReply) {
    let n = v.guardians;
    if n == 0 {
        println!("You have no guardians. If you lose every device and your words, nobody can");
        println!("give your identity back. Name some: cardinal2 guardians set NAME... ");
    } else {
        println!(
            "{} of your {n} guardians can give your identity back, after {}.",
            v.threshold, v.delay_text
        );
        if !v.names.is_empty() {
            println!("Guardians: {}", v.names.join(", "));
        }
    }
    if !v.asked.is_empty() {
        println!("Asked to be your guardian: {}.", v.asked.join(", "));
    }
    if !v.ready.is_empty() {
        println!(
            "Ready to be named (`cardinal2 guardians set`): {}.",
            v.ready.join(", ")
        );
    }
    for n in &v.copy_full {
        println!(
            "{n} holds as much of your account as a guardian takes: their copy no longer updates."
        );
    }
    for c in &v.changes {
        let fp = &c.fingerprint;
        // one another device of theirs asked for: a stolen one may have
        let from = match &c.device {
            Some(d) => format!(", asked for on \"{}\"", printable(d)),
            None => String::new(),
        };
        println!(
            "A change of your guardians is under way{from} (fingerprint \"{fp}\"): {} of them, \
             recovering after {}; {} confirmed{}. If it is not yours, or you gave it up, run \
             `cardinal2 guardians object {fp}`.",
            c.guardians,
            c.delay_text,
            c.confirmed,
            if c.objected { "; you objected" } else { "" }
        );
    }
    for r in &v.recoveries {
        let fp = &r.fingerprint;
        if r.in_effect {
            println!("Recovered to the device with fingerprint \"{fp}\".");
        } else {
            println!(
                "WARNING: someone asked your guardians to recover your identity (fingerprint \"{fp}\"): \
                 {} endorsed, {} confirmed{}. If it is not you, tell your guardians, and run \
                 `cardinal2 guardians object`.",
                r.endorsed,
                r.confirmed,
                if r.objected { "; you objected" } else { "" }
            );
        }
    }
}

/// The devices a recovery removed, to pair again.
fn print_pair_again(again: &[api::PairAgain]) {
    if again.is_empty() {
        return;
    }
    println!("Pair your other devices again (`cardinal2 pair`): the recovery kept none of");
    println!("them, hosts included. Forget any that was lost:");
    for k in again {
        let key = hex::encode(k.key);
        match &k.name {
            Some(name) => println!("  {name}  [{key}]"),
            None => println!("  [{key}]"),
        }
    }
}

/// The guardians who confirmed a finished recovery and have not heard of
/// this device yet: they do not answer it until they do.
fn print_not_heard(names: &[String]) {
    if names.is_empty() {
        return;
    }
    println!("Your recovery is in effect, but these guardians have not heard of this device");
    println!("yet: {}.", names.join(", "));
    println!("Until they do, their devices do not answer it. It tells each of them the next");
    println!("time a device of theirs is in touch; nothing needs doing. For one who is not");
    println!("coming back: `cardinal2 recover stop-waiting NAME`, or replace them as a guardian.");
}

/// Whom a lost device added to a space, who stay so that it goes on for
/// everyone (D338); `device`, what to call the device where it has no name.
fn print_kept_members(members: &[api::KeptMember], device: &str) {
    for m in members {
        let by = m.device.as_deref().unwrap_or(device);
        let (who, space) = (printable(&m.member), printable(&m.name));
        let a = match &*m.role {
            "owner" | "admin" => "an",
            _ => "a",
        };
        let undo = match &m.owner {
            Some(o) => format!("Ask {} to take them out", printable(o)),
            None => "Take them out".to_owned(),
        };
        println!(
            "\"{}\" added {who} to {space}, as {a} {}. {undo}, if this wasn't you.",
            printable(by),
            m.role
        );
    }
}

fn print_recover(v: &api::RecoverReply) {
    let pair_again = v.pair_again.as_deref().unwrap_or_default();
    let not_heard = v.not_heard.as_deref().unwrap_or_default();
    if v.finished == Some(true) {
        println!("Recovered. This device became yours before the recovery could finish tidying");
        println!("up. Your new recovery words: write them down, in order, and keep them safe.");
        println!("The old ones no longer work.");
        println!();
        show_words(v.words.as_deref().unwrap_or(""));
        println!();
        println!("Once they are written down: `cardinal2 recover words-written`. Until then");
        println!("`cardinal2 recover finish` shows them again.");
        print_pair_again(pair_again);
        print_not_heard(not_heard);
        return;
    }
    if !v.under_way {
        if let Some(why) = &v.words_unreadable {
            println!("{}.", capitalized(why));
            println!("Once that is seen to: `cardinal2 recover words-written`.");
            println!();
        }
        if !not_heard.is_empty() {
            print_not_heard(not_heard);
        } else {
            println!("No recovery is under way. Ask a guardian for an invitation (`cardinal2 guarding invite`).");
        }
        print_kept_members(
            v.kept_members.as_deref().unwrap_or_default(),
            "a lost device",
        );
        print_pair_again(pair_again);
        return;
    }
    println!(
        "Recovering. Read each guardian this fingerprint: {}",
        v.fingerprint.as_deref().unwrap_or("")
    );
    let lost = v.lost_devices.as_ref().map_or(0, Vec::len);
    if lost > 0 {
        println!("The recovery removes your {lost} other device(s); you pair them again after.");
    }
    let met = v.guardians.unwrap_or(0);
    if met == 0 {
        println!("No guardian is in touch yet: use a guardian's invitation (`cardinal2 recover start CODE`).");
    } else if v.asked != Some(true) {
        println!("{met} guardian(s) in touch; waiting for one to propose the recovery.");
    } else if v.in_effect == Some(true) {
        println!("Your guardians have confirmed. Run `cardinal2 recover finish`.");
        if v.held.unwrap_or(0) > 0 {
            println!("They gave back what they hold of yours, your account among it.");
        }
    } else {
        println!(
            "{met} guardian(s) in touch: {} endorsed, {} confirmed, of {} needed.",
            or_null(v.endorsed),
            or_null(v.confirmed),
            or_null(v.threshold)
        );
    }
    print_pair_again(pair_again);
}

fn print_guarding(v: &api::GuardingReply) {
    for n in &v.asked {
        println!("{n} asked you to be their guardian: `cardinal2 guarding accept {n}`.");
    }
    for a in &v.named_in_change {
        println!(
            "{a} named you in a change of guardians, waiting for their guardians to confirm it."
        );
    }
    for a in &v.accepted {
        println!("You accepted guarding {a}; they have not named you yet.");
    }
    for a in &v.no_longer_needed {
        println!("{}.", a.text);
    }
    if v.guarding.is_empty() {
        println!("You guard nobody.");
        return;
    }
    let now = v.now_ms;
    for p in &v.guarding {
        println!(
            "{}: one of {} guardians, {} of whom must agree, after {}.",
            p.name, p.guardians, p.threshold, p.delay_text
        );
        for r in &p.recoveries {
            let fp = &r.fingerprint;
            let state = if r.in_effect {
                "done".to_owned()
            } else if r.confirmed_by_me == Some(true) {
                format!("you confirmed; {} have", r.confirmed)
            } else if r.pending == Some(true) {
                match r.confirm_from_ms {
                    Some(t) if t > now => {
                        format!("pending: you can confirm in {} s", (t - now).div_ceil(1000))
                    }
                    _ => "pending: you can confirm now, after checking with them again".to_owned(),
                }
            } else if r.endorsed_by_me == Some(true) {
                format!("you endorsed; {} have", r.endorsed)
            } else {
                format!(
                    "asked for; {} endorsed. Check with them before you endorse",
                    r.endorsed
                )
            };
            println!("  recovery \"{fp}\": {state}");
        }
        for ch in &p.changes {
            let state = if ch.in_effect == Some(true) {
                "in effect".to_owned()
            } else if ch.confirmed_by_me == Some(true) {
                format!("you confirmed; {} have", ch.confirmed)
            } else {
                match ch.confirm_from_ms {
                    Some(t) if t > now => {
                        format!("you can confirm in {} s", (t - now).div_ceil(1000))
                    }
                    _ => "you can confirm now, after checking with them".to_owned(),
                }
            };
            println!(
                "  change of guardians \"{}\" ({} of {}, after {}): {state}",
                ch.fingerprint, ch.threshold, ch.guardians, ch.delay_text
            );
        }
        if p.account_copy {
            println!("  You hold a sealed copy of their account, which you cannot read.");
        }
        match (p.persona_at.is_some(), p.persona_devices) {
            (true, Some(n)) => println!(
                "  Your persona for them acts from {n} of your devices, this one among them."
            ),
            (false, _) => println!("  Your persona for them does not run on this device yet."),
            _ => {}
        }
        if let Some(w) = &p.warning {
            println!("  WARNING: {w}");
        }
        for fp in &p.never {
            println!("  recovery \"{fp}\": you said never to confirm it");
        }
    }
}

/// The fingerprint as typed, its words joined.
fn typed_fingerprint(words: &[String]) -> String {
    words.join(" ")
}

/// Shows a guardian the warning before they endorse or confirm, and asks
/// them to go on, unless they said so already.
async fn cautioned(paths: &Paths, who: &str, yes: bool) -> anyhow::Result<()> {
    let args = api::GuardingCautionArgs {
        who: Some(typed_ref(who)),
    };
    let v = ask(paths, args).await?;
    println!("{}", v.caution);
    if yes {
        return Ok(());
    }
    let said = prompt("Go on? Type yes: ")?;
    anyhow::ensure!(said.eq_ignore_ascii_case("yes"), "nothing was done");
    Ok(())
}

/// What a person is told before they add someone to a space that has a
/// history (D241, `spaces.md#distribution`): every space has one, from its
/// genesis on.
const HISTORY_SHARED: &str =
    "Whoever is added reads everything it ever held, what was changed or deleted too.";

#[derive(Subcommand)]
enum PeerCmd {
    /// Reach your devices at this address (host:port), e.g. a server over
    /// the internet.
    Add {
        /// host:port
        addr: String,
    },
    /// List addresses.
    List,
    /// Forget an address.
    Remove {
        /// host:port
        addr: String,
    },
}

/// Who in a group is not a contact of this person's, as a sentence, or
/// nothing where everyone is.
fn not_contacts(who: &str) -> String {
    match who.is_empty() {
        true => String::new(),
        false => format!("Not contacts of yours in it: {who}. "),
    }
}

fn main() {
    let cli = Cli::parse();
    control::trace(cli.trace);
    if let Some(h) = &cli.home {
        std::env::set_var("CARDINAL2_HOME", h);
    }
    let r = match cli.cmd {
        Cmd::Deploy(c) => cardinal_update::run(c),
        Cmd::Daemon {
            listen,
            mount,
            no_mount,
            no_discovery,
            mdns_port,
            no_udp,
            name,
        } => {
            cardinald::init_logging();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let r = rt.block_on(cardinald::run(
                Paths::from_env(),
                cardinald::Overrides {
                    listen,
                    mount,
                    no_mount,
                    no_discovery,
                    mdns_port,
                    no_udp,
                    name,
                },
            ));
            // the runtime's threads end with the process it is replaced by
            if r.is_ok() {
                cardinald::start_again_if_asked(&Paths::from_env());
            }
            // The service names the setting; started by hand, the flag too.
            r.map_err(|e| {
                let said = format!("{e:#}");
                if said.starts_with("cannot listen on") && said.contains("under [daemon]") {
                    anyhow::anyhow!("{said} Or, by hand: `cardinal2 daemon --listen 0.0.0.0:PORT`.")
                } else {
                    e
                }
            })
        }
        cmd => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            // through a pointer: polled where tokio polls it, the command
            // line's every request was compiled once for each place
            let client: std::pin::Pin<Box<dyn std::future::Future<Output = _>>> =
                Box::pin(client(cmd));
            rt.block_on(client)
        }
    };
    if let Err(e) = r {
        eprintln!(
            "{}: {}",
            cardinal_update::LINE,
            with_commands(&format!("{e:#}"))
        );
        std::process::exit(1);
    }
}

/// What the person does, in the service's words, and the command that
/// does it here. The apps show the service's refusals and reasons as they
/// are, so those name no command; the command line adds its own after the
/// words that say what to do ([`with_commands`]). A longer phrase comes
/// before one it begins with.
const COMMANDS: &[(&str, &str)] = &[
    ("show a new code on it", "`cardinal2 pair` on it"),
    ("show a new code", "`cardinal2 pair`"),
    ("show a code on the new device", "`cardinal2 pair` there"),
    ("type it here", "`cardinal2 pair <code>`"),
    ("show a code here", "`cardinal2 pair`"),
    ("make it your first device", "`cardinal2 init`"),
    (
        "the list of peers this device was given",
        "`cardinal2 peer list`",
    ),
    ("the service's log says why", "`cardinal2 log`"),
    ("the list of your devices", "`cardinal2 devices`"),
    ("its history lists them", "`cardinal2 history <path>`"),
    ("what was deleted there", "`cardinal2 deleted <folder>`"),
    (
        "to be its admins as you leave",
        "`cardinal2 group leave <group> --admin <member>`",
    ),
    (
        "introduce them to each other first",
        "`cardinal2 introduce <who> <to>`",
    ),
    ("or leave anyway", "`--anyway`"),
    ("say which, the group", "`--group`"),
    (
        "recover you, starting on a new device",
        "`cardinal2 recover start` there",
    ),
    ("its person turns it on", "`cardinal2 inspect on`"),
    (
        "choose another folder for your files",
        "`cardinal2 mount <folder>`",
    ),
    ("as another address", "`--address`"),
    (
        "beside this network's",
        "`cardinal2 host --address <this network> --address <public address:port>`",
    ),
    ("clear this device's cardinal data", "`cardinal2 clear`"),
    ("start again with this one", "`cardinal2 init`"),
    ("say that you join it too", "`--join`"),
    ("make one of your devices a host", "`cardinal2 host` on it"),
    (
        "give the address this device is reached at",
        "`--address <address:port>`",
    ),
    (
        "set it to start before anyone signs in",
        "`cardinal2 starts-at-boot on`",
    ),
];

/// The service's words for a host given no address, with the addresses
/// it suggests as the command that gives them.
fn host_command(e: anyhow::Error) -> anyhow::Error {
    let said = format!("{e:#}");
    let found = ["for this network, ", "for the networks it is on, "]
        .into_iter()
        .find_map(|p| Some((p, said.split_once(p)?)));
    let Some((networks, (before, after))) = found else {
        return e;
    };
    match after.split_once(". ") {
        Some((addresses, rest)) => {
            let given: Vec<String> = addresses
                .split(", ")
                .map(|a| format!("--address {a}"))
                .collect();
            let given = given.join(" ");
            anyhow::anyhow!("{before}{networks}`cardinal2 host {given}`. {rest}")
        }
        None => e,
    }
}

/// The service's words with this command line's commands added, each in
/// brackets after the words that say what it does ([`COMMANDS`]), once.
fn with_commands(said: &str) -> String {
    // ASCII lowercase keeps every byte where it was
    let lower = said.to_ascii_lowercase();
    // where each goes, or none where it is there already
    let mut found: Vec<(usize, usize, Option<&str>)> = Vec::new();
    for (phrase, command) in COMMANDS {
        let Some(at) = lower.find(phrase) else {
            continue;
        };
        let end = at + phrase.len();
        if found.iter().all(|&(s, e, _)| end <= s || at >= e) {
            let there = said[end..].starts_with(" (`");
            found.push((at, end, (!there).then_some(*command)));
        }
    }
    found.sort_unstable_by_key(|&(_, end, _)| end);
    let mut out = String::with_capacity(said.len() + 40 * found.len());
    let mut last = 0;
    for (_, end, command) in found {
        let Some(command) = command else { continue };
        out.push_str(&said[last..end]);
        out.push_str(" (");
        out.push_str(command);
        out.push(')');
        last = end;
    }
    out.push_str(&said[last..]);
    out
}

/// A host that could not be reached to share with a group: it will be.
/// The answer about the hosts that `--share-host` or `--keep-host` gives,
/// or none (D182).
fn host_answer(share: bool, keep: bool) -> Option<bool> {
    match (share, keep) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    }
}

fn host_waits(group: &str) {
    println!(
        "Your host cannot be reached right now. It will be shared with {} when it can.",
        printable(group)
    );
}

/// A path as the service is given it: text, or refused.
fn utf8(p: &std::path::Path) -> anyhow::Result<String> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("{} is not a path in UTF-8", p.display()))
}

/// Asks the service (`cardinal_interface::typed`): the reply as its own
/// value, or why it was not done.
async fn ask<A: api::typed::Ask>(paths: &Paths, args: A) -> anyhow::Result<A::Reply> {
    ask_or_failed(paths, &args).await?.map_err(not_done)
}

/// How long to wait before looking again for someone none of whose devices
/// was on.
const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_secs(20);
/// How many looks in a row may fail for another reason, while waiting: this
/// device may lose its network for a while.
const FAILED_LOOKS: u32 = 5;

/// Uses an invitation, waiting where whoever gave it is far away and none of
/// their devices is on now, until one is
/// (`contact.md#an-invitation-used-from-far-away`, step 5).
async fn accept_waiting(paths: &Paths, args: api::AcceptArgs) -> anyhow::Result<api::AcceptReply> {
    let (mut waiting, mut failed) = (false, 0);
    loop {
        let e = match ask_or_failed(paths, &args).await? {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        if e.status == api::status::NOBODY_ON {
            failed = 0;
            if !waiting {
                waiting = true;
                eprintln!(
                    "None of their devices is on just now. Waiting for one: leave this running, \
                     or stop it with Ctrl-C and use the invitation again later."
                );
            }
        } else {
            failed += 1;
            if !waiting || failed >= FAILED_LOOKS {
                return Err(not_done(e));
            }
        }
        tokio::time::sleep(LOOK_AGAIN).await;
    }
}

/// `cardinal2 storing`: what is agreed of keeping things for each other.
async fn storing(paths: &Paths, cmd: Option<StoringCmd>) -> anyhow::Result<()> {
    match cmd {
        None => {}
        Some(StoringCmd::Offer {
            who,
            devices,
            room,
            days,
            serve_mb,
        }) => {
            let args = api::StoreOfferArgs {
                who: Some(typed_ref(&who)),
                devices: Some(devices),
                bytes: room.as_deref().map(read_size).transpose()?,
                serve_mb,
                days,
            };
            let v = ask(paths, args).await?;
            println!(
                "Offered to keep {who}'s things, up to {} on each of:",
                human_size(v.bytes)
            );
            for d in &v.on {
                println!("  {}", storing_line(d));
            }
            println!("What they let go of is kept {} days more.", v.days);
            println!("{}", v.keeps);
            println!("They are told: {}", v.sees);
            return Ok(());
        }
        Some(StoringCmd::Accept { who }) => {
            let args = api::StoreAcceptArgs {
                who: Some(typed_ref(&who)),
            };
            let v = ask(paths, args).await?;
            println!("{who} keeps your things now. {}", v.sees);
            return Ok(());
        }
        Some(StoringCmd::Sheet { who }) => {
            let args = api::StoreSheetArgs {
                who: Some(typed_ref(&who)),
            };
            let v = ask(paths, args).await?;
            println!("On a new device, {who} types their 24 words, and one of these:");
            print_hosts(&v.devices);
            println!(
                "The words are theirs alone. Do not ask for them, and do not type them for                  anyone who only says they are {who}."
            );
            return Ok(());
        }
        Some(StoringCmd::End {
            who,
            mine,
            theirs,
            delete,
        }) => {
            let args = api::StoreEndArgs {
                who: Some(typed_ref(&who)),
                mine: (mine || theirs).then_some(mine),
                delete: Some(delete),
            };
            let v = ask(paths, args).await?;
            if v.ended {
                println!("Storing between you and {who} has ended.");
            }
            if let Some(n) = v.deleted {
                println!(
                    "Deleted what this device kept for {who}: {}.",
                    human_size(n)
                );
            }
            return Ok(());
        }
    }
    let v = ask(paths, api::StoringArgs {}).await?;
    let (over, list): (Vec<&api::Storing>, Vec<&api::Storing>) =
        v.storing.iter().partition(|s| s.ended);
    if list.is_empty() {
        println!("You store for nobody, and nobody stores for you.");
    }
    for s in over {
        let name = &s.name;
        let line = match (s.mine, s.declined) {
            (true, true) => format!("{name} declined your offer to store for them"),
            (false, true) => format!("You declined {name}'s offer to store for you"),
            (true, false) => format!("You no longer store for {name}"),
            (false, false) => format!("{name} no longer stores for you"),
        };
        println!("  {line}");
    }
    for s in list {
        let name = &s.name;
        let line = match (s.mine, s.accepted) {
            (true, true) => format!("You store for {name}"),
            (true, false) => format!("You offered to store for {name}"),
            (false, true) => format!("{name} stores for you"),
            (false, false) => {
                format!("{name} offers to store for you: `cardinal2 storing accept {name}`")
            }
        };
        let room = s.bytes.map(human_size).unwrap_or_default();
        println!("  {line}, up to {room} on each device:");
        for d in &s.devices {
            println!("    {}", storing_line(d));
        }
    }
    match v.why_not.as_deref() {
        Some(why) => println!("{why}"),
        None => println!(
            "Your devices that can store for someone: {}",
            v.can.join(", ")
        ),
    }
    Ok(())
}

/// A file on this computer, as the service sees it: by its whole path. One
/// of the Cardinal folder, or nothing, stays as it was typed.
fn as_the_service_sees(p: String) -> String {
    let here = std::path::Path::new(&p);
    match std::env::current_dir() {
        Ok(cwd) if !p.is_empty() && !here.is_absolute() && here.is_file() => {
            cwd.join(here).display().to_string()
        }
        _ => p,
    }
}

/// Refuses, sending nothing, where the service says an `api` older than
/// `at_least` (`interface.md`, The local interface): one older ignores
/// `what`, as it ignores any argument it does not know, and the person's
/// word would be lost without a word.
async fn needs_api(paths: &Paths, at_least: u64, what: &str) -> anyhow::Result<()> {
    let api = ask(paths, api::HelloArgs {}).await?.api;
    if api < at_least {
        anyhow::bail!(
            "the service running here speaks interface {api}, which has no {what}: nothing was sent"
        );
    }
    Ok(())
}

/// A reply that did not do what was asked, as an error: why.
#[cold]
#[inline(never)]
fn not_done(failed: api::typed::Failed) -> anyhow::Error {
    anyhow::anyhow!("{}", failed.words())
}

/// The service's reply, whether it did what was asked or not.
async fn ask_or_failed<A: api::typed::Ask>(
    paths: &Paths,
    args: &A,
) -> anyhow::Result<Result<A::Reply, api::typed::Failed>> {
    control::ask(&paths.socket, args)
        .await
        .map_err(|e| unanswered(paths, A::REQUEST.name, e))
}

/// Why `request` had no reply that could be read: the service answered
/// with what this command line cannot read (said so, and not that none is
/// running), or as [`not_answering`] says.
#[cold]
#[inline(never)]
fn unanswered(paths: &Paths, request: &str, e: anyhow::Error) -> anyhow::Error {
    if let Some(u) = e.downcast_ref::<api::typed::Unreadable>() {
        return anyhow::anyhow!("could not read the service's reply to {request}: {}", u.0);
    }
    not_answering(paths)
}

/// What a person typed to name something: a ref as text.
fn typed_ref(s: &str) -> api::typed::Reference {
    api::typed::Reference::Typed(s.to_owned())
}

/// A space by the person's name for it, or that it has none.
fn called(name: &str) -> String {
    match name.is_empty() {
        true => "(unnamed)".into(),
        false => printable(name),
    }
}

/// The spaces a person chose of those `listed`, each by its name or the
/// start of its id.
fn chosen_of(
    listed: &[api::AppSpace],
    want: &[String],
) -> anyhow::Result<Vec<api::typed::Reference>> {
    want.iter()
        .map(|want| {
            let low = want.to_ascii_lowercase();
            let is = |s: &&api::AppSpace| {
                s.name == *want || (!low.is_empty() && hex::encode(s.space).starts_with(&low))
            };
            match listed.iter().filter(is).collect::<Vec<_>>()[..] {
                [one] => Ok(api::typed::Reference::Id(one.space.to_vec())),
                [] => anyhow::bail!("there is no {want} to choose"),
                _ => anyhow::bail!("more than one is {want}: give more of its id"),
            }
        })
        .collect()
}

/// What a move of the group `name` that a lost device made did to it, in
/// words that follow the device: `removed Cy from Garden club`.
fn change_words(
    name: &str,
    taken_out: &[String],
    roles: &[api::RoleChange],
    handed_to: Option<&str>,
) -> String {
    if let Some(to) = handed_to {
        return format!("handed {name} to {}", printable(to));
    }
    let mut parts = Vec::new();
    if !taken_out.is_empty() {
        parts.push(format!("removed {} from {name}", names(taken_out)));
    }
    for r in roles {
        parts.push(format!("made {} {} in {name}", printable(&r.name), r.to));
    }
    match parts.is_empty() {
        true => format!("moved {name} on"),
        false => parts.join(", and "),
    }
}

/// The device of the person's that made a change, as a lost one is named.
fn lost_device(name: Option<&str>) -> String {
    match name {
        Some(n) => format!("Your lost device \"{}\"", printable(n)),
        None => "Your lost device".to_owned(),
    }
}

/// The spaces whose work from removed devices awaits the person's review.
fn print_review(spaces: &[api::Review]) {
    if spaces.is_empty() {
        println!("Nothing awaits your review.");
        return;
    }
    for s in spaces {
        let what = if s.group { "group" } else { "space" };
        println!("{} ({what} {})", s.name, hex::encode(&s.space[..8]));
        if !s.held {
            println!("  not here yet: reviewed when it arrives");
            continue;
        }
        let name = printable(&s.name);
        for c in s.changes.iter().flatten() {
            let who = lost_device(c.device.as_deref());
            let did = change_words(&name, &c.taken_out, &c.roles, c.handed_to.as_deref());
            println!(
                "  {}  {}",
                hex::encode(c.id.unwrap_or_default()),
                human_time(c.at)
            );
            println!("    {who} {did}. The group waits for you to say so: until then it is as");
            println!("    it was before. Keeping it also keeps what that device wrote there");
            println!("    before it; leaving it out leaves the group as it was.");
        }
        for m in &s.latest {
            println!(
                "  {}  {}  {}",
                hex::encode(m.id),
                human_time(m.time),
                m.text
            );
        }
    }
    println!();
    println!("Keep what was yours in a space: cardinal2 review --keep SPACE");
    println!("If something was not yours, add --not-me ID for the first such message:");
    println!("it and what your old devices wrote after it are left out, and shown to");
    println!("others as not yours.");
}

/// A number the reply may leave out, as the reply by name printed it.
fn or_null<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "null".to_owned(), |x| x.to_string())
}

/// Said to someone who ran this with sudo and is root here, where no
/// Cardinal is.
#[cfg(target_os = "linux")]
const WITHOUT_SUDO: &str = "root has no Cardinal here. Yours belongs to your own login: run this \
                            from that login, without sudo.";

/// Whether this is root by way of sudo (`SUDO_UID`), asking for a Cardinal
/// root does not have. Telling them to start one would start another,
/// root's own.
#[cfg(target_os = "linux")]
fn sudo_by_mistake(me: u32, sudo_uid: Option<&str>, has_data: bool) -> bool {
    me == 0 && sudo_uid.is_some_and(|u| u != "0") && !has_data
}

/// Why there was no reply: what holds the data, if no daemon answered.
#[cold]
#[inline(never)]
fn not_answering(paths: &Paths) -> anyhow::Error {
    // A daemon refuses to start on a store this version cannot read:
    // say that, and not only that none is running.
    if let Err(e) = cardinald::format::check(paths) {
        return e;
    }
    // One that holds the data and does not answer is not "not
    // running": it has not bound its socket yet, or listens elsewhere.
    match held(paths) {
        Err(e) => return e,
        Ok(true) => return starting(paths),
        Ok(false) => {}
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid cannot fail.
        let me = unsafe { libc::geteuid() };
        let by = std::env::var("SUDO_UID").ok();
        if sudo_by_mistake(me, by.as_deref(), paths.home.exists()) {
            return anyhow::anyhow!("{WITHOUT_SUDO}");
        }
    }
    anyhow::anyhow!(
        "the cardinal daemon is not running. Start it with `cardinal2 daemon` (or \
         `systemctl --user start cardinal` if you installed it with `cardinal2 install`)."
    )
}

/// Asks the service; when this device lacks the power for the action,
/// says why, asks for the recovery words, and asks again with them, set
/// in the arguments by `words`.
async fn ask_with_words<A: api::typed::Ask>(
    paths: &Paths,
    mut args: A,
    words: impl FnOnce(&mut A, String),
) -> anyhow::Result<A::Reply> {
    let failed = match ask_or_failed(paths, &args).await? {
        Ok(r) => return Ok(r),
        Err(f) => f,
    };
    if failed.status != api::status::NEEDS_WORDS {
        anyhow::bail!("{}", failed.words());
    }
    println!("{}.", capitalized(failed.words()));
    let typed = ask_words(paths, "Your recovery words can approve it instead.").await?;
    words(&mut args, typed.as_str().to_owned());
    ask(paths, args).await
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// Asks for the 24 recovery words (typed whole, or their first four
/// letters), until they are valid and this identity's, three times at
/// most. They are used once and not kept.
async fn ask_words(
    paths: &Paths,
    intro: &str,
) -> anyhow::Result<cardinal_crypto::Zeroizing<String>> {
    read_words(Some(paths), intro).await
}

/// Reads the 24 words: checked against this device's identity if `paths`
/// are given, or else only for being recovery words at all.
async fn read_words(
    paths: Option<&Paths>,
    intro: &str,
) -> anyhow::Result<cardinal_crypto::Zeroizing<String>> {
    println!("{intro}");
    println!("Type them in order, separated by spaces; the first four letters of each");
    println!("are enough. Press Enter after each line.");
    for attempt in 0..3 {
        let mut typed: Vec<String> = Vec::new();
        while typed.len() < 24 {
            print!("words {}-24: ", typed.len() + 1);
            std::io::stdout().flush()?;
            let mut line = cardinal_crypto::Zeroizing::new(String::new());
            if std::io::stdin().lock().read_line(&mut line)? == 0 {
                anyhow::bail!("stopped before all 24 words were typed");
            }
            typed.extend(line.split_whitespace().map(str::to_owned));
        }
        let mut words = cardinal_crypto::Zeroizing::new(String::new());
        let mut bad = None;
        for (i, w) in typed.iter().enumerate() {
            match cardinal_crypto::bip39::complete_word(w) {
                Some(full) => {
                    if i > 0 {
                        words.push(' ');
                    }
                    words.push_str(full);
                }
                None => bad = bad.or(Some(i)),
            }
        }
        typed.iter_mut().for_each(cardinal_crypto::Zeroize::zeroize);
        let problem = match bad {
            Some(i) => format!("word {} is not a recovery word; check its spelling", i + 1),
            None => match paths {
                Some(paths) => {
                    let args = api::RecoveryCheckArgs {
                        words: Some(words.as_str().to_owned()),
                    };
                    match ask_or_failed(paths, &args).await? {
                        Ok(_) => return Ok(words),
                        Err(failed) => failed.words().to_owned(),
                    }
                }
                None => match cardinal_crypto::RecoveryPhrase::parse(&words) {
                    Ok(_) => return Ok(words),
                    Err(_) => "the words do not fit together: one is wrong or out of place".into(),
                },
            },
        };
        println!("{}.", capitalized(&problem));
        if attempt < 2 {
            println!("Try again from the first word.");
        }
    }
    anyhow::bail!("the recovery words were not accepted; nothing was changed")
}

/// A deleted space, as `apps deleted` shows it.
fn deleted_line(s: &api::DeletedSpace) -> String {
    let app = s.application.as_deref().unwrap_or("an application");
    let left = match (s.days, s.waits) {
        (_, Some(true)) => "kept until your account is reviewed or settled".to_owned(),
        (Some(1), _) => "1 day left on this device".to_owned(),
        (Some(n), _) => format!("{n} days left on this device"),
        (None, _) => {
            "left earlier, still kept here: `cardinal2 apps leave` clears it away".to_owned()
        }
    };
    let who = s.who.as_deref().unwrap_or_default();
    let back = match &*s.back {
        "whole" => String::new(),
        "rejoin" => "; bringing it back adds you to it again".to_owned(),
        "read" => "; it ended, and can be brought back to read".to_owned(),
        _ if who.is_empty() => "; someone in it would have to add you again".to_owned(),
        _ => format!("; {} can add you again", who.join(" or ")),
    };
    format!("{}  {} ({app}): {left}{back}", hex::encode(s.space), s.name)
}

/// Secrets kept as owner-only files: why, and whether the disk is
/// encrypted (D147).
fn print_secrets_as_files(s: &api::SecretsShown) {
    // what was missing, in words, or the token (D180)
    let why = s.why_words.as_deref().or(s.why.as_deref()).unwrap_or("");
    match s.disk.as_deref() {
        Some("encrypted") => println!(
            "Secrets: kept as owner-only files ({}), on an encrypted disk",
            printable(why)
        ),
        Some("not encrypted") => println!(
            "Secrets: kept as owner-only files ({}), on a disk that is not encrypted: \
             encrypting it protects them",
            printable(why)
        ),
        _ => println!(
            "Secrets: kept as owner-only files ({}); whether the disk is encrypted is not \
             known: encrypting it protects them",
            printable(why)
        ),
    }
}

/// What belongs on the recovery sheet.
/// Where Bluetooth stands on this device.
fn print_bluetooth(b: &api::BluetoothShown) {
    let when = match &*b.mode {
        "open" => "on while a window is open",
        "always" => "on, open or closed",
        _ => "off",
    };
    let now = if b.on {
        let psm = b.psm.map(|p| format!(", PSM {p}")).unwrap_or_default();
        format!("on now{psm}")
    } else {
        "not on now".to_owned()
    };
    println!("Bluetooth: {when} (`cardinal2 bluetooth off|open|always`); {now}.");
    if b.too_old == Some(true) {
        println!(
            "  This device's Bluetooth is too old for Cardinal to find people nearby. Wi-Fi and \
             the internet still work."
        );
        return;
    }
    match (b.available, b.why_not.as_deref()) {
        (Some(true), _) => {
            let radio = b.radio.as_deref().unwrap_or("a radio");
            println!("  Available: {radio}.");
        }
        (_, Some(why)) => println!("  Not available: {why}."),
        _ => {}
    }
    if let Some(e) = &b.error {
        println!("  Last problem: {e}.");
    }
    if b.seen > 0 {
        println!(
            "  Seen {} advertisements of Cardinal devices, {} of them yours or your trusted \
             contacts'.",
            b.seen, b.recognized
        );
    }
}

/// What the router gave, or why it gave nothing, whether it is asked at
/// all, and where this device names itself.
fn print_router(router: &api::Router) {
    if !router.on {
        println!("Router: not asked for a port (`cardinal2 router on` asks it).");
    } else if !router.network.mine {
        println!(
            "Router: not asked for a port: this is not a network you said is yours \
             (`cardinal2 network mine` if it is)."
        );
    } else if let Some(at) = &router.external {
        println!(
            "Router: reaches this device from outside at {at} ({}).",
            router.protocol.as_deref().unwrap_or("")
        );
    } else if let Some(why) = &router.error {
        // a no in plain words says what to do already
        if why.contains("by hand") || why.contains("is forwarded to") {
            println!("Router: gives no port: {why}.");
        } else {
            println!(
                "Router: gives no port: {why}. A forward set up by hand, or a host, does instead."
            );
        }
    }
    if !router.named.is_empty() {
        println!(
            "        named as a host at {}, for your trusted contacts (`cardinal2 router off` \
             stops it).",
            router.named.join(", ")
        );
    }
}

/// The network this device is on, and whether it is the person's.
fn print_network(v: &api::Network) {
    if !v.known {
        println!("This device cannot tell which network it is on: it sees no router.");
        return;
    }
    let router = v.router.as_deref().unwrap_or("");
    let called = v
        .name
        .as_deref()
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    match (v.answered == Some(true), v.mine) {
        (_, true) => println!(
            "This network{called}, router {router}, is yours: your devices ask its router for \
             a port here."
        ),
        (true, false) => println!(
            "This network{called}, router {router}, is not yours: your devices leave its \
             router alone."
        ),
        (false, _) => println!(
            "Is this your network? Router {router}. Until you say so, your devices leave its \
             router alone: `cardinal2 network mine` or `cardinal2 network not-mine`."
        ),
    }
}

/// `bluetooth`'s reply, as `status` holds it.
fn bluetooth_shown(b: api::BluetoothReply) -> api::BluetoothShown {
    api::BluetoothShown {
        available: b.available,
        channels_in: b.channels_in,
        error: b.error,
        mode: b.mode,
        on: b.on,
        psm: b.psm,
        radio: b.radio,
        recognized: b.recognized,
        seen: b.seen,
        why_not: b.why_not,
        windows: b.windows,
        too_old: b.too_old,
    }
}

/// `router`'s reply, as `status` holds it.
fn router_shown(r: api::RouterReply) -> api::Router {
    api::Router {
        error: r.error,
        everywhere: r.everywhere,
        external: r.external,
        named: r.named,
        network: r.network,
        on: r.on,
        protocol: r.protocol,
        seconds_left: r.seconds_left,
        this_device: r.this_device,
    }
}

/// `network`'s reply, as `router` holds it.
fn network_shown(n: api::NetworkReply) -> api::Network {
    api::Network {
        answered: n.answered,
        ask: n.ask,
        known: n.known,
        mine: n.mine,
        name: n.name,
        router: n.router,
        routers: n.routers,
    }
}

fn print_sheet(hosts: &[api::Host]) {
    if hosts.is_empty() {
        println!();
        println!("You have no always-on device yet, so your recovery sheet has only your");
        println!("24 words. If every device were lost they could not bring your files back.");
        println!("On a device that stays on, run: cardinal2 host --address <host:port>");
        return;
    }
    println!();
    println!("Write this on your recovery sheet, with your 24 words:");
    print_hosts(hosts);
    println!();
    println!("On a new device, after installing cardinal2: cardinal2 recovery restore \\");
    println!("  --host <address> --key <key>");
}

/// Devices a lost person comes back from: each with its address and key.
fn print_hosts(hosts: &[api::Host]) {
    for h in hosts {
        println!();
        println!("  Always-on device: {}", h.name);
        // the key's bytes, written for a person to copy
        let key = cardinald::host::sheet_key(&h.key);
        for a in &h.addresses {
            println!("  Address:          {a}");
        }
        println!("  Key:              {key}");
    }
}

/// Whether a service runs on the data directory: one answers on its
/// socket, or holds the directory, which it does from before it reads
/// anything there and whatever name it was given for it.
async fn running(paths: &Paths) -> anyhow::Result<bool> {
    Ok(answers(paths).await || held(paths)?)
}

/// Whether a service answers on the socket.
async fn answers(paths: &Paths) -> bool {
    match control::ask(&paths.socket, &api::StatusArgs::new()).await {
        Ok(_) => true,
        // one answered, with what this command line cannot read
        Err(e) => e.downcast_ref::<api::typed::Unreadable>().is_some(),
    }
}

/// Whether a process holds the data directory. A directory that cannot be
/// looked at is an error: "no service" would be a guess.
fn held(paths: &Paths) -> anyhow::Result<bool> {
    cardinald::lock::held(paths)
        .map_err(|e| anyhow::anyhow!("{}", cardinald::lock::cannot(paths, &e)))
}

/// What to say of a service that holds the data and does not answer.
fn starting(paths: &Paths) -> anyhow::Error {
    anyhow::anyhow!(
        "a Cardinal service is starting on {}, or listens somewhere other than {}: it holds \
         the data and does not answer here yet. Try again in a moment. Nothing was changed.",
        paths.home.display(),
        paths.socket.display()
    )
}

/// Whether a service answers, waiting a while for one that holds the data
/// and has not bound its socket yet (it holds the directory from before
/// it reads anything, which for a large store takes time). An error if it
/// still does not answer: nothing is to be set up or changed beside it.
async fn service(paths: &Paths) -> anyhow::Result<bool> {
    let wait = std::env::var("CARDINAL2_TEST_STARTING_WAIT_MS").ok();
    let wait = wait.and_then(|ms| ms.parse().ok()).unwrap_or(15_000);
    let until = std::time::Instant::now() + std::time::Duration::from_millis(wait);
    loop {
        if answers(paths).await {
            return Ok(true);
        }
        if !held(paths)? {
            return Ok(false);
        }
        if std::time::Instant::now() >= until {
            return Err(starting(paths));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// A path inside the mount, relative to its top.
fn space_path(p: &Path, mount: Option<&str>) -> String {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    if let Some(m) = mount {
        if let Ok(rest) = abs.strip_prefix(m) {
            return rest.to_string_lossy().trim_matches('/').to_owned();
        }
    }
    p.to_string_lossy().trim_matches('/').to_owned()
}

async fn mount_path(paths: &Paths) -> Option<String> {
    ask(paths, api::StatusArgs::new()).await.ok()?.mount
}

/// The `Old versions:` line of `cardinal2 status`, if any are kept.
fn old_line(old: &api::OldVersions) -> Option<String> {
    let bytes = old.bytes.filter(|b| *b > 0)?;
    Some(format!(
        "Old versions: {}, kept {} (`cardinal2 free-space` frees them now)",
        human_size(bytes),
        old.keep
    ))
}

/// What `group members` says of how a member is reached (D89).
fn reach_said(m: &api::Member) -> String {
    let back = if m.reaches_you == Some(false) {
        ", cannot reach you"
    } else {
        ""
    };
    match m.reach.as_deref() {
        Some("contact") => format!("  reached directly{back}"),
        Some("host") => format!("  reached through their host{back}"),
        Some("through") => format!(
            "  reached through {}{back}",
            printable(m.through.as_deref().unwrap_or("someone"))
        ),
        Some("none") => format!("  not reachable: nobody in the group connects you{back}"),
        _ => String::new(),
    }
}

/// What a group's conversation says of members nothing connects this
/// person with (D89): silence would be wrong.
fn no_route_lines(members: &api::GroupMembersReply) -> Vec<String> {
    let name = printable(&members.name);
    let mut out = Vec::new();
    for m in &members.members {
        let who = printable(&m.name);
        if m.reach.as_deref() == Some("none") {
            out.push(format!(
                "You can't reach {who} right now: nobody in {name} connects you."
            ));
        } else if m.reaches_you == Some(false) {
            out.push(format!(
                "{who} can't reach you right now: nobody in {name} connects you."
            ));
        }
    }
    out
}

/// A contact's name as a reply gives it, marked as theirs where it is the
/// name they give themselves and not this person's petname (D141). With
/// neither it is the start of their id. `own` absent: from a service
/// before it was said, by the name alone.
fn shown_name(name: &str, own: Option<bool>, suggested: Option<&str>) -> String {
    match (own, suggested) {
        (Some(false), Some(_)) => format!("{} (their name)", printable(name)),
        _ => printable(name),
    }
}

/// Whom an introduction names, each name with who claims it (D143): the
/// name they give themselves, and the introducer's, `from`'s, for them.
fn introduced_names(from: &str, claim: &str, self_given: Option<&str>) -> String {
    let claim = (!claim.trim().is_empty()).then(|| printable(claim));
    match (self_given.map(printable), claim) {
        (Some(own), Some(c)) if own == c => format!("{own:?} (their name, and {from}'s)"),
        (Some(own), Some(c)) => format!("{own:?} (their name; {from} calls them {c:?})"),
        (Some(own), None) => format!("{own:?} (their name, as {from} heard it)"),
        (None, Some(c)) => format!("{c:?} ({from}'s name for them)"),
        (None, None) => "someone who gave no name".to_owned(),
    }
}

/// A request to introduce its asker: whom they think they ask to meet,
/// as theirs, beside what this person calls the one the request names
/// (`contact.md#introductions`), so that one person is not passed off as
/// another.
fn asked_to_introduce(r: &api::IntroductionRequest) -> String {
    let from = printable(&r.from);
    let meant = match r.asked_for.trim().is_empty() {
        true => "someone, giving no name".to_owned(),
        false => format!("{:?} ({from}'s name for them)", printable(&r.asked_for)),
    };
    let name = printable(&r.name);
    let theirs = match (r.contact, r.own) {
        (true, true) => format!("your contact {name:?}"),
        (true, false) => format!("your contact {name:?} (their name)"),
        (false, _) => format!("{name:?}, who is not your contact"),
    };
    let group = r
        .group
        .as_deref()
        .map_or_else(String::new, |g| format!(" in {}", printable(g)));
    format!(
        "{from} asks you to introduce them{group} to {meant}. That is {theirs} [{}].",
        hex::encode(r.identity)
    )
}

/// Someone else's words, with nothing in them the terminal would act on.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

/// The space `given` means: where it is the start of an id `apps taken`
/// shows, which is of its being taken, the space that was.
async fn space_taken(paths: &Paths, given: String) -> anyhow::Result<String> {
    let start = given.to_ascii_lowercase();
    let taken = ask(paths, api::AppTakenArgs::new()).await?.taken;
    let shown: Vec<_> = taken
        .iter()
        .filter(|t| start.len() >= 8 && hex::encode(t.id).starts_with(&start))
        .collect();
    Ok(match shown[..] {
        [t] => hex::encode(t.space),
        _ => given,
    })
}

/// What to do with a copy a message carries, or where it was kept.
fn copy_line(m: &api::Message, c: &api::MessageCopy, who: &str) -> Option<String> {
    if let Some(k) = &c.kept {
        return Some(format!("In {}.", printable(&k.name)));
    }
    if m.mine {
        return None;
    }
    let several = match c.spaces.as_deref() {
        Some(all) if all.len() > 1 => " --into NAME",
        _ => "",
    };
    Some(format!(
        "({}) Keep it: cardinal2 keep {who} {}{several}",
        human_size(c.size),
        hex::encode(m.id)
    ))
}

fn human_size(n: u64) -> String {
    let units = ["B", "kB", "MB", "GB", "TB"];
    let mut x = n as f64;
    let mut u = 0;
    while x >= 1000.0 && u + 1 < units.len() {
        x /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{x:.1} {}", units[u])
    }
}

/// `fetching 412 files, 1.8 GB left, 31.0 MB/s` from `progress`.
fn fetch_line(p: &api::ProgressShown) -> String {
    let files = p.files_pending;
    let mut line = format!(
        "fetching {} file{}, {} left",
        files,
        if files == 1 { "" } else { "s" },
        human_size(p.bytes_pending)
    );
    if p.bytes_wanted > 0 {
        line += &format!(" of {}", human_size(p.bytes_wanted));
    }
    if p.rate > 0 {
        line += &format!(", {}/s", human_size(p.rate));
    }
    line
}

/// A day, as `2026-11-21`, in local time.
fn human_day(ms: u64) -> String {
    let t = human_time(Some(ms));
    t.split(' ').next().unwrap_or(&t).to_owned()
}

fn human_time(ms: Option<u64>) -> String {
    let Some(ms) = ms else {
        return "unknown time".into();
    };
    // `time_t` as localtime_r takes it (its alias is deprecated on musl).
    let t = (ms / 1000) as _;
    // SAFETY: localtime_r only writes into the struct we pass.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return format!("{t}");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn prompt(q: &str) -> anyhow::Result<String> {
    print!("{q}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_owned())
}

/// A list of names from the daemon, for a line of output.
fn names(v: &[String]) -> String {
    let all: Vec<String> = v.iter().map(|x| printable(x)).collect();
    all.join(", ")
}

/// The last call in a group that ended on this device, if any.
fn tell_last_call(last: Option<&api::CallEnded>) {
    // a service of v0.1.27 says no time: as by name, nothing is said
    if let Some((last, at)) = last.and_then(|l| Some((l, l.at?))) {
        let ago = now_secs().saturating_sub(at / 1000);
        println!(
            "    Last call: {}, {} ago.",
            last.how.replace('_', " "),
            ago_words(ago)
        );
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn ago_words(s: u64) -> String {
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min", s / 60),
        3600..=86399 => format!("{} h", s / 3600),
        _ => format!("{} days", s / 86400),
    }
}

/// The call under way, as `call` gives it.
fn tell_call(v: &api::CallReply) {
    match &v.call {
        None => println!("No call."),
        Some(c) => {
            let name = printable(&c.name);
            let state = &c.state;
            match c.group {
                Some(_) => {
                    let what = match c.for_call == Some(true) {
                        true => "call group",
                        false => "group",
                    };
                    println!("{name} ({what}): {state}");
                    if let Some(by) = &c.caller {
                        println!("    {} is calling.", printable(&by.name));
                    }
                    let admins: Vec<String> = c
                        .admins
                        .iter()
                        .flatten()
                        .map(|m| printable(&m.name))
                        .collect();
                    if !admins.is_empty() {
                        println!("    Looked after by {}.", admins.join(", "));
                    }
                    if c.joins == Some(true) {
                        println!("    Answering adds you to {name}.");
                        if let Some(reach) = c.reach.as_ref().filter(|r| r.ask) {
                            let names = |l: &[String]| {
                                l.iter()
                                    .map(|x| printable(x))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            println!(
                                "    {}Answer with --share-host to tell its members, and anyone \
                                 added later, where your host is ({}); without it, you do not.",
                                not_contacts(&names(&reach.who)),
                                names(&reach.what),
                            );
                        }
                    }
                    if let Some(n) = c.people {
                        println!("    {n} on the call.");
                    }
                }
                None => println!("{name}: {state}"),
            }
        }
    }
    if let Some(e) = &v.ended {
        println!(
            "Last ended: {}, {}.",
            printable(&e.name),
            e.how.replace('_', " ")
        );
    }
}

/// Tells the person who reads where their hosts are in a group without
/// their having been told: someone who is not their contact and was
/// added there while it named them. They are told, and offered to stop
/// (`hosts.md#telling-others-where-to-reach-you`). Nothing waits for
/// them: a yes was to the group, whoever is added to it.
fn tell_who_reads_reach(g: &api::Group) {
    let added = names(&g.reach.added);
    if added.is_empty() {
        return;
    }
    let name = printable(&g.name);
    println!(
        "    {added} was added to {name} and is not a contact of yours. They can see where \
         your host is ({}).",
        names(&g.reach.what)
    );
    println!(
        "    To stop sharing it there: cardinal2 group reach {name} keep. To keep sharing it: \
         cardinal2 group reach {name} share."
    );
}

/// The same-name warning (D141): each other person this device remembers
/// by a name that matches, with whose name it is. A warning only: the name
/// stands.
fn tell_same_name(same: Option<&[api::SameName]>) {
    for line in same_name_lines(same) {
        println!("{line}");
    }
}

/// `names`: each name with whose it is (D141).
fn print_names(v: &api::NamesReply) {
    println!("{}  [{}]", printable(&v.name), hex::encode(v.identity));
    match &v.petname {
        Some(p) => println!("  Saved as {}", printable(p)),
        None if v.contact => println!("  Saved as: no name of yours"),
        None => {}
    }
    if let Some(p) = &v.public_name {
        println!("  Introduce as {}", printable(p));
    }
    if let Some(s) = &v.self_given {
        println!("  Calls themselves {:?}", printable(s));
    }
    for c in v.introduced_as.iter().chain(&v.asked_as) {
        println!("  {} calls them {}", printable(&c.by), printable(&c.name));
    }
    for c in &v.passed_on {
        println!(
            "  {} says they call themselves {:?}",
            printable(&c.by),
            printable(&c.name)
        );
    }
    for g in &v.groups {
        match &g.name {
            Some(n) => println!("  {} calls them {}", printable(&g.group_name), printable(n)),
            None => println!("  In {}", printable(&g.group_name)),
        }
    }
    let now = v.self_given.as_deref();
    for p in v.past_names.iter().filter(|p| Some(p.name.as_str()) != now) {
        println!(
            "  Called themselves {:?} before (seen {}, in {})",
            printable(&p.name),
            ago((now_secs() * 1000).saturating_sub(p.first_seen)),
            p.heard
        );
    }
    if let Some(m) = &v.met {
        match &m.by {
            Some(by) => println!("  Met: {} introduced you", printable(by)),
            None => println!("  Met: {}", m.how),
        }
    }
}

/// What `groups` says of whom a group's members can trust: its frozen
/// members, how many people this person refuses are in it, a move by an
/// owner now frozen, and what a state it could not check carried.
fn tell_group_trust(g: &api::Group) {
    let id = &hex::encode(g.group)[..16];
    for f in g.frozen.iter().flatten() {
        let name = printable(&f.name);
        if f.owner {
            println!(
                "    {name} owns this group and can no longer be trusted: nobody can take them \
                 out. Any of you can start again in a new group."
            );
        } else if g.role.as_deref() == Some("owner") {
            println!(
                "    {name} can no longer be trusted: take them out by moving the group on \
                 without them (`cardinal2 group remove {id}`)."
            );
        } else {
            println!("    {name} can no longer be trusted.");
        }
        if !f.added.is_empty() {
            println!("      They added: {}.", names(&f.added));
        }
    }
    if let Some(n) = g.refused.filter(|n| *n > 0) {
        println!(
            "    {n} you refused {} in it.",
            if n == 1 { "is" } else { "are" }
        );
    }
    if g.moved_by_frozen == Some(true) {
        println!("    It was moved here by its owner, who can no longer be trusted.");
    }
    if let Some(by) = &g.carried_by {
        println!(
            "    What it held before you came was put here by {}; your devices could not \
             check it.",
            printable(by)
        );
    }
}

/// [`tell_same_name`]'s lines.
fn same_name_lines(same: Option<&[api::SameName]>) -> Vec<String> {
    let mut out = Vec::new();
    for m in same.into_iter().flatten() {
        let id = hex::encode(m.identity);
        let by =
            |x: &Option<[u8; 8]>| x.map_or_else(String::new, |x| format!(" {}", hex::encode(x)));
        let whose = match m.source.as_ref() {
            "petname" => "your name for them".to_owned(),
            "self-given" => "their name".to_owned(),
            "past-self-given" => "a name they gave themselves before".to_owned(),
            "group" => "a group's name for them".to_owned(),
            "introducer" => format!("the name introducer{} gave them", by(&m.introducer)),
            "passed-on" => format!(
                "their name, as introducer{} passed it on",
                by(&m.introducer)
            ),
            "public-name" => "your name for them to others".to_owned(),
            "asker" => format!(
                "the name {} gave them in asking to meet them",
                m.asker.map_or_else(|| "someone".to_owned(), hex::encode)
            ),
            other => printable(other),
        };
        out.push(format!(
            "Note: someone else, {id}, is also called {:?} ({whose}).",
            printable(&m.name)
        ));
    }
    out
}

/// Asks, as part of refusing someone, about each group they are in where
/// this person's hosts are named: they can still see the address there.
/// Nothing asks again afterwards.
fn tell_where_refused_reads_reach(who: &str, refused: &api::ContactReply) {
    for g in refused.reach.iter().flatten() {
        let name = printable(&g.name);
        println!(
            "{who} is in {name} and can still see your host's address there ({}).",
            names(&g.what)
        );
        println!(
            "    To stop sharing it there: cardinal2 group reach {name} keep. To keep sharing \
             it, do nothing."
        );
    }
}

fn files(n: u64) -> String {
    format!("{n} file{}", if n == 1 { "" } else { "s" })
}

/// `cardinal2 clear`: says what Cardinal keeps in the data directory, and
/// on the person's word removes it, so that `cardinal2 init` can start
/// again there. It reads none of it, so it works whatever version wrote it.
async fn clear(
    paths: &Paths,
    dry_run: bool,
    yes: bool,
    including_local: bool,
) -> anyhow::Result<()> {
    let home = paths.home.display();
    let stop_first = || {
        anyhow::anyhow!(
            "the cardinal daemon is running on {home}. Stop it first (`cardinal2 stop`, or \
             `systemctl --user stop cardinal`), then run `cardinal2 clear` again. Nothing was \
             changed."
        )
    };
    if running(paths).await? {
        return Err(stop_first());
    }
    let found = cardinald::clear::found(paths);
    let (local, local_bytes) = found.local;
    // What `.cardinalignore` keeps on this device only, and where.
    let holds = |d: &str| {
        let dir = std::fs::read_dir(paths.home.join(d));
        dir.is_ok_and(|mut r| r.next().is_some())
    };
    let places: Vec<String> = ["local", "local-shared"]
        .into_iter()
        .filter(|d| holds(d))
        .map(|d| paths.home.join(d).display().to_string())
        .collect();
    let own = format!(
        "what is kept on this device only, {} ({}) in {}: your own files, which exist nowhere \
         else",
        files(local),
        human_size(local_bytes),
        places.join(" and ")
    );
    if !found.anything(including_local) {
        println!("There is nothing of Cardinal's to remove in {home}.");
        if local > 0 {
            println!("It leaves {own}. `--including-local` removes them.");
        }
        return Ok(());
    }
    println!("In {home}, Cardinal keeps:");
    if found.identity {
        println!("  this device's keys, and who you are on it");
    }
    if found.spaces > 0 {
        let s = if found.spaces == 1 { "" } else { "s" };
        println!(
            "  {} space{s}: your files, your settings, and each conversation",
            found.spaces
        );
    }
    let (objects, object_bytes) = found.objects;
    if objects > 0 {
        let s = if objects == 1 { "" } else { "s" };
        println!(
            "  {objects} object{s} ({}): the content of files and attachments",
            human_size(object_bytes)
        );
    }
    let (staged, staged_bytes) = found.staged;
    if staged > 0 {
        println!(
            "  {} ({}) that were being written and never saved",
            files(staged),
            human_size(staged_bytes)
        );
    }
    if found.other {
        println!("  what it remembers of your other devices and of other people");
    }
    let (people, stored) = found.stored;
    if people > 0 {
        let whom = if people == 1 { "person" } else { "people" };
        println!(
            "  what it stores for {people} other {whom}, sealed ({})",
            human_size(stored)
        );
    }
    println!("`cardinal2 clear` removes all of that. It leaves your settings (config.toml).");
    if people > 0 {
        println!(
            "What it stores for others is theirs, and this may be the only copy away from their \
             own devices. They are not told that it goes. To give them time to keep it \
             elsewhere, start this device again, end the storing (`cardinal2 storing end`), and \
             clear it once the days you agreed on are up."
        );
    }
    if local > 0 && including_local {
        println!("It also removes {own}.");
    } else if local > 0 {
        println!("It leaves {own}. `--including-local` removes them too.");
    }
    let mount = Config::load(&paths.config()).ok().and_then(|c| c.mount);
    if let Some(m) = mount {
        println!(
            "Files shown in {} whose content is only on this device will be gone from this \
             device.",
            m.display()
        );
    }
    if dry_run {
        println!("Nothing was removed.");
        return Ok(());
    }
    if !yes && prompt("Type clear to remove it: ")? != "clear" {
        println!("Nothing was removed.");
        return Ok(());
    }
    if running(paths).await? {
        return Err(stop_first());
    }
    // It takes the directory as a daemon does: one that started since is
    // found here, where nothing can come between.
    match cardinald::clear::clear(paths, including_local) {
        Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => return Err(stop_first()),
        done => done?,
    }
    println!("Removed. `cardinal2 init` sets this device up again.");
    Ok(())
}

/// `cardinal2 free-space --unnamed`: what the store holds that nothing this
/// device holds names, and with `--delete` its removal.
async fn free_unnamed(paths: &Paths, delete: bool) -> anyhow::Result<()> {
    let args = api::FreeSpaceArgs {
        unnamed: Some(true),
        delete: Some(delete),
        ..api::FreeSpaceArgs::new()
    };
    let v = ask(paths, args).await?;
    let objects = v.objects;
    let s = if objects == 1 { "" } else { "s" };
    let size = human_size(v.bytes);
    let unsure = v.unsure.as_deref().unwrap_or_default();
    if !unsure.is_empty() {
        println!(
            "{objects} object{s} ({size}) on this device look as if nothing names them. That \
             count may be too high:"
        );
        for why in unsure {
            println!("  {}", printable(why));
        }
        if delete {
            anyhow::bail!("nothing was deleted: some of them may be named after all");
        }
        println!("So `--delete` would delete nothing.");
    } else if v.deleted == Some(true) {
        println!("Deleted {objects} object{s} ({size}) that nothing named.");
    } else if objects == 0 {
        println!("Everything this device stores is named by something it holds.");
    } else {
        println!(
            "{objects} object{s} ({size}) on this device are named by nothing it holds. \
             `cardinal2 free-space --unnamed --delete` deletes them."
        );
    }
    println!("What was stored or read in the last hour is not counted.");
    Ok(())
}

async fn init(
    paths: &Paths,
    name: Option<String>,
    device_name: Option<String>,
    yes: bool,
    on_demand: bool,
    mount: Option<PathBuf>,
) -> anyhow::Result<()> {
    let daemon = service(paths).await?;
    if daemon {
        let st = ask(paths, api::StatusArgs::new()).await?;
        if st.identity.is_some() {
            anyhow::bail!("this device is already set up. See `cardinal2 status`.");
        }
    }
    // a running service may keep this device's secrets under a key
    // (D147): found, for the keys `prepare` reads and the install writes
    let mut paths = paths.clone();
    paths.secrets = paths.secrets.open_existing(&paths.home).await?;
    let paths = &paths;
    let prepared = setup::prepare(paths)?;
    let words = prepared.phrase().to_words();
    let list: Vec<&str> = words.split(' ').collect();
    println!();
    println!("Your recovery words. Write them down, in order, and keep them somewhere safe.");
    println!("They are the only way back in if you lose all your devices, and anyone who");
    println!("has them can become you. They will not be shown again.");
    println!();
    for row in 0..8 {
        let mut line = String::from("   ");
        for col in 0..3 {
            let i = row + col * 8;
            line.push_str(&format!("{:>2}. {:<12}", i + 1, list[i]));
        }
        println!("{line}");
    }
    println!();
    println!("Name guardians too, people you trust, with `cardinal2 guardians set`: if you");
    println!("lose your words and every device, they can give your identity back.");
    println!();
    if !yes {
        let r: [u8; 2] = cardinal_crypto::random_bytes();
        let a = (r[0] as usize) % 24;
        let mut b = (r[1] as usize) % 24;
        if b == a {
            b = (a + 7) % 24;
        }
        let picks = [a.min(b), a.max(b)];
        prompt("Press Enter once you have written them down. ")?;
        // Clear the words from the screen before asking for two of them.
        print!("\x1b[2J\x1b[H");
        std::io::stdout().flush()?;
        let mut ok = false;
        for _ in 0..3 {
            let w1 = prompt(&format!("Word number {}: ", picks[0] + 1))?;
            let w2 = prompt(&format!("Word number {}: ", picks[1] + 1))?;
            if w1.eq_ignore_ascii_case(list[picks[0]]) && w2.eq_ignore_ascii_case(list[picks[1]]) {
                ok = true;
                break;
            }
            println!("That does not match. Check what you wrote down and try again.");
        }
        if !ok {
            anyhow::bail!(
                "the words did not match, so nothing was set up. Run `cardinal2 init` again \
                 for new words."
            );
        }
    }
    let mut config = Config::load(&paths.config())?;
    let named = device_name.is_some();
    if let Some(n) = device_name
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
    {
        config.name = n;
    }
    // the person's name, which is not this device's
    let person = match name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()) {
        Some(n) => n,
        None if yes => cardinald::config::default_person(),
        None => {
            let guess = cardinald::config::default_person();
            let said = prompt(&format!(
                "What should people call you? It is the name you suggest to those you \
                 invite. [{guess}] "
            ))?;
            if said.is_empty() {
                guess
            } else {
                said
            }
        }
    };
    if on_demand {
        config.retention = "on-demand".into();
    }
    if let Some(m) = mount {
        config.mount = Some(if m.is_absolute() {
            m
        } else {
            std::env::current_dir()?.join(m)
        });
    }
    // With no service, this takes the directory as one would, for as long
    // as it writes: a `cardinal2 clear` or a service starting at the same
    // moment finds it held, and leaves no half of an identity behind. A
    // running service holds it already, and is told to load what is new.
    let lock = match daemon {
        true => None,
        false => {
            let taken = cardinald::lock::take(paths);
            let taken =
                taken.map_err(|e| anyhow::anyhow!("{}", cardinald::lock::cannot(paths, &e)))?;
            Some(taken.ok_or_else(|| starting(paths))?)
        }
    };
    config.save(&paths.config())?;
    setup::install(paths, prepared, &config, &person)?;
    drop(lock);
    println!(
        "Set up. You are \"{person}\" to the people you invite, and this device is \"{}\".",
        config.name
    );
    if !named {
        println!(
            "To call it something else: cardinal2 rename-device \"{}\" <name>",
            config.name
        );
    }
    if daemon {
        ask(paths, api::ReloadArgs {}).await?;
        if let Some(m) = &config.mount {
            println!("Your files are in {}.", m.display());
        }
    } else {
        println!(
            "Start the daemon to see your files{}: `cardinal2 daemon`, or `cardinal2 install` to \
             run it in the background.",
            config
                .mount
                .as_ref()
                .map(|m| format!(" in {}", m.display()))
                .unwrap_or_default()
        );
    }
    println!();
    println!("To add another device: run `cardinal2 pair` on it, then type the code it shows");
    println!("here with `cardinal2 pair <code>`.");
    Ok(())
}

async fn pair(
    paths: &Paths,
    code: Option<String>,
    at: Option<String>,
    admin: bool,
    device: Option<String>,
    again: bool,
) -> anyhow::Result<()> {
    if let Some(code) = code {
        let mut args = api::PairTypeArgs {
            code: Some(code),
            at,
            admin: Some(admin),
            device: device.clone(),
            ..api::PairTypeArgs::new()
        };
        // Only an admin device adds devices; elsewhere the recovery words
        // approve it. Ask before the code times out on the new device.
        let st = ask(paths, api::StatusArgs::new()).await?;
        let mine = st.devices.iter().find(|x| x.this).map_or("", |x| &*x.power);
        if st.identity.is_some() && mine != "admin" && mine != "root" {
            println!("This device cannot add devices (it is not an admin device).");
            let words = ask_words(paths, "Your recovery words can approve it instead.").await?;
            args.words = Some(words.as_str().to_owned());
        }
        println!("Looking for the new device...");
        let typed = args.code.clone().unwrap_or_default();
        let asked_at = args.at.is_some();
        // The service's words name no command; here, say how to give it.
        let v = ask(paths, args).await.map_err(|e| {
            if !asked_at && format!("{e:#}").contains("the address shown with the code") {
                anyhow::anyhow!("{e:#}: `cardinal2 pair {typed} --at <address>`")
            } else {
                e
            }
        })?;
        println!(
            "Added \"{}\". It is getting your files now; see `cardinal2 status`.",
            v.name
        );
        return Ok(());
    }
    if admin {
        anyhow::bail!(
            "give --admin where you type the code: `cardinal2 pair <code> --admin` on the \
             device you already use. This device is told, and shows it."
        );
    }
    pair_again(paths, again).await?;
    let args = api::PairShowArgs { device };
    let v = ask(paths, args).await?;
    let code = &v.code;
    println!();
    println!("    {code}");
    println!();
    println!("On a device you already use, run:");
    println!();
    println!("    cardinal2 pair {code}");
    println!();
    // each local network's and VPN's address (D316)
    match v.addrs.as_slice() {
        [] => {}
        [a] => println!("(If it cannot find this device, add `--at {a}`.)"),
        [a, more @ ..] => {
            let more: Vec<String> = more.iter().map(|m| format!("`--at {m}`")).collect();
            println!(
                "(If it cannot find this device, add `--at {a}`, or on another network {}.)",
                more.join(" or ")
            );
        }
    }
    println!("Waiting...");
    let start = Instant::now();
    let mut said_joining = false;
    loop {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let s = ask(paths, api::PairStatusArgs {}).await?;
        let state = &*s.state;
        // Said once, even where joining was over before it was asked.
        if (state == "joining" || state == "joined") && !said_joining {
            said_joining = true;
            let power = match s.power.as_deref() {
                Some("admin") => "an admin device (it can add and remove devices)",
                _ => "a device",
            };
            println!(
                "Paired with \"{}\". This device will join as {power}. Receiving your \
                 identity...",
                s.admin.as_deref().unwrap_or("your device")
            );
        }
        match state {
            "joined" => {
                if s.files == Some(true) {
                    let st = ask(paths, api::StatusArgs::new()).await?;
                    println!(
                        "Done. This device now belongs to you{}.",
                        st.mount
                            .as_deref()
                            .map(|m| format!("; your files are in {m}"))
                            .unwrap_or_default()
                    );
                    return Ok(());
                }
                if start.elapsed() > Duration::from_secs(600) {
                    println!("Joined. Your files are still on their way; see `cardinal2 status`.");
                    return Ok(());
                }
            }
            // The service's words name no command: `main` adds `cardinal2
            // pair` where they say to show a new code.
            "failed" => anyhow::bail!("{}", s.error.as_deref().unwrap_or("pairing failed")),
            "idle" => anyhow::bail!("pairing stopped; run `cardinal2 pair` again"),
            // one code at a time (D315): a new one ends this one
            "showing" if s.code.as_deref() != Some(code.as_str()) => {
                anyhow::bail!("this code was ended: the device shows another code now")
            }
            _ => {}
        }
        if start.elapsed() > Duration::from_secs(900) {
            anyhow::bail!("gave up waiting; run `cardinal2 pair` again");
        }
    }
}

/// `recovery help-back`: shows the code that lets `who` come back.
async fn help_back(
    paths: &Paths,
    who: &str,
    at: Option<String>,
    leave_open: bool,
) -> anyhow::Result<()> {
    let args = api::HelpBackArgs {
        who: Some(typed_ref(who)),
        at,
    };
    let shown = ask(paths, args).await?;
    let name = &shown.name;
    println!("Do this only if you are sure it is {name}, in person or by voice: whoever uses");
    println!("this code with {name}'s recovery words becomes {name}.");
    println!();
    println!("{}", shown.code);
    println!();
    println!("On their new device: `cardinal2 recovery restore --code CODE`.");
    match &shown.through {
        Some(host) => {
            println!("It works from anywhere, not only near you: {host} passes them on to this");
            println!("device, and learns that someone came, not who or why.");
        }
        None => {
            println!("It works only near you, on the same network or in Bluetooth range, or where");
            println!("this device can be reached. For someone far away you need a host: a device");
            println!("of yours that can be reached from outside, or a friend's that hosts you.");
        }
    }
    if leave_open {
        println!("The code is good for an hour, or until it is used.");
        return Ok(());
    }
    println!("Leave this open until {name} is back, then press Enter to close the code.");
    let line = tokio::task::spawn_blocking(|| std::io::stdin().read_line(&mut String::new()));
    tokio::select! {
        _ = line => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    let id = api::CancelInvitationArgs {
        id: Some(typed_ref(&hex::encode(shown.id))),
    };
    // used already, it is closed already
    let _ = ask_or_failed(paths, &id).await?;
    println!("The code is closed.");
    // the read above has no other end
    std::process::exit(0)
}

/// `recovery restore --code`: comes back with a contact's help.
async fn restore_with_help(
    paths: &Paths,
    words: &str,
    code: String,
    all_gone: bool,
    name: Option<String>,
) -> anyhow::Result<()> {
    println!("Reaching your contact...");
    let r = ask(
        paths,
        api::RestoreWithHelpArgs {
            words: Some(words.to_owned()),
            code: Some(code),
            all_gone: Some(all_gone),
            name,
        },
    )
    .await?;
    let who = r.name.as_deref().unwrap_or("Your contact");
    if let Some(from) = r.from.filter(|_| r.account) {
        println!("Restored, from {from}. Your files are coming back.");
        println!(
            "Your old devices are still listed under `cardinal2 devices`; remove any you lost \
             with `cardinal2 remove-device`."
        );
        return Ok(());
    }
    if !r.started && !r.reached {
        println!("{who} can bring back who you are, and what you and {who} share. Nobody who");
        println!("answered has your own files or your list of people. Nothing was changed.");
        println!();
        println!("If one of your other devices still works, pair this one with it instead: that");
        println!("brings everything. If something that keeps your things is only switched off,");
        println!("try again later. If every other device is gone, run this again with");
        println!(
            "--all-gone: they are removed ({}), and you start again as yourself.",
            r.others
        );
        return Ok(());
    }
    if r.started {
        println!("You are back, as yourself, with a new list of people. Your other devices are");
        println!("removed ({}).", r.others);
    }
    match r.why {
        _ if r.reached => {
            println!("{who} is reached again: what you wrote to each other is coming back.");
            println!("See `cardinal2 review` for what your lost devices wrote, and invite anyone");
            println!("else as you would a new contact: they know you.");
        }
        why => {
            println!("{who} is not reached yet ({}).", why.unwrap_or_default());
            println!("Take up any invitation of theirs with `cardinal2 accept`.");
        }
    }
    Ok(())
}

/// Ends the code this device shows (D315), or clears a pairing that
/// failed (D317). Where neither is on show, says so; once the device is
/// being added, the service refuses.
async fn pair_stop(paths: &Paths) -> anyhow::Result<()> {
    let before = ask(paths, api::PairStatusArgs {}).await?;
    ask(paths, api::PairStopArgs {}).await?;
    if before.state == "showing" {
        println!("Stopped. The code is no longer shown; a device that types it finds nothing.");
    } else if before.state == "failed" && ask(paths, api::PairStatusArgs {}).await?.state == "idle"
    {
        println!("The pairing that failed is cleared.");
    } else {
        println!("This device shows no code; nothing was changed.");
    }
    Ok(())
}

/// On a device that belongs to its person already: where its key was
/// removed (`again`, or the service has heard so), it pairs again as a new
/// device, keeping what it holds (`contact.md#pairing`, D268), once the
/// person says so; the service starts again with new keys and no
/// identity. Anywhere else, nothing is done.
async fn pair_again(paths: &Paths, again: bool) -> anyhow::Result<()> {
    let st = ask(paths, api::StatusArgs::new()).await?;
    if st.identity.is_none() {
        return Ok(());
    }
    if !again && !st.removed {
        anyhow::bail!(
            "this device already belongs to you. To add another device, run `cardinal2 pair` \
             on the new device and type its code here with `cardinal2 pair <code>`. If your \
             other devices removed this one (after a recovery by guardians, for one), \
             `cardinal2 pair --again` pairs it again as a new device, keeping what it holds."
        );
    }
    if !again {
        println!("This device was removed from your devices: it no longer syncs.");
        println!("It can pair again as a new device, keeping what it holds here. Its old");
        println!("keys are dropped and new ones made; what it wrote with them counts only");
        println!("where your other devices saw it, or you keep it in your review.");
        let said = prompt("Pair it again? Type yes: ")?;
        if said != "yes" {
            anyhow::bail!("nothing was changed");
        }
    }
    ask(paths, api::PairAgainArgs {}).await?;
    println!("Starting again with new keys...");
    let start = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(400)).await;
        if let Ok(st) = ask(paths, api::StatusArgs::new()).await {
            if st.identity.is_none() {
                return Ok(());
            }
        }
        if start.elapsed() > Duration::from_secs(120) {
            anyhow::bail!(
                "the service did not start again; start it, then run `cardinal2 pair` again"
            );
        }
    }
}

fn print_devices(devs: &[api::Device]) {
    for d in devs {
        let online = d.online;
        let mut line = format!("  {} {}", if online { "●" } else { "○" }, d.name);
        if d.this {
            line.push_str(" (this device)");
        } else {
            line.push_str(if online { "  online" } else { "  offline" });
        }
        line.push_str(&format!("  {}", d.power));
        if let Some(a) = &d.addr {
            line.push_str(&format!("  {a}"));
        }
        if let Some(c) = &d.carrier {
            line.push_str(&format!("  {c}"));
        }
        if let Some(t) = &d.through {
            line.push_str(&format!(" through {t}"));
        }
        line.push_str(&format!("  [{}]", hex::encode(d.key)));
        println!("{line}");
        if let Some(f) = d.fetch.as_ref().and_then(source_line) {
            println!("      {f}");
        }
        print!("{}", unreadable_line(d.unreadable.as_ref()));
        if d.old_software == Some(true) {
            println!("      speaks something this app doesn't, and cannot sync with this one");
        }
    }
}

/// `sent 1.1 GB to this device; now 38.0 MB/s, 3 ms` from a device's
/// `fetch` statistics, if it has sent anything.
fn source_line(f: &api::Fetch) -> Option<String> {
    if f.replies == 0 {
        return None;
    }
    Some(format!(
        "sent {} to this device; now {}/s, {} ms",
        human_size(f.received),
        human_size(f.rate),
        f.latency_ms
    ))
}

/// Of a device set to stay on whose service does not (D376).
const STOPS_AT_LOGOUT: &str = "Logging out: this computer is set to stay on, but Cardinal stops \
     when you log out of it (`cardinal2 starts-at-boot on` keeps it going, and starts it with the \
     computer)";

fn print_status(v: &api::StatusReply) {
    if v.identity.is_none() {
        println!(
            "This device (\"{}\") does not belong to anyone yet.",
            v.name
        );
        if let Some(p) = &v.pairing {
            println!("Pairing: {}", p.state);
        }
        println!(
            "Run `cardinal2 init` if it is your first device, or `cardinal2 pair` to add it to \
             your others."
        );
        return;
    }
    println!("This device: {}", v.name);
    if v.removed {
        println!("It was removed from your devices: it no longer syncs, and what is here stays.");
        println!("`cardinal2 pair` pairs it again as a new device, keeping what it holds.");
    }
    match (v.mounted.as_deref(), v.mount.as_deref()) {
        (Some(m), _) => println!("Your files: {m}"),
        (None, Some(m)) if v.mount_unavailable.is_some() => {
            println!(
                "Your files: not shown in {m}. {}",
                v.mount_unavailable.as_deref().unwrap_or("")
            );
            println!(
                "      They still sync. `cardinal2 mount` shows them once that is put right; \
                 `cardinal2 unmount` stops trying."
            );
        }
        (None, Some(m)) if v.files_ready => {
            println!("Your files: not mounted at {m}; see `cardinal2 log`")
        }
        (None, Some(_)) => println!("Your files: still arriving from your other devices"),
        (None, None) => {
            println!("Your files: not shown in a folder (`cardinal2 mount` shows them)")
        }
    }
    println!(
        "Keeping: {}",
        if v.retention == "on-demand" {
            "files you open (on demand)"
        } else {
            "everything (full)"
        }
    );
    // secrets kept as owner-only files are always said (D147)
    if let Some(s) = v.secrets.as_ref().filter(|s| s.key_in.is_none()) {
        print_secrets_as_files(s);
    }
    if v.stops_at_logout == Some(true) {
        println!("{STOPS_AT_LOGOUT}");
    }
    if v.hosts == Some(0) && !v.always_on.is_empty() {
        println!(
            "Always-on device: {}, reachable from outside, keeping your mail; not a restore",
            v.always_on.join(", ")
        );
        println!("  point, so your words alone could not bring your files back if every device");
        println!("  were lost (`cardinal2 host` on it makes it one)");
    } else if v.hosts == Some(0) {
        println!("Always-on device: none yet, so your words alone could not bring your");
        println!("  files back if every device were lost (`cardinal2 host` on one that stays on)");
    }
    if let Some(line) = old_line(&v.old) {
        println!("{line}");
    }
    if let Some(old) = v.moved_from {
        let now = v.listen.as_str();
        let port = now.rsplit(':').next().unwrap_or(now);
        println!(
            "Port: {old} was in use by another program, so this device listens on {port} now."
        );
        for a in &v.left_behind {
            println!(
                "  {a} still names port {old}: point your router's forward at {port}, then give the \
                 addresses again with `cardinal2 host --address`."
            );
        }
    }
    print_router(&v.router);
    if v.bluetooth.mode != "off" {
        print_bluetooth(&v.bluetooth);
    }
    if v.network.ask {
        println!(
            "Network: is this your network? `cardinal2 network mine` lets your devices ask its \
             router for a port; until then they leave it alone."
        );
    }
    println!("Devices:");
    print_devices(&v.devices);
    let p = &v.progress;
    if p.files_pending > 0 {
        println!("Sync: {}", fetch_line(p));
        if let Some(e) = &p.last_error {
            println!("      {e}");
        }
    } else if v.pending_changes {
        println!("Sync: saving changes...");
    } else {
        println!("Sync: up to date");
    }
    // What an entry that was not accepted carried is kept, and not saved.
    // What was deleted, or chosen between two versions, in such an entry
    // is undone: there is nothing of it to keep.
    let not_saved = v.not_saved;
    let undone = v.not_saved_undone.min(not_saved);
    let kept = not_saved - undone;
    if kept > 0 {
        println!(
            "      {kept} changes to your files could not be saved. What you wrote is kept on \
             this device; change a file again to try it again (for what is in a new folder, \
             rename the folder)."
        );
    }
    if undone > 0 {
        println!(
            "      {undone} deletions or choices between two versions could not be saved, and \
             are undone: those files are as they were."
        );
    }
    let recovered = v.recovered_files.unwrap_or(0);
    if recovered > 0 {
        println!(
            "      Cut off while they were written, when Cardinal last stopped short, and kept: \
             {recovered} file{}. Look among your files for (recovered) in a name, and for the \
             folder Recovered files, and delete what you do not need.",
            if recovered == 1 { "" } else { "s" }
        );
    }
    for line in copies_lines(v.copies.as_ref(), v.devices.len()) {
        println!("{line}");
    }
    let c = v.conflicts;
    if c > 0 {
        println!(
            "Two versions: {c} file{} — see `cardinal2 conflicts`",
            if c == 1 { " has" } else { "s have" }
        );
    }
    // a writer left this person out of a space's newest key (D144)
    let now = now_secs() * 1000;
    for s in v.spaces.iter().filter(|s| s.locked_out.is_some()) {
        let name = s.name.as_deref().unwrap_or("a space");
        let since = s.locked_out_since.unwrap_or(now);
        println!(
            "Locked out: you cannot read what is new in {} since {}; the others are told \
             (`cardinal2 locked-out`)",
            printable(name),
            ago(now.saturating_sub(since))
        );
    }
    // this person's own identity is contested or frozen: what they write
    // waits (D146)
    if let Some(w) = &v.writes_wait {
        println!("{}.", printable(w));
    }
    // someone frozen is in a space this person owns (D146)
    for s in &v.spaces {
        let Some(without) = s.succeed_without.as_ref().filter(|w| !w.is_empty()) else {
            continue;
        };
        let name = s.name.as_deref().unwrap_or("a space");
        let who: Vec<String> = without.iter().map(|w| printable(w)).collect();
        println!(
            "Can no longer be trusted: {}, in {}, which you own. Move it on without them \
             (`cardinal2 group remove`): until then a stolen key of theirs can still write \
             there as if from before",
            who.join(", "),
            printable(name)
        );
    }
}

/// `locked-out`: the spaces this device cannot read, then each member who
/// says they cannot read one, with what this person may do of it.
fn print_locked_out(v: &api::LockedOutReply) {
    let now = now_secs() * 1000;
    for y in &v.you {
        println!(
            "You cannot read what is new in {} since {}: a writer there left you out of its \
             newest key ({}). The others are told; one of them can give it to you again.",
            printable(&y.name),
            ago(now.saturating_sub(y.since)),
            hex::encode(&y.epoch[..4])
        );
        println!(
            "  If you write there, you may start a key of your own on what you can read: \
             cardinal2 refresh {}",
            hex::encode(&y.space[..8])
        );
    }
    if v.notices.is_empty() {
        if v.you.is_empty() {
            println!("Everyone can read every space you are in.");
        }
        return;
    }
    for n in &v.notices {
        let said = n.said_at.map_or_else(String::new, |t| {
            format!(", said {}", ago(now.saturating_sub(t)))
        });
        println!(
            "{} cannot read what is new in {}{said}.",
            printable(&n.name),
            printable(&n.space_name)
        );
        match (&n.started_by_name, n.started_at) {
            (Some(who), Some(t)) => println!(
                "  The key they lack ({}) was started by {} {}.",
                hex::encode(&n.epoch[..4]),
                printable(who),
                ago(now.saturating_sub(t))
            ),
            (Some(who), None) => println!(
                "  The key they lack ({}) was started by {}.",
                hex::encode(&n.epoch[..4]),
                printable(who)
            ),
            _ => println!(
                "  The key they lack ({}) is not one this device holds.",
                hex::encode(&n.epoch[..4])
            ),
        }
        if !n.current {
            println!("  A newer key has been started since.");
        }
        match (&n.why_not, n.may_rotate) {
            (_, true) => println!(
                "  To give everyone a new key: cardinal2 refresh {}",
                hex::encode(&n.space[..8])
            ),
            (Some(why), false) => println!("  {}.", printable(why)),
            (None, false) => {}
        }
    }
}

/// `4 minutes ago` for a span of `ms`.
fn ago(ms: u64) -> String {
    let s = ms / 1000;
    let unit = |n: u64, what: &str| format!("{n} {what}{} ago", if n == 1 { "" } else { "s" });
    match s {
        0..=1 => "just now".into(),
        2..=59 => unit(s, "second"),
        60..=3599 => unit(s / 60, "minute"),
        3600..=172_799 => unit(s / 3600, "hour"),
        _ => unit(s / 86_400, "day"),
    }
}

/// `an hour`, `2 hours`, `3 seconds` for a span of `ms`.
fn span(ms: u64) -> String {
    let s = ms / 1000;
    let n = |n: u64, what: &str, one: &str| {
        if n == 1 {
            one.to_owned()
        } else {
            format!("{n} {what}s")
        }
    };
    if s >= 3600 && s % 3600 == 0 {
        n(s / 3600, "hour", "an hour")
    } else if s >= 60 && s % 60 == 0 {
        n(s / 60, "minute", "a minute")
    } else {
        n(s, "second", "a second")
    }
}

/// What `cardinal2 copies` says of how many copies are wanted.
fn copies_wanted(v: &api::CopiesReply, of_a_space: bool) -> Vec<String> {
    let copies = |n: u64| match n {
        1 => "1 copy".to_owned(),
        n => format!("{n} copies"),
    };
    let chosen = |c: bool| if c { " (chosen for you)" } else { "" };
    if of_a_space {
        return vec![match v.space_copies {
            Some(n) => format!(
                "{} of everything in that space, whoever wrote it.",
                copies(n)
            ),
            None => format!(
                "No number for that space: {} of what you wrote in it, as anywhere.",
                copies(v.copies)
            ),
        }];
    }
    vec![
        format!(
            "{} of what you wrote{}.",
            copies(v.copies),
            chosen(v.copies_chosen)
        ),
        format!(
            "{} of them on other people's devices{}.",
            v.away,
            chosen(v.away_chosen)
        ),
    ]
}

/// What `cardinal2 status` says of copies counted file by file: what is
/// short of what the person wants, and which devices keep a part.
fn tally_lines(c: &api::Copies) -> Vec<String> {
    let mut out = Vec::new();
    let (Some(t), Some(wanted)) = (&c.tally, c.wanted) else {
        return out;
    };
    let files = |n: u64| match n {
        1 => "1 file".to_owned(),
        n => format!("{n} files"),
    };
    let (have, are) = match t.one {
        1 => ("has", "is"),
        _ => ("have", "are"),
    };
    if t.none > 0 {
        let n = files(t.none);
        out.push(format!("  {n}: no copy found on any device seen lately"));
    }
    if t.one > 0 && wanted > 1 {
        out.push(format!(
            "  {} {have} only one copy, and {are} to have {wanted}",
            files(t.one)
        ));
    }
    let some = t.fewer.saturating_sub(t.one + t.none);
    if some > 0 && wanted > 2 {
        out.push(format!(
            "  {}: more than one copy, but not {wanted}",
            files(some)
        ));
    }
    if t.fewer > 0 {
        out.push(format!(
            "  {} still to be copied for {wanted} copies of everything; this device has room for {} more",
            human_size(t.missing_bytes),
            human_size(t.room)
        ));
    }
    if let Some(n) = t.young.filter(|n| *n > 0) {
        out.push(format!("  {}: too new to have been counted yet", files(n)));
    }
    for k in c.partly.iter().flatten().filter(|k| !k.this) {
        out.push(format!("  {}: keeps {} of them", k.name, files(k.files)));
    }
    out
}

/// The `Copies:` lines of `cardinal2 status`, from its `copies` object
/// (`blobs.md#counting-copies`). `devices`: how many devices the person
/// has. Says what was seen, never that files are safe.
fn copies_lines(c: Option<&api::Copies>, devices: usize) -> Vec<String> {
    let any = |c: &&api::Copies| c.blobs > 0 || c.tally.as_ref().is_some_and(|t| t.files > 0);
    let Some(c) = c.filter(any) else {
        return Vec::new();
    };
    let now = c.now;
    let age = |t: Option<u64>| t.map(|t| ago(now.saturating_sub(t)));
    let holders = &c.holders;
    let name = |h: &api::Holder| {
        if h.this {
            "this device".to_owned()
        } else {
            h.name.clone()
        }
    };
    let counted: Vec<&api::Holder> = holders.iter().filter(|h| h.counted).collect();
    let pending: Vec<&api::Holder> = holders
        .iter()
        .filter(|h| h.state == "unchecked" && h.online && !h.this)
        .collect();
    let older = span(c.older_than_ms);
    let mut out = Vec::new();
    if holders.is_empty() {
        out.push(
            "Copies: no device keeps all your files (each fetches them when opened)".to_owned(),
        );
        out.extend(tally_lines(c));
        return out;
    }
    let pending_names = pending
        .iter()
        .map(|h| name(h))
        .collect::<Vec<_>>()
        .join(", ");
    if counted.is_empty() && !pending.is_empty() {
        let mut l = format!("Copies: checking {pending_names}…");
        if c.eligible == 0 {
            l += &format!(" (nothing older than {older} yet)");
        }
        out.push(l);
    } else if counted.is_empty() {
        out.push("Copies: none seen recently".to_owned());
    } else {
        // When the others were checked at about the same time, say it
        // once; else per device.
        let ages: Vec<u64> = counted
            .iter()
            .filter(|h| !h.this)
            .filter_map(|h| h.last_pass)
            .map(|t| now.saturating_sub(t))
            .collect();
        let interval = c.interval_ms;
        let spread = ages.iter().max().unwrap_or(&0) - ages.iter().min().unwrap_or(&0) > interval;
        let list: Vec<String> = counted
            .iter()
            .map(|h| match age(h.last_pass) {
                Some(a) if spread && !h.this => format!("{} (spot-checked {a})", name(h)),
                _ => name(h),
            })
            .collect();
        let mut l = format!("Copies: {} — {}", counted.len(), list.join(", "));
        match ages.iter().max() {
            Some(a) if !spread => {
                l += &format!(" (files older than {older}, spot-checked {})", ago(*a))
            }
            Some(_) => l += &format!("; files older than {older}"),
            None => l += &format!(" (files older than {older})"),
        }
        if !pending.is_empty() {
            l += &format!("; checking {pending_names}…");
        }
        out.push(l);
    }
    for h in holders
        .iter()
        .filter(|h| !h.counted && !pending.iter().any(|p| std::ptr::eq(*p, *h)))
    {
        let when = |t: Option<u64>| age(t).map(|a| format!(" ({a})")).unwrap_or_default();
        let why = match &*h.state {
            // silent: nothing confirmed, nothing lost
            "unconfirmed" => format!(
                "not confirmed: {}{}",
                h.reason.as_deref().unwrap_or("did not answer"),
                when(h.last_check)
            ),
            // passed once, and its last check found pieces gone
            "missing" => format!(
                "missing pieces: {}{}",
                h.reason.as_deref().unwrap_or("failed a check"),
                when(h.last_fail)
            ),
            // never passed yet
            "copying" => match &h.reason {
                Some(why) => format!("still copying: {why}"),
                None => "still copying".to_owned(),
            },
            "stale" => {
                let mut w = format!("last checked {}", age(h.last_pass).unwrap_or_default());
                if !h.online {
                    w += ", offline";
                }
                w
            }
            "unchecked" => "offline, not checked yet".to_owned(),
            _ => h.reason.clone().unwrap_or_default(),
        };
        out.push(format!("  {}: not counted — {why}", name(h)));
    }
    out.extend(tally_lines(c));
    // others may have it all between them, though none of them has it whole
    let spread = c.tally.as_ref().is_some_and(|t| t.one + t.none == 0)
        && c.partly.iter().flatten().any(|k| !k.this && k.files > 0);
    if counted.len() == 1 && pending.is_empty() && !spread {
        let only = counted[0];
        let others_expected = holders.len() > 1;
        out.push(if !only.this {
            format!(
                "Your files are only on {}. Keep a second copy: `cardinal2 retention full` here, \
                 or run `cardinal2 pair` on another device.",
                name(only)
            )
        } else if others_expected {
            "Your files are only on this device until another device passes its checks.".to_owned()
        } else if devices > 1 {
            "Your files are only on this device. Keep a copy on another device: run \
             `cardinal2 retention full` on one of your others, or `cardinal2 pair` on a new one."
                .to_owned()
        } else {
            "Your files are only on this device. Keep a copy on another device: run \
             `cardinal2 pair` on it."
                .to_owned()
        });
    }
    out
}

/// `0.4 ms` for a round trip.
fn rtt(ms: f64) -> String {
    if ms < 0.1 {
        format!("{ms:.2} ms")
    } else if ms < 10.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{ms:.0} ms")
    }
}

/// `saint-joseph: receive 38.2 MB/s, send 36.9 MB/s, round trip 0.4 ms
/// (median 0.6 ms)` from a speed test result.
fn speed_line(v: &api::SpeedtestReply) -> String {
    format!(
        "{}: receive {}/s, send {}/s, round trip {} (median {})",
        v.device,
        human_size(v.receive),
        human_size(v.send),
        rtt(v.rtt_min_us as f64 / 1000.0),
        rtt(v.rtt_median_us as f64 / 1000.0),
    )
}

async fn speedtest(paths: &Paths, device: Option<String>, raw: bool) -> anyhow::Result<()> {
    let named = device.is_some();
    let targets: Vec<(String, String)> = match device {
        Some(d) => vec![(d.clone(), d)],
        None => {
            let all = ask(paths, api::DevicesArgs::new()).await?.devices;
            let t: Vec<(String, String)> = all
                .iter()
                .filter(|d| !d.this && d.online)
                .map(|d| (hex::encode(d.key), d.name.clone()))
                .collect();
            if t.is_empty() {
                anyhow::bail!(
                    "none of your other devices is online; `cardinal2 devices` lists them"
                );
            }
            t
        }
    };
    let mut results = Vec::new();
    for (who, name) in targets {
        if !raw {
            eprintln!("Measuring the link to {name}...");
        }
        let args = api::SpeedtestArgs {
            device: Some(typed_ref(&who)),
        };
        let line = match ask(paths, args.clone()).await {
            Ok(v) => {
                let line = speed_line(&v);
                if raw {
                    let mut o = output::reply_json(&args, &v)?;
                    if let Some(o) = o.as_object_mut() {
                        o.remove("ok");
                    }
                    results.push(o);
                }
                line
            }
            Err(e) if named => return Err(e),
            Err(e) => {
                let e = format!("{e:#}");
                if raw {
                    results.push(serde_json::json!({"device": name, "error": e}));
                }
                e
            }
        };
        if !raw {
            println!("{line}");
        }
    }
    if raw {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    Ok(())
}

async fn client(cmd: Cmd) -> anyhow::Result<()> {
    let paths = Paths::from_env();
    match cmd {
        Cmd::Init {
            name,
            device_name,
            yes,
            on_demand,
            mount,
        } => init(&paths, name, device_name, yes, on_demand, mount).await,
        Cmd::Me { name, picture } => {
            if name.is_some() || picture.is_none() {
                let v = ask(&paths, api::MeArgs { name: name.clone() }).await?;
                let shown = printable(&v.name);
                if name.is_some() {
                    println!("You are \"{shown}\" to your contacts, and to the people you invite.");
                } else {
                    println!("{shown}");
                }
            }
            // which picture, where none was given: a service from before
            // there was one has none to say
            let asked = api::MyPictureArgs {
                picture: picture.map(as_the_service_sees),
            };
            match (asked.picture.clone(), ask(&paths, asked).await) {
                (None, Ok(v)) if name.is_none() => {
                    if let Some(p) = v.picture {
                        println!("  your picture: {p}");
                    }
                }
                (None, _) => {}
                (Some(_), Err(e)) => return Err(e),
                (Some(_), Ok(v)) => match v.picture {
                    Some(_) => println!(
                        "Your contacts will see that picture for you. Each of them gets it over \
                         the next while."
                    ),
                    None => println!(
                        "Your contacts will see no picture of yours. Anyone who had it may have \
                         kept a copy."
                    ),
                },
            }
            Ok(())
        }
        Cmd::Status { json: raw } => {
            let args = api::StatusArgs::new();
            let v = ask(&paths, args.clone()).await?;
            if raw {
                let json = output::reply_json(&args, &v)?;
                println!("{}", serde_json::to_string_pretty(&json)?);
            } else {
                print_status(&v);
            }
            Ok(())
        }
        Cmd::Pair {
            code,
            at,
            admin,
            device_name,
            again,
            stop,
        } => {
            if stop {
                pair_stop(&paths).await
            } else {
                pair(&paths, code, at, admin, device_name, again).await
            }
        }
        Cmd::Devices => {
            let v = ask(&paths, api::DevicesArgs::new()).await?;
            print_devices(&v.devices);
            Ok(())
        }
        Cmd::Speedtest { device, json: raw } => speedtest(&paths, device, raw).await,
        Cmd::RenameDevice { device, name } => {
            let args = api::DeviceRenameArgs {
                device: Some(api::typed::Reference::Typed(device.clone())),
                name: Some(name),
            };
            let v = ask(&paths, args).await?;
            println!("Renamed {device} to {}.", v.name);
            Ok(())
        }
        Cmd::RemoveDevice { who, lost, preview } => {
            let args = api::RemoveDeviceArgs {
                who: Some(typed_ref(&who)),
                lost: Some(lost),
                words: None,
                preview: preview.then_some(true),
            };
            let v = ask_with_words(&paths, args, |a, w| a.words = Some(w)).await?;
            let name = &v.name;
            if preview {
                println!("Removing \"{name}\" would leave what follows. Nothing was removed.");
            }
            if let Some(keys) = v.keys_added.as_ref().filter(|k| !k.is_empty()) {
                println!(
                    "\"{name}\" added these devices of yours, which stay until you remove them \
                     too: {}.",
                    names(keys)
                );
            }
            let kept = v.kept_members.as_deref().unwrap_or_default();
            print_kept_members(kept, name);
            for m in v.members_added.iter().flatten() {
                // said above, where nothing but this removal keeps them
                let said = |who: &&String| {
                    let same = |k: &&api::KeptMember| k.space == m.space && k.member == **who;
                    !kept.iter().any(|k| same(&k))
                };
                let left: Vec<String> = m.members.iter().filter(said).cloned().collect();
                if left.is_empty() {
                    continue;
                }
                println!(
                    "\"{name}\" added {} to {}; the owner takes them out by moving it on.",
                    names(&left),
                    printable(&m.name)
                );
            }
            for c in v.carried.iter().flatten() {
                println!(
                    "\"{name}\" wrote {} message{} and {} other thing{} that {} carried when it \
                     moved on; they stay there unless you delete them.",
                    c.messages.len(),
                    if c.messages.len() == 1 { "" } else { "s" },
                    c.other,
                    if c.other == 1 { "" } else { "s" },
                    printable(&c.name)
                );
            }
            for c in v.kept_changes.iter().flatten() {
                let group = printable(&c.name);
                let did = change_words(&group, &c.taken_out, &c.roles, c.handed_to.as_deref());
                println!("\"{name}\" {did}, and that stands. {}", c.undo);
            }
            let waiting = v.waiting_changes.as_deref().unwrap_or_default();
            if !waiting.is_empty() {
                let groups = ask(&paths, api::GroupsArgs::new()).await?.groups;
                for c in waiting {
                    let known = groups.iter().find(|g| {
                        Some(g.group) == c.group || Some(g.group) == c.to || g.was == c.group
                    });
                    let group = known.map_or("a group".to_owned(), |g| printable(&g.name));
                    let did = change_words(&group, &c.taken_out, &c.roles, c.handed_to.as_deref());
                    match &c.handed_to {
                        Some(_) => println!(
                            "\"{name}\" {did}. That does not count unless you say it was you."
                        ),
                        None => println!(
                            "\"{name}\" {did}. That does not count until you keep it in your \
                             review: `cardinal2 review`."
                        ),
                    }
                }
            }
            if preview {
                return Ok(());
            }
            if lost {
                println!("Removed \"{name}\". It can no longer read or change your files.");
                if v.dropped > 0 {
                    println!(
                        "What it wrote that your other devices had not built on ({}) is set \
                         aside, here and for the people you share it with, until you say it \
                         was you: `cardinal2 review`.",
                        match v.dropped {
                            1 => "1 change".to_owned(),
                            n => format!("{n} changes"),
                        }
                    );
                }
            } else {
                println!(
                    "Removed \"{name}\". It can no longer read or change your files. \
                     Everything it wrote that has arrived is kept. If something it wrote \
                     arrives only later, you are asked about that: `cardinal2 review`."
                );
            }
            let devs = ask(&paths, api::DevicesArgs::new()).await?.devices;
            let admins = devs.iter().filter(|d| d.power == "admin").count();
            if admins == 0 {
                println!(
                    "None of your devices is an admin device now, so adding a device will ask for\n\
                     your recovery words. To have one again, run `cardinal2 pair` on a new device\n\
                     and type its code here with `cardinal2 pair <code> --admin`."
                );
            }
            Ok(())
        }
        Cmd::Recovery {
            cmd: RecoveryCmd::Check,
        } => {
            ask_words(
                &paths,
                "Checking your 24 recovery words; nothing is changed or kept.",
            )
            .await?;
            println!("These are your recovery words. Keep them where only you can find them.");
            Ok(())
        }
        Cmd::Recovery {
            cmd: RecoveryCmd::Sheet,
        } => {
            print_sheet(&ask(&paths, api::RecoverySheetArgs {}).await?.hosts);
            Ok(())
        }
        Cmd::Recovery {
            cmd:
                RecoveryCmd::Restore {
                    code: Some(code),
                    all_gone,
                    name,
                    ..
                },
        } => {
            let words = read_words(None, "Type your 24 recovery words.").await?;
            restore_with_help(&paths, &words, code, all_gone, name).await
        }
        Cmd::Recovery {
            cmd:
                RecoveryCmd::HelpBack {
                    who,
                    address,
                    leave_open,
                },
        } => help_back(&paths, &who, address, leave_open).await,
        Cmd::Recovery {
            cmd: RecoveryCmd::Restore { host, key, .. },
        } => {
            let (Some(host), Some(key)) = (host, key) else {
                anyhow::bail!("give your contact's code, or the address and key on your sheet");
            };
            // the key as the sheet writes it, checked before the words are
            // asked for, and again by the service, which is sent it as typed
            if cardinald::host::read_sheet_key(&key).is_none() {
                anyhow::bail!("{}", cardinald::host::KEY_SLIP);
            }
            let words = read_words(None, "Type your 24 recovery words.").await?;
            println!("Reaching {host}...");
            let args = api::RestoreFromHostArgs {
                words: Some(words.as_str().to_owned()),
                at: Some(host),
                key: Some(key),
            };
            ask(&paths, args).await?;
            println!("Restored. Your files are coming back.");
            println!(
                "Your old devices are still listed under `cardinal2 devices`; remove any you \
                 lost with `cardinal2 remove-device`."
            );
            Ok(())
        }
        Cmd::Guardians { cmd: None } => {
            print_guardians(&ask(&paths, api::GuardiansArgs {}).await?);
            Ok(())
        }
        Cmd::Guardians {
            cmd:
                Some(GuardiansCmd::Set {
                    names,
                    none,
                    threshold,
                    delay,
                }),
        } => {
            let delay = delay.as_deref().map(parse_delay).transpose()?;
            let args = api::GuardiansSetArgs {
                who: Some(names.iter().map(|n| typed_ref(n)).collect()),
                threshold,
                delay,
                words: None,
            };
            let v = ask_with_words(&paths, args, |a, w| a.words = Some(w)).await?;
            let names = &v.names;
            if none {
                println!(
                    "Asked your guardians to confirm that you name none: once enough of them \
                     have, after the wait, your recovery words alone control your identity."
                );
                return Ok(());
            }
            if v.pending {
                println!(
                    "Asked your guardians to confirm the change to {}: once enough of them \
                     have, after the wait, they are your guardians.",
                    names.join(", ")
                );
                return Ok(());
            }
            println!(
                "Your guardians are {}. {} of them together can give your identity back, after {}.",
                names.join(", "),
                v.threshold,
                v.delay_text
            );
            println!("Nobody but you and them knows who they are. Tell them you named them.");
            Ok(())
        }
        Cmd::Guardians {
            cmd: Some(GuardiansCmd::Object { fingerprint }),
        } => {
            let args = api::GuardiansObjectArgs {
                fingerprint: (!fingerprint.is_empty()).then(|| typed_fingerprint(&fingerprint)),
            };
            ask(&paths, args).await?;
            println!("Objected. Your guardians now wait twice as long; tell them it is not you.");
            Ok(())
        }
        Cmd::Watch => watch(&paths).await,
        Cmd::Review { keep, not_me } => {
            let Some(space) = keep else {
                print_review(&ask(&paths, api::ReviewArgs::new()).await?.spaces);
                return Ok(());
            };
            let not_me = not_me
                .iter()
                .map(|x| {
                    hex::decode(x.trim())
                        .map(cardinal_interface::Bytes::from)
                        .map_err(|_| anyhow::anyhow!("--not-me takes an id in hex, as listed"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let args = api::ReviewKeepArgs {
                space: Some(typed_ref(&space)),
                not_me: (!not_me.is_empty()).then_some(not_me),
            };
            let v = ask(&paths, args).await?;
            match v.kept {
                1 => println!("Kept 1 change. That space is reviewed."),
                n => println!("Kept {n} changes. That space is reviewed."),
            }
            Ok(())
        }
        Cmd::Guarding { cmd: None } => {
            print_guarding(&ask(&paths, api::GuardingArgs {}).await?);
            Ok(())
        }
        Cmd::Guardians {
            cmd: Some(GuardiansCmd::Ask { who }),
        } => {
            let args = api::GuardiansAskArgs {
                who: Some(typed_ref(&who)),
            };
            let v = ask(&paths, args).await?;
            println!(
                "Asked {} to be your guardian. Once they accept, name them with \
                 `cardinal2 guardians set`.",
                v.name
            );
            Ok(())
        }
        Cmd::Guarding {
            cmd:
                Some(GuardingCmd::ConfirmChange {
                    who,
                    fingerprint,
                    yes,
                }),
        } => {
            if !yes {
                println!(
                    "Before you go on: this changes who can give {who}'s identity back. Check \
                     with {who}, in person if you can, that they asked for it."
                );
                let said = prompt("Go on? Type yes: ")?;
                anyhow::ensure!(said.eq_ignore_ascii_case("yes"), "nothing was done");
            }
            let args = api::GuardingConfirmChangeArgs {
                who: Some(typed_ref(&who)),
                fingerprint: (!fingerprint.is_empty()).then(|| typed_fingerprint(&fingerprint)),
                understood: Some(true),
            };
            let v = ask(&paths, args).await?;
            println!("Confirmed the change.");
            print_guarding(&v);
            Ok(())
        }
        Cmd::Guarding {
            cmd: Some(GuardingCmd::Accept { who }),
        } => {
            let args = api::GuardingAcceptArgs {
                who: Some(typed_ref(&who)),
            };
            let v = ask(&paths, args).await?;
            let name = &v.name;
            if v.already {
                println!("You had accepted already: {name} can name you a guardian.");
            } else {
                println!(
                    "You accepted guarding {name}. Your device made a persona for it, which {name} \
                     can now name (`cardinal2 guardians set`)."
                );
            }
            Ok(())
        }
        Cmd::Guarding {
            cmd: Some(GuardingCmd::Invite { who, address }),
        } => {
            let args = api::GuardingInviteArgs {
                who: Some(typed_ref(&who)),
                at: address,
            };
            let v = ask(&paths, args).await?;
            println!(
                "Give {} this invitation, for their new device (`cardinal2 recover start CODE`). \
                 It meets your device for their recovery alone:",
                v.name
            );
            println!("{}", v.code);
            Ok(())
        }
        Cmd::Guarding {
            cmd:
                Some(GuardingCmd::Endorse {
                    who,
                    fingerprint,
                    yes,
                }),
        } => {
            cautioned(&paths, &who, yes).await?;
            let args = api::GuardingEndorseArgs {
                who: Some(typed_ref(&who)),
                fingerprint: Some(typed_fingerprint(&fingerprint)),
                understood: Some(true),
            };
            let v = ask(&paths, args).await?;
            println!("Endorsed. Once enough guardians have, everyone waits, and then confirms.");
            print_guarding(&v);
            Ok(())
        }
        Cmd::Guarding {
            cmd:
                Some(GuardingCmd::Confirm {
                    who,
                    fingerprint,
                    yes,
                }),
        } => {
            cautioned(&paths, &who, yes).await?;
            let args = api::GuardingConfirmArgs {
                who: Some(typed_ref(&who)),
                fingerprint: Some(typed_fingerprint(&fingerprint)),
                understood: Some(true),
            };
            let v = ask(&paths, args).await?;
            println!("Confirmed.");
            print_guarding(&v);
            Ok(())
        }
        Cmd::Guarding {
            cmd: Some(GuardingCmd::Never { who, fingerprint }),
        } => {
            let args = api::GuardingNeverArgs {
                who: Some(typed_ref(&who)),
                fingerprint: Some(typed_fingerprint(&fingerprint)),
            };
            let v = ask(&paths, args).await?;
            println!("You will never endorse or confirm that recovery, on any of your devices.");
            print_guarding(&v);
            Ok(())
        }
        Cmd::Recover { cmd: None } => {
            let v = ask(&paths, api::RecoverArgs {}).await?;
            print_recover(&v);
            Ok(())
        }
        Cmd::Recover {
            cmd: Some(RecoverCmd::Start { code, identity }),
        } => {
            let args = api::RecoverStartArgs {
                code: code.clone(),
                identity: identity.as_deref().map(typed_ref),
            };
            let v = ask(&paths, args).await?;
            if code.is_some() {
                println!(
                    "You are in touch with that guardian. Read each guardian this fingerprint:"
                );
            } else {
                println!("Recovering. Read each guardian this fingerprint:");
            }
            println!("    {}", v.fingerprint);
            println!("Bring each guardian's invitation the same way. Once enough have confirmed,");
            println!("run `cardinal2 recover finish`.");
            Ok(())
        }
        Cmd::Recover {
            cmd: Some(RecoverCmd::Invite { address }),
        } => {
            let v = ask(&paths, api::RecoverInviteArgs { at: address }).await?;
            println!("Have your guardian use this on their device (`cardinal2 accept CODE`):");
            println!("{}", v.code);
            println!("Then read them this fingerprint: {}", v.fingerprint);
            Ok(())
        }
        Cmd::Recover {
            cmd: Some(RecoverCmd::StopWaiting { who, all, yes }),
        } => {
            if !yes {
                let whom = match &who {
                    Some(w) => w.clone(),
                    None => "the guardians who have not heard of this device".to_owned(),
                };
                println!(
                    "This stops waiting for {whom}. Their devices will not answer this device \
                     until they learn of it some other way. Nothing else is given up: they \
                     stay your guardians and your contacts, as they were."
                );
                let said = prompt("Go on? Type yes: ")?;
                anyhow::ensure!(said.eq_ignore_ascii_case("yes"), "nothing was done");
            }
            let args = api::RecoverStopWaitingArgs {
                all: Some(all),
                who: who.as_deref().map(typed_ref),
            };
            let v = ask(&paths, args).await?;
            println!("No longer waiting for {}.", names(&v.stopped));
            if !v.not_heard.is_empty() {
                print_not_heard(&v.not_heard);
            } else {
                println!("Nobody is waited for now.");
            }
            Ok(())
        }
        Cmd::Recover {
            cmd: Some(RecoverCmd::WordsWritten),
        } => {
            ask(&paths, api::RecoverWordsWrittenArgs {}).await?;
            println!("This device forgets the new recovery words once the recovery is in effect.");
            Ok(())
        }
        Cmd::Recover {
            cmd: Some(RecoverCmd::Cancel),
        } => {
            let v = ask(&paths, api::RecoverCancelArgs {}).await?;
            match v.fingerprint.as_deref() {
                Some(fp) => println!(
                    "Given up. Tell each guardian never to confirm the recovery \"{fp}\" \
                     (`cardinal2 guarding never`)."
                ),
                None => println!("No recovery was under way."),
            }
            Ok(())
        }
        Cmd::Recover {
            cmd: Some(RecoverCmd::Finish { without_account }),
        } => {
            let args = api::RecoverFinishArgs {
                without_account: Some(without_account),
            };
            let v = ask(&paths, args).await?;
            if v.account {
                println!("Recovered, from what your guardians hold: your account, contacts and");
                println!(
                    "settings are back. Your other spaces come back as their holders are reached."
                );
            } else {
                println!("Recovered, from what your guardians hold. They held no copy of your");
                println!("account, so this device starts with an empty one.");
            }
            print_pair_again(&v.pair_again);
            print_not_heard(v.not_heard.as_deref().unwrap_or_default());
            let lost: Vec<&api::LostDevice> = v
                .lost_devices
                .iter()
                .filter(|l| l.set_aside.unwrap_or(0) > 0)
                .collect();
            if !lost.is_empty() {
                println!();
                println!(
                    "What your old devices wrote is set aside, since a thief may have written"
                );
                println!("with them: your contacts see it marked as not confirmed. Look at each");
                println!("space and keep what was yours: `cardinal2 review`.");
            }
            println!();
            println!("Name your guardians again: ask each (`cardinal2 guardians ask NAME`), then");
            println!(
                "`cardinal2 guardians set`. Those who just acted keep the role until then, and"
            );
            println!("confirm the change.");
            println!();
            println!("Your new recovery words. Write them down, in order, and keep them safe:");
            println!("the old ones no longer work.");
            println!();
            show_words(&v.words);
            println!();
            println!("Once they are written down: `cardinal2 recover words-written`. Until then");
            println!("`cardinal2 recover finish` shows them again.");
            Ok(())
        }
        Cmd::Invite {
            address,
            name,
            hosts_only,
            no_introductions,
            meant_for,
            suite,
            from_afar,
        } => {
            if meant_for.is_some() {
                needs_api(&paths, 4, "--for").await?;
            }
            let args = api::InviteArgs {
                address,
                name,
                hosts_only: Some(hosts_only),
                no_introductions: Some(no_introductions),
                meant_for,
                suite,
                from_afar: from_afar.then_some(true),
            };
            let v = ask(&paths, args).await?;
            println!("{}", v.code);
            // beside the code, which may be on its way to a file
            if let Some(friend) = v.through {
                eprintln!(
                    "It works from anywhere: {} passes them on to you. They learn {}'s address, \
                     and {} learns that someone came, not who or why.",
                    printable(&friend),
                    printable(&friend),
                    printable(&friend)
                );
            } else {
                if v.nearby == Some(true) {
                    eprintln!("It works only near you: on the same network or in Bluetooth range.");
                }
                if let Some(friend) = v.could_pass_on {
                    let friend = printable(&friend);
                    eprintln!(
                        "To invite someone far away, use `cardinal2 invite --from-afar`: {friend}, \
                         whose device hosts you, then passes them on, and they learn {friend}'s \
                         address."
                    );
                } else if from_afar && v.nearby == Some(true) {
                    eprintln!("No friend's device that hosts you can pass them on just now.");
                }
            }
            Ok(())
        }
        Cmd::Accept {
            code,
            name,
            hosts_only,
            no_introductions,
            for_whom,
        } => {
            let args = api::AcceptArgs {
                code: Some(code),
                name,
                via: None,
                hosts_only: Some(hosts_only),
                no_introductions: Some(no_introductions),
                r#for: for_whom.map(api::typed::Reference::Typed),
            };
            let v = accept_waiting(&paths, args).await?;
            if v.recovery_of.is_some() {
                println!(
                    "In touch, as {}. It is no contact: see it with `cardinal2 guarding`, \
                     and check the fingerprint with them before you endorse.",
                    v.name
                );
            } else if v.again == Some(true) {
                println!(
                    "Reached {} again.",
                    shown_name(&v.name, v.own, v.suggested.as_deref())
                );
            } else {
                println!(
                    "Connected to {}.",
                    shown_name(&v.name, v.own, v.suggested.as_deref())
                );
            }
            tell_same_name(v.same_name.as_deref());
            Ok(())
        }
        Cmd::Contacts {
            who: Some(who),
            look,
            at,
            json,
            ..
        } => {
            let args = api::ContactStatusArgs {
                who: Some(typed_ref(&who)),
                look: Some(look),
                at,
                ..api::ContactStatusArgs::new()
            };
            let v = ask(&paths, args.clone()).await?;
            if json {
                let json = output::reply_json(&args, &v)?;
                println!("{}", serde_json::to_string_pretty(&json)?);
            } else {
                print!("{}", contact_status(&v));
            }
            Ok(())
        }
        Cmd::Contacts { all, seen, .. } => {
            if seen {
                needs_api(&paths, 5, "--seen").await?;
            }
            let args = api::ContactsArgs {
                all: Some(all),
                seen: seen.then_some(true),
                ..api::ContactsArgs::new()
            };
            for c in ask(&paths, args).await?.contacts {
                if c.not_contact == Some(true) {
                    let mut line = format!("{}  not a contact", c.name);
                    if let Some(s) = &c.suggested {
                        line.push_str(&format!("  calls themselves {:?}", printable(s)));
                    }
                    let groups: Vec<String> = c
                        .seen_in
                        .iter()
                        .flatten()
                        .map(|g| match &g.name {
                            Some(n) => format!("{} (as {:?})", g.group_name, printable(n)),
                            None => g.group_name.clone(),
                        })
                        .collect();
                    if !groups.is_empty() {
                        line.push_str(&format!("  seen in {}", groups.join(", ")));
                    }
                    println!("{line}  [{}]", hex::encode(c.identity));
                    for m in c.introduced.iter().flatten() {
                        let by = m.by.as_deref().map_or("someone".into(), printable);
                        match &m.group {
                            Some(g) => println!("  introduced by {by} through {}", printable(g)),
                            None => println!("  introduced by {by}"),
                        }
                    }
                    for p in c.heard.iter().flatten() {
                        println!("  heard in {} as {:?}", p.heard, printable(&p.name));
                    }
                    for note in same_name_lines(c.same_name.as_deref()) {
                        println!("  {note}");
                    }
                    if let Some(u) = &c.untrusted {
                        println!("  {}", printable(u));
                    }
                    continue;
                }
                let mut line = c.name.clone();
                if !c.own {
                    line.push_str(" (their name)");
                }
                if c.picture.is_some() {
                    line.push_str("  picture");
                }
                if let Some(p) = &c.public_name {
                    line.push_str(&format!("  introduced as {:?}", printable(p)));
                }
                line.push_str(if c.trusted {
                    "  trusted"
                } else {
                    "  through hosts only"
                });
                if c.connected {
                    line.push_str("  connected");
                }
                if !c.introductions {
                    line.push_str("  no introductions");
                }
                if c.refused {
                    line.push_str("  refused");
                }
                // the suite of the space the two share (D206)
                if let Some(q) = c.suite {
                    line.push_str(&format!("  suite {q}"));
                }
                println!("{line}  [{}]", hex::encode(c.identity));
                for note in same_name_lines(c.same_name.as_deref()) {
                    println!("  {note}");
                }
                if let Some(u) = &c.untrusted {
                    println!("  {}", printable(u));
                }
                if let Some(u) = &c.unreadable {
                    println!("  {}", printable(u));
                }
                if let Some(r) = &c.recovered {
                    let name = &c.name;
                    // the day in this person's own time, from the fields
                    let local = c.recovered_seen.zip(c.recovered_delay);
                    match local {
                        Some((seen, delay)) => println!(
                            "  {name} was recovered by guardians they had chosen by {}, after \
                             {}. If in doubt, check with them in person.",
                            human_day(seen),
                            cardinald::guardians::delay_text(delay)
                        ),
                        None => println!("  {name} {r}"),
                    }
                }
            }
            Ok(())
        }
        Cmd::Contact {
            who,
            setting,
            new_name,
        } => {
            if setting == "move" {
                let suite = match new_name.as_deref().map(str::parse::<u64>) {
                    Some(Ok(n)) => n,
                    _ => anyhow::bail!("say which suite: `cardinal2 contact {who} move 2`"),
                };
                let v = ask(
                    &paths,
                    api::ContactMoveArgs {
                        who: Some(typed_ref(&who)),
                        suite: Some(suite),
                    },
                )
                .await?;
                let who = printable(&who);
                match v.sent {
                    true => println!(
                        "Your conversation with {who} moves to suite {suite} once their device takes \
                         it; the invitation went to them as a message."
                    ),
                    false => println!(
                        "Your conversation with {who} moves to suite {suite} once they use the \
                         invitation; it could not be sent as a message yet."
                    ),
                }
                return Ok(());
            }
            let base = api::ContactArgs {
                who: Some(typed_ref(&who)),
                ..api::ContactArgs::new()
            };
            if setting == "public-name" {
                needs_api(&paths, 5, "names given to others").await?;
            }
            let args = match (setting.as_str(), new_name) {
                ("name", Some(name)) => api::ContactArgs {
                    name: Some(name),
                    ..base
                },
                ("picture", Some(p)) => api::ContactArgs {
                    picture: Some(as_the_service_sees(p)),
                    ..base
                },
                ("picture", None) => anyhow::bail!(
                    "say which file: `cardinal2 contact {who} picture People/{who}/photo.jpg`, \
                     or \"\" to clear it"
                ),
                ("name", None) => {
                    anyhow::bail!("say what to call them: `cardinal2 contact {who} name NEW`")
                }
                ("public-name", Some(name)) => api::ContactArgs {
                    public_name: Some(name),
                    ..base
                },
                ("public-name", None) => anyhow::bail!(
                    "say what to call them to others: `cardinal2 contact {who} public-name NAME`, \
                     or \"\" to clear it"
                ),
                ("category", Some(c)) => api::ContactArgs {
                    category: Some(c),
                    ..base
                },
                ("category", None) => {
                    anyhow::bail!(
                        "say where to list them: `cardinal2 contact {who} category Family`"
                    )
                }
                ("no-host", Some(h)) => api::ContactArgs {
                    setting: Some("no-host".to_owned()),
                    host: Some(h),
                    ..base
                },
                ("no-host", None) => {
                    anyhow::bail!("say which host: `cardinal2 contact {who} no-host DEVICE`")
                }
                (_, Some(_)) => anyhow::bail!(
                    "only `name`, `public-name`, `picture`, `category`, `no-host` and `move` take \
                     a value"
                ),
                (_, None) => api::ContactArgs {
                    setting: Some(setting.clone()),
                    ..base
                },
            };
            let public = setting == "public-name";
            let done = ask(&paths, args).await?;
            if public {
                match &done.public_name {
                    Some(p) => println!(
                        "Your introductions of {} call them {:?}.",
                        printable(&who),
                        printable(p)
                    ),
                    None => println!(
                        "Your introductions of {} give no name of yours for them.",
                        printable(&who)
                    ),
                }
            }
            if setting == "name" {
                tell_same_name(done.same_name.as_deref());
            }
            // Someone refused may be in a group where this person's hosts
            // are named: they are asked about it now, and only now.
            if setting == "refuse" {
                tell_where_refused_reads_reach(&printable(&who), &done);
            }
            let who = printable(&who);
            match done.named.as_deref() {
                Some("named") => println!("{who} can now find your devices through your hosts."),
                Some("waiting") => println!(
                    "Your host cannot be reached from here now. It is named for {who} as soon as it can be."
                ),
                Some("no host") => println!("You have no host to name."),
                Some("none") => println!(
                    "{who} is no longer told where your hosts are. Your hosts stay out until \
                     you say `cardinal2 contact {who} name-hosts`."
                ),
                Some("taken out") => println!(
                    "That host is no longer named for {who}, and stays out until you say \
                     `cardinal2 contact {who} name-hosts`."
                ),
                Some("not named") => println!(
                    "That host was not named for {who}. It stays out until you say \
                     `cardinal2 contact {who} name-hosts`."
                ),
                _ => {}
            }
            Ok(())
        }
        Cmd::Invitations { action, id } => match (action.as_deref(), id) {
            (Some("cancel"), Some(id)) => {
                let args = api::CancelInvitationArgs {
                    id: Some(typed_ref(&id)),
                };
                ask(&paths, args).await?;
                println!("Cancelled: nobody can use it now, on any of your devices.");
                Ok(())
            }
            (Some(_), None) => anyhow::bail!("say which: `cardinal2 invitations cancel ID`"),
            _ => {
                let v = ask(&paths, api::InvitationsArgs::new()).await?;
                if v.invitations.is_empty() {
                    println!("You have made no invitations.");
                }
                for i in v.invitations {
                    let standing = if i.outstanding {
                        "can be used"
                    } else if i.cancelled {
                        "cancelled"
                    } else if i.expired {
                        "expired"
                    } else {
                        "used"
                    };
                    let name = i.name.as_deref().unwrap_or("(no name)");
                    let only = if i.hosts_only {
                        "  through hosts only"
                    } else {
                        ""
                    };
                    let meant = match &i.meant_for {
                        Some(m) => format!("  meant for {m}"),
                        None => String::new(),
                    };
                    println!("{}  {name}  {standing}{only}{meant}", hex::encode(i.id));
                }
                Ok(())
            }
        },
        #[cfg(unix)]
        Cmd::Import(cmd) => import::run(&paths, cmd),
        Cmd::Files { path } => {
            let path = path.unwrap_or_default();
            let args = api::FilesArgs {
                path: Some(path),
                ..api::FilesArgs::new()
            };
            let v = ask(&paths, args).await?;
            if let Some(name) = v.place.name.as_deref().filter(|_| v.place.kind == "shared") {
                if v.place.group.is_some() {
                    println!("Shared in {name}: everyone in the group sees what is here.");
                } else {
                    println!("Shared with {name}: you both see what is here.");
                }
            }
            for f in &v.files {
                let name = printable(&f.name);
                if f.folder {
                    println!("{name}/");
                } else {
                    let size = f.size.map(human_size).unwrap_or_default();
                    println!("{name}  {size}");
                }
            }
            Ok(())
        }
        Cmd::Share {
            mut items,
            group,
            message,
        } => {
            let who = match group {
                Some(_) => None,
                None => Some(items.remove(0)),
            };
            if items.is_empty() {
                anyhow::bail!("name something to share");
            }
            let args = api::ShareArgs {
                who: who.map(api::typed::Reference::Typed),
                group: group.map(api::typed::Reference::Typed),
                paths: Some(items),
                text: message,
            };
            let v = ask(&paths, args).await?;
            println!(
                "In {}{}.",
                v.path,
                if v.message { ", with your message" } else { "" }
            );
            Ok(())
        }
        Cmd::Put { from, to } => {
            let from = std::path::absolute(from)?;
            let args = api::PutArgs {
                from: Some(from.to_string_lossy().into_owned()),
                to: Some(to.unwrap_or_default()),
            };
            ask(&paths, args).await?;
            Ok(())
        }
        Cmd::Get { path, to, version } => {
            let to = std::path::absolute(to)?;
            let args = api::SaveArgs {
                path: Some(path),
                to: Some(to.to_string_lossy().into_owned()),
                version,
            };
            ask(&paths, args).await?;
            Ok(())
        }
        Cmd::Say { who, text, attach } => {
            // The daemon has its own working directory.
            let attach: Vec<PathBuf> = attach
                .iter()
                .map(std::path::absolute)
                .collect::<Result<_, _>>()?;
            let args = api::SayArgs {
                who: Some(api::typed::Reference::Typed(who.clone())),
                text: Some(text),
                attach: Some(
                    attach
                        .iter()
                        .map(|p| utf8(p))
                        .collect::<anyhow::Result<_>>()?,
                ),
                ..api::SayArgs::new()
            };
            let v = ask(&paths, args).await?;
            if v.reachable == Some(false) {
                println!(
                    "Kept here: this cannot reach {who} through a host, so it waits \
                     until you connect."
                );
            }
            Ok(())
        }
        Cmd::Introduce {
            who,
            to,
            note,
            name,
        } => {
            if name.is_some() {
                needs_api(&paths, 5, "--name").await?;
            }
            let args = api::IntroduceArgs {
                who: Some(typed_ref(&who)),
                to: Some(typed_ref(&to)),
                note,
                name,
            };
            ask(&paths, args).await?;
            println!("Asked {to} whether to meet {who}.");
            Ok(())
        }
        Cmd::Introductions { answer, id } => {
            match (answer.as_deref(), id) {
                (Some("yes"), Some(id)) => {
                    let args = api::IntroductionAcceptArgs {
                        id: Some(typed_ref(&id)),
                    };
                    let v = ask(&paths, args).await?;
                    tell_same_name(v.same_name.as_deref());
                }
                (Some("no"), Some(id)) => {
                    let args = api::IntroductionDeclineArgs {
                        id: Some(typed_ref(&id)),
                    };
                    ask(&paths, args).await?;
                }
                (None, _) => {
                    let v = ask(&paths, api::IntroductionsArgs::new()).await?;
                    for i in &v.introductions {
                        let from = printable(&i.from);
                        let who = introduced_names(&from, &i.name, i.self_given.as_deref());
                        let id = hex::encode(i.id);
                        if i.kind == "meet" && i.contact == Some(true) {
                            // D257: by what this person calls them
                            let theirs = match (i.contact_name.as_deref(), i.contact_own) {
                                (Some(n), Some(true)) => printable(n),
                                (Some(n), _) => format!("{:?} (their name)", printable(n)),
                                (None, _) => who.clone(),
                            };
                            println!(
                                "{from} says {who} wants to reach you again. This is your \
                                 contact {theirs}: cardinal2 introductions yes {id}"
                            );
                        } else if i.kind == "meet" {
                            println!("{from} would like you to meet {who}: cardinal2 introductions yes {id}");
                        } else {
                            println!(
                                "{from} introduced you to {who}: cardinal2 introductions yes {id}"
                            );
                        }
                        for note in same_name_lines(i.same_name.as_deref()) {
                            println!("  {note}");
                        }
                    }
                    for r in v.requests.iter().flatten() {
                        println!("{}", asked_to_introduce(r));
                        for note in same_name_lines(r.same_name.as_deref()) {
                            println!("  {note}");
                        }
                        let id = hex::encode(r.id);
                        if r.introduced == Some(true) {
                            println!("  You introduced them. This waits for their answer.");
                        } else if r.contact {
                            println!(
                                "  To introduce them: cardinal2 introductions yes {id}; to say \
                                 no: cardinal2 introductions no {id}"
                            );
                        } else {
                            println!(
                                "  You cannot introduce someone who is not your contact. To \
                                 say no: cardinal2 introductions no {id}"
                            );
                        }
                    }
                }
                _ => anyhow::bail!("say yes or no, and which: cardinal2 introductions yes ID"),
            }
            Ok(())
        }
        Cmd::Groups => {
            let v = ask(&paths, api::GroupsArgs::new()).await?;
            for g in &v.groups {
                let unread = g.unread;
                let unread = if unread > 0 {
                    format!(", {unread} unread")
                } else {
                    String::new()
                };
                let for_call = match g.for_call == Some(true) {
                    true => ", made for a call",
                    false => "",
                };
                // the group's space suite (D206)
                let suite = g.suite.map(|q| format!(", suite {q}")).unwrap_or_default();
                println!(
                    "{}  ({} members{unread}{for_call}{suite})  {}",
                    printable(&g.name),
                    g.members,
                    &hex::encode(g.group)[..16]
                );
                tell_last_call(g.last_call.as_ref());
                tell_who_reads_reach(g);
                if g.held_back > 0 {
                    println!(
                        "    {} of what you wrote here was not carried when it moved on: \
                         cardinal2 group post-again {}",
                        g.held_back,
                        &hex::encode(g.group)[..16]
                    );
                }
                if g.not_posted > 0 {
                    let why = match g.role.as_deref() {
                        None | Some("reader") => "your role no longer lets you send it again",
                        Some(_) => {
                            "it can't be sent again: it changed something of somebody else's \
                             that isn't here"
                        }
                    };
                    println!(
                        "    {} of what you wrote here was not carried, and {why}.",
                        g.not_posted
                    );
                }
                tell_group_trust(g);
            }
            for o in &v.offers {
                let what = match o.for_call == Some(true) {
                    true => "a call group, ",
                    false => "",
                };
                match &o.handed_on {
                    Some(h) => println!(
                        "{}: cardinal2 group join {}",
                        printable(h),
                        &hex::encode(o.group)[..16]
                    ),
                    None => println!(
                        "{} added you to {what}{}: cardinal2 group join {}",
                        printable(&o.from),
                        printable(&o.name),
                        &hex::encode(o.group)[..16]
                    ),
                }
                tell_last_call(o.last_call.as_ref());
                if o.reach.ask {
                    println!(
                        "    {}Joining with --share-host tells its members, and anyone added \
                         later, where your host is ({}); without it, it does not.",
                        not_contacts(&names(&o.reach.who)),
                        names(&o.reach.what),
                    );
                }
            }
            for r in v.rejoin.iter().flatten() {
                println!(
                    "You left {}, which you look after: cardinal2 group rejoin {}",
                    printable(&r.name),
                    &hex::encode(r.group)[..16]
                );
            }
            Ok(())
        }
        Cmd::Approve {
            id,
            no,
            only,
            space,
            with,
            role,
            admins,
            anyway,
            copy,
        } => {
            let Some(id) = id else {
                let qs = ask(&paths, api::AppQuestionsArgs::new()).await?.questions;
                if qs.is_empty() {
                    println!("Nothing is waiting for you.");
                }
                for q in qs {
                    println!("{}. {}", q.id, q.what);
                    println!("   ({}: {})", q.name, q.program);
                    if q.asks == "share" {
                        // D241: said before they are added
                        println!("   {HISTORY_SHARED}");
                        println!(
                            "   Answer with --with and the people, and --role reader or writer."
                        );
                    }
                    for s in q.spaces.iter().flatten() {
                        println!("   {}  {}", &hex::encode(s.space)[..16], printable(&s.name));
                    }
                    if q.choose_admins.is_some() {
                        println!("   Answer with --admin and who.");
                    }
                    if q.relayed_for.is_some() {
                        println!("   Answer with --anyway to leave all the same.");
                    }
                    if q.asks == "share" && q.copy.is_some() {
                        println!("   Or send a copy, theirs to keep, to one of those above:");
                        println!("   answer with --copy, and --space and its name.");
                    }
                    if q.asks == "propose" || q.asks == "send-copy" {
                        println!("   Answer with --space and its name or the start of its id.");
                    }
                    let asked = q.applications.unwrap_or_default();
                    let mut any = false;
                    for a in &asked {
                        println!("   {}: {}", printable(&a.title), printable(&a.sentence));
                        for s in &a.spaces {
                            any = true;
                            println!("     {}  {}", &hex::encode(s.space)[..16], called(&s.name));
                        }
                    }
                    if any {
                        println!("   A yes is to all of them, now and later; --only says which.");
                    }
                }
                return Ok(());
            };
            // the space picked, of those the question lists
            let space = match space {
                None => None,
                Some(want) => {
                    let qs = ask(&paths, api::AppQuestionsArgs::new()).await?.questions;
                    let listed = qs
                        .iter()
                        .find(|q| q.id == id)
                        .and_then(|q| q.spaces.clone())
                        .unwrap_or_default();
                    let low = want.to_ascii_lowercase();
                    let found: Vec<_> = listed
                        .iter()
                        .filter(|s| s.name == want || hex::encode(s.space).starts_with(&low))
                        .collect();
                    match found.as_slice() {
                        [one] => Some(api::typed::Reference::Id(one.space.to_vec())),
                        [] => anyhow::bail!("question {id} lists no space {want}"),
                        _ => anyhow::bail!("more than one space is {want}: give more of its id"),
                    }
                }
            };
            let spaces = match only {
                None => None,
                Some(want) => {
                    let qs = ask(&paths, api::AppQuestionsArgs::new()).await?.questions;
                    let q = qs.into_iter().find(|q| q.id == id);
                    let asked = q.and_then(|q| q.applications).unwrap_or_default();
                    let listed: Vec<_> = asked.into_iter().flat_map(|a| a.spaces).collect();
                    Some(chosen_of(&listed, &want)?)
                }
            };
            let args = api::AppAnswerArgs {
                id: Some(id),
                yes: Some(!no),
                people: Some(with.iter().map(|w| typed_ref(w)).collect()),
                role,
                space,
                spaces,
                admins: (!admins.is_empty()).then(|| admins.iter().map(|a| typed_ref(a)).collect()),
                anyway: anyway.then_some(true),
                copy: copy.then_some(true),
            };
            ask(&paths, args).await?;
            println!("{}", if no { "Said no." } else { "Said yes." });
            Ok(())
        }
        Cmd::Apps { cmd } => match cmd {
            AppsCmd::Approvals => {
                let v = ask(&paths, api::ApprovalsArgs::new()).await?;
                let (all, refused) = (v.approvals, v.refused.unwrap_or_default());
                if all.is_empty() && refused.is_empty() {
                    println!("No program is approved for anything.");
                }
                // one space's is told with its application's
                for a in all.into_iter().filter(|a| a.under.is_none()) {
                    let how = if a.change { "see and change" } else { "see" };
                    let off = match (a.revoked, a.all.is_some()) {
                        (true, true) => "  (off)",
                        (true, false) => "  (revoked)",
                        (false, _) => "",
                    };
                    let here = if a.this_device {
                        "this device".to_owned()
                    } else {
                        a.device.as_deref().unwrap_or("another device").to_owned()
                    };
                    println!(
                        "{}  {} may {how} {}, on {here}: {}{off}",
                        &hex::encode(a.id)[..8],
                        a.name,
                        a.covers,
                        a.program,
                    );
                    if a.all == Some(false) {
                        for s in a.spaces.iter().flatten().filter(|s| s.given == Some(true)) {
                            println!("          {}", called(&s.name));
                        }
                    }
                }
                for r in refused {
                    println!(
                        "{}  {} is not asked about any more in {}: {}",
                        &hex::encode(r.id)[..8],
                        r.name,
                        printable(&r.title),
                        r.program,
                    );
                }
                Ok(())
            }
            AppsCmd::Allow { id, all, only } => {
                let spaces = match only {
                    None => None,
                    Some(want) => {
                        let v = ask(&paths, api::ApprovalsArgs::new()).await?;
                        let low = id.to_ascii_lowercase();
                        let is = |i: &[u8; 16]| hex::encode(i).starts_with(&low);
                        let rows = v.approvals.into_iter().filter(|a| is(&a.id));
                        let rows = rows.map(|a| a.spaces.unwrap_or_default());
                        let no = v.refused.unwrap_or_default();
                        let no = no.into_iter().filter(|r| is(&r.id)).map(|r| r.spaces);
                        let listed: Vec<_> = rows.chain(no).flatten().collect();
                        Some(chosen_of(&listed, &want)?)
                    }
                };
                let args = api::ApprovalSetArgs {
                    id: Some(typed_ref(&id)),
                    all: all.then_some(true),
                    spaces,
                };
                ask(&paths, args).await?;
                println!("Done.");
                Ok(())
            }
            AppsCmd::Revoke { id } => {
                let args = api::ApprovalRevokeArgs {
                    id: Some(typed_ref(&id)),
                };
                ask(&paths, args).await?;
                println!("Revoked.");
                Ok(())
            }
            AppsCmd::Offers => {
                let all = ask(&paths, api::AppOffersArgs::new()).await?.offers;
                if all.is_empty() {
                    println!("Nothing is offered to you.");
                }
                for o in all {
                    let app = o.application.as_deref().unwrap_or("something");
                    println!(
                        "{}  {} shares a {} with you: {}",
                        &hex::encode(o.space)[..16],
                        o.from,
                        app.to_lowercase(),
                        o.name,
                    );
                }
                Ok(())
            }
            AppsCmd::Join {
                space,
                share_host,
                keep_host,
            } => {
                let args = api::AppJoinArgs {
                    space: Some(typed_ref(&space)),
                    // no answer about the hosts is a no (D182)
                    reach: host_answer(share_host, keep_host),
                };
                let v = ask(&paths, args).await?;
                println!("Joined {}.", v.name);
                if v.waiting == Some(true) {
                    host_waits(&v.name);
                }
                Ok(())
            }
            AppsCmd::Decline { space } => {
                let args = api::AppDeclineArgs {
                    space: Some(typed_ref(&space)),
                };
                ask(&paths, args).await?;
                println!("Declined.");
                Ok(())
            }
            AppsCmd::Taken => {
                let all = ask(&paths, api::AppTakenArgs::new()).await?.taken;
                if all.is_empty() {
                    println!("You took no space for your programs.");
                }
                for t in all {
                    let app = t.application.as_deref().unwrap_or("an application");
                    let given = match (t.revoked, t.programs.is_empty()) {
                        _ if t.left == Some(true) => "you left it".to_owned(),
                        (true, _) => "given to no program (revoked)".to_owned(),
                        (false, true) => "no program here sees it yet".to_owned(),
                        (false, false) => format!("given to {}", t.programs.join(", ")),
                    };
                    println!("{}  {} ({app}): {given}", &hex::encode(t.id)[..8], t.name);
                }
                Ok(())
            }
            AppsCmd::Untake { id } => {
                let args = api::AppTakenRevokeArgs {
                    id: Some(typed_ref(&id)),
                };
                ask(&paths, args).await?;
                println!("No program is given it now.");
                Ok(())
            }
            AppsCmd::Rename { space, name } => {
                let space = space_taken(&paths, space).await?;
                let args = api::AppRenameArgs {
                    space: Some(typed_ref(&space)),
                    name: Some(name),
                };
                let v = ask(&paths, args).await?;
                println!("It is called {} now, for you.", printable(&v.name));
                Ok(())
            }
            AppsCmd::Leave {
                space,
                admins,
                anyway,
            } => {
                let space = space_taken(&paths, space).await?;
                let args = api::AppLeaveArgs {
                    space: Some(typed_ref(&space)),
                    admins: (!admins.is_empty())
                        .then(|| admins.iter().map(|a| typed_ref(a)).collect()),
                    anyway: anyway.then_some(true),
                };
                let v = ask(&paths, args).await?;
                if !v.admins.is_empty() {
                    println!("Made {} admins.", v.admins.join(", "));
                }
                println!("Deleted. `cardinal2 apps deleted` lists it.");
                Ok(())
            }
            AppsCmd::Deleted => {
                let all = ask(&paths, api::DeletedSpacesArgs::new()).await?.spaces;
                if all.is_empty() {
                    println!("Nothing deleted is kept here.");
                }
                for s in all {
                    println!("{}", deleted_line(&s));
                }
                Ok(())
            }
            AppsCmd::BringBack { space } => {
                let args = api::SpaceBringBackArgs {
                    space: Some(typed_ref(&space)),
                };
                let v = ask(&paths, args).await?;
                println!("{} is back.", v.name);
                Ok(())
            }
            AppsCmd::Erase { space } => {
                let words = ask_words(
                    &paths,
                    "It can't be brought back once it is erased. Your recovery words say that \
                     this is you.",
                )
                .await?;
                let args = api::SpaceEraseArgs {
                    space: Some(typed_ref(&space)),
                    words: Some(words.as_str().to_owned()),
                };
                let v = ask(&paths, args).await?;
                println!("Erased here. Your other devices erase it when they next connect.");
                if let Some(days) = v.host_days {
                    println!(
                        "Whoever stores for you is told to let it go, and does within {days} days."
                    );
                }
                Ok(())
            }
        },
        Cmd::Clip { cmd } => match cmd {
            ClipCmd::Copy { text } => {
                let text = match text {
                    Some(t) => t,
                    None => {
                        let mut t = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)
                            .map_err(|e| anyhow::anyhow!("reading what to copy: {e}"))?;
                        t
                    }
                };
                let v = ask(&paths, api::ClipCopyArgs { text: Some(text) }).await?;
                match v.devices {
                    0 => eprintln!(
                        "Copied here. None of your other devices is online; \
                         one that comes online within ten minutes does not get it."
                    ),
                    1 => eprintln!("Copied to 1 other device."),
                    n => eprintln!("Copied to {n} other devices."),
                }
                Ok(())
            }
            ClipCmd::Paste => {
                let v = ask(&paths, api::ClipArgs {}).await?;
                match v.text.as_deref() {
                    Some(text) => {
                        print!("{text}");
                        if std::io::IsTerminal::is_terminal(&std::io::stdout())
                            && !text.ends_with('\n')
                        {
                            println!();
                        }
                        Ok(())
                    }
                    None => anyhow::bail!("nothing copied on your devices in the last ten minutes"),
                }
            }
        },
        Cmd::Call { cmd } => {
            let typed = |t: &String| api::typed::Reference::Typed(t.clone());
            match &cmd {
                None => {
                    let v = ask(&paths, api::CallArgs {}).await?;
                    tell_call(&v);
                }
                Some(CallCmd::Start { who, group, ring }) => {
                    let mut args = api::CallStartArgs::new();
                    match (who, group) {
                        (_, Some(g)) => args.group = Some(typed(g)),
                        (Some(w), None) => args.who = Some(typed(w)),
                        (None, None) => anyhow::bail!("say whom to call, or --group"),
                    }
                    if !ring.is_empty() {
                        needs_api(&paths, 3, "--ring").await?;
                        args.ring = Some(ring.iter().map(typed).collect());
                    }
                    ask(&paths, args).await?;
                }
                Some(CallCmd::Answer {
                    join,
                    share_host,
                    keep_host,
                }) => {
                    let mut args = api::CallAnswerArgs::new();
                    if *join {
                        args.join = Some(true);
                    }
                    match (*share_host, *keep_host) {
                        (true, _) => args.reach = Some(true),
                        (_, true) => args.reach = Some(false),
                        _ => {}
                    }
                    ask(&paths, args).await?;
                }
                Some(CallCmd::End) => {
                    ask(&paths, api::CallEndArgs {}).await?;
                }
            }
            Ok(())
        }
        Cmd::Group {
            cmd: GroupCmd::Messages { group },
        } => {
            let args = api::MessagesArgs {
                group: Some(api::typed::Reference::Typed(group.clone())),
                ..api::MessagesArgs::new()
            };
            let v = ask(&paths, args).await?;
            // whom nothing carries what this person writes to (D89)
            let them = ask(
                &paths,
                api::GroupMembersArgs {
                    group: Some(api::typed::Reference::Typed(group.clone())),
                    ..api::GroupMembersArgs::new()
                },
            )
            .await?;
            for line in no_route_lines(&them) {
                println!("{line}");
            }
            let owner = them.members.iter().find(|m| m.role == "owner");
            let owner = owner.map_or("The group's owner", |m| m.name.as_str());
            for m in &v.messages {
                let by = match (&m.from, m.mine) {
                    (_, true) => "you",
                    (Some(from), false) => from.as_str(),
                    (None, false) => "",
                };
                if m.taken_down == Some(true) {
                    println!(
                        "{} removed a message from {}",
                        printable(owner),
                        printable(by)
                    );
                    continue;
                }
                println!("{}: {}", printable(by), printable(&m.text));
                if let Some(line) = m.copy.as_ref().and_then(|c| copy_line(m, c, &group)) {
                    println!("    {line}");
                }
            }
            Ok(())
        }
        Cmd::Group { cmd } => {
            let r = |t: &String| api::typed::Reference::Typed(t.clone());
            let rs = |ts: &Vec<String>| Some(ts.iter().map(r).collect::<Vec<_>>());
            match &cmd {
                GroupCmd::Create {
                    name,
                    people,
                    for_call,
                    share_host,
                    keep_host,
                    suite,
                } => {
                    if *for_call {
                        needs_api(&paths, 3, "groups made for a call").await?;
                    }
                    let args = api::GroupCreateArgs {
                        name: Some(name.clone()),
                        people: rs(people),
                        for_call: for_call.then_some(true),
                        // no answer about the hosts is a no (D182); the
                        // group's settings change it (`group reach`)
                        reach: host_answer(*share_host, *keep_host),
                        suite: *suite,
                    };
                    let v = ask(&paths, args).await?;
                    println!("Made {}: {}", printable(&v.name), hex::encode(v.group));
                    tell_same_name(v.same_name.as_deref());
                    if v.waiting == Some(true) {
                        host_waits(&v.name);
                    }
                }
                GroupCmd::Move { group, suite } => {
                    let args = api::GroupMoveArgs {
                        group: Some(r(group)),
                        suite: Some(*suite),
                    };
                    let v = ask(&paths, args).await?;
                    println!(
                        "{} moved to suite {suite}: {}",
                        printable(group),
                        hex::encode(v.group)
                    );
                }
                GroupCmd::Keep { group } => {
                    needs_api(&paths, 3, "groups made for a call").await?;
                    let args = api::GroupSetArgs {
                        group: Some(r(group)),
                        for_call: Some(false),
                        ..api::GroupSetArgs::new()
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::Join {
                    group,
                    share_host,
                    keep_host,
                } => {
                    let reach = match (*share_host, *keep_host) {
                        (true, _) => Some(true),
                        (_, true) => Some(false),
                        _ => None,
                    };
                    let args = api::GroupJoinArgs {
                        group: Some(r(group)),
                        reach,
                    };
                    let v = ask(&paths, args).await?;
                    if v.waiting == Some(true) {
                        host_waits(group);
                    }
                }
                GroupCmd::Reach {
                    group,
                    setting,
                    host,
                } => {
                    let share = match setting.as_str() {
                        "share" => true,
                        "keep" => false,
                        _ => anyhow::bail!("say share or keep"),
                    };
                    anyhow::ensure!(
                        !(share && host.is_some()),
                        "`--host` goes with keep: share names every host of yours"
                    );
                    let args = api::GroupReachArgs {
                        group: Some(r(group)),
                        share: Some(share),
                        host: host.clone(),
                    };
                    let v = ask(&paths, args).await?;
                    if v.waiting == Some(true) {
                        host_waits(group);
                    }
                }
                GroupCmd::Decline { group } => {
                    let args = api::GroupDeclineArgs {
                        group: Some(r(group)),
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::Leave {
                    group,
                    admins,
                    anyway,
                } => {
                    let args = api::GroupLeaveArgs {
                        group: Some(r(group)),
                        admins: rs(admins),
                        anyway: Some(*anyway),
                    };
                    let v = ask(&paths, args).await?;
                    let made: Vec<String> = v.admins.iter().map(|a| printable(a)).collect();
                    if !made.is_empty() {
                        println!("{} look after {} now.", made.join(", "), printable(group));
                    }
                }
                GroupCmd::Rejoin { group } => {
                    let args = api::GroupRejoinArgs {
                        group: Some(r(group)),
                    };
                    let v = ask(&paths, args).await?;
                    println!("You are back in {}.", printable(&v.name));
                }
                GroupCmd::Add {
                    group,
                    people,
                    shown,
                } => {
                    // D241: whoever is added reads the whole history
                    println!("{HISTORY_SHARED}");
                    let args = api::GroupAddArgs {
                        group: Some(r(group)),
                        people: rs(people),
                        shown: shown.clone(),
                    };
                    let v = ask(&paths, args).await?;
                    tell_same_name(v.same_name.as_deref());
                }
                GroupCmd::Remove { group, who } => {
                    let args = api::GroupRemoveArgs {
                        group: Some(r(group)),
                        who: Some(r(who)),
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::Role { group, who, role } => {
                    let args = api::GroupRoleArgs {
                        group: Some(r(group)),
                        who: Some(r(who)),
                        role: Some(role.clone()),
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::PostAgain { group } => {
                    let args = api::GroupPostAgainArgs {
                        group: Some(r(group)),
                    };
                    let v = ask(&paths, args).await?;
                    println!("Sent again: {}.", v.posted);
                }
                GroupCmd::Members { group } => {
                    let args = api::GroupMembersArgs {
                        group: Some(r(group)),
                        ..api::GroupMembersArgs::new()
                    };
                    let v = ask(&paths, args).await?;
                    for m in &v.members {
                        let left = if m.left { ", left" } else { "" };
                        println!("{}  {}{left}{}", printable(&m.name), m.role, reach_said(m));
                        for note in same_name_lines(m.same_name.as_deref()) {
                            println!("  {note}");
                        }
                    }
                }
                GroupCmd::Say { group, text } => {
                    let args = api::SayArgs {
                        group: Some(r(group)),
                        text: Some(text.clone()),
                        ..api::SayArgs::new()
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::Messages { .. } => unreachable!("asked typed above"),
                GroupCmd::Rename { group, name } => {
                    let args = api::GroupSetArgs {
                        group: Some(r(group)),
                        name: Some(name.clone()),
                        ..api::GroupSetArgs::new()
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::Introductions { group, setting } => {
                    let on = match setting.as_str() {
                        "on" => true,
                        "off" => false,
                        _ => anyhow::bail!("say on or off"),
                    };
                    let args = api::GroupSetArgs {
                        group: Some(r(group)),
                        introductions: Some(on),
                        ..api::GroupSetArgs::new()
                    };
                    ask(&paths, args).await?;
                }
                GroupCmd::Member {
                    group,
                    who,
                    shown,
                    no_introductions,
                    introductions,
                } => {
                    let introduce = match (*no_introductions, *introductions) {
                        (true, _) => Some(false),
                        (_, true) => Some(true),
                        _ => None,
                    };
                    let args = api::GroupMemberArgs {
                        group: Some(r(group)),
                        who: Some(r(who)),
                        shown: shown.clone(),
                        introduce,
                    };
                    ask(&paths, args).await?;
                }
            }
            Ok(())
        }
        Cmd::Messages { who: None } => {
            let conversations = ask(&paths, api::ConversationsArgs::new()).await?;
            let groups = ask(&paths, api::GroupsArgs::new()).await?;
            print!(
                "{}",
                overview::render(
                    &conversations.conversations,
                    &groups.groups,
                    &overview::Style::here()
                )
            );
            Ok(())
        }
        Cmd::Messages { who: Some(who) } => {
            let args = api::MessagesArgs {
                who: Some(api::typed::Reference::Typed(who.clone())),
                ..api::MessagesArgs::new()
            };
            let v = ask(&paths, args).await?;
            for m in &v.messages {
                let by = if m.mine { "you" } else { who.as_str() };
                println!("{by}: {}", printable(&m.text));
                if let Some(line) = m.copy.as_ref().and_then(|c| copy_line(m, c, &who)) {
                    println!("    {line}");
                }
                for (n, a) in m.attachments.iter().enumerate() {
                    let size = a.size.map(human_size).unwrap_or_default();
                    println!(
                        "    {} ({size}): cardinal2 save {who} {} {} PATH",
                        printable(&a.name),
                        hex::encode(m.id),
                        n + 1
                    );
                }
            }
            // Shown is read, as in a window; their devices see it too.
            let args = api::MarkReadArgs {
                who: Some(api::typed::Reference::Typed(who.clone())),
                group: None,
            };
            ask(&paths, args).await?;
            Ok(())
        }
        Cmd::Keep {
            who,
            message,
            into,
            new,
        } => {
            let args = api::CopyKeepArgs {
                space: Some(api::typed::Reference::Typed(who)),
                message: Some(api::typed::Reference::Typed(message)),
                into: into.map(api::typed::Reference::Typed),
                new: new.then_some(true),
            };
            let v = ask(&paths, args).await?;
            match v.already {
                Some(true) => println!("You have it already, in {}.", printable(&v.name)),
                _ => println!("Kept, in {}.", printable(&v.name)),
            }
            Ok(())
        }
        Cmd::Save {
            who,
            message,
            n,
            to,
        } => {
            anyhow::ensure!(n >= 1, "files are counted from 1");
            let to = std::path::absolute(&to)?;
            let args = api::SaveAttachmentArgs {
                who: Some(api::typed::Reference::Typed(who)),
                id: Some(api::typed::Reference::Typed(message)),
                index: Some(n as u64 - 1),
                to: Some(utf8(&to)?),
                group: None,
            };
            let v = ask(&paths, args).await?;
            println!("Saved {} at {}.", human_size(v.size), to.display());
            Ok(())
        }
        Cmd::Bluetooth { setting } => {
            let args = api::BluetoothArgs {
                mode: setting.clone(),
            };
            let v = bluetooth_shown(ask(&paths, args).await?);
            match setting.as_deref() {
                Some("off") => println!("Bluetooth is off on this device."),
                Some("open") => {
                    println!("Bluetooth is on on this device while a Cardinal window is open.")
                }
                Some(_) => println!(
                    "Bluetooth is on on this device, while Cardinal is open and while it is \
                     closed."
                ),
                None => {}
            }
            print_bluetooth(&v);
            Ok(())
        }
        Cmd::StartsAtBoot { setting } => {
            let args = api::StartsAtBootArgs {
                on: setting.as_deref().map(|s| s == "on"),
            };
            let v = ask(&paths, args).await?;
            match (setting.as_deref(), v.on) {
                (Some("off"), _) => {
                    println!("This device is no longer set to start before anyone signs in.")
                }
                (_, true) => println!(
                    "This device is set to start before anyone signs in{}.",
                    match v.stays_on {
                        Some(true) => ", and goes on when you log out",
                        _ => "",
                    }
                ),
                (_, false) => println!(
                    "This device is not set to start before anyone signs in \
                     (`cardinal2 starts-at-boot on|off`)."
                ),
            }
            match v.secrets.as_ref() {
                Some(s) if s.key_in.is_none() => print_secrets_as_files(s),
                Some(s) => println!(
                    "Secrets: under a key kept by {}",
                    printable(s.key_in.as_deref().unwrap_or(""))
                ),
                None => {}
            }
            if let Some(note) = &v.note {
                println!("{}", printable(note));
            }
            if v.on && v.stays_on == Some(false) {
                println!("{STOPS_AT_LOGOUT}");
            }
            Ok(())
        }
        Cmd::Router {
            setting,
            this_device,
        } => {
            let args = api::RouterArgs {
                on: setting.as_ref().map(|s| s == "on"),
                this_device: setting.as_ref().map(|_| this_device),
            };
            let v = router_shown(ask(&paths, args).await?);
            let which = if this_device {
                "This device"
            } else {
                "Your devices"
            };
            match setting.as_deref() {
                Some("off") => println!(
                    "{which} no longer ask a router for a port, and no longer name \
                     themselves as a host where they were named at one."
                ),
                Some(_) => println!(
                    "{which} ask the router for a port on networks you said are yours, and \
                     name themselves as a host at the address it gives, where every other \
                     member is a trusted contact."
                ),
                None => {}
            }
            print_router(&v);
            Ok(())
        }
        Cmd::Network { setting, name } => {
            let args = api::NetworkArgs {
                mine: setting.as_ref().map(|s| s == "mine"),
                name: name.clone(),
            };
            let v = network_shown(ask(&paths, args).await?);
            print_network(&v);
            Ok(())
        }
        Cmd::Hosting { cmd } => {
            match cmd {
                None => {}
                Some(HostingCmd::Offer {
                    who,
                    devices,
                    envelopes,
                    relay_mb,
                }) => {
                    let args = api::HostOfferArgs {
                        who: Some(typed_ref(&who)),
                        devices: Some(devices),
                        envelopes,
                        relay_mb,
                    };
                    let v = ask(&paths, args).await?;
                    println!("Offered to host {who} on:");
                    for d in &v.on {
                        println!("  {}", hostable_line(d));
                    }
                    println!("They are told: {}", v.sees);
                    return Ok(());
                }
                Some(HostingCmd::Accept { who }) => {
                    let args = api::HostAcceptArgs {
                        who: Some(typed_ref(&who)),
                    };
                    let v = ask(&paths, args).await?;
                    println!("{who} hosts you now. {}", v.sees);
                    return Ok(());
                }
                Some(HostingCmd::End { who }) => {
                    let args = api::HostEndArgs {
                        who: Some(typed_ref(&who)),
                    };
                    ask(&paths, args).await?;
                    println!("Hosting between you and {who} has ended.");
                    return Ok(());
                }
            }
            let v = ask(&paths, api::HostingArgs {}).await?;
            // what has ended or was declined is said in one line each
            let (list, over): (Vec<&api::Hosting>, Vec<&api::Hosting>) =
                v.hosting.iter().partition(|h| !h.ended);
            if list.is_empty() {
                println!("You host nobody, and nobody hosts you.");
            }
            for h in &over {
                let name = &h.name;
                let line = match (h.mine, h.declined) {
                    (true, true) => format!("{name} declined your offer to host them"),
                    (false, true) => format!("You declined {name}'s offer to host you"),
                    (true, false) => format!("Your hosting of {name} ended"),
                    (false, false) => format!("{name}'s hosting of you ended"),
                };
                println!("  {line}");
            }
            for h in list {
                let name = &h.name;
                let mine = h.mine;
                let accepted = h.accepted;
                let line = match (mine, accepted) {
                    (true, true) => format!("You host {name}"),
                    (true, false) => format!("You offered to host {name}"),
                    (false, true) => format!("{name} hosts you"),
                    (false, false) => {
                        format!("{name} offers to host you: `cardinal2 hosting accept {name}`")
                    }
                };
                let on: Vec<String> = h
                    .serving
                    .iter()
                    .filter(|_| mine)
                    .map(|d| format!("{} ({})", d.name, services_of(d)))
                    .collect();
                let on = if on.is_empty() {
                    String::new()
                } else {
                    format!(" on {}", on.join(", "))
                };
                let waiting = h
                    .waiting
                    .map(|n| format!(", {n} envelopes waiting here"))
                    .unwrap_or_default();
                println!(
                    "  {line}{on} ({} envelopes, {} MB relayed a day{waiting})",
                    h.envelopes.map_or("any".into(), |n| n.to_string()),
                    h.relay_bytes
                        .map_or("any".into(), |n| (n / 1_000_000).to_string()),
                );
            }
            match v.why_not.as_deref() {
                Some(why) => println!("{why}"),
                None => {
                    println!("Your devices that can host someone:");
                    for d in &v.devices {
                        println!("  {}", hostable_line(d));
                    }
                }
            }
            Ok(())
        }
        Cmd::Storing { cmd } => storing(&paths, cmd).await,
        Cmd::Host { addresses, off } => {
            let (hosts, warnings) = if off {
                (ask(&paths, api::HostOffArgs {}).await?.hosts, Vec::new())
            } else {
                let args = api::HostArgs {
                    addresses: Some(addresses),
                };
                let v = ask(&paths, args).await.map_err(host_command)?;
                (v.hosts, v.warnings)
            };
            println!(
                "{}",
                if off {
                    "This device no longer hosts your other devices."
                } else {
                    "This device now keeps a full copy of your files and can restore them."
                }
            );
            print_sheet(&hosts);
            for w in warnings {
                println!();
                println!("Warning: {}", with_commands(&w));
            }
            Ok(())
        }
        Cmd::Peer { cmd } => match cmd {
            PeerCmd::Add { addr } => {
                ask(
                    &paths,
                    api::PeerAddArgs {
                        addr: Some(addr.clone()),
                    },
                )
                .await?;
                println!(
                    "Will look for your devices at {addr} too. `cardinal2 devices` shows when one \
                     is online."
                );
                Ok(())
            }
            PeerCmd::Remove { addr } => {
                ask(
                    &paths,
                    api::PeerRemoveArgs {
                        addr: Some(addr.clone()),
                    },
                )
                .await?;
                println!("Forgot {addr}.");
                Ok(())
            }
            PeerCmd::List => {
                let v = ask(&paths, api::PeerListArgs::new()).await?;
                if v.peers.is_empty() {
                    println!("No addresses. Add one with `cardinal2 peer add host:port`.");
                }
                for p in v.peers {
                    println!(
                        "  {}  {}",
                        p.addr,
                        p.device
                            .as_deref()
                            .map(|d| format!("({d})"))
                            .unwrap_or_else(|| "(not reached yet)".into())
                    );
                }
                Ok(())
            }
        },
        Cmd::Mount { path } => {
            let path = path.map(|p| {
                if p.is_absolute() {
                    p
                } else {
                    std::env::current_dir().unwrap_or_default().join(p)
                }
            });
            let path = path.map(|p| p.to_string_lossy().into_owned());
            let v = ask(&paths, api::MountArgs { path }).await?;
            println!("Your files are in {}.", v.path);
            Ok(())
        }
        Cmd::Unmount => {
            ask(&paths, api::UnmountArgs {}).await?;
            println!(
                "Unmounted, and the daemon will not mount again (saved as `mount = \"\"` in \
                 config.toml). Your files still sync; `cardinal2 mount` shows them again."
            );
            Ok(())
        }
        Cmd::History { path } => {
            let m = mount_path(&paths).await;
            let p = space_path(&path, m.as_deref());
            let args = api::HistoryArgs {
                path: Some(p.clone()),
                ..api::HistoryArgs::new()
            };
            let v = ask(&paths, args).await?;
            println!("Versions of {p} (oldest first):");
            for x in v.versions {
                // the version as it always was shown: the width given here
                // was never applied to it
                println!(
                    "  {}  {}  {:<16} {:>10}{}",
                    x.version.unwrap_or_default(),
                    human_time(x.time),
                    x.device,
                    x.size.map(human_size).unwrap_or_default(),
                    if x.current == Some(true) {
                        "  (current)"
                    } else if x.here == Some(false) {
                        "  (not on this device)"
                    } else {
                        ""
                    }
                );
            }
            println!("Bring one back with: cardinal2 restore {p} --version N");
            println!("or copy one out with: cardinal2 get {p} FILE --version N");
            Ok(())
        }
        Cmd::Deleted { path, hidden } => {
            let m = mount_path(&paths).await;
            let p = path
                .map(|p| space_path(&p, m.as_deref()))
                .unwrap_or_default();
            let args = api::DeletedArgs {
                path: Some(p.clone()),
                hidden: Some(hidden),
                ..api::DeletedArgs::new()
            };
            let list = ask(&paths, args).await?.files;
            let top = if p.is_empty() { "your files" } else { &p };
            if list.is_empty() {
                println!("Nothing was deleted from {top}.");
                return Ok(());
            }
            println!("Deleted from {top} (the most recent first):");
            // an id only where a name is there more than once
            let mut count: std::collections::HashMap<String, usize> = Default::default();
            for x in &list {
                *count.entry(x.name.clone()).or_default() += 1;
            }
            for x in &list {
                let name = x.name.as_str();
                let id = hex::encode(x.id);
                println!(
                    "  {}{}  {}  {:<16} {:>10}{}",
                    printable(name),
                    if x.folder { "/" } else { "" },
                    human_time(x.time),
                    x.by.as_deref().unwrap_or(""),
                    x.size.map(human_size).unwrap_or_default(),
                    if count.get(name).copied().unwrap_or(0) > 1 {
                        format!("  --id {}", &id[..id.len().min(16)])
                    } else {
                        String::new()
                    }
                );
            }
            let at = if p.is_empty() {
                String::new()
            } else {
                format!("{p}/")
            };
            println!("Bring one back with: cardinal2 undelete {at}NAME");
            Ok(())
        }
        Cmd::Undelete { path, id } => {
            let m = mount_path(&paths).await;
            let p = space_path(&path, m.as_deref());
            let args = api::UndeleteArgs {
                path: Some(p.clone()),
                id: id.as_deref().map(typed_ref),
            };
            let v = ask(&paths, args).await?;
            println!("Brought back {}.", v.path);
            Ok(())
        }
        Cmd::JournalReplace => {
            let v = ask(&paths, api::JournalReplaceArgs {}).await?;
            println!(
                "Your journal was started again ({}).",
                hex::encode(&v.journal[..8])
            );
            Ok(())
        }
        Cmd::Clear {
            dry_run,
            yes,
            including_local,
        } => clear(&paths, dry_run, yes, including_local).await,
        Cmd::FreeSpace {
            unnamed: true,
            delete,
            ..
        } => free_unnamed(&paths, delete).await,
        Cmd::FreeSpace { yes, .. } => {
            let args = api::FreeSpaceArgs {
                dry_run: Some(true),
                ..api::FreeSpaceArgs::new()
            };
            let mut v = ask(&paths, args).await?;
            let bytes = v.bytes;
            if bytes == 0 {
                println!("Nothing to free now.");
            } else {
                println!(
                    "This frees {} on this device. Deleted files and old versions can then be \
                     restored\nonly from your other devices, for as long as they keep theirs.",
                    human_size(bytes)
                );
                if !yes && !prompt("Free it? [y/N] ")?.eq_ignore_ascii_case("y") {
                    println!("Nothing was freed.");
                    return Ok(());
                }
                v = ask(&paths, api::FreeSpaceArgs::new()).await?;
                println!("Freed {}.", human_size(v.bytes));
            }
            // Over the budget, but proved by nobody else.
            if let Some(n) = v.only_here.as_ref().map(|o| o.files).filter(|n| *n > 0) {
                println!(
                    "{n} files here are not on your other devices yet, so removing them to make \
                     room would lose them. They stay."
                );
            } else if v.unchecked == Some(true) {
                println!(
                    "Nobody else who keeps these files can be reached now, so nothing more was \
                     removed to make room."
                );
            }
            // What changed in the last hour is not freed yet.
            if let Some(b) = v.left.filter(|b| *b > 0) {
                println!(
                    "{} changed in the last hour stays until it is an hour old.",
                    human_size(b)
                );
            }
            Ok(())
        }
        Cmd::KeepOld { keep, space } => {
            let args = api::KeepOldArgs {
                keep: Some(keep),
                space: space.as_deref().map(typed_ref),
            };
            let v = ask(&paths, args).await?;
            println!(
                "This device now keeps deleted files and old versions{} {}.",
                if space.is_some() {
                    " in that space"
                } else {
                    ""
                },
                match v.keep.as_str() {
                    "forever" => "forever".to_owned(),
                    k => format!("for {k}"),
                }
            );
            Ok(())
        }
        Cmd::Copies {
            copies,
            away,
            space,
            unset,
        } => {
            let args = api::CopiesArgs {
                copies,
                away,
                space: space.as_deref().map(typed_ref),
                unset: unset.then_some(true),
            };
            let v = ask(&paths, args).await?;
            copies_wanted(&v, space.is_some())
                .iter()
                .for_each(|l| println!("{l}"));
            Ok(())
        }
        Cmd::Names { who, group } => {
            needs_api(&paths, 5, "names").await?;
            let args = api::NamesArgs {
                who: Some(typed_ref(&who)),
                group: group.as_deref().map(typed_ref),
                ..api::NamesArgs::new()
            };
            let v = ask(&paths, args).await?;
            print_names(&v);
            Ok(())
        }
        Cmd::LockedOut { space, json: raw } => {
            needs_api(&paths, 5, "locked-out").await?;
            let args = api::LockedOutArgs {
                space: space.as_deref().map(typed_ref),
            };
            let v = ask(&paths, args.clone()).await?;
            if raw {
                let json = output::reply_json(&args, &v)?;
                println!("{}", serde_json::to_string_pretty(&json)?);
            } else {
                print_locked_out(&v);
            }
            Ok(())
        }
        Cmd::Refresh { space } => {
            needs_api(&paths, 5, "refresh").await?;
            let args = api::RefreshArgs {
                space: Some(typed_ref(&space)),
            };
            let v = ask(&paths, args).await?;
            println!(
                "Started a new key for {space} ({}): everyone in it is given it.",
                hex::encode(&v.epoch[..4])
            );
            if !v.left_out.is_empty() {
                println!(
                    "Left out, as they can no longer be trusted: {}.",
                    v.left_out.join(", ")
                );
            }
            Ok(())
        }
        Cmd::Light { space, state } => {
            let on = match state.as_deref() {
                None => None,
                Some("on") => Some(true),
                Some("off") => Some(false),
                Some(other) => anyhow::bail!("`{other}`: say on or off"),
            };
            let args = api::LightArgs {
                space: Some(typed_ref(&space)),
                on,
            };
            let v = ask(&paths, args).await?;
            let id = hex::encode(&v.space[..8]);
            match (v.light, v.started) {
                (true, true) => println!(
                    "This device is a light holder of {id}: it holds {} entries whole, and {} \
                     before its checkpoint by id ({}).",
                    v.entries,
                    v.by_id,
                    human_size(v.bytes)
                ),
                (true, false) => println!(
                    "This device is to be a light holder of {id}; it has not started from a \
                     checkpoint yet ({} here).",
                    human_size(v.bytes)
                ),
                (false, true) => println!(
                    "This device is to hold all of {id} again; it holds {} before its \
                     checkpoint by id still.",
                    v.by_id
                ),
                (false, false) => println!(
                    "This device holds all of {id} ({} entries, {}).",
                    v.entries,
                    human_size(v.bytes)
                ),
            }
            if v.fetching {
                println!("It is fetching the whole history.");
            } else if let Some(why) = v.stale.as_deref() {
                println!("It will fetch the whole history ({why}).");
            }
            if v.no_full_holder {
                println!(
                    "None of your devices holds this space whole. If nobody else does, its \
                     history is lost."
                );
            } else {
                println!("Held whole on: {}.", v.full_holders.join(", "));
            }
            Ok(())
        }
        Cmd::Restore { path, version } => {
            let m = mount_path(&paths).await;
            let p = space_path(&path, m.as_deref());
            let args = api::RestoreArgs {
                path: Some(p.clone()),
                version: Some(version),
            };
            ask(&paths, args).await?;
            println!("Restored version {version} of {p}.");
            Ok(())
        }
        Cmd::Conflicts => {
            let list = ask(&paths, api::ConflictsArgs::new()).await?.conflicts;
            if list.is_empty() {
                println!("No file has two versions.");
                return Ok(());
            }
            for c in list {
                println!("{}", c.path);
                if c.delete_conflict {
                    println!("  deleted on one device while changed on another; kept");
                }
                for x in c.versions {
                    println!("  version from {} at {}", x.device, human_time(x.time));
                }
                for copy in c.copies {
                    println!("  other version shown as: {copy}");
                }
            }
            println!("Keep the version under the file's own name by deleting the other copies,");
            println!("or keep another by renaming its copy to the file's name.");
            Ok(())
        }
        Cmd::Pin { path } => {
            let m = mount_path(&paths).await;
            let p = space_path(&path, m.as_deref());
            let v = ask(
                &paths,
                api::PinArgs {
                    path: Some(p.clone()),
                },
            )
            .await?;
            if v.on_demand {
                println!("{p} will be kept on this device.");
            } else {
                println!(
                    "Pinned {p}. This device keeps everything already; pins matter with \
                     `cardinal2 retention on-demand`."
                );
            }
            Ok(())
        }
        Cmd::Unpin { path } => {
            let m = mount_path(&paths).await;
            let p = space_path(&path, m.as_deref());
            ask(
                &paths,
                api::UnpinArgs {
                    path: Some(p.clone()),
                },
            )
            .await?;
            println!("Unpinned {p}.");
            Ok(())
        }
        Cmd::Retention { mode } => {
            let args = api::RetentionArgs {
                mode: Some(mode.to_string()),
            };
            ask(&paths, args).await?;
            println!("Retention is now {mode}.");
            Ok(())
        }
        Cmd::Log { follow } => {
            // The installed service has its own directory. Another one's
            // log is not in its journal, and never shown as if it were.
            let service = cardinal_update::Paths::from_env().map(|p| p.data_dir);
            if std::env::var_os("CARDINAL2_HOME").is_some_and(|h| !h.is_empty())
                && !service.is_ok_and(|s| s.canonicalize().is_ok_and(|s| s == paths.home))
            {
                anyhow::bail!(
                    "the Cardinal in {} is not the installed service: it logs to its standard \
                     error, where it was started",
                    paths.home.display()
                );
            }
            let mut c = std::process::Command::new("journalctl");
            c.args(log_args(follow));
            if !matches!(c.status(), Ok(s) if s.success()) {
                println!("The daemon logs to its standard error. As a service, see:");
                println!("  journalctl {}", log_args(true).join(" "));
                println!("If you started it with `cardinal2 daemon`, the log is in that terminal.");
                println!("Set CARDINAL2_LOG=debug for more detail.");
            }
            Ok(())
        }
        Cmd::ApiTrace { listen } => api_trace(&paths, &listen).await,
        Cmd::Flush => {
            let v = ask(&paths, api::FlushArgs {}).await?;
            println!("Saved ({} entries).", v.entries);
            Ok(())
        }
        Cmd::Store => {
            use std::io::{IsTerminal, Write};
            let report = cardinald::format::report(&paths);
            let mut out = std::io::stdout().lock();
            if out.is_terminal() {
                let spec = api::program("--store").expect("the table has it");
                writeln!(out, "{}", api::render_reply(spec, &report))?;
            } else {
                out.write_all(&report)?;
            }
            out.flush()?;
            Ok(())
        }
        Cmd::Inspect { cmd } => match cmd {
            InspectCmd::On {
                minutes,
                yes,
                quiet,
            } => {
                if !yes {
                    eprintln!(
                        "Whoever has the token can read everything this device holds for the \n\
                         next {minutes} minutes: your identity log, your account, every space, \n\
                         the addresses and tokens in them. Never your keys. Nothing can be \n\
                         changed through it. Give it only to a program you chose, such as \n\
                         the space explorer. Type yes to turn inspection on:"
                    );
                    let mut answer = String::new();
                    std::io::stdin().read_line(&mut answer)?;
                    if answer.trim() != "yes" {
                        anyhow::bail!("inspection stays off");
                    }
                }
                let args = api::InspectOnArgs {
                    minutes: Some(minutes),
                };
                let v = ask(&paths, args).await?;
                let token = hex::encode(v.token);
                if quiet {
                    println!("{token}");
                } else {
                    println!("Inspection is on until {}.", clock(v.until));
                    println!("Token: {token}");
                    println!("`cardinal2 inspect off` ends it.");
                }
                Ok(())
            }
            InspectCmd::Off => {
                let v = ask(&paths, api::InspectOffArgs {}).await?;
                if v.was_on {
                    println!("Inspection is off.");
                } else {
                    println!("Inspection was not on.");
                }
                Ok(())
            }
            InspectCmd::Status => {
                let v = ask(&paths, api::StatusArgs::new()).await?;
                match v.inspection.until {
                    Some(until) => println!("Inspection is on until {}.", clock(until)),
                    None => println!("Inspection is off."),
                }
                Ok(())
            }
        },
        Cmd::Stop => {
            ask(&paths, api::StopArgs {}).await?;
            println!("Stopping the daemon.");
            Ok(())
        }
        Cmd::Daemon { .. } | Cmd::Deploy(_) => unreachable!("handled in main"),
    }
}

/// The time of day of a moment, in milliseconds since 1970.
fn clock(ms: u64) -> String {
    let t = human_time(Some(ms));
    t.get(11..).map_or(t.clone(), str::to_owned)
}

fn secs_ago(s: u64) -> String {
    match s {
        0..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        _ => format!("{} h {} min ago", s / 3600, s % 3600 / 60),
    }
}

fn steps(out: &mut String, list: &[api::Step]) {
    for s in list {
        let mark = match s.ok {
            Some(true) => "ok  ",
            Some(false) => "no  ",
            None => "    ",
        };
        out.push_str(&format!(
            "  {}  {mark}{}\n",
            clock(s.at),
            printable(&s.text)
        ));
    }
}

fn reach_lines(out: &mut String, list: &[api::ReachSeen], whose: &str) {
    if list.is_empty() {
        out.push_str("  nothing: no host named, which says nothing either way\n");
        return;
    }
    for r in list {
        let who = if r.this_device {
            "this device".to_owned()
        } else if let Some(k) = r.device {
            format!("{whose} device {}", hex::encode(k))
        } else {
            "a host that is not one of their devices".to_owned()
        };
        let session = if r.session { ", in touch now" } else { "" };
        let key = if r.device.is_some() {
            String::new()
        } else {
            format!("  [{}]", hex::encode(r.host))
        };
        out.push_str(&format!("  {who}{key}{session}\n"));
        for e in &r.endpoints {
            let ep = printable(&e.endpoint);
            let note = match e.why_not.as_deref() {
                Some(w) => format!("not tried: {w}"),
                None if e.local => {
                    "used when looking; local, so it works only on that network".into()
                }
                None => "used when looking".into(),
            };
            out.push_str(&format!("      {ep:<28} {note}\n"));
        }
    }
}

/// What a device that could not be read says, on lines of its own, or
/// nothing.
fn unreadable_line(u: Option<&api::Unreadable>) -> String {
    let Some(u) = u else {
        return String::new();
    };
    let mut out = format!("      {}\n", printable(&u.says));
    out.push_str(&format!(
        "      ({}; trying again in {})\n",
        printable(&u.reason),
        secs_ago(u.retry_in_s).trim_end_matches(" ago")
    ));
    out
}

/// The known path to a contact's device (D86), as a line.
fn path_line(p: Option<&api::KnownPath>) -> String {
    let Some(p) = p else {
        return "      no known path\n".to_owned();
    };
    let confirmed = match p.confirmed_s_ago {
        Some(s) => format!("confirmed {}", secs_ago(s)),
        None => "not confirmed yet".to_owned(),
    };
    let misses = match p.misses {
        0 => String::new(),
        n => format!(", {n} checks unanswered"),
    };
    format!(
        "      known path {}, {confirmed}{misses}; next check in {} s\n",
        p.addr, p.next_check_s
    )
}

/// `cardinal2 contacts NAME`, in words.
fn contact_status(v: &api::ContactStatusReply) -> String {
    let mut out = String::new();
    let mut head = printable(&v.name);
    head.push_str(if v.trusted {
        "  trusted"
    } else {
        "  through hosts only"
    });
    if !v.introductions {
        head.push_str("  no introductions");
    }
    if v.refused {
        head.push_str("  refused");
    }
    out.push_str(&format!("{head}  [{}]\n", hex::encode(v.identity)));
    out.push_str("Their devices:\n");
    if v.devices.is_empty() {
        out.push_str("  none known yet\n");
    }
    for dv in &v.devices {
        let key = hex::encode(dv.key);
        let kept = if dv.kept_in_touch {
            "  (kept in touch: you have no host)"
        } else {
            ""
        };
        let unread = unreadable_line(dv.unreadable.as_ref());
        if !dv.online {
            out.push_str(&format!("  ○ {key}  no session{kept}\n"));
            out.push_str(&path_line(dv.path.as_ref()));
            out.push_str(&unread);
            continue;
        }
        let route = match (
            dv.route.as_deref(),
            dv.addr.as_deref(),
            dv.through.as_deref(),
        ) {
            (Some("relay"), _, Some(t)) => format!("relayed through {t}"),
            (Some("relay"), _, None) => "relayed".to_owned(),
            (_, Some(a), _) => format!("direct  {a}  {}", dv.carrier.as_deref().unwrap_or("")),
            _ => "direct".to_owned(),
        };
        let rtt = dv.rtt_ms.map(|r| format!(", {r} ms")).unwrap_or_default();
        out.push_str(&format!("  ● {key}  {route}{rtt}{kept}\n"));
        out.push_str(&format!(
            "      opened by {} {} ago, heard {} ms ago; sent {}, received {}",
            dv.opened_by.as_deref().unwrap_or("?"),
            secs_ago(dv.open_for_s.unwrap_or(0)).trim_end_matches(" ago"),
            dv.heard_ms_ago.unwrap_or(0),
            human_size(dv.bytes_sent.unwrap_or(0)),
            human_size(dv.bytes_received.unwrap_or(0)),
        ));
        let lost = dv.packets_lost.unwrap_or(0);
        if lost > 0 {
            out.push_str(&format!(", {lost} packets lost"));
        }
        out.push('\n');
        if let Some(a) = &dv.they_see_you_at {
            out.push_str(&format!("      they see you at {a}\n"));
        }
        if dv.kept_alive_s.is_some() {
            out.push_str("      kept open: this device pings it\n");
        }
        if dv.neighbour {
            out.push_str("      a neighbour: kept in touch with\n");
        }
        out.push_str(&unread);
    }
    out.push_str("Where they say to find them, in the space you share:\n");
    reach_lines(&mut out, &v.their_reach, "their");
    out.push_str(&format!("Looked for: {}\n", v.looked_for));
    if let Some(s) = v.in_use_for_s {
        out.push_str(&format!(
            "  in use for {} more\n",
            secs_ago(s).trim_end_matches(" ago")
        ));
    }
    match (v.looked_s_ago, v.looking) {
        (_, true) => out.push_str("  looking now\n"),
        (Some(s), _) => out.push_str(&format!("  last looked {}\n", secs_ago(s))),
        (None, _) => out.push_str("  not looked for since this service started\n"),
    }
    let looks = v.looks_without_session;
    if looks > 1 {
        if let Some(since) = v.looking_since {
            out.push_str(&format!(
                "  {looks} looks since {} without a new session\n",
                clock(since)
            ));
        }
    }
    if !v.last_look.is_empty() {
        out.push_str("The last look:\n");
        steps(&mut out, &v.last_look);
    }
    if !v.nearby_tries.is_empty() {
        out.push_str("Where their tag was seen on the local network:\n");
        steps(&mut out, &v.nearby_tries);
    }
    if !v.sessions.is_empty() {
        out.push_str("Sessions with them since this service started:\n");
        steps(&mut out, &v.sessions);
    }
    out.push_str("Where you tell them to find you:\n");
    reach_lines(&mut out, &v.your_reach, "your");
    if let Some(e) = &v.router.external {
        out.push_str(&format!("  (your router gives this device {e})\n"));
    }
    out
}

/// `cardinal2 api-trace`: passes a client's messages on to the daemon and
/// back, and prints each, numbered by connection.
async fn api_trace(paths: &Paths, listen: &std::path::Path) -> anyhow::Result<()> {
    use cardinald::transport::{self, Listener};
    let mut listener = Listener::bind(listen)?;
    eprintln!(
        "Passing {} on to {}. Point a client's CARDINAL2_SOCKET at {0}.",
        listen.display(),
        paths.socket.display()
    );
    let mut n = 0u64;
    loop {
        // this login's own programs only, as the daemon itself
        let (cr, cw, _) = transport::next_client(&mut listener).await;
        n += 1;
        let (sr, sw) = match transport::connect(&paths.socket).await {
            Ok(x) => x,
            Err(e) => {
                eprintln!(
                    "[{n}] the daemon does not answer at {}: {e}",
                    paths.socket.display()
                );
                continue;
            }
        };
        tokio::spawn(trace_connection(n, cr, cw, sr, sw));
    }
}

/// Why the service did not take a `watch`: what it said, where it did.
fn why_not_watched(reply: &[u8]) -> String {
    cardinal_encoding::Record::decode(reply)
        .ok()
        .and_then(|r| {
            let why = r.get(api::WHY).and_then(cardinal_encoding::Value::as_text);
            why.filter(|w| !w.is_empty()).map(str::to_owned)
        })
        .unwrap_or_else(|| "the service did not take the watch".to_owned())
}

/// `watch`, as no window: each event in words as it comes, until the
/// service goes or this is stopped. A change alone is not printed.
async fn watch(paths: &Paths) -> anyhow::Result<()> {
    use cardinal_interface::client::Paging;
    use cardinald::transport::{self, Received};
    let (mut r, mut w) = transport::connect(&paths.socket).await?;
    let mut asking = cardinal_interface::client::Pages::new(&api::WatchArgs::new());
    let msg = asking
        .next()?
        .ok_or_else(|| anyhow::anyhow!("nothing to ask"))?;
    w.send(&msg).await?;
    let ok = |m: &[u8]| {
        cardinal_encoding::Record::decode(m)
            .ok()
            .and_then(|r| r.get(0).and_then(cardinal_encoding::Value::as_uint))
            == Some(api::status::OK)
    };
    match r.recv().await? {
        Some(Received::Message(m)) if ok(&m) => {}
        Some(Received::Message(m)) => anyhow::bail!("{}", why_not_watched(&m)),
        _ => anyhow::bail!("the service did not take the watch"),
    }
    println!("Watching. Stop with Ctrl-C.");
    while let Some(m) = r.recv().await? {
        let Received::Message(m) = m else { continue };
        if let Ok(Some(e)) = api::Event::read(&m) {
            if let Some(line) = event_words(&e) {
                println!("{line}");
            }
        }
    }
    Ok(())
}

/// A `watch` event in words, as this command prints it.
fn event_words(e: &api::Event) -> Option<String> {
    Some(match e {
        api::Event::Changed(_) => return None,
        api::Event::Reached(r) => format!("Reached {} again.", printable(&r.name)),
        api::Event::NewContact(c) => format!("New contact: {}.", printable(&c.name)),
        api::Event::Renamed(r) => format!("Now called {}.", printable(&r.name)),
        api::Event::InvitationRefused(r) => printable(&r.text),
        api::Event::SpaceKeyRefused(k) => format!(
            "A device of {}'s was refused by suite {}: what it writes there counts for nothing.",
            printable(&k.name),
            k.suite
        ),
        api::Event::MovedAtOnce(m) => format!(
            "You and {} both moved your conversation at the same time, in ways that do not \
             fit together. Nothing changed: either of you can move it again.",
            printable(&m.name)
        ),
        api::Event::Invited(i) => format!(
            "{} (as they call themselves) would like to be a contact, from {}.",
            printable(&i.name),
            printable(&i.space_name)
        ),
    })
}

/// One traced connection: requests one way and replies the other, then a
/// `watch`'s events or a call's frames.
async fn trace_connection(
    n: u64,
    mut cr: cardinald::transport::Reader,
    mut cw: cardinald::transport::Writer,
    mut sr: cardinald::transport::Reader,
    mut sw: cardinald::transport::Writer,
) {
    use cardinal_interface::{self as api, Zero};
    use cardinald::transport::Received;
    // the request a reply answers, and what the connection carries after it
    let mut asked: std::collections::VecDeque<&'static api::Request> = Default::default();
    let mut stream: Option<&'static [api::Request]> = None;
    let bytes = |m: &Received| match m {
        Received::Message(b) => b.clone(),
        Received::TooLarge => Vec::new(),
    };
    loop {
        tokio::select! {
            m = cr.recv() => {
                let Ok(Some(m)) = m else {
                    println!("[{n}] the client closed");
                    return;
                };
                let msg = bytes(&m);
                match stream {
                    Some(t) => println!("[{n}] > {}", api::render_stream(t, &msg)),
                    None => {
                        println!("[{n}] > {}", api::render_request(&msg));
                        let spec = cardinal_encoding::Record::decode(&msg)
                            .ok()
                            .and_then(|r| r.get(0).and_then(cardinal_encoding::Value::as_uint))
                            .and_then(api::by_number);
                        if let Some(spec) = spec {
                            asked.push_back(spec);
                        }
                    }
                }
                if sw.send(&msg).await.is_err() {
                    return;
                }
            }
            m = sr.recv() => {
                let Ok(Some(m)) = m else {
                    println!("[{n}] the daemon closed");
                    return;
                };
                let msg = bytes(&m);
                match (stream, asked.pop_front()) {
                    (Some(t), _) => println!("[{n}] < {}", api::render_stream(t, &msg)),
                    (None, Some(spec)) => {
                        println!("[{n}] < {}", api::render_reply(spec, &msg));
                        let ok = cardinal_encoding::Record::decode(&msg)
                            .ok()
                            .and_then(|r| r.get(0).and_then(cardinal_encoding::Value::as_uint))
                            == Some(api::status::OK);
                        stream = match spec.name {
                            "watch" if ok => Some(api::EVENTS),
                            "call-media" if ok => Some(api::FRAMES),
                            _ => None,
                        };
                    }
                    (None, None) => println!("[{n}] < {}", api::render(&msg, Zero::Status, &[], 2)),
                }
                if cw.send(&msg).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// What `cardinal2 log` asks `journalctl` for: this line's service's log,
/// never 0.1.x's (`cardinal.service`) beside it.
fn log_args(follow: bool) -> Vec<&'static str> {
    let mut args = vec![
        "--user",
        "-u",
        cardinal_update::paths::UNIT_NAME,
        "-n",
        "200",
        "--no-pager",
    ];
    if follow {
        args.push("-f");
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With sudo and no Cardinal of root's, the person is sent back to
    /// their own login, not told to start one as root.
    #[test]
    #[cfg(target_os = "linux")]
    fn sudo_by_mistake_is_told_from_roots_own_cardinal() {
        assert!(sudo_by_mistake(0, Some("1000"), false));
        assert!(!sudo_by_mistake(0, Some("1000"), true), "root has one");
        assert!(!sudo_by_mistake(0, None, false), "signed in as root");
        assert!(!sudo_by_mistake(0, Some("0"), false));
        assert!(!sudo_by_mistake(1000, Some("1000"), false), "not root");
        assert!(WITHOUT_SUDO.contains("without sudo"));
    }

    /// A `watch` that is refused says why, as every other command does.
    #[test]
    fn a_refused_watch_says_why() {
        let no = |why| {
            cardinal_encoding::Record::new()
                .with(0, api::status::FAILED)
                .with(api::WHY, why)
                .encode()
        };
        assert_eq!(why_not_watched(&no("It is not yours.")), "It is not yours.");
        let plain = "the service did not take the watch";
        assert_eq!(why_not_watched(&no("")), plain);
        assert_eq!(why_not_watched(b"no record"), plain);
    }

    /// The service's words name no command; printed here, they carry the
    /// command that does what they say, once, after the words that say it.
    #[test]
    fn the_service_words_get_this_command_lines_commands() {
        for (phrase, _) in COMMANDS {
            assert_eq!(
                *phrase,
                phrase.to_ascii_lowercase(),
                "matched in lower case"
            );
        }
        let cases: &[(&str, &[&str])] = &[
            (
                cardinald::pair::BELONGS_TO_NO_ONE,
                &[
                    "make it your first device (`cardinal2 init`)",
                    "show a code here (`cardinal2 pair`)",
                ],
            ),
            (
                "the code was typed wrong too often: show a new code",
                &["show a new code (`cardinal2 pair`)"],
            ),
            (
                "the device that typed the code sent a bad thing: it may speak something \
                 this app doesn't. Show a new code to try again",
                &["Show a new code (`cardinal2 pair`) to try again"],
            ),
            (
                "could not reach the new device (x), and nothing was added. Check that it is \
                 running and reachable, then show a new code on it to try again.",
                &["show a new code on it (`cardinal2 pair` on it) to try"],
            ),
            (
                "no device called \"tab\" is in the list of your devices",
                &["the list of your devices (`cardinal2 devices`)"],
            ),
            (
                "Ben and Cy may not reach each other once you leave. Introduce them to each \
                 other first, or leave anyway.",
                &[
                    "Introduce them to each other first (`cardinal2 introduce <who> <to>`)",
                    "or leave anyway (`--anyway`).",
                ],
            ),
            (
                cardinald::stays::LOGOUT_WORDS,
                &["start before anyone signs in (`cardinal2 starts-at-boot on`)"],
            ),
            (
                cardinald::addresses::NONE_TO_OFFER,
                &[
                    "make one of your devices a host (`cardinal2 host` on it)",
                    "give the address this device is reached at (`--address <address:port>`).",
                ],
            ),
        ];
        for (said, has) in cases {
            let shown = with_commands(said);
            for part in *has {
                assert!(shown.contains(part), "{shown:?} lacks {part:?}");
            }
            assert_eq!(with_commands(&shown), shown, "added once");
        }
        let home = std::path::Path::new("/home/ana/.local/share/cardinal2");
        for said in [
            cardinald::format::refusal(home, Some(1)),
            cardinald::format::cannot_tell(home),
        ] {
            assert!(!said.contains("`cardinal2"), "{said}");
            let shown = with_commands(&said);
            assert!(shown.contains("`cardinal2 clear`"), "{shown}");
        }
        let shown = with_commands(&cardinald::format::refusal(home, Some(1)));
        assert!(
            shown.contains("with this one (`cardinal2 init`)"),
            "{shown}"
        );
        // words of its own that say none of it are left as they are
        let plain = "nothing was changed";
        assert_eq!(with_commands(plain), plain);
    }

    /// A host given no address: the address the service suggests, as the
    /// command that gives it.
    #[test]
    fn a_host_given_no_address_is_shown_the_command() {
        let said = anyhow::anyhow!(
            "give the address other devices reach this one at, with the port it listens on \
             (7172): for this network, 172.20.0.251:7172. For devices elsewhere, add the \
             internet's address and the port your router forwards here as another address."
        );
        let shown = with_commands(&format!("{:#}", host_command(said)));
        assert!(
            shown.contains("for this network, `cardinal2 host --address 172.20.0.251:7172`."),
            "{shown}"
        );
        assert!(
            shown.ends_with("as another address (`--address`)."),
            "{shown}"
        );
        // each local network's and VPN's address, given at once
        let said = anyhow::anyhow!(
            "give the address other devices reach this one at, with the port it listens on \
             (7172): for the networks it is on, 172.20.0.20:7172, 10.8.0.2:7172. For devices \
             elsewhere, add the internet's address and the port your router forwards here as \
             another address."
        );
        let shown = with_commands(&format!("{:#}", host_command(said)));
        assert!(
            shown.contains(
                "for the networks it is on, `cardinal2 host --address 172.20.0.20:7172 \
                 --address 10.8.0.2:7172`."
            ),
            "{shown}"
        );
    }

    /// `cardinal2 log` shows the 2 line's service's log, not 0.1.x's.
    #[test]
    fn the_log_is_the_2_lines() {
        assert_eq!(
            log_args(false),
            [
                "--user",
                "-u",
                "cardinal2.service",
                "-n",
                "200",
                "--no-pager"
            ]
        );
        assert_eq!(log_args(true).last(), Some(&"-f"));
    }

    /// D366: `--only` with no name is a choice of none, not a yes to all.
    #[test]
    fn only_with_no_name_is_none_and_not_all() {
        let parse = |args: &[&str]| {
            let mut all = vec!["cardinal"];
            all.extend_from_slice(args);
            Cli::try_parse_from(all)
        };
        let only = |args: &[&str]| match parse(args).unwrap().cmd {
            Cmd::Approve { only, .. } => only,
            Cmd::Apps {
                cmd: AppsCmd::Allow { only, .. },
            } => only,
            _ => panic!("neither approve nor apps allow"),
        };
        assert_eq!(only(&["approve", "3"]), None);
        assert_eq!(only(&["approve", "3", "--only"]), Some(vec![]));
        assert_eq!(
            only(&["approve", "3", "--only", "Ana's", "Garden"]),
            Some(vec!["Ana's".into(), "Garden".into()])
        );
        assert_eq!(only(&["apps", "allow", "ab12", "--only"]), Some(vec![]));
        assert!(parse(&["apps", "allow", "ab12", "--all", "--only"]).is_err());
        assert!(parse(&["approve", "3", "--no", "--only"]).is_err());
    }

    /// D182: `group create` and `apps join` answer about the hosts as
    /// `group join` does: `--share-host` a yes, `--keep-host` a no, and
    /// neither no answer, which the service takes as a no.
    #[test]
    fn create_and_join_answer_about_the_hosts() {
        let parse = |args: &[&str]| {
            let mut all = vec!["cardinal"];
            all.extend_from_slice(args);
            Cli::try_parse_from(all).unwrap().cmd
        };
        match parse(&["group", "create", "Choir", "Ana", "--share-host"]) {
            Cmd::Group {
                cmd:
                    GroupCmd::Create {
                        share_host,
                        keep_host,
                        ..
                    },
            } => assert_eq!(host_answer(share_host, keep_host), Some(true)),
            _ => panic!("not a group create"),
        }
        match parse(&["apps", "join", "Calendar", "--keep-host"]) {
            Cmd::Apps {
                cmd:
                    AppsCmd::Join {
                        share_host,
                        keep_host,
                        ..
                    },
            } => assert_eq!(host_answer(share_host, keep_host), Some(false)),
            _ => panic!("not an apps join"),
        }
        assert_eq!(host_answer(false, false), None);
        assert!(Cli::try_parse_from([
            "cardinal",
            "group",
            "create",
            "C",
            "--share-host",
            "--keep-host"
        ])
        .is_err());
    }

    /// D219: `watch` event 7 is said in words: nothing changed, and
    /// either may move it again.
    #[test]
    fn moved_at_once_is_told_in_words() {
        let e = api::Event::MovedAtOnce(api::MovedAtOnce {
            identity: [1; 8],
            name: "Ana".into(),
        });
        let said = event_words(&e).unwrap();
        assert!(said.starts_with("You and Ana both moved"), "{said}");
        assert!(said.contains("Nothing changed: either of you can move it again."));
        assert!(event_words(&api::Event::Changed(api::Changed { seq: 1 })).is_none());
    }

    #[test]
    fn fetch_status_line() {
        let p = cardinal_interface::new!(api::ProgressShown {
            bytes_fetched: 0,
            bytes_pending: 1_800_000_000,
            bytes_wanted: 2_000_000_000,
            files_pending: 412,
            rate: 31_000_000
        });
        assert_eq!(
            fetch_line(&p),
            "fetching 412 files, 1.8 GB left of 2.0 GB, 31.0 MB/s"
        );
        let p = cardinal_interface::new!(api::ProgressShown {
            bytes_fetched: 0,
            bytes_pending: 500,
            bytes_wanted: 0,
            files_pending: 1,
            rate: 0
        });
        assert_eq!(fetch_line(&p), "fetching 1 file, 500 B left");
    }

    fn holder(name: &str, this: bool, state: &str, last_pass: Option<u64>) -> api::Holder {
        let h = cardinal_interface::new!(api::Holder {
            checking: false,
            counted: state == "passed",
            key: [0; 8],
            missed: 0,
            name: name.to_owned(),
            online: true,
            state: state.to_owned().into(),
            this
        });
        api::Holder { last_pass, ..h }
    }

    #[test]
    fn copies_status_lines() {
        let now = 10_000_000u64;
        let c = |holders: Vec<api::Holder>| {
            cardinal_interface::new!(api::Copies {
                blobs: 12,
                count: 0,
                eligible: 10,
                holders,
                interval_ms: 600_000,
                now,
                older_than_ms: 3_600_000
            })
        };
        // Alone.
        let alone = c(vec![holder("carbonite", true, "passed", Some(now - 1000))]);
        assert_eq!(
            copies_lines(Some(&alone), 1),
            vec![
                "Copies: 1 — this device (files older than an hour)",
                "Your files are only on this device. Keep a copy on another device: run \
                 `cardinal2 pair` on it."
            ]
        );
        // Three, checked about the same time.
        let three = c(vec![
            holder("carbonite", true, "passed", Some(now - 1000)),
            holder("saint-joseph", false, "passed", Some(now - 240_000)),
            holder("nuc", false, "passed", Some(now - 200_000)),
        ]);
        assert_eq!(
            copies_lines(Some(&three), 3),
            vec![
                "Copies: 3 — this device, saint-joseph, nuc (files older than an hour, \
                 spot-checked 4 minutes ago)"
            ]
        );
        // One missing pieces, one offline for a day: per-device ages, and
        // why.
        let mixed = c(vec![
            holder("carbonite", true, "passed", Some(now - 1000)),
            holder("saint-joseph", false, "passed", Some(now - 60_000)),
            {
                let mut h = holder("laptop", false, "passed", Some(now - 7_200_000));
                h.online = false;
                h
            },
            failed_holder(now),
        ]);
        assert_eq!(
            copies_lines(Some(&mixed), 4),
            vec![
                "Copies: 3 — this device, saint-joseph (spot-checked 1 minute ago), laptop \
                 (spot-checked 2 hours ago); files older than an hour",
                "  nuc: not counted — not confirmed: did not answer its last check (not within \
                 4 s) (2 minutes ago)"
            ]
        );
        // Only this device, another catching up.
        let one = c(vec![
            holder("carbonite", true, "passed", Some(now - 1000)),
            failed_holder(now),
        ]);
        let lines = copies_lines(Some(&one), 2);
        assert_eq!(
            lines.last().unwrap(),
            "Your files are only on this device until another device passes its checks."
        );
        // Before the first check of another device.
        let mut start = c(vec![
            holder("carbonite", true, "passed", None),
            holder("nuc", false, "unchecked", None),
        ]);
        assert_eq!(
            copies_lines(Some(&start), 2),
            vec!["Copies: 1 — this device (files older than an hour); checking nuc…"]
        );
        // On demand here, nothing old enough to check yet.
        start.holders = vec![holder("nuc", false, "unchecked", None)];
        start.eligible = 0;
        assert_eq!(
            copies_lines(Some(&start), 2),
            vec!["Copies: checking nuc… (nothing older than an hour yet)"]
        );
        // No content yet: nothing to say.
        let none = cardinal_interface::new!(api::Copies {
            blobs: 0,
            count: 0,
            eligible: 0,
            holders: Vec::new(),
            interval_ms: 600_000,
            now,
            older_than_ms: 3_600_000
        });
        assert!(copies_lines(Some(&none), 1).is_empty());
        assert!(copies_lines(None, 1).is_empty());
    }

    #[test]
    fn copies_counted_file_by_file() {
        let mut c = cardinal_interface::new!(api::Copies {
            blobs: 12,
            count: 1,
            eligible: 10,
            holders: vec![holder("carbonite", true, "passed", Some(9_000_000))],
            interval_ms: 600_000,
            now: 10_000_000,
            older_than_ms: 3_600_000
        });
        c.wanted = Some(2);
        let mut t = cardinal_interface::new!(api::Tally {
            files: 12,
            bytes: 12_000_000,
            fewer: 1,
            missing_bytes: 1_000_000,
            one: 1,
            one_bytes: 1_000_000,
            none: 0,
            fewer_away: 12,
            room: 5_000_000
        });
        let phone = cardinal_interface::new!(api::Keeper {
            key: [7; 8],
            name: "phone".into(),
            this: false,
            online: true,
            files: 11
        });
        c.tally = Some(t.clone());
        c.partly = Some(vec![phone]);
        let lines = copies_lines(Some(&c), 2);
        assert_eq!(lines[1], "  1 file has only one copy, and is to have 2");
        assert!(lines[2].contains("still to be copied for 2 copies"));
        assert_eq!(lines[3], "  phone: keeps 11 files of them");
        assert!(lines[4].starts_with("Your files are only on this device"));
        // once the phone has them all nothing is said to be only here
        (t.fewer, t.missing_bytes, t.one, t.one_bytes) = (0, 0, 0, 0);
        c.tally = Some(t);
        let lines = copies_lines(Some(&c), 2);
        assert_eq!(lines[1..], ["  phone: keeps 11 files of them"]);
        // new ones are said, never passed over as if they had their copies
        c.tally.as_mut().unwrap().young = Some(3);
        let lines = copies_lines(Some(&c), 2);
        assert_eq!(lines[1], "  3 files: too new to have been counted yet");
    }

    fn failed_holder(now: u64) -> api::Holder {
        let mut h = holder("nuc", false, "unconfirmed", Some(now - 3_000_000));
        h.reason = Some("did not answer its last check (not within 4 s)".into());
        h.last_check = Some(now - 120_000);
        h
    }

    #[test]
    fn speedtest_line() {
        let v = cardinal_interface::new!(api::SpeedtestReply {
            device: "saint-joseph".into(),
            ms: 0,
            receive: 38_200_000,
            received_bytes: 0,
            rtt_median_us: 610,
            rtt_min_us: 420,
            send: 36_900_000,
            sent_bytes: 0
        });
        assert_eq!(
            speed_line(&v),
            "saint-joseph: receive 38.2 MB/s, send 36.9 MB/s, round trip 0.4 ms (median 0.6 ms)"
        );
        assert_eq!(
            (ago(500), ago(4 * 60_000), ago(3 * 86_400_000)),
            (
                "just now".into(),
                "4 minutes ago".into(),
                "3 days ago".into()
            )
        );
        assert_eq!(
            (span(3_600_000), span(2_000), span(7_200_000)),
            ("an hour".into(), "2 seconds".into(), "2 hours".into())
        );
    }

    #[test]
    fn source_status_line() {
        let f = cardinal_interface::new!(api::Fetch {
            latency_ms: 3,
            rate: 38_000_000,
            received: 1_100_000_000,
            replies: 412
        });
        assert_eq!(
            source_line(&f).unwrap(),
            "sent 1.1 GB to this device; now 38.0 MB/s, 3 ms"
        );
        assert_eq!(
            source_line(&cardinal_interface::new!(api::Fetch {
                latency_ms: 0,
                rate: 0,
                received: 0,
                replies: 0
            })),
            None
        );
    }
}
