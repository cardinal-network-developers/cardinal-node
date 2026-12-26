# Installing the service of Cardinal Contact (`cardinal2`)

This is the 0.2 line of Cardinal's node, the service the Cardinal Contact
apps run on. Its command, service and every path are named `cardinal2`, so
it installs beside a Cardinal 0.1.x installation (`cardinal`) and shares
nothing with it (see [Beside Cardinal 0.1.x](#beside-cardinal-01x)).

It installs for one user, without root. It runs as a systemd user service
and keeps everything under your home directory.

| What | Where |
|---|---|
| Command | `~/.local/bin/cardinal2` (the one before the last update: `cardinal2.previous`) |
| Service | `~/.config/systemd/user/cardinal2.service` (runs `cardinal2 daemon`) |
| Data and keys | `~/.local/share/cardinal2` |
| Settings | `~/.config/cardinal2/config.toml` |
| Your files | `~/Cardinal Dev` (`cardinal2 init --mount <dir>` chooses another) |
| Control socket | `$XDG_RUNTIME_DIR/cardinal2.sock` |
| Network | port 7172, UDP and TCP |

`XDG_BIN_HOME`, `XDG_DATA_HOME`, and `XDG_CONFIG_HOME` move these if set.
`CARDINAL2_HOME` runs a device on a directory of its own (data and
settings in one place, and a socket of its own), and `CARDINAL2_SOCKET`
names the control socket.

The service alone, without the command line, is `cardinald2`: Cardinal
Contact on Windows and Android starts it itself. `cardinal2 install` does
not install it.

## Requirements

- Linux on x86_64. The installer uses the glibc build where it runs
  (glibc 2.39 or later), and otherwise a static build that runs on any
  distribution, such as a Synology NAS. The static build syncs more slowly
  (musl's memory allocator), and updates to static builds.
- FUSE 3 for showing your files: `/dev/fuse` and `fusermount3`
  (Debian/Ubuntu: `sudo apt install fuse3`; Fedora: `sudo dnf install
  fuse3`). `user_allow_other` in `/etc/fuse.conf` is not needed.
- `pdftoppm`, only to import a recipe or a pattern from a PDF
  (Debian/Ubuntu: `sudo apt install poppler-utils`; Fedora: `sudo dnf
  install poppler-utils`). Everything else works without it, importing
  from photos too.
- `tesseract`, only to import many patterns or recipes at once from photos
  and scans (Debian/Ubuntu: `sudo apt install tesseract-ocr`, and a package
  for each language, such as `tesseract-ocr-deu`; Fedora: `sudo dnf install
  tesseract`). It reads each page beside the agent, and the two are compared.
  Without it the agent reads each page twice, which is slower, and what it
  misreads the same way both times is not found.
- systemd with a user manager (any desktop session; on servers see
  [Staying on](#staying-on-when-you-are-logged-out)). Without it
  `cardinal2` still installs, and you can run `cardinal2 daemon` yourself.

## Install

```sh
curl -fsSL https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest/install.sh | sh
```

or from a directory holding a release (`manifest`, `manifest.sig`, `manifest.sig2` where there is one, and the
binaries), e.g. a USB stick or a `dist/<version>` you built:

```sh
sh install.sh /path/to/release
```

`install.sh` picks the build for your machine, checks its size and hash
against the release manifest, and runs `cardinal2 install`, which:

1. copies the binary to `~/.local/bin/cardinal2` (atomically);
2. creates the data and settings directories (mode 0700) and a commented
   `config.toml` if there is none;
3. writes the systemd user unit, then `systemctl --user daemon-reload` and
   `enable`, and starts the service;
4. warns about missing FUSE pieces, about `~/.local/bin` not being on your
   `PATH`, and about the service stopping when you log out
   ([below](#staying-on-when-you-are-logged-out)).

Running `cardinal2 install` again is harmless. If a *different* binary is
already installed it asks before replacing it; `--force` replaces without
asking.

Then set up your first device with `cardinal2 init`, or add this one to
your others with `cardinal2 pair`.

**What install.sh does and does not check.** A shell script cannot verify
Ed25519 signatures, so its hash check only proves the download is intact
and matches the manifest from the same place. You are trusting the script
and the site you got it from (over HTTPS). At the end it prints the release
key fingerprint compiled into the binary; compare it with the fingerprint
the project publishes (in the [README](../README.md#install)). Every later
`cardinal2 update` checks releases against that key.

If `~/.local/bin` is not on your `PATH`, add to your shell profile:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

## Beside Cardinal 0.1.x

The 0.2 line cannot read what 0.1.31 or an earlier version stored, and
devices of the two lines do not sync, pair or connect: what each signature
covers, and the kinds of record, have changed, and nothing converts them.
So it does not try. It is a separate installation that touches nothing of
0.1.x's:

| | 0.1.x | 0.2 line |
|---|---|---|
| Command | `cardinal` | `cardinal2` |
| Service | `cardinal.service` | `cardinal2.service` |
| Data and keys | `~/.local/share/cardinal` | `~/.local/share/cardinal2` |
| Settings | `~/.config/cardinal` | `~/.config/cardinal2` |
| Your files | `~/Cardinal` | `~/Cardinal Dev` |
| Control socket | `cardinal.sock` | `cardinal2.sock` |
| Port | 7171 | 7172 |
| Environment | `CARDINAL_*` | `CARDINAL2_*` |
| Updates from | the project's GitHub releases | `https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest` |
| Release key | its own | its own |

Both run at once on one machine, each with its own folder. `cardinal
update` never moves 0.1.x to this line (another source, another release
key), and `cardinal2 update` never installs a 0.1.x release. A pairing
code or an invitation from one line adds nothing on the other: typing a
0.1.x device's code into this line says "That is from Cardinal 0.1. Both
devices need Cardinal Contact."

To move to this line, start again on each device:

1. Install this line (above). 0.1.x keeps running as it was.
2. On the first device run `cardinal2 init`; on each other device,
   `cardinal2 pair`. `cardinal2 init` makes a new identity with new
   recovery words: write them down. The people you knew are invited again
   (`cardinal2 invite`).
3. Copy the files you want from `~/Cardinal` into `~/Cardinal Dev`.
4. When you no longer need 0.1.x, remove it with its own
   `cardinal uninstall`. That leaves this line alone.

A data directory says which format it is in the file `format`. If the
service finds one another version wrote (for instance pointed at 0.1.x's
with `CARDINAL2_HOME`), it stops at once and changes nothing in it, and
every command says why. `cardinal2 clear` says what is there and asks you
to type `clear` before it removes it. If the device stores things for your
contacts, clearing it deletes those too, and nobody tells them: end the
storing first (`cardinal2 storing end`), and clear the device once the days
you agreed on are up.

## Staying on when you are logged out

A user service normally stops when you log out. To keep it running on a
machine you only reach over SSH, or on a computer at home that others log
in to as well:

```sh
cardinal2 starts-at-boot on
```

or turn on "Starts before anyone signs in" in the window, under Settings,
General. Neither needs `sudo`. The service then starts with the computer,
before you sign in, and goes on when you log out.

**What it means for your keys.** Before you sign in your keyring is locked,
so this device's secrets are kept in files only your account can read.
Encrypting the disk is what protects them if the computer is stolen.
`cardinal2 status` always says how they are kept, and whether the disk is
encrypted.

`cardinal2 starts-at-boot off` puts both back: the secrets go into your
keyring, and the service stops when you log out again.

What it does underneath is `loginctl enable-linger`: systemd then keeps your
login's services running while you are logged out, Cardinal's and any other
of yours. If that was on before, turning the switch off, or uninstalling,
leaves it on, since another program may need it. If you had turned it on
yourself, `cardinal2 install` sees it and sets the switch, unless you turned
the switch off since.

**Where the computer refuses.** Ubuntu and most others let you do this for
your own login. One that does not says so, and nothing is changed. Whoever
administers it can allow it once, with your login's name:

```sh
sudo loginctl enable-linger ana
```

Then turn the switch on again.

**Whether it works.** A computer you made a host (`cardinal2 host`), or set
to start before anyone signs in, says so in `cardinal2 status` and in the
window if its Cardinal would stop when you log out, with a button that puts
it right. On any other computer, such as a laptop, nothing is said.

To see for yourself, with the switch on:

1. Log out of this computer altogether: every session of yours, SSH too.
2. Wait two minutes. On another of your devices, `cardinal2 devices` shows
   this one online.
3. Restart the computer and do not sign in. After a few minutes the other
   device shows it online again.

## Several people on one computer

Each person installs Cardinal in their own login and has their own service,
data, folder and windows. Nothing needs setting: a service that finds its
port taken goes to the next free one and keeps it. Install the second
person's while the first person's is running. Otherwise both begin with the
same port, and the one that starts later moves; if a router forwards that
port to this computer, the forward then leads to the other person's.

What each keeps is in folders only their own account can open, and on Linux
a running service answers only programs of the login it runs in. That stops
another login, and a slip with `sudo`: `sudo cardinal2 status` says that
Cardinal belongs to your own login. It does not keep an administrator of the
computer out. Whoever may use `sudo` there can become any of you, and can
read all of it.

## Updating

```sh
cardinal2 update --check     # is there a release after this one?
cardinal2 update             # install it
cardinal2 update --from https://RELEASES     # or a directory
```

`cardinal2 update`:

1. fetches `manifest` and `manifest.sig` from the source and verifies the
   signature against the release key compiled into your binary, and
   `manifest.sig2` against the second, where it has one; anything
   unsigned, tampered with, or signed by another key is refused;
2. refuses to go to an earlier version (which would let someone replay an
   old, vulnerable release) unless you set `CARDINAL2_ALLOW_DOWNGRADE=1`;
3. downloads the binary for your machine and checks its size and BLAKE3 and
   SHA-256 hashes against the signed manifest, then checks that it runs and
   reports the expected version, all before touching the installed one;
4. swaps it in atomically, keeping the old one as `cardinal2.previous`;
5. if the service was running, restarts it and waits until it answers
   (at most 60 seconds; `CARDINAL2_HEALTH_TIMEOUT` changes this). If it
   stops before that, the previous binary is put back, the service is
   restarted on it, and the command fails saying so. Look at
   `journalctl --user -u cardinal2` to see why the new version failed.
   One that still runs and has not answered is kept, and the command says
   so: it may be waiting for your keyring to be unlocked.

The service also looks once a day (and at each start) for a release after
the one installed, and only says so in its log: it never installs one.
`auto_check = false` turns that off.

### Where updates come from

By default, `https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest`.
To use another, set it in `~/.config/cardinal2/config.toml`:

```toml
[update]
source = "https://RELEASES"      # or a directory
auto_check = true                # the service may tell you about new releases
```

The source is either an `https://` URL or a local directory; plain `http://`
is refused except for `localhost`. With no source configured, a development
build (version `X.Y.Z-dev.N`) reads `~/.local/share/cardinal2-dev-releases`,
where `scripts/dev-release.sh` publishes, and a regular build uses the
default above. `channel = "dev"` or `"stable"` overrides that choice.

## Version

```sh
cardinal2 version
```

prints the version, git commit, build date, target, and the fingerprint of
the release key it trusts, and of the second where it has one.

## Uninstalling

```sh
cardinal2 uninstall
```

stops and disables the service and removes the unit and binaries. Your data
and settings stay, so reinstalling picks up where you left off. It shows where
they are and asks before removing anything, so you can stop and choose
`--purge` instead. `--keep-data` skips the question, for scripts.

```sh
cardinal2 uninstall --purge
```

also deletes `~/.local/share/cardinal2` and `~/.config/cardinal2`, including
this device's keys. Anything not synced to another device is gone for good,
so it asks you to type `delete` on the terminal; there is no flag to skip
that. Neither touches 0.1.x's.

## Troubleshooting

- `systemctl --user status cardinal2` and `journalctl --user -u cardinal2 -e`
  show the service.
- "`systemctl --user` is not available": you are in a session without a user
  manager (e.g. `su`, some containers). Log in normally or enable lingering,
  then `systemctl --user daemon-reload && systemctl --user enable --now
  cardinal2.service`.
- Slow sync between two of your devices: `cardinal2 speedtest` measures the
  encrypted link to each of them (about 20 seconds per device, nothing
  written to disk). It shows what Cardinal can move, which is often less
  than the network can, since encrypting every packet takes processor
  time. To tell which is the limit, run `iperf3 -s` on one machine and
  `iperf3 -c <its address>` on the other: if iperf3 is much faster, the
  processor is the limit, not the network.
- To go back by hand after an update:
  `mv ~/.local/bin/cardinal2.previous ~/.local/bin/cardinal2 && systemctl --user restart cardinal2`.
