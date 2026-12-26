# Cardinal Node

An experimental implementation of the [Cardinal Core](https://github.com/cardinal-network-developers/cardinal-core)
specification. It is used to settle the specification, so for now it is
also the reference: where the two disagree, one of them is wrong, and
[DEVIATIONS.md](DEVIATIONS.md) records which.

**Status: alpha.** The cryptography has not been audited. Formats may change
between releases without migration. Keep other copies of anything you put
in it.

This is the 0.2 line, the service the Cardinal Contact apps run on. Its
command and service are `cardinal2`, and it installs beside Cardinal 0.1.x
(`cardinal`) and shares nothing with it: not its data, settings, folder,
port or updates. The two do not sync or connect; see
[docs/install.md](docs/install.md#beside-cardinal-01x).

## What works

One person, several Linux devices, one folder that is the same everywhere:

- `cardinal2 init` on the first device: no account, 24 recovery words.
- `cardinal2 pair` on a new device shows a code; type it on the first one.
- Files appear in `~/Cardinal Dev` on every device, fetched on demand, with
  history, restore, and conflict copies labeled by device.
- Devices on the same network find each other; others are added with
  `cardinal2 peer add host:7172`.
- A `.cardinalignore` file (gitignore syntax) lists paths that stay on
  the device where they are made, such as build output: they show in
  your folder there and are never synced. This node also keeps the lock
  and scratch files programs write on the device they are made on, as if
  a `.cardinalignore` at the top listed them: `.~lock.*#` (LibreOffice),
  `~$*` (Microsoft Office), `.*.swp` and `.*.swo` (vim), `.#*` (emacs),
  `.goutputstream-*` (GIO), `.DS_Store` and `Thumbs.db`. A `!` line in
  your own `.cardinalignore`, such as `!Thumbs.db`, syncs one again.
- Deleted files and old versions are kept 30 days so you can restore them
  (`cardinal2 history`, `cardinal2 restore`, `cardinal2 deleted`,
  `cardinal2 undelete`), in shared folders too, then freed. `cardinal2
  free-space` frees them now; `cardinal2 keep-old 90` or `forever` changes
  the period on a device.
- Several small devices can keep your files between them. A device that
  keeps files on demand (`cardinal2 retention on-demand`) also takes up
  copies of files that have too few, while it is plugged in and has room,
  and drops nothing of yours unless another device proves it has it.
  `cardinal2 copies 3` says how many copies you want; `cardinal2 status`
  says which are short.
- Lost your admin device? On any device you still have, your recovery
  words stand in for it: `cardinal2 remove-device <name>` removes the
  lost one, with `--lost` where somebody else could have used it, and
  `cardinal2 pair <code> --admin` (with `cardinal2 pair` on the new
  device, which is told it joins as an admin device) adds an admin
  device in its place. Each asks for the words, uses them once, and
  keeps nothing. `cardinal2 recovery check` checks the words you wrote
  down.
- Lost every device? On a device that stays on, `cardinal2 host --address
  <host:port>` keeps a full copy of your files and shows what to add to
  your recovery sheet (`cardinal2 recovery sheet` shows it again). On a new
  device, `cardinal2 recovery restore --host <address> --key <key>` asks for
  the 24 words and brings everything back. Old versions follow that
  device's `cardinal2 keep-old`.
- No host either? Anyone who has you as a contact can help you back with your
  words. Sure that it is you, they run `cardinal2 recovery help-back <you>`,
  which shows a code; on the new device you run `cardinal2 recovery restore
  --code <code>`. They may be in another town, as long as they have a host or
  a friend hosts them; otherwise the two devices have to be near each other,
  and the command says which it is. If they store things for you, or know a host of yours,
  everything comes back. If not, and none of your devices is left
  (`--all-gone`), you are still you: a new account is started, and your
  conversation with them and the groups you share come back. Your own files
  and your list of people do not, unless a device that has them turns up.
- Away from home, or behind a router? Devices talk over UDP, and help each
  other: any of them connected to two others can introduce them, even when
  they move, and they usually connect straight through their routers. If they
  cannot, it passes their traffic along, encrypted, unless it is on battery. A
  device coming back needs to reach just one of them, so at least one should
  be reachable from outside: forward port 7172, UDP and TCP, to your
  always-on device.

- Two people can connect and talk: `cardinal2 invite` makes an invitation and
  `cardinal2 accept <invitation>` uses it, then `cardinal2 say <name> <text>`
  and `cardinal2 messages <name>`. Your devices connect directly only to people
  you trust who trust you back: `cardinal2 contact <name> hosts-only` stops
  that without telling them, `--hosts-only` on `invite` or `accept` starts that
  way, and `cardinal2 contact <name> refuse` ends everything with someone and
  hides them.
- With a host, people who are not connected still reach each other: a message
  waits in the other person's mailbox on their host. A person with no host of
  their own fetches from the other's every few minutes, and can send up to about
  400 characters that way.

Not yet: hosts run by others. The command line is for Linux; Cardinal
Contact runs the service on Windows and Android too. [PLAN.md](PLAN.md)
has the order of work.

## Install

Linux with FUSE 3 (`sudo apt install fuse3`) and a systemd user session;
older systems, such as a Synology NAS, get a static build. To import a
recipe or a pattern from a PDF it needs `poppler-utils` too. No root needed:

```sh
curl -fsSL https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest/install.sh | sh
```

It installs `~/.local/bin/cardinal2` and starts the user service
`cardinal2.service`; your files appear in `~/Cardinal Dev`. `cardinal2
update` fetches, verifies, and installs the next release from the same
place, and rolls back if it fails to start. See
[docs/install.md](docs/install.md).

`install.sh` cannot check signatures itself. When it finishes it prints the
release key fingerprint compiled into the binary, which must be:

```text
95de 38c6 bde1 41e5 8c3e fc4d dfb6 b262
```

(0.1.x's key is another; this line never takes it.)

## Build

```sh
cargo build --release
cargo test --workspace
```

`scripts/test-tier` runs the tests by tier, test binaries side by side:
`quick` on every edit, `branch <area>` before merging (for example
`branch groups`), and `release` once per release candidate, where a test
that cannot run fails instead of skipping. `tests/tiers.txt` gives each
test binary its tier and areas; `scripts/test-tier --help` says more.

Releasing is described in [docs/releasing.md](docs/releasing.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Contributions are accepted under
the same terms; see [CONTRIBUTING.md](CONTRIBUTING.md).
