#!/usr/bin/env bash
# End-to-end test of release -> install -> update -> rollback -> uninstall.
#
# Everything happens under a temporary HOME with a throwaway release key and
# stub `systemctl`/`loginctl` first on PATH, so the real user session, the
# real ~/.local, and the real release key are never touched.
#
# The 2 line's names throughout: the command `cardinal2`, its unit
# `cardinal2.service`, its data `~/.local/share/cardinal2` and dev source
# `~/.local/share/cardinal2-dev-releases`.
#
# By default it ships the `cardinal-deploy` stand-in front end (deployment
# commands only, under the name `cardinal2`). For the full CLI, run with
# E2E_PACKAGE=cardinal E2E_BIN=cardinal2.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
t="$(mktemp -d "${TMPDIR:-/tmp}/cardinal2-e2e.XXXXXX")"
trap 'rm -rf "$t"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { printf '\n=== %s\n' "$*" >&2; }

# Builds keep the real HOME (cargo and rustup live there) but use their own
# target directory, since the embedded key differs from a normal build.
export CARGO_TARGET_DIR="${E2E_TARGET_DIR:-$repo/target/e2e}"
export CARDINAL2_RELEASE_KEY="$t/key/release.key"
export CARDINAL2_RELEASE_PUBKEY_FILE="$t/key/release-key.pub"
export CARDINAL2_RELEASE_NEW_KEY=1
export CARDINAL2_RELEASE_KEY_2="$t/key/release-2.key"
# none yet: made below, after the first release
export CARDINAL2_RELEASE_PUBKEY_2_FILE=
export CARDINAL2_RELEASE_PACKAGE="${E2E_PACKAGE:-cardinal-update}"
export CARDINAL2_RELEASE_BIN="${E2E_BIN:-cardinal-deploy}"
export CARDINAL2_RELEASE_TARGETS=x86_64-unknown-linux-gnu

home="$t/home"
devdir="$home/.local/share/cardinal2-dev-releases"
mkdir -p "$home" "$t/stub"

v0=0.2.0-dev.0 v1=0.2.0-dev.1 v2=0.2.0-dev.2 v3=0.2.0-dev.3
step "building dev release $v0, from before there was a second release key"
CARDINAL2_DEV_VERSION=$v0 CARDINAL2_DEV_RELEASES="$t/rel0" "$repo/scripts/dev-release.sh"
[ ! -e "$t/rel0/manifest.sig2" ] || fail "a second signature with no second key"

step "making the second release key"
export CARDINAL2_RELEASE_PUBKEY_2_FILE="$t/key/release-key-2.pub"
"$repo/scripts/release.sh" --make-key-2
[ "$(stat -c %a "$t/key/release-2.key")" = 600 ] || fail "the second secret key is readable by others"
if "$repo/scripts/release.sh" --make-key-2 2>/dev/null; then fail "made the second key twice"; fi
mv "$t/key/release-2.key" "$t/key/away"
if CARDINAL2_DEV_VERSION=$v1 CARDINAL2_DEV_RELEASES="$t/none" "$repo/scripts/dev-release.sh" 2>"$t/err"; then
    fail "released without the second secret key"
fi
grep -q "second secret key" "$t/err" || fail "no word on the missing second key"
mv "$t/key/away" "$t/key/release-2.key"

step "building dev releases $v1, $v2 (healthy) and $v3 (fails health check)"
CARDINAL2_DEV_VERSION=$v1 CARDINAL2_DEV_RELEASES="$t/rel1" "$repo/scripts/dev-release.sh"
CARDINAL2_DEV_VERSION=$v2 CARDINAL2_DEV_RELEASES="$devdir" "$repo/scripts/dev-release.sh"
CARDINAL2_DEV_VERSION=$v3 CARDINAL2_DEV_RELEASES="$t/rel3" "$repo/scripts/dev-release.sh"
[ -f "$devdir/manifest" ] && [ -f "$devdir/manifest.sig" ] || fail "dev release not published"
[ -f "$devdir/manifest.sig2" ] || fail "dev release published without its second signature"
[ -f "$devdir/cardinal2-$v2-x86_64-unknown-linux-gnu" ] || fail "dev release published without its binary"
[ -f "$devdir/$v2/install.sh" ] || fail "release.sh left install.sh out of the release"

# Stub systemctl: logs calls; the service is "failed" while the installed
# binary is $v3 and "active" otherwise.
cat >"$t/stub/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >>"$t/systemctl.log"
[ "\$1" = --user ] || { echo "stub: refusing non --user call" >&2; exit 1; }
case "\$2" in
  is-active)
    v=\$("$home/.local/bin/cardinal2" version 2>/dev/null | head -n1)
    if [ "\$v" = "cardinal2 $v3" ]; then echo failed; exit 3; fi
    echo active ;;
esac
exit 0
EOF
printf '#!/bin/sh\necho no\n' >"$t/stub/loginctl"
chmod +x "$t/stub/systemctl" "$t/stub/loginctl"

# Run as the fake user: temp HOME, no inherited XDG overrides, stubs first.
as_user() {
    env -u XDG_DATA_HOME -u XDG_CONFIG_HOME -u XDG_BIN_HOME -u XDG_STATE_HOME \
        -u CARDINAL2_ALLOW_DOWNGRADE \
        HOME="$home" PATH="$t/stub:$home/.local/bin:/usr/bin:/bin" \
        CARDINAL2_HEALTH_TIMEOUT=3 "$@"
}
installed_version() { as_user "$home/.local/bin/cardinal2" version | head -n1; }

step "install $v0, which has only the first key, and update it to $v1, which has both"
as_user "$t/rel0/cardinal2-$v0-x86_64-unknown-linux-gnu" install
[ "$(installed_version)" = "cardinal2 $v0" ] || fail "install: got $(installed_version)"
as_user cardinal2 version | grep -q "^release key 2:" && fail "$v0 has a second key"
as_user cardinal2 update --from "$t/rel1"
[ "$(installed_version)" = "cardinal2 $v1" ] || fail "changeover: got $(installed_version)"
as_user cardinal2 version | grep -q "^release key 2:" || fail "$v1 has no second key"

step "$v1 refuses a release without the second signature, or with a bad one"
cp -r "$devdir" "$t/half"
rm "$t/half/manifest.sig2"
if as_user cardinal2 update --from "$t/half" 2>"$t/err"; then fail "took one signature"; fi
grep -q "needs a second signature" "$t/err" || fail "no word on the second signature"
cp "$t/rel3/manifest.sig2" "$t/half/manifest.sig2"
if as_user cardinal2 update --from "$t/half" 2>"$t/err"; then fail "took another release's second signature"; fi
grep -q "second signature is not valid" "$t/err" || fail "no word on the bad second signature"
[ "$(installed_version)" = "cardinal2 $v1" ] || fail "a refused release changed the binary"
as_user cardinal2 uninstall --keep-data

step "install $v1 from its release directory"
art1="$t/rel1/cardinal2-$v1-x86_64-unknown-linux-gnu"
as_user "$art1" install
[ "$(installed_version)" = "cardinal2 $v1" ] || fail "install: got $(installed_version)"
[ -f "$home/.config/systemd/user/cardinal2.service" ] || fail "unit not written"
grep -q "enable cardinal2.service" "$t/systemctl.log" || fail "unit not enabled"
as_user "$art1" install || fail "second install not idempotent"

step "check, then update to $v2 from the default dev source"
as_user cardinal2 update --check | grep -q "$v2" || fail "check did not report $v2"
[ "$(installed_version)" = "cardinal2 $v1" ] || fail "check changed the binary"
: >"$t/systemctl.log"
as_user cardinal2 update
[ "$(installed_version)" = "cardinal2 $v2" ] || fail "update: got $(installed_version)"
[ "$(as_user "$home/.local/bin/cardinal2.previous" version | head -n1)" = "cardinal2 $v1" ] \
    || fail "previous binary not kept"
grep -q "restart cardinal2.service" "$t/systemctl.log" || fail "service not restarted"
as_user cardinal2 update | grep -q "up to date" || fail "second update not a no-op"

step "update to $v3, whose service fails: expect rollback"
if as_user cardinal2 update --from "$t/rel3" 2>"$t/err"; then
    fail "update to a failing release succeeded"
fi
cat "$t/err" >&2
grep -q "Rolled back to $v2" "$t/err" || fail "no rollback message"
grep -q 'journalctl --user -u cardinal2`' "$t/err" || fail "the rollback names another log than the 2 line's"
[ "$(installed_version)" = "cardinal2 $v2" ] || fail "rollback: got $(installed_version)"

step "refuse a downgrade to $v1; allow it when forced"
if as_user cardinal2 update --from "$t/rel1" 2>"$t/err"; then
    fail "downgrade was allowed"
fi
grep -q "refusing to downgrade" "$t/err" || fail "no downgrade message"
as_user env CARDINAL2_ALLOW_DOWNGRADE=1 cardinal2 update --from "$t/rel1"
[ "$(installed_version)" = "cardinal2 $v1" ] || fail "forced downgrade: got $(installed_version)"

step "reject a tampered release"
cp -r "$devdir" "$t/tampered"
sed -i "s/$v2/0.2.0-dev.9/" "$t/tampered/manifest"
if as_user cardinal2 update --from "$t/tampered" 2>"$t/err"; then
    fail "tampered manifest accepted"
fi
grep -q "signature" "$t/err" || fail "no signature error"
[ "$(installed_version)" = "cardinal2 $v1" ] || fail "tampering changed the binary"

step "install.sh from a local directory"
as_user cardinal2 uninstall --keep-data
as_user sh "$repo/install.sh" "$devdir" </dev/null
[ "$(installed_version)" = "cardinal2 $v2" ] || fail "install.sh: got $(installed_version)"

step "uninstall keeps data; without a terminal only --keep-data goes ahead"
mkdir -p "$home/.local/share/cardinal2"
echo precious >"$home/.local/share/cardinal2/keys"
if as_user setsid -w cardinal2 uninstall --purge </dev/null 2>/dev/null; then
    fail "purge ran without confirmation"
fi
[ -x "$home/.local/bin/cardinal2" ] || fail "refused purge removed the binary"
if as_user setsid -w cardinal2 uninstall </dev/null 2>/dev/null; then
    fail "uninstall ran without asking"
fi
[ -x "$home/.local/bin/cardinal2" ] || fail "unanswered uninstall removed the binary"
as_user "$home/.local/bin/cardinal2" uninstall --keep-data
[ ! -e "$home/.local/bin/cardinal2" ] || fail "binary not removed"
[ ! -e "$home/.config/systemd/user/cardinal2.service" ] || fail "unit not removed"
[ -f "$home/.local/share/cardinal2/keys" ] || fail "data was removed"

printf '\nPASS: end-to-end install/update/rollback/uninstall\n' >&2
