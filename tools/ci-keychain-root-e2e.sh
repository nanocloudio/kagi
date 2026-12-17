#!/usr/bin/env bash
# The keychain over an account's own root key, as `systemd-creds --user`
# keeps it: made, opened by later runs and by user services, lost, and
# recovered by its code. The root is one this run makes under a data
# directory of its own; the account's is never looked at. Needs systemd 256
# and a user service manager. Wired as `[ci.test] scripts` in fluxor.toml.
set -euo pipefail
cd "$(dirname "$0")/.."
. tools/keychain-e2e-lib.sh

if ! systemd-creds --help 2>/dev/null | grep -q -- --user ||
  ! systemctl --user show-environment >/dev/null 2>&1; then
  echo "keychain-root-e2e: skipped: needs systemd 256 and a user service manager"
  exit 0
fi

"$FLUXOR" install packaging/applet/kagi/workload.toml --name kagi >&2
kagi() { "$FLUXOR" exec kagi -- "$@" </dev/null; }
# The same command as a service: its own process, started by the user's
# service manager, with no terminal and nothing inherited from this shell.
service() {
  systemd-run --user --quiet --pipe --wait --collect --service-type=exec \
    --working-directory="$PWD" \
    --setenv=PATH="$PATH" --setenv=XDG_DATA_HOME="$XDG_DATA_HOME" \
    --setenv=XDG_STATE_HOME="$XDG_STATE_HOME" --setenv=FLUXOR_STORE="$FLUXOR_STORE" \
    --setenv=FLUXOR_APPLETS="$FLUXOR_APPLETS" \
    "$(command -v "$FLUXOR")" exec kagi -- "$@" </dev/null
}
root="$XDG_DATA_HOME/fluxor/root.cred"
pass="pw-$(random_hex 9)"

# ── No root yet ────────────────────────────────────────────────────────
refused 1 "fluxor vault init" kagi store mail/work "password=$pass"
refused 1 "fluxor vault init" service store mail/work "password=$pass"
[ ! -e "$root" ] || fail "a run with nobody at a terminal made a root"

# ── Made, and opened by every later run ────────────────────────────────
code="$("$FLUXOR" vault init | sed -n 's/^Recovery code, shown this once: //p')"
[ -n "$code" ] || fail "no recovery code was shown"
kagi store mail/work host=smtp.example.com "password=$pass"
is "a later run" "$pass" "$(kagi get mail/work.password --reveal)"
is "a user service" "$pass" "$(service get mail/work.password --reveal)"
service store from/service "$pass" >/dev/null
is "what a service stored" "$pass" "$(kagi get from/service --reveal)"
if grep -rqF -e "$pass" -e "$code" "$work/data" "$work/state"; then
  fail "a value or the recovery code is on the disk in the clear"
fi

# ── Altered, absent, another's: never a new root in its place ──────────
cp "$root" "$work/root.kept"
head -c 100 "$work/root.kept" >"$root"
refused_run() {
  local rc=0
  "$@" >"$work/out" 2>"$work/err" || rc=$?
  [ "$rc" -ne 0 ] || fail "'$*' ran with $what"
  ! grep -qF -- "$pass" "$work/out" || fail "'$*' printed a value with $what"
}
what="an altered root"
refused_run kagi get mail/work.password --reveal
grep -q "does not open" "$work/err" || fail "an altered root was not named: $(cat "$work/err")"
refused_run service get mail/work.password --reveal
is "the altered root, left as it was" 100 "$(stat -c %s "$root")"

# ── Recovered by its code ──────────────────────────────────────────────
what="a wrong recovery code"
refused_run "$FLUXOR" vault recover <<<"0000-0000-0000-0000-0000-0000-0000-0000"
rm "$root"
refused 1 "fluxor vault init" kagi get mail/work.password --reveal
"$FLUXOR" vault recover <<<"$code" >/dev/null
is "after recovery" "$pass" "$(kagi get mail/work.password --reveal)"
is "after recovery, in a service" "$pass" "$(service get mail/work.password --reveal)"

# A root made anew opens nothing sealed under the one before.
rm -r "$XDG_DATA_HOME/fluxor"
"$FLUXOR" vault init >/dev/null
refused 1 "does not open" kagi get mail/work.password --reveal

echo "keychain-root-e2e: ok"
