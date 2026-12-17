#!/usr/bin/env bash
# The keychain, end to end: the `kagi` applet and an application that includes
# the `kagi_secrets` stack, each run a process of its own over one data
# directory. Pins what is stored, what is refused, and that no value reaches
# the disk in the clear. Wired as `[ci.test] scripts` in fluxor.toml.
set -euo pipefail
cd "$(dirname "$0")/.."
FLUXOR="${FLUXOR_BIN:-fluxor}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export XDG_DATA_HOME="$work/data" XDG_STATE_HOME="$work/state"
export FLUXOR_APPLETS="$work/applets.toml"
# A root of this run's own: the account's is never touched.
FLUXOR_SEAL_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export FLUXOR_SEAL_KEY

fail() { echo "keychain-e2e: $*" >&2; exit 1; }
"$FLUXOR" install packaging/applet/kagi/workload.toml --name kagi >&2
"$FLUXOR" install tests/fixtures/keychain_app/workload.toml --name keychain-app >&2
kagi() { "$FLUXOR" exec kagi -- "$@" </dev/null; }
app() { "$FLUXOR" exec keychain-app -- "$@" </dev/null; }

# is <what> <expected> <actual>
is() { [ "$2" = "$3" ] || fail "$1: expected '$2', got '$3'"; }
# refused <status> <text on stderr> <command …>
refused() {
  local want="$1" text="$2" rc=0
  shift 2
  "$@" >"$work/out" 2>"$work/err" || rc=$?
  is "status of '$*'" "$want" "$rc"
  grep -q -- "$text" "$work/err" || fail "'$*' did not say '$text': $(cat "$work/err")"
  [ ! -s "$work/out" ] || fail "'$*' was refused and printed: $(cat "$work/out")"
}

pass="pw-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# ── The person's tool ──────────────────────────────────────────────────
kagi store mail/work host=smtp.example.com port=465 username=me "password=$pass"
is "a plain field" "smtp.example.com" "$(kagi get mail/work.host)"
refused 1 "is secret" kagi get mail/work.password
is "a revealed field" "$pass" "$(kagi get mail/work.password --reveal)"
is "the whole item" "host=smtp.example.com port=465 username=me password (secret)" \
  "$(kagi get mail/work | paste -sd' ')"
refused 1 "no such item" kagi get mail/absent
refused 2 "lower case" kagi store Mail/Work x
refused 2 "no command" kagi frobnicate

# A field set again replaces that field and keeps the rest.
kagi store mail/work port=587
is "a replaced field" "587" "$(kagi get mail/work.port)"
is "a kept field" "$pass" "$(kagi get mail/work.password --reveal)"

# A lone value, one with an `=` in it, one line and a whole file.
kagi store api-key "$pass"
is "a lone value" "$pass" "$(kagi get api-key --reveal)"
kagi store api-key.value "abc=="
is "a value with =" "abc==" "$(kagi get api-key --reveal)"
printf '%s\nrest\n' "$pass" | "$FLUXOR" exec kagi -- store piped
is "one line" "$pass" "$(kagi get piped --reveal)"
printf 'line one\nline two\n' >"$work/pem"
"$FLUXOR" exec kagi -- store pem @- <"$work/pem"
kagi get pem --reveal | cmp - "$work/pem" || fail "a whole file did not come back"
refused 2 "no value was given" kagi store nothing

# At a terminal the value is never echoed.
if command -v script >/dev/null; then
  printf '%s\r' "$pass" |
    script -qec "'$FLUXOR' exec kagi -- store typed" "$work/tty" >/dev/null
  grep -q "typed value:" "$work/tty" || fail "no prompt: $(cat "$work/tty")"
  is "a typed value" "$pass" "$(kagi get typed --reveal)"
fi

is "the list" "api-key mail/work pem piped" \
  "$(kagi list | grep -v '^typed$' | sort | paste -sd' ')"
is "a listed prefix" "mail/work" "$(kagi list mail/)"

# ── An application ─────────────────────────────────────────────────────
app store keychain-app/token "$pass"
is "its own item, in another run" "$pass" "$(app get keychain-app/token --reveal)"
is "what it lists" "keychain-app/token" "$(app list)"
is "the person reads it too" "$pass" "$(kagi get keychain-app/token --reveal)"
refused 1 "not allowed" app get mail/work.host
refused 1 "not allowed" app get mail/absent.host
refused 1 "not allowed" app store mail/work host=elsewhere.example.com
refused 1 "not allowed" app rm mail/work
refused 1 "not allowed" app allow keychain-app mail/work

kagi allow keychain-app mail/work
is "an allowed item" "$pass" "$(app get mail/work.password --reveal)"
refused 1 "not allowed" app store mail/work host=elsewhere.example.com
kagi deny keychain-app mail/work
refused 1 "not allowed" app get mail/work.host
is "unchanged by the refusals" "smtp.example.com" "$(kagi get mail/work.host)"

# ── What is on the disk ────────────────────────────────────────────────
items="$XDG_DATA_HOME/kagi"
if grep -rqF -- "$pass" "$work/data" "$work/state" "$work/applets.toml"; then
  fail "a value is on the disk in the clear"
fi
is "files readable by others" "" "$(find "$items" -type f -perm /077)"
is "the directory's mode" "700" "$(stat -c %a "$items")"
is "leftover temporary files" "" "$(find "$items" -name '*~*')"

# A changed byte, another item's file, and another root do not open.
cp "$items/api-key" "$work/kept"
printf '\x00' | dd of="$items/api-key" bs=1 seek=40 conv=notrunc status=none
cmp -s "$items/api-key" "$work/kept" &&
  printf '\x01' | dd of="$items/api-key" bs=1 seek=40 conv=notrunc status=none
refused 1 "does not open" kagi get api-key --reveal
cp "$work/kept" "$items/api-key"
cp "$items/api-key" "$items/stolen"
refused 1 "does not open" kagi get stolen --reveal
rm "$items/stolen"
refused 1 "does not open" env FLUXOR_SEAL_KEY="$(printf '%064d' 7)" \
  "$FLUXOR" exec kagi -- get api-key --reveal

# ── Removal ────────────────────────────────────────────────────────────
kagi rm mail/work.port
refused 1 "no such item or field" kagi get mail/work.port
kagi rm api-key.value
refused 1 "no such item" kagi get api-key
[ ! -e "$items/api-key" ] || fail "an item with no fields was kept"
refused 1 "no such item" kagi rm api-key

# Two writers at once: one of them stands, whole.
kagi store race value=one & a=$!
kagi store race value=two & b=$!
wait "$a" && wait "$b"
case "$(kagi get race --reveal)" in
  one | two) ;;
  *) fail "two writers left neither's value" ;;
esac

echo "keychain-e2e: ok"
