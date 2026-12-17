#!/usr/bin/env bash
# The keychain as a board composes it, end to end: the items on a FAT32
# volume the graph itself lays down and serves, under a name and a directory
# the graph states. The same modules as on a board, over a disk image, so
# `fsck` can judge the volume. Wired as `[ci.test] scripts` in fluxor.toml.
set -euo pipefail
cd "$(dirname "$0")/.."
. tools/keychain-e2e-lib.sh
FLUXOR_SEAL_KEY="$(random_hex 32)"
export FLUXOR_SEAL_KEY

image="$XDG_DATA_HOME/keychain-board/disk.img"
mkdir -p "$(dirname "$image")"
truncate -s 64M "$image"
"$FLUXOR" install tests/fixtures/keychain_board/workload.toml --name board >&2
board() { "$FLUXOR" exec board -- "$@" </dev/null; }
sound() {
  fsck.fat -n "$image" >"$work/fsck" 2>&1 || true
  # A process that ends leaves its volume marked in use, as a power cut does.
  if grep -vE '^(fsck.fat |Dirty bit is set|  ?Automatically removing dirty bit|Free cluster summary|  Auto-correcting|.*: [0-9]+ files|Leaving filesystem unchanged|$)' "$work/fsck"; then
    fail "the volume is not sound $1"
  fi
}

pass="pw-$(random_hex 9)"

# ── A blank disk, then one run after another ───────────────────────────
board store board/mail host=smtp.example.com username=me "password=$pass"
is "a plain field, in another run" "smtp.example.com" "$(board get board/mail.host)"
is "a revealed field" "$pass" "$(board get board/mail.password --reveal)"
board store board/mail port=587
is "a replaced item's new field" "587" "$(board get board/mail.port)"
is "a replaced item's old field" "$pass" "$(board get board/mail.password --reveal)"
board store board/plain "$pass"
is "the list" "board/mail board/plain" "$(board list | sort | paste -sd' ')"
sound "after its first items"

# ── What is refused ────────────────────────────────────────────────────
refused 1 "not allowed" board get mail/work
refused 1 "not allowed" board store mail/work x=y
refused 1 "does not open" env FLUXOR_SEAL_KEY="$(printf '%064d' 7)" \
  "$FLUXOR" exec board -- get board/plain --reveal
is "unchanged by the refusals" "$pass" "$(board get board/plain --reveal)"

# The longest name the volume takes with a temporary's suffix behind it, and
# one past it.
long="board/$(printf 'n%.0s' {1..49})"
board store "$long" "$pass"
is "a long name" "$pass" "$(board get "$long" --reveal)"
is "a long name listed" "$long" "$(board list board/n)"
refused 1 "no room for a name" board store "${long}n" "$pass"
board rm "$long"

# ── More items than one cluster of the directory names ─────────────────
for i in $(seq 1 45); do
  board store "board/account-number-$i" "v$i"
done
is "many items" 47 "$(board list | wc -l)"
for i in 1 22 45; do
  is "item $i of many" "v$i" "$(board get "board/account-number-$i" --reveal)"
done
board rm board/account-number-22
refused 1 "no such item" board get board/account-number-22
is "one fewer" 46 "$(board list | wc -l)"
sound "after many items"

# ── What is on the disk ────────────────────────────────────────────────
if grep -qF -- "$pass" "$image"; then
  fail "a value is on the disk in the clear"
fi
if mdir -i "$image" -b ::/kagi | grep -q '~[0-9a-f]\{8\}$'; then
  fail "a temporary file was left"
fi

echo "keychain-board-e2e: ok"
