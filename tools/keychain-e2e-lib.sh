# Shared by the keychain's end-to-end scripts, which source it from the
# project's root: a data directory of the run's own, and how a result is
# judged. Sets `work`, removed on exit, and `FLUXOR`.
FLUXOR="${FLUXOR_BIN:-fluxor}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Named before the data directory moves, which is where it is found.
export FLUXOR_STORE="${FLUXOR_STORE:-${XDG_DATA_HOME:-$HOME/.local/share}/fluxor/store}"
export XDG_DATA_HOME="$work/data" XDG_STATE_HOME="$work/state"
export FLUXOR_APPLETS="$work/applets.toml"
unset FLUXOR_SEAL_KEY

fail() { echo "$(basename "$0" .sh): $*" >&2; exit 1; }
random_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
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
