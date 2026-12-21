//! Admission: may this presenter mint, and for whom?
//!
//! One question, answered once, for whoever asks. A typed operation: a
//! PROVIDER of the workspace exchange contract on `request_in` /
//! `response_out` (`typed_exchange.rs`; byte layouts in
//! `docs/architecture/typed-operations.md`). A caller's request body is a
//! `MSG_ADMIT_REQ` with the credential and DPoP proof it received and the
//! request they are bound to; the answer body is a `MSG_ADMIT_RESP` with
//! either a typed refusal or the subject, device and key binding the
//! credential ESTABLISHED. A `MSG_GRANT_REQ` admits and then mints, through
//! `token_mint` on `mint_out` / `mint_in` (this module is that exchange's
//! REQUESTER), and is answered `MSG_GRANT_RESP`. Every verdict, refusals
//! included, is a 200 exchange.
//!
//! Admission is three facts, in this order:
//!
//! 1. The presenter holds a device certificate this issuer signed, it is
//!    inside its window, and the DPoP proof is bound to this request and
//!    signed by the key the certificate names (`device_auth`).
//! 2. The ledger holds that device.
//! 3. The ledger does not hold it as revoked.
//!
//! The third is why minting talks to the ledger at all. The short-lived
//! credential model only bounds exposure after a revocation if the issuer
//! refuses to keep issuing — a relying party validating locally cannot know
//! what the issuer has since been told.
//!
//! # Why this is a module and not a function inside the endpoint
//!
//! These three facts were implemented inline in `token_endpoint`, where
//! they were correct and tested. Separating them is not a correctness fix;
//! it is a scope fix. Admission is a POLICY about who may hold a
//! credential, and it was living inside an HTTP transport — so it could
//! only ever be asked over HTTP, could only be tested through HTTP, and a
//! second thing needing the same decision would have had to reimplement it
//! or route through a web server to reach it.
//!
//! **Nothing in the request names a subject, an audience or a key
//! binding.** A caller that could suggest them would be choosing what it is
//! asking permission for; the answer is derived from the credential and the
//! ledger, and the wire has no field to suggest it in.
//!
//! # Why the refusals are typed
//!
//! `admit_err` says what was actually refused. A caller maps those to
//! whatever its own protocol says, and the REASON is not something it
//! should have to infer from a boolean. `STATE_UNAVAILABLE` and `NO_CLOCK`
//! in particular are not refusals of the presenter at all — nothing looked
//! at them — and a caller reporting those as "your credential was rejected"
//! would send an operator hunting a credential that was fine.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ed25519 references Sha512 (sha384.rs) and helpers from p256.rs, and p256
// pulls in hmac + both hash widths, so the include set is the full chain.
use fluxor_sdk::crypto::ed25519::*;
use fluxor_sdk::crypto::hmac::*;
use fluxor_sdk::crypto::p256::*;
use fluxor_sdk::crypto::sha256::*;
// ml_dsa.rs needs sha3.rs's SHAKE in scope; sdk_bridge.rs needs both, plus
// ed25519.rs. Order matters for all four.
use fluxor_sdk::crypto::ml_dsa::*;
include!("../../common/sdk_bridge.rs");

#[path = "../../common/auth_wire.rs"]
pub mod auth_wire;
#[path = "../../common/b64.rs"]
pub mod b64;
#[path = "../../common/chan.rs"]
pub mod chan;
#[path = "../../common/device_auth.rs"]
pub mod device_auth;
#[path = "../../common/dpop.rs"]
pub mod dpop;
#[path = "../../common/jose.rs"]
pub mod jose;
#[path = "../../common/jwk.rs"]
pub mod jwk;
#[path = "../../common/state_wire.rs"]
pub mod state_wire;
#[path = "../../common/time_policy.rs"]
pub mod time_policy;
#[path = "../../common/totp.rs"]
pub mod totp;
#[path = "../../common/typed_exchange.rs"]
pub mod typed_exchange;
#[path = "../../common/verify_keyset.rs"]
pub mod verify_keyset;

use abi::contracts::exchange::{self as x, Collector, ExchangeId};
use abi::contracts::exchange_http::{self as http, Http};
use typed_exchange::Answer;

/// Requests awaiting a ledger answer.
///
/// Small on purpose. Each entry is one caller blocked on one ledger round
/// trip, and a deployment with more than this many in flight is not keeping
/// up — refusing is a truer answer than a queue that grows.
const MAX_IN_FLIGHT: usize = 8;

/// Longest subject or device id carried back.
const MAX_FIELD: usize = 256;

/// Exchanges collected at once.
const MAX_EXCHANGES: usize = 4;
/// Longest target and header block held. Neither is read; they are bounded
/// so the module can sit behind an HTTP route as well as a pipeline.
const MAX_TARGET: usize = 256;
const MAX_META: usize = 1024;
/// Longest request body: one `MSG_ADMIT_REQ` or `MSG_GRANT_REQ` envelope,
/// which carries two compact JWSs.
const MAX_REQUEST: usize = 4096 + auth_wire::ENVELOPE;

/// This module's client id on the ledger's shared reply port.
const STATE_CLIENT: u8 = 6;

/// How long a DPoP proof stays fresh.
///
/// A proof's `jti` is remembered for exactly as long as `check_proof` would
/// still accept it — until `iat` plus this window (`replayable_until`), which
/// `device_auth` hands the replay record — so the record neither leaves a
/// replayable gap nor holds a slot for a proof that is already refused.
const PROOF_WINDOW_SECS: u64 = 300;

/// The `Sha256Fn` shape the fragments take, over the SDK's hasher.
fn sha256_into(data: &[u8], out: &mut [u8; 32]) {
    *out = sha256(data);
}

const VERIFIERS: device_auth::Verifiers = device_auth::Verifiers {
    sha256: sha256_into,
    ecdsa_verify,
    ed25519_verify: ed25519_verify_slice,
    ml_dsa_verify: ml_dsa_verify_suite,
};

/// The windows a device certificate is admitted under, and the credential
/// kind this module accepts. `dc+jwt` and nothing else: an access token
/// presented here would be a token minting a token.
const POLICY: device_auth::Policy = device_auth::Policy {
    proof_max_age_secs: PROOF_WINDOW_SECS,
    clock_skew_secs: 60,
    expected_cty: Some(b"dc+jwt"),
};

/// One request waiting on the ledger.
#[derive(Clone, Copy)]
struct Pending {
    live: bool,
    /// The CALLER's exchange, which the answer is written on. Distinct from
    /// the ledger correlation below — conflating them is how a reply gets
    /// matched to the wrong request.
    caller: ExchangeId,
    /// The correlation the ledger will answer with.
    state_corr: u32,
    /// True for a GRANT (admit-and-mint); false for a bare admit. Decides
    /// whether a success mints or answers, and whether refusals frame as
    /// GrantResponse or AdmitResponse.
    grant: bool,
    /// The exchange this module opened with the MINT — a THIRD id space
    /// (caller / ledger / mint), matched only while `awaiting_mint`, because
    /// conflating any two is how a reply lands on the wrong request.
    mint: ExchangeId,
    /// Set once the MintRequest is out; the entry now awaits `in_mint`.
    awaiting_mint: bool,
    sub: [u8; MAX_FIELD],
    sub_len: u16,
    device_id: [u8; MAX_FIELD],
    device_id_len: u16,
    jkt: [u8; 43],
    /// What the presenter proved, assembled here because this is the only
    /// stage that sees both halves: the enrolment facts the ledger record
    /// carries, and the possession proof in the request in front of it.
    evidence: auth_wire::assurance::EvidenceWire,
    /// Which round trip this entry is waiting on.
    stage: u8,
    /// The proof's replay identifier, base64url, as the ledger files it.
    replay_key: [u8; 43],
    replay_key_len: u8,
    /// The one-time code presented, if any. Checked against the device
    /// record when it comes back, because that is where the authenticator
    /// lives.
    otp: [u8; MAX_OTP],
    otp_len: u8,
    /// When the possession proof was verified — the token's `auth_time`.
    ///
    /// Taken at verification rather than when the ledger answers: the round
    /// trip is not part of the authentication, and a busy ledger must not
    /// make a token look freshly authenticated later than it was.
    proved_at: u64,
}

impl Pending {
    const fn zero() -> Self {
        Self {
            live: false,
            caller: ExchangeId::NONE,
            state_corr: 0,
            grant: false,
            mint: ExchangeId::NONE,
            awaiting_mint: false,
            sub: [0; MAX_FIELD],
            sub_len: 0,
            device_id: [0; MAX_FIELD],
            device_id_len: 0,
            jkt: [0; 43],
            evidence: auth_wire::assurance::EvidenceWire {
                methods: 0,
                key_binding: 0,
                flags: 0,
                auth_time: 0,
            },
            stage: STAGE_CLAIM_PROOF,
            replay_key: [0; 43],
            replay_key_len: 0,
            otp: [0; MAX_OTP],
            otp_len: 0,
            proved_at: 0,
        }
    }
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_requests: i32,   // in[0]:  ExchangeRequest: MSG_ADMIT_REQ / MSG_GRANT_REQ
    out_replies: i32,   // out[0]: ExchangeResponse: MSG_ADMIT_RESP / MSG_GRANT_RESP
    in_verify_key: i32, // in[1]:  MSG_KEY_ADD
    out_state: i32,     // out[1]: state requests
    in_state: i32,      // in[2]:  state replies
    out_mint: i32,      // out[2]: ExchangeRequest to token_mint (grant mode)
    in_mint: i32,       // in[3]:  ExchangeResponse from token_mint (grant mode)

    /// Monotonic; the correlation the ledger answers with.
    next_corr: u32,
    /// Monotonic; numbers the exchanges this module opens with the mint.
    next_mint: u64,
    /// The mint reported its link DOWN and has not reported it UP. Every
    /// call open at DOWN is unknowable and answered MINT_FAILED; a grant
    /// arriving before UP is refused the same way rather than sent to be
    /// dropped.
    mint_down: bool,

    /// Grant-mode policy, all deployment params never client-supplied — a
    /// client presents only its credential, so it can widen nothing.
    /// `token_mint` signs `aud`/`scope`/`ttl` VERBATIM (it is the signer,
    /// not the authority), so the ONLY safe place for them is here.
    iss: [u8; MAX_FIELD],
    iss_len: u16,
    aud: [u8; MAX_FIELD],
    aud_len: u16,
    scope: [u8; MAX_FIELD],
    scope_len: u16,
    ttl_seconds: u32,
    /// Credential suite the minted token is signed under (`auth_wire::suite`).
    grant_suite: u16,

    /// The issuer keyset. More than one key, indexed by the `kid` a
    /// credential names — see `verify_keyset.rs` for why a single
    /// overwritten key made rotation destructive.
    keyset: verify_keyset::Keyset,

    /// DPoP identifiers already spent.
    replay: dpop::ReplayWindow<128>,
    /// This authority's public origin, from the `origin` param: the
    /// `scheme://authority` presenters reach it at, which a proof's `htu`
    /// names ahead of the request path the caller forwards.
    origin: dpop::Origin,

    pending: [Pending; MAX_IN_FLIGHT],

    admit_ok: u32,
    admit_unauthenticated: u32,
    admit_unknown_device: u32,
    admit_revoked: u32,
    admit_replay: u32,
    admit_unavailable: u32,
    admit_in_flight_full: u32,
    admit_unmatched_reply: u32,
    /// A one-time code was presented and did not hold.
    admit_bad_otp: u32,
    grant_ok: u32,
    grant_mint_failed: u32,

    /// Requests being collected until their body is whole.
    requests: Collector<Http, MAX_EXCHANGES, MAX_TARGET, MAX_META, MAX_REQUEST>,
    /// The one answer, credit or refusal owed to `response_out`.
    outbox: ExchangeOutbox,
    /// The one mint call owed to `mint_out`.
    mint_outbox: ExchangeOutbox,
    /// The answer a record either port can never carry was refused with; 0
    /// when none was. Nothing more is sent once it is set, and the step fails
    /// with it.
    refused: i32,
    /// The record being read.
    buf: [u8; x::RECORD_MAX],
    /// The record being written to `response_out`.
    out: [u8; x::RECORD_MAX],
    /// The record being written to `mint_out`.
    mint_buf: [u8; x::RECORD_MAX],
}

fluxor_rt::define_params! {
    ModuleState;

    // Grant-mode policy. All optional: a graph using admission for bare
    // admit (as token_endpoint does) sets none, and `grant_suite` then
    // defaults to Ed25519 — harmless, because a bare-admit graph never
    // reaches the mint path.
    1, iss, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n { s.iss[i] = *d.add(i); i += 1; }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`mint_admission::s.iss_len`)"
        )]
        { s.iss_len = n as u16; }
    };
    2, aud, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n { s.aud[i] = *d.add(i); i += 1; }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`s.aud_len`)"
        )]
        { s.aud_len = n as u16; }
    };
    3, scope, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n { s.scope[i] = *d.add(i); i += 1; }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`s.scope_len`)"
        )]
        { s.scope_len = n as u16; }
    };
    4, ttl_seconds, u32, 0 => |s, d, len| {
        if len >= 4 {
            s.ttl_seconds = u32::from_le_bytes([*d, *d.add(1), *d.add(2), *d.add(3)]);
        }
    };
    5, suite, u32, 2 => |s, d, len| {
        if len >= 1 { s.grant_suite = u16::from(*d); }
    };

    // The public origin, `scheme://authority`, of the endpoint presenters
    // reach this authority through — what a DPoP proof's `htu` names ahead
    // of the forwarded path. Declared, never defaulted: an absent or
    // malformed origin refuses at construction.
    6, origin, str, 0 => |s, d, len| {
        s.origin.set(core::slice::from_raw_parts(d, len));
    };
}

fluxor_rt::module_facts! { state: ModuleState }

#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "fluxor module ABI entry point: the runtime owns these pointers \
              and the signature is fixed by the contract (`mint_admission::module_new`)"
)]
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_new"]
pub extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: per the module ABI (`fluxor_abi`), the
    // kernel passes a valid, exclusively-borrowed `state` of at least
    // `MODULE_STATE_BYTES` bytes, and a `syscalls` table whose function
    // pointers reach live kernel routines.
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<ModuleState>() {
            return -2;
        }
        let s = &mut *(state as *mut ModuleState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;
        // Grant-mode policy (iss/aud/scope/ttl/suite) and the origin.
        // Applies defaults even when the graph passes none, so `grant_suite`
        // is Ed25519 rather than the 0 an uninitialised field would hold.
        s.origin = dpop::Origin::empty();
        parse_tlv(s, params, params_len);

        // The origin must be DECLARED. A proof's `htu` is compared with the
        // URI presenters reach this authority at, and only the deployment
        // knows it.
        if s.origin.declared().is_none() {
            let why = b"[admit] refusing to construct: origin undeclared or malformed (origin: scheme://host[:port])";
            dev_log(sys, 1, why.as_ptr(), why.len());
            return -1;
        }

        s.in_requests = in_chan;
        s.out_replies = out_chan;
        s.in_verify_key = dev_channel_port(sys, 0, 1);
        s.out_state = dev_channel_port(sys, 1, 1);
        s.in_state = dev_channel_port(sys, 0, 2);
        s.out_mint = dev_channel_port(sys, 1, 2);
        s.in_mint = dev_channel_port(sys, 0, 3);

        s.next_corr = 1;
        s.next_mint = 1;
        s.mint_down = false;
        s.requests = Collector::new();
        s.outbox = ExchangeOutbox::new();
        s.mint_outbox = ExchangeOutbox::new();
        s.refused = 0;
        s.grant_ok = 0;
        s.grant_mint_failed = 0;
        s.keyset = verify_keyset::Keyset::new();
        s.replay = dpop::ReplayWindow::new();
        s.pending = [Pending::zero(); MAX_IN_FLIGHT];
        s.admit_ok = 0;
        s.admit_unauthenticated = 0;
        s.admit_unknown_device = 0;
        s.admit_revoked = 0;
        s.admit_replay = 0;
        s.admit_unavailable = 0;
        s.admit_in_flight_full = 0;
        s.admit_unmatched_reply = 0;
        s.admit_bad_otp = 0;

        // No ledger, no admission. Refused at CONSTRUCTION rather than at
        // the first request: without it, enrolment and revocation are both
        // unknown, and a module that starts and then refuses everything
        // looks like a runtime fault instead of a graph missing an edge.
        if s.out_state < 0 || s.in_state < 0 {
            dev_log(
                sys,
                1,
                b"[admit] refusing to construct: no ledger wired".as_ptr(),
                45,
            );
            return -1;
        }
        dev_log(sys, 3, b"[admit] init".as_ptr(), 12);
        0
    }
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: as `module_new`.
    unsafe {
        if state.is_null() {
            return StepReturn::error(-1);
        }
        let s = &mut *(state as *mut ModuleState);
        if s.syscalls.is_null() {
            return StepReturn::error(-1);
        }
        let sys = &*s.syscalls;

        let mut worked = drain_keys(s, sys);
        // What is owed goes out first. Each drain below then reads only what
        // it has room to answer for — see [`answers_clear`] for why that is
        // per drain, and never one gate for the whole step.
        let _ = clear(s, sys);
        if s.mint_down {
            fail_open_mints(s, sys);
        }
        worked |= drain_state(s, sys);
        worked |= drain_mint(s, sys);
        worked |= drain_requests(s, sys);
        // A record a port can never carry: holding it would wait for a drain
        // that cannot help.
        if s.refused != 0 {
            return StepReturn::error(s.refused);
        }
        if worked {
            StepReturn::Burst
        } else {
            StepReturn::Continue
        }
    }
}

/// Take verification keys off the control edge.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn drain_keys(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_verify_key < 0 {
        return false;
    }
    let mut worked = false;
    while chan::can_read(sys, s.in_verify_key) {
        let mut buf = [0u8; 1024];
        let (msg_type, plen) = chan::channel_read_msg(sys, s.in_verify_key, &mut buf);
        if msg_type == 0 {
            break;
        }
        worked = true;
        s.keyset.apply(msg_type, &buf[..plen as usize]);
    }
    worked
}

/// Place what is owed on both exchange ports. True when nothing is held.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn clear(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let answers = placed(&mut s.refused, &mut s.outbox, sys, s.out_replies, &s.out);
    let calls = placed(
        &mut s.refused,
        &mut s.mint_outbox,
        sys,
        s.out_mint,
        &s.mint_buf,
    );
    answers && calls
}

/// Place a held answer, and report whether the answers outbox is clear.
///
/// What a drain must have room for is what reading one record can PRODUCE,
/// not everything this module might ever write. An answer from a provider
/// produces only an answer to the requester, so it is read whenever the
/// answers outbox is clear — whatever call is waiting to leave. Gating it on
/// the call as well closes a cycle on one-record mailbox edges: the held call
/// waits for the provider to read, the provider waits to write its answer,
/// and its answer waits for this module to read — which it would not do until
/// the call had gone. Each waits on the next, and the path stays wedged for
/// as long as the graph runs.
unsafe fn answers_clear(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    placed(&mut s.refused, &mut s.outbox, sys, s.out_replies, &s.out)
}

/// Place what `outbox` holds on `chan`: true when it is clear. A held record
/// that can never land is recorded in `refused`; once one is, nothing reads
/// as clear, so nothing is written behind it.
///
/// # Safety
///
/// `sys` is the live syscall table and `buf` still holds the staged record.
unsafe fn placed(
    refused: &mut i32,
    outbox: &mut ExchangeOutbox,
    sys: &SyscallTable,
    chan: i32,
    buf: &[u8],
) -> bool {
    if *refused != 0 {
        return false;
    }
    match outbox.flush(sys, chan, buf) {
        Ok(clear) => clear,
        Err(rc) => {
            *refused = rc;
            false
        }
    }
}

/// Offer the `n`-byte record staged in `buf` on `chan`: placed now, or held
/// for [`placed`]. One that can never land is recorded in `refused`, and
/// nothing more is sent.
///
/// # Safety
///
/// As [`placed`].
unsafe fn offer(
    refused: &mut i32,
    outbox: &mut ExchangeOutbox,
    sys: &SyscallTable,
    chan: i32,
    buf: &[u8],
    n: usize,
) {
    if *refused != 0 {
        return;
    }
    if let Err(rc) = outbox.send(sys, chan, buf, n) {
        *refused = rc;
    }
}

/// Answer `id` with the envelope `encode` writes. An answer that does not
/// encode is a failure of this module, answered as one.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn answer(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    encode: impl FnOnce(&mut [u8]) -> Result<usize, auth_wire::WireError>,
) -> bool {
    let Ok(len) = encode(&mut s.out[typed_exchange::ANSWER_AT..]) else {
        answer_status(s, sys, id, http::status::INTERNAL_SERVER_ERROR);
        return false;
    };
    if let Some(n) = typed_exchange::seal_answer(id, len, &mut s.out) {
        offer(&mut s.refused, &mut s.outbox, sys, s.out_replies, &s.out, n);
    }
    true
}

/// Answer `id` with a status alone: a request this operation did not read.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn answer_status(s: &mut ModuleState, sys: &SyscallTable, id: &ExchangeId, status: u16) {
    if let Some(n) = typed_exchange::write_status(id, status, &mut s.out) {
        offer(&mut s.refused, &mut s.outbox, sys, s.out_replies, &s.out, n);
    }
}

/// Answer one caller with a refusal.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn reply(
    s: &mut ModuleState,
    sys: &SyscallTable,
    caller: &ExchangeId,
    status: u8,
    grant: bool,
) {
    // Every refusal says which one it was. The counters aggregate; this is
    // for the operator holding one failing request, who otherwise sees a
    // status their caller mapped and has no way back to the reason.
    let why: &[u8] = match status {
        auth_wire::admit_err::UNAUTHENTICATED => b"[admit] refused: unauthenticated",
        auth_wire::admit_err::UNKNOWN_DEVICE => b"[admit] refused: unknown device",
        auth_wire::admit_err::REVOKED => b"[admit] refused: revoked",
        auth_wire::admit_err::NOT_PERMITTED => b"[admit] refused: not permitted",
        auth_wire::admit_err::STALE_PROOF => b"[admit] refused: stale proof",
        auth_wire::admit_err::REPLAY => b"[admit] refused: replayed proof",
        auth_wire::admit_err::STATE_UNAVAILABLE => b"[admit] refused: ledger unavailable",
        auth_wire::admit_err::NO_CLOCK => b"[admit] refused: no trusted clock",
        auth_wire::admit_err::NO_KEY => b"[admit] refused: no verification key",
        // Grant mode only, and the one reason that is not the presenter's
        // fault: admitted, then the signing failed. Without an arm of its
        // own it would log as `malformed` and send the operator looking at
        // the request.
        auth_wire::grant_err::MINT_FAILED => b"[grant] refused: mint failed",
        _ => b"[admit] refused: malformed",
    };
    dev_log(sys, 2, why.as_ptr(), why.len());
    // A grant caller reads MSG_GRANT_RESP; an admit caller reads
    // MSG_ADMIT_RESP. Both refusals carry no identity and no token — the
    // rule each reply type enforces at decode.
    if grant {
        answer(s, sys, caller, |out| {
            auth_wire::GrantResponse { status, token: b"" }.encode(out)
        });
    } else {
        answer(s, sys, caller, |out| {
            auth_wire::AdmitResponse {
                status,
                sub: b"",
                device_id: b"",
                thumbprint_alg: auth_wire::suite::thumbprint::NONE,
                jkt: b"",
                // A refusal establishes nothing, so it carries no evidence —
                // the same rule as the identity fields beside it.
                evidence: auth_wire::assurance::EvidenceWire {
                    methods: 0,
                    key_binding: 0,
                    flags: 0,
                    auth_time: 0,
                },
            }
            .encode(out)
        });
    }
}

/// Answer one caller with the identity the credential established.
///
/// # Safety
///
/// As `reply`.
unsafe fn admit(s: &mut ModuleState, sys: &SyscallTable, entry: &Pending) {
    let resp = auth_wire::AdmitResponse {
        status: auth_wire::admit_err::OK,
        sub: &entry.sub[..usize::from(entry.sub_len)],
        device_id: &entry.device_id[..usize::from(entry.device_id_len)],
        thumbprint_alg: auth_wire::suite::thumbprint::JWK_SHA256,
        jkt: &entry.jkt,
        evidence: entry.evidence,
    };
    if answer(s, sys, &entry.caller, |out| resp.encode(out)) {
        s.admit_ok = s.admit_ok.saturating_add(1);
    }
}

fn free_slot(s: &ModuleState) -> Option<usize> {
    s.pending.iter().position(|p| !p.live)
}

/// Take admission requests and start each one's ledger round trip.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn drain_requests(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_requests < 0 {
        return false;
    }
    // Nothing is taken off an input while an answer is still held: every
    // record here ends in at most one record on `response_out` (a credit
    // grant, a refusal or a verdict) or one ledger request, and a held
    // answer would be overwritten by the next.
    let mut worked = false;
    while clear(s, sys) && chan::can_read(sys, s.in_requests) {
        let n = (sys.channel_read)(s.in_requests, s.buf.as_mut_ptr(), s.buf.len());
        if n <= 0 {
            break;
        }
        worked = true;
        let outcome = {
            let ModuleState { requests, buf, .. } = &mut *s;
            requests.accept(buf.get(..n as usize).unwrap_or(&[]))
        };
        if let Some((id, bytes)) = s.requests.take_grant() {
            if let Some(len) = x::write_credit(&id, bytes, &mut s.out) {
                offer(
                    &mut s.refused,
                    &mut s.outbox,
                    sys,
                    s.out_replies,
                    &s.out,
                    len,
                );
            }
        }
        if let Some((id, why)) = s.requests.take_refusal() {
            answer_status(s, sys, &id, http::canonical_status(why.outcome()));
        }
        if let Ok(Some(at)) = outcome {
            take_request(s, sys, at);
        }
    }
    worked
}

/// Take the request the collector completed in slot `at`.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn take_request(s: &mut ModuleState, sys: &SyscallTable, at: usize) {
    let Some(request) = s.requests.request(at) else {
        return;
    };
    let id = request.id;
    let refused = typed_exchange::admissible(request.op, request.verb, request.resp_credit);
    // Copied out of the collector so its slot is free, and the module
    // borrowable, before anything is answered.
    let body_len = request.body.len();
    let mut body = [0u8; MAX_REQUEST];
    body[..body_len].copy_from_slice(request.body);
    s.requests.release(at);
    if let Some(status) = refused {
        answer_status(s, sys, &id, status);
        return;
    }
    let Some((msg_type, payload)) = typed_exchange::message(&body[..body_len]) else {
        answer_status(s, sys, &id, http::status::BAD_REQUEST);
        return;
    };
    // A GrantRequest is admit-and-mint; an AdmitRequest is admit only. A
    // payload that does not decode is still a request of its type, and is
    // answered with that type's MALFORMED verdict.
    match msg_type {
        auth_wire::MSG_GRANT_REQ => match auth_wire::GrantRequest::decode(payload) {
            Ok(g) => handle(
                s,
                sys,
                &Ask {
                    caller: id,
                    method: g.method,
                    path: g.path,
                    credential: g.credential,
                    proof: g.proof,
                    otp: g.otp,
                    grant: true,
                },
            ),
            Err(_) => reply(s, sys, &id, auth_wire::grant_err::MALFORMED, true),
        },
        auth_wire::MSG_ADMIT_REQ => match auth_wire::AdmitRequest::decode(payload) {
            Ok(req) => handle(
                s,
                sys,
                &Ask {
                    caller: id,
                    method: req.method,
                    path: req.path,
                    credential: req.credential,
                    proof: req.proof,
                    otp: req.otp,
                    grant: false,
                },
            ),
            Err(_) => reply(s, sys, &id, auth_wire::admit_err::MALFORMED, false),
        },
        _ => answer_status(s, sys, &id, http::status::BAD_REQUEST),
    }
}

/// Claiming the proof's replay identifier, so one proof admits once across
/// every replica sharing the ledger.
const STAGE_CLAIM_PROOF: u8 = 0;
/// Reading the device record.
const STAGE_DEVICE: u8 = 1;

/// Longest one-time code a presenter may offer.
const MAX_OTP: usize = 8;

/// One presentation, whichever request shape carried it.
///
/// The two differ in what they ask for and not in what they present, so the
/// admission path takes this and neither of them.
struct Ask<'a> {
    caller: ExchangeId,
    method: &'a [u8],
    path: &'a [u8],
    credential: &'a [u8],
    proof: &'a [u8],
    otp: &'a [u8],
    grant: bool,
}

/// Fact 1, and the start of facts 2-3.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn handle(s: &mut ModuleState, sys: &SyscallTable, ask: &Ask<'_>) {
    let Ask {
        caller,
        method,
        path,
        credential,
        proof,
        otp,
        grant,
    } = *ask;
    // A GrantRequest decodes with an empty credential so it is answered
    // here — a GET /oauth/token, a wrong path, or an empty body must get a
    // refusal, not vanish. (An AdmitRequest never reaches this
    // with an empty credential: its decode rejects one.)
    if credential.is_empty() || proof.is_empty() {
        s.admit_unauthenticated = s.admit_unauthenticated.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::UNAUTHENTICATED,
            grant,
        );
        return;
    }
    if s.keyset.is_empty() {
        s.admit_unavailable = s.admit_unavailable.saturating_add(1);
        reply(s, sys, &caller, auth_wire::admit_err::NO_KEY, grant);
        return;
    }

    // The presented certificate's window. Without a trustworthy clock this
    // refuses as NO_CLOCK, which is not a refusal of the presenter: nothing
    // looked at them.
    let obs = dev_trusted_unix(sys);
    let Some(now) = time_policy::now_for(time_policy::Decision::CredentialWindow, &obs) else {
        s.admit_unavailable = s.admit_unavailable.saturating_add(1);
        reply(s, sys, &caller, auth_wire::admit_err::NO_CLOCK, grant);
        return;
    };

    // Which key signed the credential is the credential's own claim: its
    // `iss` and the `kid` in its header. Looked up by both, never guessed:
    // an unknown issuer or kid is refused rather than checked against
    // whatever key is loaded, and one issuer's key never answers for
    // another's credential.
    let mut pubkey = [0u8; verify_keyset::MAX_PUBKEY_LEN];
    let mut pubkey_len = 0usize;
    let mut key_suite = 0u16;
    let mut kid = [0u8; verify_keyset::MAX_KID_LEN];
    let mut iss = [0u8; verify_keyset::MAX_ISSUER_LEN];
    if let Some((iss_len, kid_len)) =
        device_auth::credential_key_name(credential, &mut iss, &mut kid)
    {
        if let Ok(k) = s.keyset.select(&iss[..iss_len], &kid[..kid_len], now) {
            pubkey_len = k.pubkey_bytes().len();
            pubkey[..pubkey_len].copy_from_slice(k.pubkey_bytes());
            key_suite = k.suite;
        }
    }

    let mut claims_buf = [0u8; device_auth::MAX_SEGMENT];
    let mut replayed = false;
    let mut proof_id = [0u8; 32];
    let admitted = {
        // The window fails closed: a saturated one refuses rather than
        // evicting a live entry, because an eviction under load is an
        // admission under load. Both outcomes reach `device_auth` as
        // `false`; `replayed` keeps them apart for the reply, since
        // "somebody replayed a proof" and "the window is saturated" are
        // different operator problems.
        let seen = &mut replayed;
        let claimed = &mut proof_id;
        let origin = s.origin;
        let mut offer = |jti: &[u8; 32], until: u64| {
            // Kept for the durable claim below. The local window answers
            // first because it is free and catches a replay inside this
            // process immediately; the ledger answers for every process.
            *claimed = *jti;
            match s.replay.offer(jti, now, until) {
                dpop::Replay::Recorded => true,
                dpop::Replay::Seen | dpop::Replay::Full => {
                    *seen = true;
                    false
                }
            }
        };
        device_auth::authenticate(
            &VERIFIERS,
            &device_auth::IssuerKey {
                suite: key_suite,
                public: &pubkey[..pubkey_len],
            },
            &device_auth::Presentation { credential, proof },
            &device_auth::Request {
                method,
                origin: origin.as_bytes(),
                path,
                now,
            },
            &POLICY,
            &mut claims_buf,
            &mut offer,
        )
    };
    let Ok(admitted) = admitted else {
        if replayed {
            s.admit_replay = s.admit_replay.saturating_add(1);
            reply(s, sys, &caller, auth_wire::admit_err::REPLAY, grant);
        } else {
            s.admit_unauthenticated = s.admit_unauthenticated.saturating_add(1);
            reply(
                s,
                sys,
                &caller,
                auth_wire::admit_err::UNAUTHENTICATED,
                grant,
            );
        }
        return;
    };

    // What the certificate authorises, read FROM the certificate. `sub` is
    // the tenant the enrolment bound, and the thumbprint is the one the
    // certificate was issued against — which `device_auth` has already shown
    // belongs to the key that signed the proof.
    let (Some(cert_sub), Some(device_id)) = (
        jose::claim_str(admitted.claims, b"sub"),
        jose::claim_str(admitted.claims, b"device_id"),
    ) else {
        s.admit_unauthenticated = s.admit_unauthenticated.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::UNAUTHENTICATED,
            grant,
        );
        return;
    };

    let Some(index) = free_slot(s) else {
        s.admit_in_flight_full = s.admit_in_flight_full.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::STATE_UNAVAILABLE,
            grant,
        );
        return;
    };

    let mut entry = Pending::zero();
    entry.caller = caller;
    entry.grant = grant;
    let sub_len = cert_sub.len().min(MAX_FIELD);
    entry.sub[..sub_len].copy_from_slice(&cert_sub[..sub_len]);
    let device_len = device_id.len().min(MAX_FIELD);
    entry.device_id[..device_len].copy_from_slice(&device_id[..device_len]);
    entry.jkt = admitted.thumbprint;
    entry.proved_at = now;
    let otp_len = otp.len().min(MAX_OTP);
    entry.otp[..otp_len].copy_from_slice(&otp[..otp_len]);
    #[expect(clippy::cast_possible_truncation, reason = "bounded by MAX_OTP")]
    {
        entry.otp_len = otp_len as u8;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "each bounded by MAX_FIELD (`entry.sub_len`)"
    )]
    {
        entry.sub_len = sub_len as u16;
        entry.device_id_len = device_len as u16;
    }

    // The proof's replay id, in the keyspace's alphabet. The digest rather
    // than the client's own `jti`: a `jti` is whatever the client wrote, and
    // a key built from it would be a key the client chooses.
    let mut replay_key = [0u8; 43];
    let Some(replay_key_len) = b64::encode(&proof_id, &mut replay_key) else {
        s.admit_unavailable = s.admit_unavailable.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::STATE_UNAVAILABLE,
            grant,
        );
        return;
    };
    entry.replay_key = replay_key;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "base64url of 32 bytes is 43 (`entry.replay_key_len`)"
    )]
    {
        entry.replay_key_len = replay_key_len as u8;
    }

    let state_corr = s.next_corr;
    s.next_corr = s.next_corr.wrapping_add(1).max(1);
    entry.state_corr = state_corr;
    entry.stage = STAGE_CLAIM_PROOF;

    // The replay claim goes FIRST, before the device is even looked up. A
    // proof this authority has already answered is not a request; spending a
    // ledger round trip on the device record before finding that out would
    // be doing work for a replay.
    let request = state_wire::claim_replay(
        state_corr,
        STATE_CLIENT,
        &replay_key[..replay_key_len],
        admitted.replayable_until,
    );
    let mut frame = [0u8; 512];
    let Ok(n) = state_wire::encode_request(&mut frame, state_wire::MSG_STATE_PUT_ABS, &request)
    else {
        s.admit_unavailable = s.admit_unavailable.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::STATE_UNAVAILABLE,
            grant,
        );
        return;
    };
    let Ok((wire_type, payload)) = auth_wire::read_envelope(&frame[..n]) else {
        s.admit_unavailable = s.admit_unavailable.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::STATE_UNAVAILABLE,
            grant,
        );
        return;
    };
    if chan::channel_write_msg(sys, s.out_state, wire_type, payload) <= 0 {
        s.admit_unavailable = s.admit_unavailable.saturating_add(1);
        reply(
            s,
            sys,
            &caller,
            auth_wire::admit_err::STATE_UNAVAILABLE,
            grant,
        );
        return;
    }
    entry.live = true;
    s.pending[index] = entry;
}

/// Facts 2 and 3, once the ledger has answered.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn drain_state(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_state < 0 {
        return false;
    }
    let mut worked = false;
    // Nothing is taken off an input while an answer or a mint call is held.
    // Every record here ends in at most one of them, and one lost to a full
    // edge is a caller left waiting on a request this module already
    // consumed — which surfaces as a request that never completes, not as an
    // error anybody can see.
    while clear(s, sys) && chan::can_read(sys, s.in_state) {
        let mut buf = [0u8; 1024];
        let (msg_type, plen) = chan::channel_read_msg(sys, s.in_state, &mut buf);
        if msg_type == 0 {
            break;
        }
        let Ok(rep) = state_wire::StateReply::decode(msg_type, &buf[..plen as usize]) else {
            continue;
        };
        // The ledger's reply port fans out to every consumer.
        if rep.client != STATE_CLIENT {
            continue;
        }
        let Some(index) = s
            .pending
            .iter()
            .position(|p| p.live && p.state_corr == rep.correlation)
        else {
            s.admit_unmatched_reply = s.admit_unmatched_reply.saturating_add(1);
            continue;
        };
        worked = true;
        let entry = s.pending[index];
        s.pending[index] = Pending::zero();

        // The replay claim's answer, before anything about the device.
        if entry.stage == STAGE_CLAIM_PROOF {
            match state_wire::replay_claim_result(rep.status) {
                state_wire::ReplayClaim::Fresh => {}
                state_wire::ReplayClaim::Replayed => {
                    // Seen by this process or another sharing the ledger.
                    // The local window catches the first case for free; this
                    // is the one it cannot see.
                    s.admit_replay = s.admit_replay.saturating_add(1);
                    reply(
                        s,
                        sys,
                        &entry.caller,
                        auth_wire::admit_err::REPLAY,
                        entry.grant,
                    );
                    continue;
                }
                state_wire::ReplayClaim::Unavailable => {
                    // A claim that could not be made is a proof whose
                    // freshness nothing established. Admitting anyway would
                    // make the ledger's absence a way to replay.
                    s.admit_unavailable = s.admit_unavailable.saturating_add(1);
                    reply(
                        s,
                        sys,
                        &entry.caller,
                        auth_wire::admit_err::STATE_UNAVAILABLE,
                        entry.grant,
                    );
                    continue;
                }
            }
            if !stage_device_read(s, sys, index, &entry) {
                s.admit_unavailable = s.admit_unavailable.saturating_add(1);
                reply(
                    s,
                    sys,
                    &entry.caller,
                    auth_wire::admit_err::STATE_UNAVAILABLE,
                    entry.grant,
                );
            }
            continue;
        }

        match rep.status {
            auth_wire::ST_OK => {}
            auth_wire::ST_NOT_FOUND => {
                // The certificate verifies but the ledger does not hold the
                // device. That is a certificate outliving its enrolment, and
                // it must not mint.
                s.admit_unknown_device = s.admit_unknown_device.saturating_add(1);
                reply(
                    s,
                    sys,
                    &entry.caller,
                    auth_wire::admit_err::UNKNOWN_DEVICE,
                    entry.grant,
                );
                continue;
            }
            _ => {
                s.admit_unavailable = s.admit_unavailable.saturating_add(1);
                reply(
                    s,
                    sys,
                    &entry.caller,
                    auth_wire::admit_err::STATE_UNAVAILABLE,
                    entry.grant,
                );
                continue;
            }
        }

        // Revocation is checked HERE, at admission, which is the whole point
        // of the short-lived model: a relying party validating a credential
        // locally cannot know what the issuer has since been told, so the
        // issuer has to stop issuing.
        if matches!(jose::claim_str(rep.value, b"status"), Some(b"revoked")) {
            s.admit_revoked = s.admit_revoked.saturating_add(1);
            reply(
                s,
                sys,
                &entry.caller,
                auth_wire::admit_err::REVOKED,
                entry.grant,
            );
            continue;
        }

        // A presented code is checked against the authenticator the record
        // holds. A code that does not hold refuses the request outright:
        // admitting at the lower level instead would make a wrong code worth
        // exactly as much as no code, which is how a second factor becomes
        // optional in practice while looking mandatory in policy.
        let mut entry = entry;
        let otp_verified = match verify_presented_otp(&entry, rep.value) {
            OtpOutcome::NonePresented => false,
            OtpOutcome::Verified => true,
            OtpOutcome::Refused => {
                s.admit_bad_otp = s.admit_bad_otp.saturating_add(1);
                reply(
                    s,
                    sys,
                    &entry.caller,
                    auth_wire::admit_err::UNAUTHENTICATED,
                    entry.grant,
                );
                continue;
            }
        };

        // Assemble what the presenter proved, now that both halves are in
        // hand: the enrolment facts the ledger record carries, and the
        // possession proof this request just made. Scoring is the shared
        // fragment's, so what admission establishes and what a relying party
        // later checks are the same ladder.
        entry.evidence = establish_evidence(rep.value, entry.proved_at, otp_verified);

        if entry.grant {
            emit_mint(s, sys, index, &entry);
        } else {
            admit(s, sys, &entry);
        }
    }
    worked
}

/// What the presenter proved, from the enrolment record and this request.
///
/// Two sources, and neither alone is the answer. The record says how the
/// device was ENROLLED — which channel proved control, where its key lives —
/// and the request in front of us says the device holds that key NOW. A
/// token's `amr` has to carry both or it describes an authentication that
/// did not happen.
///
/// `auth_time` is this proof, not the enrolment: the device authenticated
/// just now by signing, and reporting the enrolment instant would make every
/// token look as old as the device.
///
/// Unrecognised methods in the record are dropped rather than carried, so a
/// record written by a newer build cannot inflate a level this one computes.
fn establish_evidence(
    record: &[u8],
    now: u64,
    otp_verified: bool,
) -> auth_wire::assurance::EvidenceWire {
    use auth_wire::assurance::{AuthMethod, Evidence, KeyBinding};

    // The proof this request made. Always present: admission does not reach
    // here without a verified possession proof.
    let mut evidence = Evidence::at(now).with(AuthMethod::Pop);
    if otp_verified {
        // Knowledge, against the device key's possession — the second
        // category, and the whole reason a code was asked for.
        evidence = evidence.with(AuthMethod::Otp);
    }

    if let Some(amr) = jose::claim_array(record, b"amr") {
        for name in amr {
            evidence = evidence.with_amr_name(name);
        }
    }
    evidence = match jose::claim_str(record, b"key_binding") {
        Some(b"hardware") => evidence.key_binding(KeyBinding::Hardware),
        // Software unless the enrolment recorded otherwise. A device key this
        // issuer never saw generated is a software key as far as it knows,
        // and guessing upward is the one direction that must not happen.
        _ => evidence.key_binding(KeyBinding::Software),
    };
    if matches!(jose::claim_str(record, b"user_verified"), Some(b"true")) {
        evidence = evidence.user_verified(true);
    }
    evidence.encode()
}

/// What checking a presented code concluded.
enum OtpOutcome {
    /// No code was offered. Not a failure: a second factor is optional, and
    /// a request without one is admitted at whatever its other proofs reach.
    NonePresented,
    /// The code matched a live step this authenticator has not used.
    Verified,
    /// A code was offered and did not hold, or there was no confirmed
    /// authenticator to check it against.
    Refused,
}

/// Check a presented code against the authenticator in the device record.
///
/// An UNCONFIRMED authenticator verifies nothing. Registration draws a secret
/// and confirmation proves the device can compute its codes; between the two
/// there is a secret nobody has demonstrated they hold, and treating it as a
/// factor would let a registration that never worked raise an assurance
/// level.
///
/// The counter is NOT advanced here. This module reads the record and does
/// not own it — advancing a counter it cannot conditionally write would be a
/// claim it cannot keep, and the freshness this check needs comes from the
/// step window, which is 90 seconds wide. Single use across that window is
/// the authenticator's own property, enforced where the record is written.
fn verify_presented_otp(entry: &Pending, record: &[u8]) -> OtpOutcome {
    let code_bytes = &entry.otp[..usize::from(entry.otp_len)];
    if code_bytes.is_empty() {
        return OtpOutcome::NonePresented;
    }
    if !matches!(jose::claim_str(record, b"totp_confirmed"), Some(b"true")) {
        return OtpOutcome::Refused;
    }
    let Some(held) = jose::claim_str(record, b"totp_secret") else {
        return OtpOutcome::Refused;
    };
    // The HMAC the authenticator was registered under; absent is SHA-256,
    // and a name this issuer does not compute is no factor it can check.
    let Some(alg) = totp::TotpAlg::from_claim(jose::claim_str(record, b"totp_algorithm")) else {
        return OtpOutcome::Refused;
    };
    let Ok(code) = totp::parse_code(code_bytes) else {
        return OtpOutcome::Refused;
    };
    let mut secret = [0u8; totp::MAX_SECRET];
    let Ok(secret_len) = totp::base32_decode(held, &mut secret) else {
        return OtpOutcome::Refused;
    };
    let last = jose::claim_u64(record, b"totp_counter");
    match totp::verify_totp(
        match alg {
            totp::TotpAlg::Sha1 => hmac_sha1_into,
            totp::TotpAlg::Sha256 => hmac_sha256_into,
        },
        &secret[..secret_len],
        code,
        entry.proved_at,
        0,
        TOTP_PERIOD,
        TOTP_DIGITS,
        TOTP_SKEW,
        last,
    ) {
        Ok(Some(_)) => OtpOutcome::Verified,
        _ => OtpOutcome::Refused,
    }
}

/// HMAC-SHA1 in the shape the TOTP fragment takes.
fn hmac_sha1_into(key: &[u8], message: &[u8], out: &mut [u8]) -> usize {
    let mut mac = [0u8; fluxor_sdk::crypto::hmac_sha1::HMAC_SHA1_LEN];
    fluxor_sdk::crypto::hmac_sha1::hmac_sha1_parts(key, &[message], &mut mac);
    let n = out.len().min(mac.len());
    out[..n].copy_from_slice(&mac[..n]);
    n
}

/// HMAC-SHA256 in the shape the TOTP fragment takes.
fn hmac_sha256_into(key: &[u8], message: &[u8], out: &mut [u8]) -> usize {
    let n = out.len().min(32);
    hmac(HashAlg::Sha256, key, message, &mut out[..n]);
    n
}

/// The TOTP profile this issuer verifies under, matching the one
/// `enrollment_endpoint` registers; the hash is the record's own
/// (`totp_algorithm`). Two copies of these numbers would be two
/// authenticators, one of which works.
const TOTP_DIGITS: u8 = 6;
const TOTP_PERIOD: u64 = 30;
const TOTP_SKEW: u64 = 1;

/// Ask the ledger for the device record, once the proof is claimed.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn stage_device_read(
    s: &mut ModuleState,
    sys: &SyscallTable,
    index: usize,
    entry: &Pending,
) -> bool {
    let state_corr = s.next_corr;
    s.next_corr = s.next_corr.wrapping_add(1).max(1);
    let request = state_wire::get(
        state_corr,
        STATE_CLIENT,
        state_wire::NS_DEVICE,
        &entry.device_id[..usize::from(entry.device_id_len)],
    );
    let mut frame = [0u8; 512];
    let sent = state_wire::encode_request(&mut frame, state_wire::MSG_STATE_GET, &request)
        .ok()
        .and_then(|n| auth_wire::read_envelope(&frame[..n]).ok())
        .is_some_and(|(t, p)| chan::channel_write_msg(sys, s.out_state, t, p) > 0);
    if !sent {
        return false;
    }
    let mut next = *entry;
    next.stage = STAGE_DEVICE;
    next.state_corr = state_corr;
    next.live = true;
    s.pending[index] = next;
    true
}

/// The presenter is admitted; MINT under the deployment's policy.
///
/// The `MintRequest` is built HERE, in kagi, from the subject and key
/// binding admission ESTABLISHED — the pipeline never sees them, which is
/// what keeps `/oauth/token` inside C14. `aud`/`scope`/`ttl`/`iss`/`suite`
/// are deployment PARAMS, never client-supplied: `token_mint` signs them
/// verbatim, so this is the only place they can be bounded.
///
/// The Pending entry is REUSED (not freed) and re-staged to await the mint
/// answer on a THIRD id. Every failure frees it and answers
/// MINT_FAILED — a leaked STAGE_GRANT_MINT slot would eventually refuse
/// every admit-only caller too.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn emit_mint(s: &mut ModuleState, sys: &SyscallTable, index: usize, entry: &Pending) {
    if s.out_mint < 0 || s.in_mint < 0 || s.mint_down {
        // Grant mode was asked of a graph that wired no mint, or of a mint
        // whose link is down. Fail closed, as a refusal the caller can see.
        s.grant_mint_failed = s.grant_mint_failed.saturating_add(1);
        reply(
            s,
            sys,
            &entry.caller,
            auth_wire::grant_err::MINT_FAILED,
            true,
        );
        return;
    }
    let mint = typed_exchange::call_id(s.next_mint, s.out_mint);
    s.next_mint = s.next_mint.wrapping_add(1);

    // What the presenter proved, as the three claims a relying party reads.
    // Rendered by the shared fragment: the level in `acr` and the methods in
    // `amr` are scored from one place, so a token cannot claim a level its
    // own method list does not support.
    let evidence = auth_wire::assurance::Evidence::decode(entry.evidence);
    let mut amr = [0u8; auth_wire::assurance::Evidence::MAX_AMR_JSON];
    let amr_len = evidence.write_amr(&mut amr).unwrap_or(0);
    let extra = [
        auth_wire::MintClaim {
            key: b"amr",
            value: auth_wire::MintClaimValue::Raw(&amr[..amr_len]),
        },
        auth_wire::MintClaim {
            key: b"acr",
            value: auth_wire::MintClaimValue::Str(evidence.acr().as_bytes()),
        },
        auth_wire::MintClaim {
            key: b"auth_time",
            value: auth_wire::MintClaimValue::U64(evidence.auth_time()),
        },
    ];

    let req = auth_wire::MintRequest {
        request_type: auth_wire::request_type::MINT,
        suite: s.grant_suite,
        profile_id: auth_wire::suite::profile::ACCESS_TOKEN,
        kid: b"",
        ttl_seconds: s.ttl_seconds,
        iss: &s.iss[..usize::from(s.iss_len)],
        sub: &entry.sub[..usize::from(entry.sub_len)],
        aud: &s.aud[..usize::from(s.aud_len)],
        scope: &s.scope[..usize::from(s.scope_len)],
        thumbprint_alg: auth_wire::suite::thumbprint::JWK_SHA256,
        jkt: Some(&entry.jkt),
        extra: auth_wire::ExtraClaims::Slice(&extra),
    };
    let sealed = req
        .encode(&mut s.mint_buf[typed_exchange::CALL_AT..])
        .ok()
        .and_then(|n| typed_exchange::seal_call(&mint, n, &mut s.mint_buf));
    let Some(n) = sealed else {
        s.grant_mint_failed = s.grant_mint_failed.saturating_add(1);
        reply(
            s,
            sys,
            &entry.caller,
            auth_wire::grant_err::MINT_FAILED,
            true,
        );
        return;
    };
    // Placed now or held for the next step: either way the call is owed and
    // the entry waits on its answer.
    offer(
        &mut s.refused,
        &mut s.mint_outbox,
        sys,
        s.out_mint,
        &s.mint_buf,
        n,
    );
    // Re-stage the SAME entry to await the mint's answer. sub/jkt are no
    // longer needed (the request is out) but the caller is, to answer on.
    let mut staged = *entry;
    staged.live = true;
    staged.awaiting_mint = true;
    staged.mint = mint;
    s.pending[index] = staged;
}

/// The mint has answered; relay it as the grant response.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn drain_mint(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_mint < 0 {
        return false;
    }
    let mut worked = false;
    // Nothing is taken off an input while an answer is held: every record
    // here ends in at most one answer on `response_out`.
    while answers_clear(s, sys) && chan::can_read(sys, s.in_mint) {
        let n = (sys.channel_read)(s.in_mint, s.buf.as_mut_ptr(), s.buf.len());
        if n <= 0 {
            break;
        }
        worked = true;
        let record = s.buf;
        match typed_exchange::read_answer(&record[..n as usize]) {
            Answer::Message {
                id,
                msg_type,
                payload,
            } => {
                let Some(index) = awaiting(s, &id) else {
                    s.admit_unmatched_reply = s.admit_unmatched_reply.saturating_add(1);
                    continue;
                };
                let entry = s.pending[index];
                s.pending[index] = Pending::zero();
                let minted = if msg_type == auth_wire::MSG_MINT_RESP {
                    auth_wire::MintResponse::decode(payload).ok()
                } else {
                    None
                };
                // A non-OK mint, or one delivered as an object handle rather
                // than an inline token, is a 5xx: the presenter was fine, the
                // SIGNING was not. An object handle would mean the token was
                // too large to inline — for an access token that is a
                // misconfiguration, not something to hand a client half of.
                match minted {
                    Some(rep)
                        if rep.status == auth_wire::mint_err::OK
                            && rep.delivery == auth_wire::delivery::INLINE =>
                    {
                        grant_ok(s, sys, &entry.caller, rep.body);
                    }
                    _ => {
                        s.grant_mint_failed = s.grant_mint_failed.saturating_add(1);
                        reply(
                            s,
                            sys,
                            &entry.caller,
                            auth_wire::grant_err::MINT_FAILED,
                            true,
                        );
                    }
                }
            }
            // The mint refused the exchange itself, or it ended without an
            // answer: the presenter was admitted and the signing did not
            // happen.
            Answer::Failed { id, .. } => {
                let Some(index) = awaiting(s, &id) else {
                    continue;
                };
                let entry = s.pending[index];
                s.pending[index] = Pending::zero();
                s.grant_mint_failed = s.grant_mint_failed.saturating_add(1);
                reply(
                    s,
                    sys,
                    &entry.caller,
                    auth_wire::grant_err::MINT_FAILED,
                    true,
                );
            }
            // Every call open at LINK DOWN is unknowable. Each is answered
            // MINT_FAILED, one at a time, so no answer overwrites another.
            Answer::Link { state } if state == x::link::DOWN => {
                s.mint_down = true;
                fail_open_mints(s, sys);
            }
            Answer::Link { state } if state == x::link::UP => s.mint_down = false,
            Answer::Link { .. } | Answer::Ignored => {}
        }
    }
    worked
}

/// The pending grant waiting on mint exchange `id`.
fn awaiting(s: &ModuleState, id: &ExchangeId) -> Option<usize> {
    s.pending
        .iter()
        .position(|p| p.live && p.awaiting_mint && p.mint == *id)
}

/// Answer every grant waiting on the mint with MINT_FAILED.
///
/// # Safety
///
/// Caller holds an exclusive `&mut ModuleState` and a live `SyscallTable`.
unsafe fn fail_open_mints(s: &mut ModuleState, sys: &SyscallTable) {
    for index in 0..MAX_IN_FLIGHT {
        if !s.pending[index].live || !s.pending[index].awaiting_mint {
            continue;
        }
        // One answer is placed or held at a time; the rest stay pending and
        // `module_step` fails them on a later step while `mint_down` holds.
        // Gated on the answers alone: a mint call held for a mint that is
        // down will not leave, and waiting on it here would fail nobody.
        if !answers_clear(s, sys) {
            return;
        }
        let entry = s.pending[index];
        s.pending[index] = Pending::zero();
        s.grant_mint_failed = s.grant_mint_failed.saturating_add(1);
        reply(
            s,
            sys,
            &entry.caller,
            auth_wire::grant_err::MINT_FAILED,
            true,
        );
    }
}

/// Answer a grant caller with the minted token.
///
/// # Safety
///
/// As `drain_mint`.
unsafe fn grant_ok(s: &mut ModuleState, sys: &SyscallTable, caller: &ExchangeId, token: &[u8]) {
    let resp = auth_wire::GrantResponse {
        status: auth_wire::grant_err::OK,
        token,
    };
    if answer(s, sys, caller, |out| resp.encode(out)) {
        s.grant_ok = s.grant_ok.saturating_add(1);
    }
}
