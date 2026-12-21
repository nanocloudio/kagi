//! Token Verify — JWS access-token verification in every implemented
//! credential suite.
//!
//! The on-target counterpart to `token_mint`, and a typed operation: a
//! PROVIDER of the workspace exchange contract on `request_in` /
//! `response_out`. Each request body is one `MSG_VERIFY_REQ` envelope and
//! each answer body one `MSG_VERIFY_RESP` envelope (`typed_exchange.rs`;
//! byte layouts in `docs/architecture/typed-operations.md`). Every verdict,
//! refusals included, is a 200 exchange — the verdict is the body's to say.
//!
//! Verifying keys arrive on `verify_key` as `MSG_KEY_ADD` records, whose
//! `key_ref` is the public key itself — a SEC1 point for ES256, the RFC 8032
//! public key for Ed25519, the FIPS 204 encoding for ML-DSA; until one lands
//! every request is answered `NO_KEY`. Tokens are split with the shared
//! `jose` fragment and checked with the SDK's deterministic verifiers, so no
//! runtime entropy is needed. A valid signature is then range-checked
//! against its `iat`/`exp` claims (60s skew) before `OK`.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// Crypto primitives (crate-root include, mirroring token_mint). ed25519
// references Sha512 (sha384.rs) and helpers from p256.rs, and p256 pulls
// in hmac + both hash widths, so the include set is the full chain.
use fluxor_sdk::crypto::ed25519::*;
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
#[path = "../../common/jose.rs"]
pub mod jose;
#[path = "../../common/time_policy.rs"]
pub mod time_policy;
#[path = "../../common/typed_exchange.rs"]
pub mod typed_exchange;

use abi::contracts::exchange::{self as x, Collector, ExchangeId};
use abi::contracts::exchange_http::{self as http, Http};

use auth_wire::PayloadReader;

/// Longest verification key held, from the registry: the widest key this
/// build can verify under.
const MAX_PUBKEY_LEN: usize = auth_wire::suite::MAX_IMPLEMENTED_PUBLIC_KEY_LEN;
/// Clock skew (seconds) tolerated on `iat` when range-checking claims.
const CLOCK_SKEW_SECS: u64 = 60;
/// Max decoded-claims payload returned on `ST_OK`. Bounds the `results`
/// port record (manifest `max_record`); a larger token payload fails
/// closed (`ST_EXPIRED`).
const MAX_CLAIMS_BYTES: usize = 1024;
/// WCET bound: request records taken per step (at most one signature each).
const MAX_REQS_PER_STEP: usize = 4;
/// Exchanges collected at once.
const MAX_EXCHANGES: usize = 4;
/// Longest target and header block held. Neither is read; they are bounded
/// so the module can sit behind an HTTP route as well as a pipeline.
const MAX_TARGET: usize = 256;
const MAX_META: usize = 1024;
/// Longest request body: one `MSG_VERIFY_REQ` envelope, whose credential is
/// the bulk of it.
const MAX_REQUEST: usize = x::PAYLOAD_MAX;

const MAX_KID_LEN: usize = 64;
const MAX_ISSUER_LEN: usize = 64;
/// Verification keys held at once. Sized to match the mint's keyset: a
/// verifier that can hold fewer keys than the issuer can sign under would
/// reject live credentials and report an unknown kid.
const MAX_KEYS: usize = 8;

/// One verification key.
#[repr(C)]
#[derive(Clone, Copy)]
struct VerifyKey {
    live: bool,
    issuer: [u8; MAX_ISSUER_LEN],
    issuer_len: u8,
    profile_id: u16,
    kid: [u8; MAX_KID_LEN],
    kid_len: u8,
    suite: u16,
    state: u8,
    generation: u32,
    remove_after_unix: u64,
    pubkey: [u8; MAX_PUBKEY_LEN],
    /// A `u16`: an ML-DSA-87 key is 2592 bytes, and a `u8` would keep
    /// only its low byte of length, which reads as a short key rather
    /// than as an error.
    pubkey_len: u16,
}

impl VerifyKey {
    const fn empty() -> Self {
        Self {
            live: false,
            issuer: [0; MAX_ISSUER_LEN],
            issuer_len: 0,
            profile_id: 0,
            kid: [0; MAX_KID_LEN],
            kid_len: 0,
            suite: 0,
            state: auth_wire::key_state::ADDED,
            generation: 0,
            remove_after_unix: 0,
            pubkey: [0; MAX_PUBKEY_LEN],
            pubkey_len: 0,
        }
    }
}

/// Copy a decoded record into a verification-key slot.
fn fill_key(slot: &mut VerifyKey, rec: &auth_wire::KeyRecord<'_>) -> bool {
    if rec.key_use != auth_wire::key_use::VERIFY {
        return false;
    }
    if !auth_wire::suite::is_implemented(rec.suite) {
        return false;
    }
    // ES256 accepts a SEC1 point (33 compressed / 65 uncompressed).
    let ok_len = match rec.suite {
        auth_wire::suite::ES256 => rec.key_ref.len() == 33 || rec.key_ref.len() == 65,
        auth_wire::suite::ED25519 => rec.key_ref.len() == 32,
        _ => false,
    };
    if !ok_len
        || rec.key_ref.len() > MAX_PUBKEY_LEN
        || rec.issuer.is_empty()
        || rec.issuer.len() > MAX_ISSUER_LEN
        || rec.kid.is_empty()
        || rec.kid.len() > MAX_KID_LEN
    {
        return false;
    }
    *slot = VerifyKey::empty();
    slot.live = true;
    slot.issuer[..rec.issuer.len()].copy_from_slice(rec.issuer);
    slot.kid[..rec.kid.len()].copy_from_slice(rec.kid);
    slot.pubkey[..rec.key_ref.len()].copy_from_slice(rec.key_ref);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "all three lengths bounded immediately above (`token_verify::slot.issuer_len`)"
    )]
    {
        slot.issuer_len = rec.issuer.len() as u8;
        slot.kid_len = rec.kid.len() as u8;
        slot.pubkey_len = rec.key_ref.len() as u16;
    }
    slot.profile_id = rec.profile_id;
    slot.suite = rec.suite;
    slot.state = rec.state;
    slot.generation = rec.generation;
    slot.remove_after_unix = rec.remove_after_unix;
    true
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_requests: i32,   // in[0]:  ExchangeRequest, MSG_VERIFY_REQ bodies
    out_responses: i32, // out[0]: ExchangeResponse, MSG_VERIFY_RESP bodies
    in_key: i32,        // in[1]:  MSG_KEY_ADD

    /// SEC1 public point (ES256) or 32-byte public key (Ed25519).
    /// The keyset, indexed by `(issuer, profile_id, kid)`.
    ///
    /// More than one key, which is what makes rotation possible: a token
    /// signed under a retired key keeps verifying until that key's removal
    /// deadline, so credentials already in flight are not invalidated the
    /// moment a new key is activated. Holding a single key means discarding
    /// the `kid` it arrived with, which leaves nothing to index by and every
    /// token checked against whichever key arrived last.
    keys: [VerifyKey; MAX_KEYS],

    // Metrics (names mirror manifest [observability])
    verify_ok: u32,
    verify_bad_sig: u32,
    verify_expired: u32,
    verify_malformed: u32,
    no_key_errors: u32,

    /// Requests being collected until their body is whole.
    requests: Collector<Http, MAX_EXCHANGES, MAX_TARGET, MAX_META, MAX_REQUEST>,
    /// The one answer, credit or refusal owed to `response_out`. Nothing new
    /// is read while it is held, so a full channel holds an answer rather
    /// than losing it.
    outbox: ExchangeOutbox,
    /// The answer a record `out_responses` can never carry was refused with; 0
    /// when none was. Nothing more is sent once it is set, and the step
    /// fails with it.
    refused: i32,
    /// The record being read.
    buf: [u8; x::RECORD_MAX],
    /// The record being written.
    out: [u8; x::RECORD_MAX],
}

fluxor_rt::module_facts! { state: ModuleState }

#[no_mangle]
#[link_section = ".text.module_new"]
pub extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    // The dereferences and syscall invocations below rely on
    // those guarantees.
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

        s.in_requests = in_chan;
        s.out_responses = out_chan;
        s.in_key = dev_channel_port(sys, 0, 1);
        s.requests = Collector::new();
        s.outbox = ExchangeOutbox::new();
        s.refused = 0;

        s.keys = [VerifyKey::empty(); MAX_KEYS];
        s.verify_ok = 0;
        s.verify_bad_sig = 0;
        s.verify_expired = 0;
        s.verify_malformed = 0;
        s.no_key_errors = 0;

        dev_log(sys, 3, b"[verify] init".as_ptr(), 13);
        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    // The dereferences and syscall invocations below rely on
    // those guarantees.
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;

        // Verifying-key updates first, so a same-step request uses the
        // latest key.
        let mut worked = drain_key_material(s, sys);

        for _ in 0..MAX_REQS_PER_STEP {
            // What is owed goes out first, and nothing new is read until it
            // has: a request taken and then answered into a full channel
            // would be answered with silence.
            if !out_free(s, sys) {
                break;
            }
            if !chan::can_read(sys, s.in_requests) {
                break;
            }
            let n = (sys.channel_read)(s.in_requests, s.buf.as_mut_ptr(), s.buf.len());
            if n <= 0 {
                break;
            }
            worked = true;
            let outcome = {
                let ModuleState { requests, buf, .. } = &mut *s;
                requests.accept(buf.get(..n as usize).unwrap_or(&[]))
            };
            // One record owes at most one thing: a body grant, a refusal, or
            // (once whole) an answer.
            if let Some((id, bytes)) = s.requests.take_grant() {
                if let Some(len) = x::write_credit(&id, bytes, &mut s.out) {
                    out_send(s, sys, len);
                }
            }
            if let Some((id, why)) = s.requests.take_refusal() {
                answer_status(s, sys, &id, http::canonical_status(why.outcome()));
            }
            if let Ok(Some(at)) = outcome {
                handle_verify(s, sys, at);
            }
        }

        // An answer the response port can never carry: holding it would wait
        // for a drain that cannot help.
        if s.refused != 0 {
            return StepReturn::error(s.refused);
        }
        // A budget's worth was taken: what is left goes in the next pass,
        // under its own step deadline.
        if worked {
            dev_wake_self(sys);
        }
        StepReturn::Continue
    }
}

/// Drain `verify_key`, keeping the key lifecycle into the keyset.
///
/// True when it read a record: the step then runs again for what is left.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn drain_key_material(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_key < 0 {
        return false;
    }
    let mut read = false;
    for _ in 0..8 {
        if !chan::can_read(sys, s.in_key) {
            break;
        }
        let mut buf = [0u8; 8192];
        let (msg_type, plen) = chan::channel_read_msg(sys, s.in_key, &mut buf);
        read = true;
        let payload = &buf[..plen as usize];
        match msg_type {
            auth_wire::MSG_KEY_ADD => {
                if let Ok(rec) = auth_wire::KeyRecord::decode_add(payload) {
                    // Re-adding the same (issuer, profile, kid) replaces it
                    // rather than consuming a second slot.
                    let idx = find_key(s, rec.issuer, rec.profile_id, rec.kid)
                        .or_else(|| s.keys.iter().position(|k| !k.live));
                    if let Some(i) = idx {
                        let mut slot = VerifyKey::empty();
                        if fill_key(&mut slot, &rec) {
                            s.keys[i] = slot;
                        }
                    }
                }
            }
            auth_wire::MSG_KEYSET_SNAPSHOT => {
                let mut r = PayloadReader::new(payload);
                let Ok(count) = r.u16() else { continue };
                if usize::from(count) > MAX_KEYS {
                    continue;
                }
                let mut fresh = [VerifyKey::empty(); MAX_KEYS];
                let mut ok = true;
                for slot in fresh.iter_mut().take(usize::from(count)) {
                    match auth_wire::KeyRecord::read(&mut r) {
                        Ok(rec) if fill_key(slot, &rec) => {}
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                // All or nothing. A half-applied snapshot would leave the
                // verifier holding a set neither end believes in — and the
                // keys it dropped are the ones live tokens need.
                if ok {
                    s.keys = fresh;
                }
            }
            auth_wire::MSG_KEY_ACTIVATE => {
                if let Ok(kr) = auth_wire::KeyRef::decode(payload) {
                    if let Some(i) = find_key(s, kr.issuer, kr.profile_id, kr.kid) {
                        s.keys[i].state = auth_wire::key_state::ACTIVE;
                    }
                }
            }
            auth_wire::MSG_KEY_RETIRE => {
                if let Ok(kr) = auth_wire::KeyRef::decode(payload) {
                    if let Some(i) = find_key(s, kr.issuer, kr.profile_id, kr.kid) {
                        // A retired key keeps VERIFYING. That is the whole
                        // point of the state: it stops signing new tokens
                        // while the ones it already signed age out.
                        s.keys[i].state = auth_wire::key_state::RETIRED;
                        s.keys[i].remove_after_unix = kr.arg;
                    }
                }
            }
            auth_wire::MSG_KEY_REMOVE => {
                if let Ok(kr) = auth_wire::KeyRef::decode(payload) {
                    if let Some(i) = find_key(s, kr.issuer, kr.profile_id, kr.kid) {
                        s.keys[i] = VerifyKey::empty();
                    }
                }
            }
            _ => {}
        }
    }
    read
}

fn find_key(s: &ModuleState, issuer: &[u8], profile_id: u16, kid: &[u8]) -> Option<usize> {
    for (i, k) in s.keys.iter().enumerate() {
        if k.live
            && k.profile_id == profile_id
            && &k.issuer[..usize::from(k.issuer_len)] == issuer
            && &k.kid[..usize::from(k.kid_len)] == kid
        {
            return Some(i);
        }
    }
    None
}

/// Select the key a token names: the issuer its `iss` claims, and the
/// `kid` in its JOSE header under that issuer.
///
/// A `kid` is a name an issuer gives its own keys, not a global one. A
/// keyset holding several issuers — a cell verifying a provisioned issuer
/// beside its own mint — that selected by `kid` alone would check a token
/// claiming issuer A under issuer B's key whenever the two shared a name,
/// and B could sign as A. So the key is chosen among the claimed issuer's
/// keys only, and two issuers using one `kid` coexist.
///
/// An unknown issuer or kid is refused (`UNKNOWN_ISSUER`, `UNKNOWN_KID`).
/// It is NOT checked against some other key: falling back to "whatever key
/// we have" is what makes a kid decorative, and it means a token signed by
/// a key the verifier never trusted can still be accepted if the header is
/// ignored.
///
/// Where the request names a profile, a key of that profile is preferred
/// over one of another profile sharing the same `(issuer, kid)`; a match
/// only in another profile is still returned, so the profile rule refuses
/// it as `WRONG_PROFILE` rather than as an unknown key.
///
/// A key past its removal deadline is not selectable even while it is
/// still in the table, so an operator that set a deadline gets it.
fn select_key(
    s: &ModuleState,
    issuer: &[u8],
    kid: &[u8],
    profile: u16,
    now: u64,
) -> Result<usize, u8> {
    if issuer.is_empty() {
        return Err(auth_wire::verify_err::UNKNOWN_ISSUER);
    }
    let mut issuer_known = false;
    let mut other_profile = None;
    for (i, k) in s.keys.iter().enumerate() {
        if !k.live || &k.issuer[..usize::from(k.issuer_len)] != issuer {
            continue;
        }
        issuer_known = true;
        if k.remove_after_unix != 0 && now >= k.remove_after_unix {
            continue;
        }
        if &k.kid[..usize::from(k.kid_len)] != kid {
            continue;
        }
        if profile == auth_wire::suite::profile::NONE || k.profile_id == profile {
            return Ok(i);
        }
        other_profile = other_profile.or(Some(i));
    }
    match other_profile {
        Some(i) => Ok(i),
        None if issuer_known => Err(auth_wire::verify_err::UNKNOWN_KID),
        None => Err(auth_wire::verify_err::UNKNOWN_ISSUER),
    }
}

/// Verify the request the collector completed in slot `at`.
///
/// Answers a typed `VerifiedIdentity`, never claims JSON. The policy the
/// credential must satisfy — audience, issuer, profile, assurance —
/// travels in the request and is checked here, once, rather than by each
/// caller afterwards in its own way.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_verify(s: &mut ModuleState, sys: &SyscallTable, at: usize) {
    let Some(request) = s.requests.request(at) else {
        return;
    };
    let id = request.id;
    let refused = typed_exchange::admissible(request.op, request.verb, request.resp_credit);
    // Copied out of the collector so its slot is free, and the module
    // borrowable, before the answer is written.
    let body_len = request.body.len();
    let mut req_bytes = [0u8; MAX_REQUEST];
    req_bytes[..body_len].copy_from_slice(request.body);
    s.requests.release(at);
    if let Some(status) = refused {
        answer_status(s, sys, &id, status);
        return;
    }
    let Some((auth_wire::MSG_VERIFY_REQ, payload)) =
        typed_exchange::message(&req_bytes[..body_len])
    else {
        // Not a verify request at all: there is no verdict to give.
        answer_status(s, sys, &id, http::status::BAD_REQUEST);
        return;
    };

    // An empty keyset is recoverable — keys may still arrive — so it is
    // reported before any parse of the request body.
    if !s.keys.iter().any(|k| k.live) {
        s.no_key_errors = s.no_key_errors.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::NO_KEY);
        return;
    }

    let Ok(req) = auth_wire::VerifyRequest::decode(payload) else {
        s.verify_malformed = s.verify_malformed.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::MALFORMED);
        return;
    };
    let token = req.credential;

    let Some(jws) = jose::Jws::split(token) else {
        s.verify_malformed = s.verify_malformed.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::MALFORMED);
        return;
    };

    // Which key signed this is the token's own claim: the issuer its `iss`
    // names and the `kid` in its header. It is looked up by both, never
    // guessed: an unknown issuer or kid fails closed rather than falling
    // through to whatever key is loaded, and one issuer's key never answers
    // for a token claiming another. The payload is read before the
    // signature is checked only to choose the key — a forged `iss` selects
    // the key of the issuer it names, which will not verify the forgery.
    let mut header_json = [0u8; 512];
    let hdr_len = b64::decode(jws.header_b64, &mut header_json).unwrap_or(0);
    let kid = jose::claim_str(&header_json[..hdr_len], b"kid").unwrap_or(b"");
    let mut payload_json = [0u8; MAX_CLAIMS_BYTES];
    let Some(payload_len) = b64::decode(jws.payload_b64, &mut payload_json) else {
        s.verify_malformed = s.verify_malformed.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::MALFORMED);
        return;
    };
    let json = &payload_json[..payload_len];
    let issuer = jose::claim_str(json, b"iss").unwrap_or(b"");
    // See `resource_gate`: a window check against a clock that reads 0
    // concludes "not yet expired" for every credential ever issued.
    let obs = dev_trusted_unix(sys);
    let Some(now) = time_policy::now_for(time_policy::Decision::CredentialWindow, &obs) else {
        s.verify_expired = s.verify_expired.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::NO_CLOCK);
        return;
    };
    let slot = match select_key(s, issuer, kid, req.expected_profile, now) {
        Ok(slot) => slot,
        Err(why) => {
            s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
            refuse(s, sys, &id, why);
            return;
        }
    };

    // The header's `alg` must agree with the suite the key was delivered
    // under. A token is otherwise free to name an algorithm the key was
    // never intended for, which is the algorithm-confusion class of bug.
    let hdr_alg = jose::claim_str(&header_json[..hdr_len], b"alg").unwrap_or(b"");
    let suite = s.keys[slot].suite;
    if auth_wire::suite::from_jose_alg(hdr_alg) != suite {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::SUITE_MISMATCH);
        return;
    }

    // Decoded only once the SUITE is known, and checked against the length
    // that suite signs in: how many bytes a signature has is a fact about
    // the algorithm, so it cannot be decided before the algorithm is.
    let mut sig_buf = [0u8; auth_wire::suite::MAX_IMPLEMENTED_SIGNATURE_LEN];
    let expected_sig = auth_wire::suite::max_signature_len(suite);
    let sig_ok = expected_sig != 0
        && expected_sig <= sig_buf.len()
        && b64::decode(jws.signature_b64, &mut sig_buf) == Some(expected_sig);
    // Empty unless the decode succeeded, so a refusal below can never be
    // reading bytes the signature did not supply.
    let sig = &sig_buf[..if sig_ok { expected_sig } else { 0 }];

    let pubkey_bytes = s.keys[slot].pubkey;
    let pubkey = &pubkey_bytes[..usize::from(s.keys[slot].pubkey_len)];
    let verified = sig_ok
        && auth_wire::suite::public_key_len_ok(suite, pubkey.len())
        && match suite {
            auth_wire::suite::ES256 => {
                let hash = sha256(jws.signing_input);
                ecdsa_verify(pubkey, &hash, sig)
            }
            auth_wire::suite::ED25519 => ed25519_verify_slice(pubkey, jws.signing_input, sig),
            auth_wire::suite::ML_DSA_44
            | auth_wire::suite::ML_DSA_65
            | auth_wire::suite::ML_DSA_87 => {
                ml_dsa_verify_suite(suite, pubkey, jws.signing_input, sig)
            }
            _ => false,
        };
    if !verified {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::BAD_SIGNATURE);
        return;
    }

    // Signature is valid; now the token must be live and must satisfy the
    // policy the request named. Decoding the payload is this module's job
    // because it already had to: doing it here once, and handing back typed
    // fields, is what stops every consumer re-parsing attacker-controlled
    // JSON to decide who somebody is.
    let iat = jose::claim_u64(json, b"iat").unwrap_or(0);
    let exp = jose::claim_u64(json, b"exp").unwrap_or(0);
    if !jose::within_window(now, iat, exp, CLOCK_SKEW_SECS) {
        s.verify_expired = s.verify_expired.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::EXPIRED);
        return;
    }

    let subject = jose::claim_str(json, b"sub").unwrap_or(b"");
    let audience = jose::claim_str(json, b"aud").unwrap_or(b"");
    let scope = jose::claim_str(json, b"scope").unwrap_or(b"");
    let credential_id = jose::claim_str(json, b"jti").unwrap_or(b"");

    // The policy checks, in one place. Each was previously the caller's
    // job, and an audience check written five times is an audience check
    // that is subtly different five times.
    //
    // An empty expectation means "no rule", which a caller states by
    // writing it — not by forgetting a field.
    if !req.expected_issuer.is_empty() && issuer != req.expected_issuer {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::WRONG_ISSUER);
        return;
    }
    if !req.expected_audience.is_empty() && audience != req.expected_audience {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::WRONG_AUDIENCE);
        return;
    }
    if req.expected_profile != auth_wire::suite::profile::NONE
        && req.expected_profile != s.keys[slot].profile_id
    {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::WRONG_PROFILE);
        return;
    }

    // The key binding, still read: it is what makes the credential
    // non-bearer, and the identity reports it as its own fact rather than as
    // an assurance level.
    let jkt = jose::claim_str(json, b"jkt").unwrap_or(b"");

    // What the credential SAYS was proved, from its own `acr`/`amr` claims —
    // not inferred from its shape. A `cnf` binding says a credential is
    // non-bearer, which is one fact among the several a level is scored
    // from; reading a level out of it would report an answer the credential
    // never made, and would ignore the `amr` of one that did.
    //
    // A credential carrying neither claim scores as the floor, which is the
    // safe direction: an unknown level is never treated as a high one.
    let evidence = read_evidence(json);
    let presented = evidence.level();
    // A credential may not claim a level its own `amr` does not reach.
    // Refused whatever the policy asked for: the contradiction is the
    // credential's, and a caller demanding nothing should still not be
    // handed one that argues with itself.
    if let Some(claimed) =
        jose::claim_str(json, b"acr").and_then(auth_wire::assurance::AssuranceLevel::parse_bytes)
    {
        if !evidence.supports(claimed) {
            s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
            refuse(s, sys, &id, auth_wire::verify_err::INSUFFICIENT_ASSURANCE);
            return;
        }
    }
    let Some(required) = level_from_discriminant(req.min_assurance) else {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::INSUFFICIENT_ASSURANCE);
        return;
    };
    if presented < required {
        s.verify_bad_sig = s.verify_bad_sig.saturating_add(1);
        refuse(s, sys, &id, auth_wire::verify_err::INSUFFICIENT_ASSURANCE);
        return;
    }

    let kid_bytes = s.keys[slot].kid;
    let kid_out = &kid_bytes[..usize::from(s.keys[slot].kid_len)];
    let identity = auth_wire::VerifiedIdentity {
        status: auth_wire::verify_err::OK,
        profile_id: s.keys[slot].profile_id,
        issuer,
        kid: kid_out,
        suite,
        subject,
        thumbprint_alg: if jkt.is_empty() {
            auth_wire::suite::thumbprint::NONE
        } else {
            auth_wire::suite::thumbprint::JWK_SHA256
        },
        key_thumbprint: jkt,
        audience,
        scope,
        issued_at: iat,
        expires_at: exp,
        // Absent `auth_time` falls back to `iat`. A re-issue that carries
        // one gets the real authentication instant; one that does not is
        // reported as authenticated when it was issued, which is the most
        // a credential that says nothing else can support.
        auth_time: jose::claim_u64(json, b"auth_time").unwrap_or(iat),
        evidence: evidence.encode(),
        credential_id,
        // Empty: this module does not record replays. `device_auth` does,
        // for the credentials presented with a proof, and reporting an id
        // here that nothing had recorded would be a claim about state this
        // module does not hold.
        replay_id: &[],
        // The raw payload, for a consumer that needs an application claim.
        // NOT an authorization input — everything a decision is made on is
        // above, typed.
        application: json,
    };

    s.verify_ok = s.verify_ok.saturating_add(1);
    emit(s, sys, &id, &identity);
}

/// Read a credential's assurance claims into the shared evidence type.
///
/// `amr` is a JSON array of RFC 8176 method names. An unrecognised name is
/// dropped rather than carried, so a method this build does not understand
/// can never contribute to a level it computes — the rule
/// `auth_wire::assurance::AuthMethod::parse` already states, applied here.
///
/// The `acr` claim is NOT read back as the level. A level is scored from the
/// methods, and taking the issuer's word for it would let a credential name
/// a level its own `amr` does not support.
fn read_evidence(json: &[u8]) -> auth_wire::assurance::Evidence {
    let auth_time = jose::claim_u64(json, b"auth_time").unwrap_or(0);
    let mut evidence = auth_wire::assurance::Evidence::at(auth_time);
    let Some(amr) = jose::claim_array(json, b"amr") else {
        return evidence;
    };
    for name in amr {
        if let Some(method) = auth_wire::assurance::AuthMethod::parse_bytes(name) {
            evidence = evidence.with(method);
        }
    }
    if amr_contains(json, auth_wire::assurance::AuthMethod::Hwk) {
        evidence = evidence.key_binding(auth_wire::assurance::KeyBinding::Hardware);
    } else if amr_contains(json, auth_wire::assurance::AuthMethod::Swk) {
        evidence = evidence.key_binding(auth_wire::assurance::KeyBinding::Software);
    }
    if amr_contains(json, auth_wire::assurance::AuthMethod::User) {
        evidence = evidence.user_verified(true);
    }
    if amr_contains(json, auth_wire::assurance::AuthMethod::Webauthn) {
        evidence = evidence.phishing_resistant(true);
    }
    evidence
}

/// Whether the credential's `amr` names `method`.
fn amr_contains(json: &[u8], method: auth_wire::assurance::AuthMethod) -> bool {
    jose::claim_array(json, b"amr")
        .is_some_and(|mut names| names.any(|name| name == method.as_str().as_bytes()))
}

/// The level a policy floor discriminant names.
///
/// `None` for a value this build does not know: a floor it cannot interpret
/// is refused rather than treated as the lowest one, because the caller
/// asking for it meant something.
fn level_from_discriminant(value: u8) -> Option<auth_wire::assurance::AssuranceLevel> {
    match value {
        0 => Some(auth_wire::assurance::AssuranceLevel::Aal1),
        1 => Some(auth_wire::assurance::AssuranceLevel::Aal2),
        2 => Some(auth_wire::assurance::AssuranceLevel::Aal3),
        _ => None,
    }
}

/// Answer with a `MSG_VERIFY_RESP`: a 200 whose body is the envelope.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn emit(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    identity: &auth_wire::VerifiedIdentity<'_>,
) {
    let len = match identity.encode(&mut s.out[typed_exchange::ANSWER_AT..]) {
        Ok(len) => len,
        // An identity that does not fit one answer is not delivered in part.
        Err(_) => {
            answer_status(s, sys, id, http::status::INTERNAL_SERVER_ERROR);
            return;
        }
    };
    if let Some(n) = typed_exchange::seal_answer(id, len, &mut s.out) {
        out_send(s, sys, n);
    }
}

/// Answer with a refusal verdict, which carries no identity.
///
/// # Safety
///
/// As [`emit`].
unsafe fn refuse(s: &mut ModuleState, sys: &SyscallTable, id: &ExchangeId, status: u8) {
    emit(s, sys, id, &auth_wire::VerifiedIdentity::refused(status));
}

/// Whether an answer can be written now: the one held, if any, has left.
/// A held answer that can never land is recorded in `refused`, and nothing is
/// written behind it.
///
/// # Safety
///
/// `sys` is the live syscall table.
unsafe fn out_free(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.refused != 0 {
        return false;
    }
    match s.outbox.flush(sys, s.out_responses, &s.out) {
        Ok(clear) => clear,
        Err(rc) => {
            s.refused = rc;
            false
        }
    }
}

/// Offer the `n`-byte answer staged in `out`: placed now, or held for
/// [`out_free`]. One that can never land is recorded in `refused`, and
/// nothing more is sent.
///
/// # Safety
///
/// `sys` is the live syscall table.
unsafe fn out_send(s: &mut ModuleState, sys: &SyscallTable, n: usize) {
    if s.refused != 0 {
        return;
    }
    if let Err(rc) = s.outbox.send(sys, s.out_responses, &s.out, n) {
        s.refused = rc;
    }
}

/// Answer with a status alone: a request this operation did not read.
///
/// # Safety
///
/// As [`emit`].
unsafe fn answer_status(s: &mut ModuleState, sys: &SyscallTable, id: &ExchangeId, status: u16) {
    if let Some(n) = typed_exchange::write_status(id, status, &mut s.out) {
        out_send(s, sys, n);
    }
}
