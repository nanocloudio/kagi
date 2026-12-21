//! Key packages: what a device publishes so others can add it to a group
//! without it being online.
//!
//! A group protocol adds a member by consuming a key package that member
//! published in advance. The package carries an initial key-agreement key,
//! and the security of the resulting group depends on that key being used
//! **once**. A package handed out twice puts two different groups on the same
//! initial secret, which is precisely the forward-secrecy property the
//! protocol was chosen for.
//!
//! So claiming is a one-time operation, and it is the only interesting thing
//! here. Publication, expiry and rotation exist to keep the pool of claimable
//! packages honest.
//!
//! **A module gets the hard part for free.** The host store this replaces had
//! to make claiming one indivisible operation, because a store that read the
//! pool, chose a package and wrote the pool back would hand the same package
//! to two concurrent joiners under load. A module steps once at a time over
//! state nothing else can reach, so the interleaving that failure needs
//! cannot occur — the guarantee is structural rather than upheld.
//!
//! Two paths:
//!
//! * `POST /e2ee/keypackages` publishes a batch for a device.
//! * `POST /e2ee/keypackages/claim` consumes one.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
use fluxor_sdk::crypto::ed25519::*;
use fluxor_sdk::crypto::p256::*;
use fluxor_sdk::crypto::sha256::*;
// ml_dsa.rs needs sha3.rs's SHAKE in scope; sdk_bridge.rs needs both, plus
// ed25519.rs. Order matters for all four.
use fluxor_sdk::crypto::ml_dsa::*;
include!("../../common/sdk_bridge.rs");

#[path = "../../common/http_endpoint.rs"]
pub mod http_endpoint;

use abi::contracts::exchange::{self as x, ExchangeId};
use abi::contracts::exchange_http as http;

#[path = "../../common/auth_wire.rs"]
pub mod auth_wire;
#[path = "../../common/b64.rs"]
pub mod b64;
#[path = "../../common/chan.rs"]
pub mod chan;
#[path = "../../common/e2ee_credential.rs"]
pub mod credential;
#[path = "../../common/device_auth.rs"]
pub mod device_auth;

/// The request collector sizes its header block from what a device presents,
/// and it restates that size rather than importing this module. This is what
/// keeps the two honest: a wider credential here refuses to build until the
/// collector that has to hold it is widened too.
const _: () = assert!(
    http_endpoint::MAX_CREDENTIAL >= device_auth::MAX_SEGMENT,
    "a presented credential must fit the request collector's header block"
);
#[path = "../../common/dpop.rs"]
pub mod dpop;
#[path = "../../common/jose.rs"]
pub mod jose;
#[path = "../../common/jwk.rs"]
pub mod jwk;
#[path = "../../common/time_policy.rs"]
pub mod time_policy;
#[path = "../../common/verify_keyset.rs"]
pub mod verify_keyset;

use credential::Ciphersuite;

/// The exchange contract's method byte for `POST`.
const METHOD_POST: u8 = http::method::POST;

/// Devices whose pools this module holds.
///
/// Bounded, like everything a module keeps resident. A deployment with more
/// devices than this needs a pool per shard, which is a graph decision; a
/// module that grew instead would be a module that runs out of memory at a
/// time nobody chose.
const MAX_DEVICES: usize = 16;
/// Packages one device may have waiting.
const MAX_PACKAGES: usize = 8;
/// The group protocol's own bytes, opaque here.
const MAX_PAYLOAD: usize = 512;
/// Longest device identifier accepted.
const MAX_ID: usize = 64;
const MAX_REQS_PER_STEP: usize = 2;

/// How a package may be consumed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reuse {
    /// Consumed once and then gone. What every package should be.
    Once,
    /// May be served after the pool is empty, repeatedly.
    ///
    /// A deliberate weakening: it keeps a device addable when it has been
    /// offline long enough to exhaust its pool, at the cost of the initial
    /// secret for those additions no longer being unique. Marked so nothing
    /// serves one by accident and a caller that receives one knows it holds
    /// the weaker guarantee.
    LastResort,
}

#[derive(Clone, Copy)]
struct Package {
    payload: [u8; MAX_PAYLOAD],
    payload_len: u16,
    generation: u32,
    not_after: u64,
    reuse: Reuse,
    live: bool,
}

impl Package {
    const fn empty() -> Self {
        Self {
            payload: [0; MAX_PAYLOAD],
            payload_len: 0,
            generation: 0,
            not_after: 0,
            reuse: Reuse::Once,
            live: false,
        }
    }
}

#[derive(Clone, Copy)]
struct Pool {
    device: [u8; MAX_ID],
    device_len: u8,
    /// The generation this pool is for. A rotation makes every earlier
    /// generation unclaimable, which is expressed by emptying the pool
    /// rather than by filtering on read — a package nobody can claim is not
    /// a package worth keeping resident.
    generation: u32,
    packages: [Package; MAX_PACKAGES],
    live: bool,
}

impl Pool {
    const fn empty() -> Self {
        Self {
            device: [0; MAX_ID],
            device_len: 0,
            generation: 0,
            packages: [Package::empty(); MAX_PACKAGES],
            live: false,
        }
    }
}

/// How long a DPoP proof stays fresh.
///
/// A proof's `jti` is remembered for exactly as long as `check_proof` would
/// still accept it — until `iat` plus this window (`replayable_until`), which
/// `device_auth` hands the replay record — so the record neither leaves a
/// replayable gap nor holds a slot for a proof that is already refused.
const PROOF_WINDOW_SECS: u64 = 300;

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_requests: i32,
    in_verify_key: i32,

    /// The issuer keyset. More than one key, indexed by the `kid` a
    /// credential names — see `verify_keyset.rs` for why a single
    /// overwritten key made rotation destructive here.
    keyset: verify_keyset::Keyset,
    /// Proof replay, for this process.
    ///
    /// Time-bounded and fail-closed: an entry lives until the proof it came
    /// from would be refused as stale anyway, and a saturated window refuses
    /// rather than evicting — an eviction under load is an admission under
    /// load.
    ///
    /// Process-local, and correctly so: the state this module guards is its
    /// own memory, so a proof replayed at another replica reaches a
    /// different pool of state and can take nothing this one holds. The
    /// modules whose decisions rest on the shared ledger — admission and the
    /// authorization-code flow — claim their replay identifiers there
    /// instead, because there a replay at another replica reaches the same
    /// state.
    replay: dpop::ReplayWindow<128>,
    /// This listener's public origin, from the `origin` param: the
    /// `scheme://authority` devices reach it at, which a proof's `htu`
    /// names ahead of the request path.
    origin: dpop::Origin,

    keypkg_unauthenticated: u32,
    keypkg_wrong_device: u32,
    out_responses: i32,

    pools: [Pool; MAX_DEVICES],

    package_published: u32,
    package_claimed_exclusive: u32,
    package_claimed_last_resort: u32,
    package_pool_empty: u32,
    package_pool_full: u32,
    package_malformed: u32,

    /// Requests being collected: an exchange's body may be streamed, so a
    /// request is answered once its body is whole.
    exch: http_endpoint::Requests,
    /// One response or body-credit record owed to `out_responses`.
    ///
    /// The step loop places what is owed before it reads anything new, so a
    /// refused write holds the answer instead of losing it. See
    /// [`ExchangeOutbox`] for why silence is the worst way to fail.
    outbox: ExchangeOutbox,
    /// The answer a record `out_responses` can never carry was refused with; 0
    /// when none was. Nothing more is sent once it is set, and the step
    /// fails with it.
    refused: i32,

    buf: [u8; abi::CHANNEL_BUFFER_SIZE],
    out: [u8; abi::CHANNEL_BUFFER_SIZE],
}

fluxor_rt::define_params! {
    ModuleState;

    // This listener's public origin, `scheme://authority` — what a DPoP
    // proof's `htu` names ahead of the request path. Declared, never
    // defaulted: an absent or malformed origin refuses at construction.
    1, origin, str, 0 => |s, d, len| {
        s.origin.set(core::slice::from_raw_parts(d, len));
    };
}

fluxor_rt::module_facts! { state: ModuleState }

#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "fluxor module ABI entry point: the runtime owns these pointers \
              and the signature is fixed by the contract (`keypackage_endpoint::module_new`)"
)]
#[no_mangle]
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
    // SAFETY: per the module ABI, the kernel passes a valid, exclusively
    // borrowed `state` of at least `MODULE_STATE_BYTES` bytes and a live
    // syscall table.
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
        s.in_verify_key = dev_channel_port(sys, 0, 1);
        s.keyset = verify_keyset::Keyset::new();
        s.replay = dpop::ReplayWindow::new();
        s.origin = dpop::Origin::empty();
        parse_tlv(s, params, params_len);
        // The origin must be DECLARED. A proof's `htu` is compared with the
        // URI devices reach this listener at, and only the deployment knows
        // it: the request's own `Host` is the client's to write.
        if s.origin.declared().is_none() {
            let why = b"[keypkg] refusing to construct: origin undeclared or malformed (origin: scheme://host[:port])";
            dev_log(sys, 1, why.as_ptr(), why.len());
            return -1;
        }
        s.keypkg_unauthenticated = 0;
        s.keypkg_wrong_device = 0;
        s.out_responses = out_chan;
        s.exch = http_endpoint::Requests::new();
        s.outbox = ExchangeOutbox::new();
        s.refused = 0;
        s.pools = [Pool::empty(); MAX_DEVICES];
        s.package_published = 0;
        s.package_claimed_exclusive = 0;
        s.package_claimed_last_resort = 0;
        s.package_pool_empty = 0;
        s.package_pool_full = 0;
        s.package_malformed = 0;

        dev_log(sys, 3, b"[keypkg] init".as_ptr(), 13);
        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: as `module_new`.
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;

        let mut worked = drain_verify_key(s, sys);
        for _ in 0..MAX_REQS_PER_STEP {
            // What is already owed goes out first, and nothing new is read
            // until it has gone: a record read and then dropped on a refused
            // write answers its request with silence.
            if !out_free(s, sys) {
                break;
            }
            if !chan::can_read(sys, s.in_requests) {
                break;
            }
            let n = (sys.channel_read)(s.in_requests, s.buf.as_mut_ptr(), s.buf.len());
            if n < x::HDR as i32 {
                break;
            }
            worked = true;
            // Disjoint fields: the collector and the read buffer are borrowed
            // separately so the record needs no copy.
            let outcome = {
                let ModuleState { exch, buf, .. } = &mut *s;
                exch.accept(buf.get(..n as usize).unwrap_or(&[]))
            };
            // Request-body credit the collector owes: the server forwards a
            // body only up to what this endpoint has granted.
            if let Some((gid, bytes)) = s.exch.take_grant() {
                if let Some(n) = http_endpoint::write_grant(&gid, bytes, &mut s.out) {
                    out_send(s, sys, n);
                }
            }
            match outcome {
                Ok(Some(at)) => handle_request(s, sys, at),
                // Collecting; the answer waits for the rest of the body.
                Ok(None) => {}
                // Refusing is a decision, and the caller is owed it. The
                // collector kept the exchange it belongs to, unless the record
                // named none this could answer.
                Err(why) => {
                    if let Some((rid, _)) = s.exch.take_refusal() {
                        respond(s, sys, &rid, 0, http::canonical_status(why.outcome()), &[]);
                    }
                }
            }
        }

        // An answer the response port can never carry: holding it would wait
        // for a drain that cannot help.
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

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a live syscall table.
unsafe fn handle_request(s: &mut ModuleState, sys: &SyscallTable, at: usize) {
    let Some(req) = s.exch.request(at) else {
        return;
    };
    let (id, credit, method) = (req.id, req.resp_credit, req.verb);
    // Copied out of the collector so the handler can still take `&mut s`:
    // the request borrows the table, and answering borrows the module.
    let mut target_buf = [0u8; http_endpoint::MAX_TARGET];
    let path_len = req.target.len().min(target_buf.len());
    target_buf[..path_len].copy_from_slice(&req.target[..path_len]);
    let mut meta_buf = [0u8; http_endpoint::MAX_META];
    let meta_len = req.meta.len().min(meta_buf.len());
    meta_buf[..meta_len].copy_from_slice(&req.meta[..meta_len]);
    let mut body_buf = [0u8; http_endpoint::MAX_BODY];
    let body_len = req.body.len().min(body_buf.len());
    body_buf[..body_len].copy_from_slice(&req.body[..body_len]);
    s.exch.release(at);
    let path = &target_buf[..path_len];
    let headers = &meta_buf[..meta_len];
    let body = &body_buf[..body_len];

    let claiming = path == b"/e2ee/keypackages/claim";
    let publishing = path == b"/e2ee/keypackages";
    if !claiming && !publishing {
        respond(s, sys, &id, credit, 404, br#"{"error":"not_found"}"#);
        return;
    }
    if method != METHOD_POST {
        respond(s, sys, &id, credit, 405, br#"{"error":"invalid_request"}"#);
        return;
    }

    // ── who is publishing or claiming ────────────────────────────────────
    //
    // This endpoint had no authentication at all: any caller who could reach
    // the listener could publish for any device identifier. That is a
    // key-substitution primitive against the E2EE layer — advance another
    // device's generation and its honest packages become unclaimable, then
    // serve your own in their place — and it was reachable before anyone had
    // proved anything.
    // The path is copied out first: it borrows `s.buf`, and authentication
    // needs the whole state mutably.
    let mut route = [0u8; MAX_ID];
    let route_len = path.len().min(MAX_ID);
    route[..route_len].copy_from_slice(&path[..route_len]);
    let Some(device_id) = authenticate(s, sys, &id, credit, &route[..route_len], headers) else {
        return;
    };

    if claiming {
        claim(s, sys, &id, credit, body, &device_id);
    } else {
        publish(s, sys, &id, credit, body, &device_id);
    }
}

/// Verify the presented device certificate and return the device it names.
///
/// Answers the connection itself on refusal, so the caller returns without
/// answering twice.
///
/// # Safety
///
/// As `handle_request`.
unsafe fn authenticate(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    credit: u32,
    path: &[u8],
    headers: &[u8],
) -> Option<AuthenticatedDevice> {
    if s.keyset.is_empty() {
        respond(
            s,
            sys,
            id,
            credit,
            503,
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return None;
    }
    let mut credential = [0u8; device_auth::MAX_SEGMENT];
    let mut proof = [0u8; device_auth::MAX_SEGMENT];
    let (credential_len, proof_len) = {
        (
            header_value(headers, b"authorization")
                .and_then(strip_dpop_scheme)
                .map_or(0, |v| copy_into(v, &mut credential)),
            header_value(headers, b"dpop").map_or(0, |v| copy_into(v, &mut proof)),
        )
    };
    if credential_len == 0 || proof_len == 0 {
        s.keypkg_unauthenticated = s.keypkg_unauthenticated.saturating_add(1);
        respond(s, sys, id, credit, 401, br#"{"error":"invalid_client"}"#);
        return None;
    }

    // A credential's validity window is a statement about a date, so it
    // needs a clock worth believing — and 503 rather than 401, because a
    // deployment without a trustworthy clock has not been given what it
    // needs, which is not the caller's fault.
    //
    // `dev_unix_millis(sys) / 1000` returns 0 on a platform with no RTC,
    // and 0 is a NUMBER: it flowed into the window comparison and the
    // comparison answered. Every `exp` exceeds 0, so a missing clock read
    // as "not yet expired".
    let obs = dev_trusted_unix(sys);
    let Some(now) = time_policy::now_for(time_policy::Decision::CredentialWindow, &obs) else {
        s.keypkg_unauthenticated = s.keypkg_unauthenticated.saturating_add(1);
        respond(
            s,
            sys,
            id,
            credit,
            503,
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return None;
    };
    let mut claims_buf = [0u8; device_auth::MAX_SEGMENT];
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
        device_auth::credential_key_name(&credential[..credential_len], &mut iss, &mut kid)
    {
        if let Ok(k) = s.keyset.select(&iss[..iss_len], &kid[..kid_len], now) {
            pubkey_len = k.pubkey_bytes().len();
            pubkey[..pubkey_len].copy_from_slice(k.pubkey_bytes());
            key_suite = k.suite;
        }
    }

    let admitted = {
        // The window fails closed: a saturated one refuses rather than
        // evicting a live entry, because an eviction under load is an
        // admission under load. Both refusals reach `device_auth` as
        // `false`; the counters below keep them apart for an operator,
        // since "somebody replayed a proof" and "the window is saturated"
        // are different problems.
        let origin = s.origin;
        let mut replay = |jti: &[u8; 32], until: u64| match s.replay.offer(jti, now, until) {
            dpop::Replay::Recorded => true,
            dpop::Replay::Seen => false,
            dpop::Replay::Full => false,
        };
        device_auth::authenticate(
            &VERIFIERS,
            &device_auth::IssuerKey {
                suite: key_suite,
                public: &pubkey[..pubkey_len],
            },
            &device_auth::Presentation {
                credential: &credential[..credential_len],
                proof: &proof[..proof_len],
            },
            &device_auth::Request {
                method: b"POST",
                origin: origin.as_bytes(),
                path,
                now,
            },
            &POLICY,
            &mut claims_buf,
            &mut replay,
        )
    };
    let Ok(admitted) = admitted else {
        s.keypkg_unauthenticated = s.keypkg_unauthenticated.saturating_add(1);
        respond(s, sys, id, credit, 401, br#"{"error":"invalid_client"}"#);
        return None;
    };
    let Some(device_id) = jose::claim_str(admitted.claims, b"device_id") else {
        s.keypkg_unauthenticated = s.keypkg_unauthenticated.saturating_add(1);
        respond(s, sys, id, credit, 401, br#"{"error":"invalid_client"}"#);
        return None;
    };
    let mut out = AuthenticatedDevice {
        id: [0u8; MAX_ID],
        len: 0,
    };
    let n = device_id.len().min(MAX_ID);
    out.id[..n].copy_from_slice(&device_id[..n]);
    out.len = n;
    Some(out)
}

/// The device a verified certificate names.
#[derive(Clone, Copy)]
struct AuthenticatedDevice {
    id: [u8; MAX_ID],
    len: usize,
}

impl AuthenticatedDevice {
    fn as_bytes(&self) -> &[u8] {
        &self.id[..self.len]
    }
}

/// Add a package to a device's pool.
///
/// # Safety
///
/// As `handle_request`.
unsafe fn publish(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    credit: u32,
    body: &[u8],
    authenticated: &AuthenticatedDevice,
) {
    let mut device = [0u8; MAX_ID];
    let mut payload = [0u8; MAX_PAYLOAD];
    let (device_len, payload_len, generation, not_after, reuse, suite_ok) = {
        let device_len = json_string(body, b"device_id", &mut device);
        let mut encoded = [0u8; MAX_PAYLOAD * 2];
        let encoded_len = json_string(body, b"payload", &mut encoded);
        let payload_len = if encoded_len == 0 {
            0
        } else {
            b64::decode(&encoded[..encoded_len], &mut payload).unwrap_or(0)
        };
        let generation = jose::claim_u64(body, b"generation").unwrap_or(0);
        let not_after = jose::claim_u64(body, b"not_after").unwrap_or(0);
        let reuse = match jose::claim_str(body, b"reuse") {
            Some(b"last_resort") => Reuse::LastResort,
            _ => Reuse::Once,
        };
        // A joiner must not be handed a package from a suite its group does
        // not run, so a package naming a suite this build does not attest to
        // is refused at publication rather than discovered at a join.
        let suite_ok = jose::claim_u64(body, b"suite")
            .and_then(|code| u16::try_from(code).ok())
            .and_then(Ciphersuite::from_code)
            .is_some();
        (
            device_len,
            payload_len,
            generation,
            not_after,
            reuse,
            suite_ok,
        )
    };

    // The device is the one the certificate names. A body naming a different
    // one is refused rather than overruled: publishing for another device was
    // the whole defect, and a caller that learns its `device_id` was ignored
    // fixes its code where one silently corrected never finds out.
    if device_len != 0 && &device[..device_len] != authenticated.as_bytes() {
        s.keypkg_wrong_device = s.keypkg_wrong_device.saturating_add(1);
        respond(
            s,
            sys,
            id,
            credit,
            400,
            br#"{"error":"invalid_request","detail":"device_not_caller_selected"}"#,
        );
        return;
    }
    let authenticated_bytes = authenticated.as_bytes();
    let device_len = authenticated_bytes.len();
    device[..device_len].copy_from_slice(authenticated_bytes);

    if device_len == 0 || payload_len == 0 || generation == 0 || not_after == 0 || !suite_ok {
        s.package_malformed = s.package_malformed.saturating_add(1);
        respond(s, sys, id, credit, 400, br#"{"error":"invalid_request"}"#);
        return;
    }
    let Ok(generation) = u32::try_from(generation) else {
        s.package_malformed = s.package_malformed.saturating_add(1);
        respond(s, sys, id, credit, 400, br#"{"error":"invalid_request"}"#);
        return;
    };

    let Some(index) = pool_for(s, &device[..device_len], generation) else {
        s.package_pool_full = s.package_pool_full.saturating_add(1);
        respond(
            s,
            sys,
            id,
            credit,
            503,
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    };

    let Some(slot) = s.pools[index].packages.iter().position(|p| !p.live) else {
        s.package_pool_full = s.package_pool_full.saturating_add(1);
        respond(s, sys, id, credit, 409, br#"{"error":"pool_full"}"#);
        return;
    };

    let package = &mut s.pools[index].packages[slot];
    package.payload = [0; MAX_PAYLOAD];
    package.payload[..payload_len].copy_from_slice(&payload[..payload_len]);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "bounded by MAX_PAYLOAD (`package.payload_len`)"
    )]
    {
        package.payload_len = payload_len as u16;
    }
    package.generation = generation;
    package.not_after = not_after;
    package.reuse = reuse;
    package.live = true;

    s.package_published = s.package_published.saturating_add(1);
    respond(s, sys, id, credit, 200, br#"{"published":true}"#);
}

/// Consume one package for a device.
///
/// # Safety
///
/// As `handle_request`.
unsafe fn claim(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    credit: u32,
    body: &[u8],
    _authenticated: &AuthenticatedDevice,
) {
    let mut device = [0u8; MAX_ID];
    let device_len = { json_string(body, b"device_id", &mut device) };
    if device_len == 0 {
        s.package_malformed = s.package_malformed.saturating_add(1);
        respond(s, sys, id, credit, 400, br#"{"error":"invalid_request"}"#);
        return;
    }
    // A credential's validity window is a statement about a date, so it
    // needs a clock worth believing — and 503 rather than 401, because a
    // deployment without a trustworthy clock has not been given what it
    // needs, which is not the caller's fault.
    //
    // `dev_unix_millis(sys) / 1000` returns 0 on a platform with no RTC,
    // and 0 is a NUMBER: it flowed into the window comparison and the
    // comparison answered. Every `exp` exceeds 0, so a missing clock read
    // as "not yet expired".
    let obs = dev_trusted_unix(sys);
    let Some(now) = time_policy::now_for(time_policy::Decision::CredentialWindow, &obs) else {
        s.package_malformed = s.package_malformed.saturating_add(1);
        respond(
            s,
            sys,
            id,
            credit,
            503,
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    };

    let Some(index) = s
        .pools
        .iter()
        .position(|p| p.live && p.device[..usize::from(p.device_len)] == device[..device_len])
    else {
        s.package_pool_empty = s.package_pool_empty.saturating_add(1);
        respond(s, sys, id, credit, 404, br#"{"error":"no_packages"}"#);
        return;
    };

    // A one-time package first, always. A last-resort package is served only
    // when nothing else is left, because serving one while an exclusive
    // package was available would give away the stronger guarantee for free.
    let exclusive = s.pools[index]
        .packages
        .iter()
        .position(|p| p.live && p.reuse == Reuse::Once && now < p.not_after);
    let chosen = exclusive.or_else(|| {
        s.pools[index]
            .packages
            .iter()
            .position(|p| p.live && p.reuse == Reuse::LastResort && now < p.not_after)
    });
    let Some(slot) = chosen else {
        s.package_pool_empty = s.package_pool_empty.saturating_add(1);
        respond(s, sys, id, credit, 404, br#"{"error":"no_packages"}"#);
        return;
    };

    let package = s.pools[index].packages[slot];
    if package.reuse == Reuse::Once {
        // Consumed here, before anything is written back to the caller. A
        // module steps once at a time, so there is no interleaving in which
        // the same package leaves twice — but marking it spent before the
        // answer is composed keeps that true of any future step that learns
        // to yield partway.
        s.pools[index].packages[slot].live = false;
        s.package_claimed_exclusive = s.package_claimed_exclusive.saturating_add(1);
    } else {
        s.package_claimed_last_resort = s.package_claimed_last_resort.saturating_add(1);
    }

    let mut encoded = [0u8; MAX_PAYLOAD * 2];
    let Some(encoded_len) = b64::encode(
        &package.payload[..usize::from(package.payload_len)],
        &mut encoded,
    ) else {
        respond(s, sys, id, credit, 500, br#"{"error":"server_error"}"#);
        return;
    };

    let mut body = [0u8; MAX_PAYLOAD * 2 + 128];
    let mut at = 0usize;
    let _ = put(&mut body, &mut at, br#"{"exclusive":"#);
    let _ = put(
        &mut body,
        &mut at,
        if package.reuse == Reuse::Once {
            b"true"
        } else {
            b"false"
        },
    );
    let _ = put(&mut body, &mut at, br#","generation":"#);
    let _ = put_u64(&mut body, &mut at, u64::from(package.generation));
    let _ = put(&mut body, &mut at, br#","payload":"#);
    let _ = put(&mut body, &mut at, b"\"");
    let _ = put(&mut body, &mut at, &encoded[..encoded_len]);
    let _ = put(&mut body, &mut at, b"\"}");

    respond(s, sys, id, credit, 200, &body[..at]);
}

/// The pool for a device at `generation`, creating or rotating as needed.
///
/// A newer generation empties the pool rather than filtering on read: a
/// package nobody can claim is not a package worth keeping resident, and a
/// filter would leave the pool looking full while every entry was dead.
fn pool_for(s: &mut ModuleState, device: &[u8], generation: u32) -> Option<usize> {
    if let Some(index) = s
        .pools
        .iter()
        .position(|p| p.live && &p.device[..usize::from(p.device_len)] == device)
    {
        if generation > s.pools[index].generation {
            s.pools[index].packages = [Package::empty(); MAX_PACKAGES];
            s.pools[index].generation = generation;
        } else if generation < s.pools[index].generation {
            // A package for a generation already rotated past is not
            // publishable: it would be claimable material bound to a key the
            // device has said it no longer uses.
            return None;
        }
        return Some(index);
    }

    let free = s.pools.iter().position(|p| !p.live)?;
    if device.len() > MAX_ID {
        return None;
    }
    let pool = &mut s.pools[free];
    *pool = Pool::empty();
    pool.device[..device.len()].copy_from_slice(device);
    #[expect(clippy::cast_possible_truncation, reason = "bounded by MAX_ID above")]
    {
        pool.device_len = device.len() as u8;
    }
    pool.generation = generation;
    pool.live = true;
    Some(free)
}

fn json_string(body: &[u8], key: &[u8], out: &mut [u8]) -> usize {
    let Some(value) = jose::claim_str(body, key) else {
        return 0;
    };
    if value.is_empty() || value.len() > out.len() {
        return 0;
    }
    out[..value.len()].copy_from_slice(value);
    value.len()
}

fn put(out: &mut [u8], at: &mut usize, bytes: &[u8]) -> Option<()> {
    let end = at.checked_add(bytes.len())?;
    out.get_mut(*at..end)?.copy_from_slice(bytes);
    *at = end;
    Some(())
}

fn put_u64(out: &mut [u8], at: &mut usize, mut value: u64) -> Option<()> {
    if value == 0 {
        return put(out, at, b"0");
    }
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    while value > 0 && n < digits.len() {
        digits[n] = b'0' + u8::try_from(value % 10).ok()?;
        value /= 10;
        n += 1;
    }
    let mut ordered = [0u8; 20];
    for i in 0..n {
        ordered[i] = digits[n - 1 - i];
    }
    put(out, at, &ordered[..n])
}

/// # Safety
///
/// As `handle_request`.
unsafe fn respond(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    credit: u32,
    status: u16,
    body: &[u8],
) {
    const CT: &[u8] = b"application/json";
    let Some(total) = http_endpoint::write_response(id, status, CT, body, credit, &mut s.out)
    else {
        return;
    };
    out_send(s, sys, total);
}

/// The primitives the shared authentication fragment is given.
const VERIFIERS: device_auth::Verifiers = device_auth::Verifiers {
    sha256: sha256_into,
    ecdsa_verify,
    ed25519_verify: ed25519_verify_slice,
    ml_dsa_verify: ml_dsa_verify_suite,
};

/// Device certificates only. A key package is published by the device that
/// owns it, not by anything holding an access token.
const POLICY: device_auth::Policy = device_auth::Policy {
    proof_max_age_secs: PROOF_WINDOW_SECS,
    clock_skew_secs: 60,
    expected_cty: Some(b"dc+jwt"),
};

fn sha256_into(data: &[u8], out: &mut [u8; 32]) {
    *out = sha256(data);
}

/// Drain `verify_key`, keeping the key lifecycle into the keyset.
///
/// True when it read a record: the step then runs again for what is left.
///
/// # Safety
///
/// As `handle_request`.
unsafe fn drain_verify_key(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_verify_key < 0 {
        return false;
    }
    let mut read = false;
    for _ in 0..4 {
        if !chan::can_read(sys, s.in_verify_key) {
            break;
        }
        let mut buf = [0u8; 256];
        let (msg_type, plen) = chan::channel_read_msg(sys, s.in_verify_key, &mut buf);
        read = true;
        let payload = &buf[..plen as usize];
        // The whole key lifecycle, not a single overwriting delivery. See
        // `verify_keyset.rs`: a store holding one key and discarding the kid
        // cannot rotate — the new key invalidates every live credential the
        // moment it lands, and an unknown kid is checked against whatever
        // arrived last.
        s.keyset.apply(msg_type, payload);
    }
    read
}

/// A header field's value by its lowercase name, from the request meta.
fn header_value<'a>(meta: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    x::meta_get(meta, name)
}

fn strip_dpop_scheme(value: &[u8]) -> Option<&[u8]> {
    let scheme = b"DPoP ";
    if value.len() > scheme.len() && value[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(trim(&value[scheme.len()..]))
    } else {
        None
    }
}

fn copy_into(value: &[u8], out: &mut [u8]) -> usize {
    let n = value.len().min(out.len());
    out[..n].copy_from_slice(&value[..n]);
    if value.len() > out.len() {
        0
    } else {
        n
    }
}

fn trim(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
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

#[no_mangle]
#[link_section = ".text.module_drain"]
pub extern "C" fn module_drain(_state: *mut u8) -> i32 {
    0
}
