//! Certificate endpoint — an X.509 client certificate for a device key.
//!
//! kagi's device identities are signed JWTs, which suit bearer flows and
//! cannot drive a TLS client-certificate bootstrap. `POST /pki/certificate`
//! closes that gap: it takes a subject public key and a SPIFFE identity, and
//! answers with a DER-encoded end-entity certificate this CA signed.
//!
//! **Its own deployment, not the issuer's.** A PKI authority is a different
//! thing from a token issuer — a different key, a different blast radius,
//! plausibly a different machine — so it gets its own graph (`configs/
//! pki.yaml`) rather than sharing the issuer's. The issuer graph is also
//! already at `LINUX_NET_MAX_INBOUND`, the provider's eight producer lanes,
//! so a ninth `http` module there would get no lane and never bind.
//!
//! Three classes of identity are issued, by the request's `class`: a
//! `device` (`tenant` + `device`, the default), a `host` (`host_id`, the
//! deployment's fixed 16-byte host identity as 32 hex digits) and an
//! `operator` (`operator_id`, likewise). Which classes this authority mints
//! is the graph's `issue_classes` parameter, devices alone by default: a
//! host or operator leaf is what authorises a control act
//! (`modules/common/control_act.rs`), so minting one is a deployment
//! decision. Every leaf with a SPIFFE SAN carries `clientAuth` and
//! `serverAuth`, which is what lets a host present it on either end of a
//! mutually authenticated control link.
//!
//! The SPIFFE identity goes in the `subjectAltName`, not the subject `CN`.
//! Relying parties authorize on the SAN URI; an identity written only into
//! the `CN` is a certificate that authorizes nothing.
//!
//! Both the CA key and the subject key may be Ed25519 or P-256, because the
//! carriers need different ones. A device bootstrapping mTLS presents
//! whichever key it holds; a JWT-SVID is ES256-signed by a P-256 leaf key and
//! its relying party requires a P-256 trust root, so an Ed25519-only
//! authority could not serve that carrier at all.
//!
//! **How long a leaf lasts** is the request's `lifetime_s` (seconds), clamped
//! to the graph's `min_lifetime_s`/`max_lifetime_s` (default 5 minutes and a
//! year); a request that names none gets 30 days, what every caller before
//! the field got. The answer carries the lifetime issued (`lifetime_s`). A
//! lifetime is the caller's to ask because it is a property of the thing
//! certified (an industrial sensor renews daily; a consumer device may be
//! unpowered for weeks), and the bounds are the deployment's.
//!
//! **Where a server is reached.** A leaf may name hosts: `dns`, each name
//! under the graph's `dns_suffix`, and `ip`, IPv4 literals (comma-separated,
//! at most four) when the graph's `ip_sans` is set, written as `iPAddress`
//! entries after the `dNSName`s. A client that dials an address checks it
//! against those and never against a name, so a server a device reaches by
//! its node's address needs one. One entry the authority may not sign
//! refuses the request whole (400 `dns name not allowed` / `ip address not
//! allowed`).
//!
//! `GET /pki/ca` answers with the authority's own self-signed certificate —
//! the trust root a relying party chains to. Serving it is not a convenience:
//! a CA whose certificate had to be copied out of band is a CA whose
//! certificate goes stale somewhere.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
use fluxor_sdk::crypto::p256::*;
use fluxor_sdk::crypto::sha256::*;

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
#[path = "../../common/der.rs"]
pub mod der;
#[path = "../../common/issuer_key.rs"]
pub mod issuer_key;
#[path = "../../common/jose.rs"]
pub mod jose;
use abi::contracts::key_vault;
#[path = "../../common/spiffe.rs"]
pub mod spiffe;
#[path = "../../common/time_policy.rs"]
pub mod time_policy;

/// The exchange contract's method byte for `POST`.
const METHOD_POST: u8 = http::method::POST;

/// How long an issued certificate is valid, in seconds, when the request
/// names no `lifetime_s`: what every caller before that field existed got.
const CERTIFICATE_TTL_SECS: u64 = 30 * 24 * 3600;
/// The bounds a requested lifetime is clamped to, unless the graph sets its
/// own (`min_lifetime_s`, `max_lifetime_s`): five minutes, a year.
const MIN_LIFETIME_SECS: u32 = 300;
const MAX_LIFETIME_SECS: u32 = 365 * 24 * 3600;
/// How long the authority's own certificate is valid. Longer than a leaf,
/// because rotating a trust root is a deployment-wide event.
const CA_TTL_SECS: u64 = 3650 * 24 * 3600;
/// Longest value read from a request.
const MAX_FIELD: usize = 256;
/// The DER a certificate occupies. A leaf with one SAN is a few hundred
/// bytes; 2 KiB is room for a long SPIFFE path and no room for a surprise.
const MAX_DER: usize = 2048;
const MAX_REQS_PER_STEP: usize = 2;

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_requests: i32,
    out_responses: i32,
    in_key: i32,

    /// The CA's private key: an Ed25519 seed, or a P-256 scalar.
    /// out[1]: the CA's public half, as a VERIFY KEY_ADD.
    out_key_announce: i32,
    /// The CA signing key, held in the vault under the label the keyset
    /// record names. This module never holds a private key.
    key: issuer_key::IssuerKey,
    /// Scratch for one vault SIGN over a TBSCertificate, kept in module
    /// state rather than on the PIC stack.
    sign_scratch: [u8; MAX_DER + issuer_key::SIGN_SCRATCH_OVERHEAD],
    /// `auth_wire::suite` of the loaded key.
    /// The credential suite of the loaded key.
    key_suite: u16,

    /// The CA's own name, and the trust domain its SPIFFE ids belong to.
    /// Graph parameters: a caller that could name its own issuer could get a
    /// certificate claiming to come from another authority.
    issuer_cn: [u8; MAX_FIELD],
    issuer_cn_len: u16,
    trust_domain: [u8; MAX_FIELD],
    trust_domain_len: u16,
    /// The one DNS suffix this authority may put in a certificate
    /// (`.svc.cluster.local`). A graph parameter: a caller that chose its own
    /// DNS names from an open endpoint could get a certificate for a name it
    /// has no claim to. Unset = no DNS names at all.
    dns_suffix: [u8; MAX_FIELD],
    dns_suffix_len: u16,
    /// Whether a request may name IPv4 addresses (`ip`) as iPAddress SANs: a
    /// server a client reaches by address is checked against those, never
    /// against a dNSName. A graph parameter, off by default: an authority
    /// whose callers may choose their own addresses is one the deployment
    /// decided on, as it decides `dns_suffix`.
    ip_sans: u8,
    /// The identity classes this authority issues, comma-separated
    /// (`device`, `host`, `operator`); `device` alone when unset. A graph
    /// parameter: a host identity authorises ownership-changing control acts
    /// (`control_act.rs`), so which endpoint may mint one is the
    /// deployment's decision, never a caller's.
    issue_classes: [u8; MAX_FIELD],
    issue_classes_len: u16,
    /// The vault label of the CA key, when the GRAPH names it rather than an
    /// operator pushing a keyset record on `signing_key`. A label is not a
    /// secret — it names a key the vault generates and never exports — so it
    /// can be configuration, and a deployment whose trust root is one vault
    /// key needs no control channel to bring its authority up. Opened on the
    /// first step; unset = wait for `signing_key`, as before.
    key_label: [u8; auth_wire::MAX_KEY_LABEL],
    key_label_len: u8,
    /// `auth_wire::suite` the labelled key is opened under.
    label_suite: u16,
    /// A `signing_key` record whose key the vault could not open yet
    /// (`answer::RETRY`), handled again each step before any newer one.
    key_pending: issuer_key::PendingRecord,

    /// The bounds a certificate's lifetime is clamped to, in seconds. Graph
    /// parameters: the caller asks for a lifetime, the deployment decides how
    /// short and how long one may be.
    min_lifetime_s: u32,
    max_lifetime_s: u32,

    /// Serial numbers, monotonic. Two certificates from one CA sharing a
    /// serial is what makes revocation ambiguous.
    next_serial: u64,

    certificate_issued: u32,
    certificate_no_key: u32,
    certificate_malformed: u32,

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

    1, issuer_cn, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n {
            s.issuer_cn[i] = *d.add(i);
            i += 1;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`s.issuer_cn_len`)"
        )]
        {
            s.issuer_cn_len = n as u16;
        }
    };

    3, dns_suffix, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n {
            s.dns_suffix[i] = *d.add(i);
            i += 1;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`s.dns_suffix_len`)"
        )]
        {
            s.dns_suffix_len = n as u16;
        }
    };

    4, key_label, str, 0 => |s, d, len| {
        let n = if len > auth_wire::MAX_KEY_LABEL { 0 } else { len };
        let mut i = 0usize;
        while i < n {
            s.key_label[i] = *d.add(i);
            i += 1;
        }
        #[expect(clippy::cast_possible_truncation, reason = "bounded by MAX_KEY_LABEL above")]
        {
            s.key_label_len = n as u8;
        }
    };

    5, key_suite, u16, 1 => |s, d, len| {
        s.label_suite = p_u16(d, len, 0, auth_wire::suite::ES256);
    };

    6, issue_classes, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n {
            s.issue_classes[i] = *d.add(i);
            i += 1;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`s.issue_classes_len`)"
        )]
        {
            s.issue_classes_len = n as u16;
        }
    };

    7, min_lifetime_s, u32, 300 => |s, d, len| {
        s.min_lifetime_s = p_u32(d, len, 0, MIN_LIFETIME_SECS);
    };

    8, max_lifetime_s, u32, 31536000 => |s, d, len| {
        s.max_lifetime_s = p_u32(d, len, 0, MAX_LIFETIME_SECS);
    };

    9, ip_sans, u8, 0 => |s, d, len| {
        s.ip_sans = u8::from(p_u8(d, len, 0, 0) != 0);
    };

    2, trust_domain, str, 0 => |s, d, len| {
        let n = if len > MAX_FIELD { MAX_FIELD } else { len };
        let mut i = 0usize;
        while i < n {
            s.trust_domain[i] = *d.add(i);
            i += 1;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clamped to MAX_FIELD above (`certificate_endpoint::s.trust_domain_len`)"
        )]
        {
            s.trust_domain_len = n as u16;
        }
    };
}

fluxor_rt::module_facts! { state: ModuleState }

#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "fluxor module ABI entry point: the runtime owns these pointers \
              and the signature is fixed by the contract (`certificate_endpoint::module_new`)"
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
        s.out_responses = out_chan;
        s.exch = http_endpoint::Requests::new();
        s.outbox = ExchangeOutbox::new();
        s.refused = 0;
        s.in_key = dev_channel_port(sys, 0, 1);
        s.out_key_announce = dev_channel_port(sys, 1, 1);
        s.key = issuer_key::IssuerKey::empty();
        s.key_suite = 0;
        s.issuer_cn = [0; MAX_FIELD];
        s.issuer_cn_len = 0;
        s.trust_domain = [0; MAX_FIELD];
        s.trust_domain_len = 0;
        s.dns_suffix = [0; MAX_FIELD];
        s.dns_suffix_len = 0;
        s.ip_sans = 0;
        s.issue_classes = [0; MAX_FIELD];
        s.issue_classes_len = 0;
        s.key_label = [0; auth_wire::MAX_KEY_LABEL];
        s.key_label_len = 0;
        s.label_suite = auth_wire::suite::ES256;
        s.key_pending = issuer_key::PendingRecord::empty();
        s.next_serial = 1;
        s.certificate_issued = 0;
        s.certificate_no_key = 0;
        s.certificate_malformed = 0;

        parse_tlv(s, params, params_len);

        dev_log(sys, 3, b"[pki] init".as_ptr(), 10);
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

        open_labelled_key(s, sys);
        let mut worked = drain_key(s, sys);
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
            // A refusal is still a decision, and the caller is owed it: an
            // endpoint that drops one answers with silence, which a client
            // cannot tell from a server that hung.
            if let Some((rid, why)) = s.exch.take_refusal() {
                respond(
                    s,
                    sys,
                    &rid,
                    0,
                    http::canonical_status(why.outcome()),
                    b"",
                    &[],
                );
            }
            if let Ok(Some(at)) = outcome {
                handle_request(s, sys, at);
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

/// Open the graph-named CA key, once. A label that does not open (no vault,
/// an unimplemented suite) is logged and cleared rather than retried every
/// step: the endpoint then answers 503 until a `signing_key` record arrives.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a live syscall table.
unsafe fn open_labelled_key(s: &mut ModuleState, sys: &SyscallTable) {
    if s.key_label_len == 0 {
        return;
    }
    let n = usize::from(s.key_label_len);
    let mut label = [0u8; auth_wire::MAX_KEY_LABEL];
    label[..n].copy_from_slice(&s.key_label[..n]);
    let rc = if auth_wire::suite::is_implemented(s.label_suite) {
        s.key.open_status(sys, s.label_suite, &label[..n])
    } else {
        answer::INVALID
    };
    // The vault cannot answer yet: keep the label and ask on a later step.
    if rc == answer::RETRY {
        return;
    }
    s.key_label_len = 0;
    if rc != 0 {
        let m = b"[pki] key_label did not open";
        dev_log(sys, 1, m.as_ptr(), m.len());
        return;
    }
    s.key_suite = s.label_suite;
    let mut issuer = [0u8; MAX_FIELD];
    let il = usize::from(s.issuer_cn_len);
    issuer[..il].copy_from_slice(&s.issuer_cn[..il]);
    announce_public_key(
        s,
        sys,
        &issuer[..il.min(255)],
        b"ca",
        auth_wire::suite::profile::DEVICE_CERTIFICATE,
    );
}

/// True when it read a record: the step then runs again for what is left.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a live syscall table.
unsafe fn drain_key(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_key < 0 {
        return false;
    }
    if s.key_pending.is_held() {
        let mut held = [0u8; issuer_key::KEY_RECORD_MAX];
        let n = s.key_pending.take(&mut held);
        if take_key_record(s, sys, &held[..n]) {
            s.key_pending.hold(&held[..n]);
            return false;
        }
    }
    let mut read = false;
    for _ in 0..4 {
        if !chan::can_read(sys, s.in_key) {
            break;
        }
        let mut buf = [0u8; 256];
        let (msg_type, plen) = chan::channel_read_msg(sys, s.in_key, &mut buf);
        read = true;
        // The key lifecycle, not a single raw-key delivery. This endpoint
        // signs one artefact shape and holds one key for it, so it takes
        // the ADD for its own profile and ignores everything else on the
        // channel — the channel carries the whole issuer keyset.
        if msg_type != auth_wire::MSG_KEY_ADD {
            continue;
        }
        let payload = &buf[..plen as usize];
        if take_key_record(s, sys, payload) {
            s.key_pending.hold(payload);
            return true;
        }
    }
    read
}

/// Act on one `signing_key` ADD record. True when the vault could not open
/// its key yet (`answer::RETRY`), so the record is to be handled again.
///
/// # Safety
///
/// As `drain_key`.
unsafe fn take_key_record(s: &mut ModuleState, sys: &SyscallTable, payload: &[u8]) -> bool {
    let Ok(rec) = auth_wire::KeyRecord::decode_add(payload) else {
        return false;
    };
    if rec.key_use != auth_wire::key_use::SIGN
        || rec.profile_id != auth_wire::suite::profile::DEVICE_CERTIFICATE
    {
        return false;
    }
    if !auth_wire::suite::is_implemented(rec.suite)
        || rec.key_ref.is_empty()
        || rec.key_ref.len() > auth_wire::MAX_KEY_LABEL
    {
        return false;
    }
    // The record names a LABEL. A CA key is the one key in this system
    // whose compromise forges every identity it ever issued, so it is
    // the last one that should have travelled as bytes.
    s.key.close(sys);
    match s.key.open_status(sys, rec.suite, rec.key_ref) {
        0 => {}
        answer::RETRY => return true,
        _ => return false,
    }
    s.key_suite = rec.suite;
    announce_public_key(s, sys, rec.issuer, rec.kid, rec.profile_id);
    false
}

/// # Safety
///
/// As `drain_key`.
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
    let mut body_buf = [0u8; http_endpoint::MAX_BODY];
    let body_len = req.body.len().min(body_buf.len());
    body_buf[..body_len].copy_from_slice(&req.body[..body_len]);
    s.exch.release(at);
    let path = &target_buf[..path_len];
    let body = &body_buf[..body_len];

    let issuing = path == b"/pki/certificate";
    let root = path == b"/pki/ca";
    if !issuing && !root {
        respond(
            s,
            sys,
            &id,
            credit,
            404,
            b"application/json",
            br#"{"error":"not_found"}"#,
        );
        return;
    }
    if root {
        serve_ca(s, sys, &id, credit);
        return;
    }
    if method != METHOD_POST {
        respond(
            s,
            sys,
            &id,
            credit,
            405,
            b"application/json",
            br#"{"error":"invalid_request"}"#,
        );
        return;
    }
    if !s.key.is_open() {
        s.certificate_no_key = s.certificate_no_key.saturating_add(1);
        respond(
            s,
            sys,
            &id,
            credit,
            503,
            b"application/json",
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    }

    let mut subject = [0u8; MAX_FIELD];
    let mut tenant = [0u8; MAX_FIELD];
    let mut device = [0u8; MAX_FIELD];
    let mut class_name = [0u8; MAX_FIELD];
    let mut fixed_id = [0u8; MAX_FIELD];
    let mut ed25519_key = [0u8; 32];
    let mut p256_point = [0u8; 65];
    let mut dns = [0u8; MAX_DNS];
    let mut ip_list = [0u8; MAX_IP_LIST];
    let lifetime: u64;
    let (subject_len, tenant_len, device_len, key_bytes, dns_len, class_len, fixed_len, ip_len) = {
        let dns_len = json_string(body, b"dns", &mut dns);
        let ip_len = json_string(body, b"ip", &mut ip_list);
        let subject_len = json_string(body, b"subject", &mut subject);
        let tenant_len = json_string(body, b"tenant", &mut tenant);
        let device_len = json_string(body, b"device", &mut device);
        // Which class of identity is asked for. Absent means a device, which
        // is what every caller before this field existed asked for. A host
        // names its `host_id`, an operator its `operator_id`: 32 lowercase
        // hex digits, the deployment's fixed 16-byte identity for it.
        let class_len = json_string(body, b"class", &mut class_name);
        lifetime = certificate_lifetime(
            jose::claim_u64(body, b"lifetime_s"),
            s.min_lifetime_s,
            s.max_lifetime_s,
        );
        let fixed_len = match &class_name[..class_len] {
            b"host" => json_string(body, b"host_id", &mut fixed_id),
            b"operator" => json_string(body, b"operator_id", &mut fixed_id),
            _ => 0,
        };
        let mut encoded = [0u8; 192];
        let encoded_len = json_string(body, b"public_key", &mut encoded);
        // The key's own length says which kind it is: 32 bytes is Ed25519, 65
        // is an uncompressed SEC1 point. No `alg` field, because a caller
        // that named its key's type separately could name one the bytes are
        // not.
        let mut scratch = [0u8; 65];
        let key_bytes = if encoded_len == 0 {
            0
        } else {
            b64::decode(&encoded[..encoded_len], &mut scratch).unwrap_or(0)
        };
        match key_bytes {
            32 => ed25519_key.copy_from_slice(&scratch[..32]),
            65 => p256_point.copy_from_slice(&scratch),
            _ => {}
        }
        (
            subject_len,
            tenant_len,
            device_len,
            key_bytes,
            dns_len,
            class_len,
            fixed_len,
            ip_len,
        )
    };
    // DNS names, when asked for: each must be a plain hostname ending in the
    // configured suffix. One name outside it refuses the whole request —
    // issuing the rest would be a certificate the caller did not ask for.
    if dns_len > 0
        && !dns_names_allowed(
            &dns[..dns_len],
            &s.dns_suffix[..usize::from(s.dns_suffix_len)],
        )
    {
        s.certificate_malformed = s.certificate_malformed.saturating_add(1);
        respond(
            s,
            sys,
            &id,
            credit,
            400,
            b"application/json",
            br#"{"error":"invalid_request","error_description":"dns name not allowed"}"#,
        );
        return;
    }
    // IPv4 addresses, when asked for and this authority issues them: each a
    // dotted quad, at most `MAX_IPS`. One that is not refuses the request
    // whole, as a DNS name outside the suffix does.
    let mut ipv4 = [[0u8; 4]; MAX_IPS];
    let ip_n = if ip_len == 0 {
        Some(0)
    } else if s.ip_sans == 0 {
        None
    } else {
        ipv4_list(&ip_list[..ip_len], &mut ipv4)
    };
    let Some(ip_n) = ip_n else {
        s.certificate_malformed = s.certificate_malformed.saturating_add(1);
        respond(
            s,
            sys,
            &id,
            credit,
            400,
            b"application/json",
            br#"{"error":"invalid_request","error_description":"ip address not allowed"}"#,
        );
        return;
    };
    let subject_key = match key_bytes {
        32 => der::SubjectKey::Ed25519(&ed25519_key),
        // An uncompressed point starts 0x04; a compressed one would need the
        // curve arithmetic to recover Y, which this does not do.
        65 if p256_point[0] == 0x04 => der::SubjectKey::P256(&p256_point),
        _ => {
            s.certificate_malformed = s.certificate_malformed.saturating_add(1);
            respond(
                s,
                sys,
                &id,
                credit,
                400,
                b"application/json",
                br#"{"error":"invalid_request"}"#,
            );
            return;
        }
    };

    let class = match &class_name[..class_len] {
        b"" | b"device" => spiffe::Class::Device,
        b"host" => spiffe::Class::Host,
        b"operator" => spiffe::Class::Operator,
        _ => {
            s.certificate_malformed = s.certificate_malformed.saturating_add(1);
            respond(
                s,
                sys,
                &id,
                credit,
                400,
                b"application/json",
                br#"{"error":"invalid_request","error_description":"unknown class"}"#,
            );
            return;
        }
    };
    // A class the graph did not admit is refused as a policy decision, not a
    // malformed request: the request is well formed, this authority just
    // does not mint that kind of identity.
    if !class_admitted(&s.issue_classes[..usize::from(s.issue_classes_len)], class) {
        respond(
            s,
            sys,
            &id,
            credit,
            403,
            b"application/json",
            br#"{"error":"access_denied","error_description":"class not issued here"}"#,
        );
        return;
    }
    let well_formed = subject_len != 0
        && match class {
            spiffe::Class::Device => tenant_len != 0 && device_len != 0,
            _ => fixed_len == spiffe::ID_HEX_LEN,
        };
    if !well_formed {
        s.certificate_malformed = s.certificate_malformed.saturating_add(1);
        respond(
            s,
            sys,
            &id,
            credit,
            400,
            b"application/json",
            br#"{"error":"invalid_request"}"#,
        );
        return;
    }

    // The SPIFFE id is composed here from the deployment's trust domain and
    // the tenant and device (or the fixed id) the caller named — never taken
    // whole from the request, because a caller that could write its own
    // SPIFFE id could write one in somebody else's trust domain.
    let mut san = [0u8; spiffe::MAX_NAME];
    let trust_domain = &s.trust_domain[..usize::from(s.trust_domain_len)];
    let composed = match class {
        spiffe::Class::Device => spiffe::write_device(
            &mut san,
            trust_domain,
            &tenant[..tenant_len],
            &device[..device_len],
        ),
        // Written from the parsed id rather than the caller's hex, so the
        // path is the id's one canonical spelling: a caller writing
        // uppercase hex gets the lowercase name, or nothing.
        _ => decode_fixed_id(&fixed_id[..fixed_len]).and_then(|fixed| {
            if class == spiffe::Class::Host {
                spiffe::write_host(&mut san, trust_domain, &fixed)
            } else {
                spiffe::write_operator(&mut san, trust_domain, &fixed)
            }
        }),
    };
    let Some(san_len) = composed else {
        s.certificate_malformed = s.certificate_malformed.saturating_add(1);
        respond(
            s,
            sys,
            &id,
            credit,
            400,
            b"application/json",
            br#"{"error":"invalid_request"}"#,
        );
        return;
    };

    // A certificate's validity window is stamped here, so it needs a clock
    // worth believing. Stamping one from a clock that reads 0 issues a
    // certificate valid from 1970 — which, with an issuer-owned lifetime
    // added, is a certificate that expired before it was signed and would
    // be refused by every verifier including this issuer's own.
    let obs = dev_trusted_unix(sys);
    let Some(now) = time_policy::now_for(time_policy::Decision::CertificateValidity, &obs) else {
        s.certificate_malformed = s.certificate_malformed.saturating_add(1);
        respond(
            s,
            sys,
            &id,
            credit,
            503,
            b"application/json",
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    };
    let serial = s.next_serial;

    // The authority's key, named in the leaf (its authorityKeyIdentifier) and
    // certified in the chain answered beside it.
    let Some(ca_public) = ca_public_key(s) else {
        respond(
            s,
            sys,
            &id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };
    let ids = der::KeyIds {
        subject: key_id(subject_key),
        authority: key_id(ca_subject_key(&ca_public)),
    };

    let mut tbs = [0u8; MAX_DER];
    let tbs_len = {
        let mut w = der::Writer::new(&mut tbs);
        if w.tbs_certificate(
            &serial.to_be_bytes(),
            &s.issuer_cn[..usize::from(s.issuer_cn_len)],
            &subject[..subject_len],
            subject_key,
            algorithm(s.key_suite),
            now,
            now + lifetime,
            &san[..san_len],
            &dns[..dns_len],
            &ipv4[..ip_n],
            &ids,
        )
        .is_err()
        {
            respond(
                s,
                sys,
                &id,
                credit,
                500,
                b"application/json",
                br#"{"error":"server_error"}"#,
            );
            return;
        }
        w.len()
    };

    let mut certificate = [0u8; MAX_DER];
    let Some(cert_len) = seal(s, &tbs[..tbs_len], &mut certificate) else {
        respond(
            s,
            sys,
            &id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };

    s.next_serial = s.next_serial.saturating_add(1);
    s.certificate_issued = s.certificate_issued.saturating_add(1);

    // The DER goes back base64'd inside JSON rather than as
    // `application/pkix-cert`, so one response shape covers the refusals too
    // and a caller parses one thing.
    let mut encoded = [0u8; MAX_DER * 2];
    let Some(encoded_len) = b64::encode(&certificate[..cert_len], &mut encoded) else {
        respond(
            s,
            sys,
            &id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };
    // The chain the leaf verifies against, in the same answer: a caller that
    // must fetch the root separately is a caller whose root and leaf can come
    // from two different moments of this authority (as ACME answers with the
    // chain). The CA certificate is re-sealed per answer, so its window runs
    // from now like `GET /pki/ca`'s does.
    let mut ca_der = [0u8; MAX_DER];
    let ca_len = ca_certificate(s, &ca_public, now, &mut ca_der);
    let Some(ca_len) = ca_len else {
        respond(
            s,
            sys,
            &id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };
    let mut ca_b64 = [0u8; MAX_DER * 2];
    let Some(ca_b64_len) = b64::encode(&ca_der[..ca_len], &mut ca_b64) else {
        respond(
            s,
            sys,
            &id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };
    let mut body = [0u8; MAX_DER * 4 + 160];
    let mut at = 0usize;
    let _ = put(&mut body, &mut at, br#"{"certificate":""#);
    let _ = put(&mut body, &mut at, &encoded[..encoded_len]);
    let _ = put(&mut body, &mut at, br#"","ca":""#);
    let _ = put(&mut body, &mut at, &ca_b64[..ca_b64_len]);
    let _ = put(&mut body, &mut at, br#"","spiffe_id":""#);
    let _ = put(&mut body, &mut at, &san[..san_len]);
    let _ = put(&mut body, &mut at, br#"","lifetime_s":"#);
    let mut digits = [0u8; 20];
    let _ = put(&mut body, &mut at, decimal(lifetime, &mut digits));
    let _ = put(&mut body, &mut at, b"}");

    respond(s, sys, &id, credit, 200, b"application/json", &body[..at]);
}

/// A key's identifier, RFC 7093 method 1: the leftmost 160 bits of the
/// SHA-256 of its subjectPublicKey bits. The authority's is its CA
/// certificate's `subjectKeyIdentifier` and every leaf's
/// `authorityKeyIdentifier`; a leaf's own is its `subjectKeyIdentifier`.
fn key_id(key: der::SubjectKey<'_>) -> der::KeyId {
    let digest = sha256(key.public_bits());
    let mut id = [0u8; 20];
    for (d, s) in id.iter_mut().zip(digest.iter()) {
        *d = *s;
    }
    id
}

/// The authority's public key as the key a certificate binds.
fn ca_subject_key(public: &CaPublicKey) -> der::SubjectKey<'_> {
    match public {
        CaPublicKey::Ed25519(key) => der::SubjectKey::Ed25519(key),
        CaPublicKey::P256(point) => der::SubjectKey::P256(point),
    }
}

/// The algorithm the loaded key signs with.
const fn algorithm(key_suite: u16) -> der::SigningAlgorithm {
    if key_suite == auth_wire::suite::ES256 {
        der::SigningAlgorithm::P256
    } else {
        der::SigningAlgorithm::Ed25519
    }
}

/// Sign `tbs` and wrap it into a whole certificate in `out`.
fn seal(s: &mut ModuleState, tbs: &[u8], out: &mut [u8]) -> Option<usize> {
    let algorithm = algorithm(s.key_suite);
    let mut w = der::Writer::new(out);
    w.constructed(0x30, |cert| {
        // The TBS goes in byte for byte as it was signed. Re-encoding it from
        // its fields could produce a different — still valid — encoding, and
        // the signature would not verify over that one.
        cert.raw(tbs)?;
        cert.signature_algorithm(algorithm)?;
        match algorithm {
            der::SigningAlgorithm::Ed25519 => {
                let sig = sign_tbs(s, tbs, false).ok_or(der::DerError::TooLong)?;
                cert.bit_string(&sig)
            }
            der::SigningAlgorithm::P256 => {
                let raw = sign_tbs(s, tbs, true).ok_or(der::DerError::TooLong)?;
                let (encoded, len) = encode_der_signature(&raw);
                cert.ecdsa_signature(encoded.get(..len).ok_or(der::DerError::TooLong)?)
            }
        }
    })
    .ok()?;
    Some(w.len())
}

/// The authority's own certificate: self-signed, and a CA.
///
/// The authority's self-signed certificate, DER, into `out`. Issuer and
/// subject are the same name: that is what self-signed means, and a verifier
/// reads the pair to decide it is a root.
fn ca_certificate(
    s: &mut ModuleState,
    public: &CaPublicKey,
    now: u64,
    out: &mut [u8],
) -> Option<usize> {
    let cn_len = usize::from(s.issuer_cn_len);
    let mut tbs = [0u8; MAX_DER];
    let tbs_len = {
        let mut w = der::Writer::new(&mut tbs);
        let subject_key = ca_subject_key(public);
        w.ca_certificate(
            &1u64.to_be_bytes(),
            &s.issuer_cn[..cn_len],
            subject_key,
            algorithm(s.key_suite),
            now,
            now + CA_TTL_SECS,
            &key_id(subject_key),
        )
        .ok()?;
        w.len()
    };
    seal(s, &tbs[..tbs_len], out)
}

/// # Safety
///
/// As `drain_key`.
unsafe fn serve_ca(s: &mut ModuleState, sys: &SyscallTable, id: &ExchangeId, credit: u32) {
    if !s.key.is_open() {
        s.certificate_no_key = s.certificate_no_key.saturating_add(1);
        respond(
            s,
            sys,
            id,
            credit,
            503,
            b"application/json",
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    }
    // The CA certificate's own validity window, stamped here.
    let obs = dev_trusted_unix(sys);
    let Some(now) = time_policy::now_for(time_policy::Decision::CertificateValidity, &obs) else {
        respond(
            s,
            sys,
            id,
            credit,
            503,
            b"application/json",
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    };
    let Some(public) = ca_public_key(s) else {
        // The open key's public half does not match the suite it claims.
        // Refused rather than padded into shape: a CA certificate carrying
        // the wrong key is one every verifier trusts and nothing can use.
        respond(
            s,
            sys,
            id,
            credit,
            503,
            b"application/json",
            br#"{"error":"temporarily_unavailable"}"#,
        );
        return;
    };
    let mut certificate = [0u8; MAX_DER];
    let Some(cert_len) = ca_certificate(s, &public, now, &mut certificate) else {
        respond(
            s,
            sys,
            id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };

    // PEM, because a trust root is pasted into configuration by people.
    let mut pem = [0u8; MAX_DER * 3];
    let Some(pem_len) = write_pem(&certificate[..cert_len], &mut pem) else {
        respond(
            s,
            sys,
            id,
            credit,
            500,
            b"application/json",
            br#"{"error":"server_error"}"#,
        );
        return;
    };
    respond(
        s,
        sys,
        id,
        credit,
        200,
        b"application/x-pem-file",
        &pem[..pem_len],
    );
}

/// The CA's public half, derived from the private key it holds.
enum CaPublicKey {
    Ed25519([u8; 32]),
    P256([u8; 65]),
}

/// Emit the CA's public half as a VERIFY [`auth_wire::MSG_KEY_ADD`].
///
/// **This edge exists because the operator cannot supply it.** Deriving the
/// public half requires the private one, and a key generated inside the
/// vault never presents that to anybody — so publishing it is the signer's
/// job. The announcement carries nothing secret, which is exactly why it
/// can travel on an ordinary lane.
///
/// # Safety
///
/// As `drain_key`.
unsafe fn announce_public_key(
    s: &ModuleState,
    sys: &SyscallTable,
    issuer: &[u8],
    kid: &[u8],
    profile_id: u16,
) {
    if s.out_key_announce < 0 || !s.key.is_open() {
        return;
    }
    // The issuer, kid and profile are echoed from the record that named the
    // label, NOT rebuilt from this module's own configuration. Verifiers
    // index on that triple, and a public half filed under a name the signing
    // record never used is one no verifier will ever look up.
    let rec = auth_wire::KeyRecord {
        issuer,
        profile_id,
        kid,
        suite: s.key_suite,
        state: auth_wire::key_state::ACTIVE,
        key_use: auth_wire::key_use::VERIFY,
        generation: 0,
        activate_after_unix: 0,
        remove_after_unix: 0,
        key_ref: s.key.public_key(),
    };
    let mut payload = [0u8; 512];
    let mut w = auth_wire::PayloadWriter::new(&mut payload);
    if rec.write(&mut w).is_err() {
        return;
    }
    let n = w.len();
    chan::channel_write_msg(
        sys,
        s.out_key_announce,
        auth_wire::MSG_KEY_ADD,
        &payload[..n],
    );
}

/// Sign a TBSCertificate in the vault.
///
/// `digest` selects what the suite signs: ECDSA signs the SHA-256 of the
/// TBS, Ed25519 signs the TBS itself. The vault refuses a mode its key's
/// suite does not take, so a mismatch here is a refusal rather than a
/// signature over the wrong bytes.
fn sign_tbs(s: &mut ModuleState, tbs: &[u8], digest: bool) -> Option<[u8; 64]> {
    // SAFETY: `s.syscalls` is the table handed to `module_new` and lives as
    // long as the module; `sign_scratch` does not alias `tbs`.
    let sys = unsafe { &*s.syscalls };
    let key = s.key;
    // 64 bytes is the CERTIFICATE profile's bound, not the vault's: a kagi
    // certificate carries an ECDSA `r‖s` or an Ed25519 `R‖S`, and the DER
    // encoders are written to those shapes. Sizing the buffer to that is
    // what makes a wider suite a refusal — `sign` will not write past what
    // it is given — rather than a truncation. A post-quantum certificate
    // is a change in the encoders, not a wider buffer here.
    let mut sig = [0u8; 64];
    let len = if digest {
        let hash = sha256(tbs);
        unsafe { key.sign(sys, &mut s.sign_scratch, &hash, &mut sig) }
    } else {
        unsafe { key.sign(sys, &mut s.sign_scratch, tbs, &mut sig) }
    }?;
    (len == sig.len()).then_some(sig)
}

/// The CA's public half, as the vault exported it at open.
///
/// Read from the vault rather than derived from a scalar, because there is
/// no scalar here to derive it from — which is the point.
fn ca_public_key(s: &ModuleState) -> Option<CaPublicKey> {
    let pk = s.key.public_key();
    if s.key_suite == auth_wire::suite::ES256 {
        let mut out = [0u8; 65];
        if pk.len() != 65 {
            return None;
        }
        out.copy_from_slice(pk);
        Some(CaPublicKey::P256(out))
    } else {
        let mut out = [0u8; 32];
        if pk.len() != 32 {
            return None;
        }
        out.copy_from_slice(pk);
        Some(CaPublicKey::Ed25519(out))
    }
}

/// Standard base64 in 64-column lines, between the PEM markers.
fn write_pem(der_bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut encoded = [0u8; MAX_DER * 2];
    let encoded_len = b64::encode_standard(der_bytes, &mut encoded)?;
    let mut at = 0usize;
    put(out, &mut at, b"-----BEGIN CERTIFICATE-----\n")?;
    let mut offset = 0usize;
    while offset < encoded_len {
        let end = (offset + 64).min(encoded_len);
        put(out, &mut at, encoded.get(offset..end)?)?;
        put(out, &mut at, b"\n")?;
        offset = end;
    }
    put(out, &mut at, b"-----END CERTIFICATE-----\n")?;
    Some(at)
}

/// Longest `dns` list (comma-separated names) a request may carry.
const MAX_DNS: usize = 512;

/// Longest `ip` list (comma-separated IPv4 literals) a request may carry,
/// and the most addresses in it.
const MAX_IP_LIST: usize = 64;
const MAX_IPS: usize = 4;

/// A comma-separated list of IPv4 dotted quads (`192.168.1.20`: four
/// decimal octets, no leading zeros) into `out`, their count; `None` for an
/// entry that is not one, one listed twice, or more than `MAX_IPS`.
fn ipv4_list(list: &[u8], out: &mut [[u8; 4]; MAX_IPS]) -> Option<usize> {
    let mut n = 0usize;
    for entry in list.split(|&b| b == b',') {
        let mut ip = [0u8; 4];
        let mut octets = 0usize;
        for part in entry.split(|&b| b == b'.') {
            if octets == 4
                || part.is_empty()
                || part.len() > 3
                || (part.len() > 1 && part[0] == b'0')
                || !part.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let v = part.iter().fold(0u32, |a, &c| a * 10 + u32::from(c - b'0'));
            *ip.get_mut(octets)? = u8::try_from(v).ok()?;
            octets += 1;
        }
        if octets != 4 || n == MAX_IPS || out[..n].contains(&ip) {
            return None;
        }
        out[n] = ip;
        n += 1;
    }
    Some(n)
}

/// Every comma-separated name is `[a-z0-9-.]`, at most 253 bytes, and ends in
/// `suffix` (which must be set).
fn dns_names_allowed(list: &[u8], suffix: &[u8]) -> bool {
    if suffix.is_empty() {
        return false;
    }
    list.split(|&b| b == b',').all(|n| {
        !n.is_empty()
            && n.len() <= 253
            && n.len() > suffix.len()
            && n.ends_with(suffix)
            && n.iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
    })
}

/// Whether `class` is in the graph's `issue_classes` list. An unset list
/// admits devices alone: the one class every deployment issued before the
/// list existed, and the one that authorises no control act.
fn class_admitted(list: &[u8], class: spiffe::Class) -> bool {
    if list.is_empty() {
        return class == spiffe::Class::Device;
    }
    list.split(|&b| b == b',')
        .any(|entry| entry.trim_ascii() == class.word())
}

/// The 16-byte id 32 lowercase hex digits spell, or `None`.
fn decode_fixed_id(hex: &[u8]) -> Option<[u8; spiffe::ID_LEN]> {
    if hex.len() != spiffe::ID_HEX_LEN {
        return None;
    }
    let mut out = [0u8; spiffe::ID_LEN];
    for (slot, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *slot = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

/// The lifetime a certificate is issued for: the request's `lifetime_s`, or
/// [`CERTIFICATE_TTL_SECS`] when it names none, clamped to the graph's bounds.
/// A bound set the wrong way round (`min` above `max`) clamps to `min`: the
/// shorter certificate is the safe reading of a contradiction.
fn certificate_lifetime(asked: Option<u64>, min: u32, max: u32) -> u64 {
    let (min, max) = (u64::from(min), u64::from(max));
    let want = asked.unwrap_or(CERTIFICATE_TTL_SECS);
    if want > max {
        if max < min {
            min
        } else {
            max
        }
    } else if want < min {
        min
    } else {
        want
    }
}

/// `v` in decimal, written into `out`.
fn decimal(mut v: u64, out: &mut [u8; 20]) -> &[u8] {
    let mut at = out.len();
    loop {
        at -= 1;
        out[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &out[at..]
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

/// # Safety
///
/// As `drain_key`.
unsafe fn respond(
    s: &mut ModuleState,
    sys: &SyscallTable,
    id: &ExchangeId,
    credit: u32,
    status: u16,
    content_type: &[u8],
    body: &[u8],
) {
    let Some(total) =
        http_endpoint::write_response(id, status, content_type, body, credit, &mut s.out)
    else {
        return;
    };
    out_send(s, sys, total);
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
