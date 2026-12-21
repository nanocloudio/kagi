//! Secret Store — sealed secret records behind a channel request API.
//!
//! Serves MSG_SECRET_GET/PUT/LIST/ROTATE requests over `requests`,
//! replying on `replies`. Records are sealed with AES-256-GCM under the
//! current KEK (delivered on `key_update` as MSG_KEY_EPOCH) using the
//! shared `secret_record` envelope, held in a fixed in-memory table, and
//! persisted as a single rewrite-on-change file (`secrets/store.bin`)
//! via the FS contract. Degrades silently to memory-only when no FS
//! provider is present; on FS answer::RETRY (provider still initialising) it
//! waits and retries next step.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// Crypto primitives (crate-root include, mirroring fluxor's tls module).
// aes_gcm's key zeroisation lives in p256.rs, and p256 in turn needs
// hmac + both hash widths, so the include set is the full chain.
use fluxor_sdk::crypto::aes_gcm::*;
use fluxor_sdk::crypto::hmac::*;

#[path = "../../common/auth_wire.rs"]
pub mod auth_wire;
#[path = "../../common/chan.rs"]
pub mod chan;
#[path = "../../common/secret_derive.rs"]
pub mod secret_derive;
#[path = "../../common/secret_record.rs"]
pub mod secret_record;

use auth_wire::{PayloadReader, PayloadWriter};

// FS opcodes (see `fluxor_abi::contracts::storage::fs`)
const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_SEEK: u32 = abi::registry::fs::SEEK;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;
const FS_FSYNC: u32 = abi::registry::fs::FSYNC;
const FS_WRITE: u32 = abi::registry::fs::WRITE;
/// Write-side opener. `FS_OPEN` is read-only-if-exists per the FS
/// contract; store-file creation needs the write tier.
const FS_OPEN_CREATE: u32 = abi::registry::fs::OPEN_CREATE;

/// Neither answer is a failure, end of data or absence. `RETRY`: not now,
/// nothing consumed (mount not up, data not yet cached, device busy), distinct
/// from a hard error (`NO_DEVICE`/`UNKNOWN_OP` = no provider): ask again next
/// step rather than degrading to memory-only. `IN_PROGRESS`: taken, not yet
/// decided (FSYNC, OPEN_CREATE); re-ask the byte-identical request on a later
/// step, the answer is the decision.
const fn fs_pending(rc: i32) -> bool {
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

/// Store-file rewrite stages (`persist_stage`). The rewrite is a step
/// machine: each stage is re-asked on later steps until it decides.
const PST_IDLE: u8 = 0;
const PST_OPEN: u8 = 1;
const PST_SEEK: u8 = 2;
const PST_WRITE: u8 = 3;
const PST_FSYNC: u8 = 4;

// Module phases
const PHASE_LOAD: u8 = 0;
const PHASE_NORMAL: u8 = 1;

/// Bounds for a stored record. `SLOT_LEN` is the sealed envelope for
/// the maxima; every record fits in one fixed slot.
const MAX_ID_LEN: usize = 64;
const MAX_VER_LEN: usize = 16;
const MAX_VALUE_LEN: usize = 1024;
const SLOT_LEN: usize = secret_record::sealed_len(MAX_ID_LEN, MAX_VER_LEN, MAX_VALUE_LEN);
const MAX_RECORDS: usize = 32;

/// Store-file header: `[magic "KSF1"][body_len u32 LE]` followed by
/// `body_len` bytes of concatenated sealed records. The length prefix
/// makes rewrites safe against a stale longer tail left behind by an
/// OPEN_CREATE that does not truncate.
const FILE_MAGIC: [u8; 4] = *b"KSF1";
const FILE_HDR: usize = 8;
const FILE_BUF_LEN: usize = FILE_HDR + MAX_RECORDS * SLOT_LEN;

const STORE_PATH: &[u8] = b"secrets/store.bin";

/// WCET bound: requests handled per step.
const MAX_REQS_PER_STEP: usize = 8;
/// After a rewrite that failed, the wait before the next one starts.
const PERSIST_RETRY_MS: u64 = 250;

/// AEAD seal via the SDK's AES-256-GCM, in the fn-pointer shape
/// `secret_record::AeadSealFn` expects.
fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; secret_record::NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; secret_record::TAG_LEN] {
    AesGcm::new_256(key).encrypt(nonce, aad, data)
}

/// AEAD open counterpart (`secret_record::AeadOpenFn`).
fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; secret_record::NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; secret_record::TAG_LEN],
) -> bool {
    AesGcm::new_256(key).decrypt(nonce, aad, data, tag)
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Record {
    used: bool,
    /// Rotation counter; version_id becomes its ascii decimal on rotate.
    ver_ctr: u32,
    /// Encoded (sealed) length of `data`.
    len: u16,
    /// Denormalised id for cheap lookup (also inside the sealed envelope).
    id_len: u8,
    id: [u8; MAX_ID_LEN],
    /// Sealed record bytes (`secret_record` envelope).
    data: [u8; SLOT_LEN],
}

impl Record {
    const fn zero() -> Self {
        Self {
            used: false,
            ver_ctr: 0,
            len: 0,
            id_len: 0,
            id: [0; MAX_ID_LEN],
            data: [0; SLOT_LEN],
        }
    }
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_requests: i32,   // in[0]: MSG_SECRET_* requests
    out_replies: i32,   // out[0]: MSG_SECRET_VALUE / ACK / LIST_PAGE
    in_key_update: i32, // in[1]: MSG_KEY_EPOCH from the key source

    // KEK
    kek: [u8; 32],
    kek_epoch: u32,
    has_kek: bool,

    /// Monotonic per-seal counter; nonce = `[epoch u32 LE][ctr u64 LE]`.
    /// Seeded from wall-clock millis at boot so a restart under a
    /// re-delivered (epoch, KEK) pair cannot reuse a nonce.
    nonce_ctr: u64,

    // FS
    phase: u8, // PHASE_LOAD | PHASE_NORMAL
    /// Hard FS failure seen on the write path — degrade to memory-only.
    no_fs: bool,
    no_fs_logged: bool,
    /// The records changed since the image being (or last) written: a
    /// rewrite is owed once the one in flight decides.
    dirty: bool,
    /// Store-file rewrite in flight (`PST_*`), its FD, the image length in
    /// `file_buf` and how much of it the provider has taken.
    persist_stage: u8,
    persist_fd: i32,
    persist_total: usize,
    persist_off: usize,
    /// `dev_millis` before which no owed rewrite starts: set after one fails.
    persist_after_ms: u64,
    /// Boot load in flight: FD (-1 = not open) and bytes read so far.
    load_fd: i32,
    load_total: usize,

    records: [Record; MAX_RECORDS],

    // Metrics (names mirror manifest [observability])
    get_ops: u32,
    put_ops: u32,
    list_ops: u32,
    rotate_ops: u32,
    decrypt_failures: u32,
    records_count: u32,
    bytes_stored: u32,

    // Scratch
    msg_buf: [u8; 4096],
    file_buf: [u8; FILE_BUF_LEN],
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
        s.out_replies = out_chan;
        s.in_key_update = dev_channel_port(sys, 0, 1);

        s.has_kek = false;
        s.kek = [0u8; 32];
        s.kek_epoch = 0;
        s.nonce_ctr = dev_unix_millis(sys);

        s.phase = PHASE_LOAD;
        s.no_fs = false;
        s.no_fs_logged = false;
        s.dirty = false;
        s.persist_stage = PST_IDLE;
        s.persist_fd = -1;
        s.persist_total = 0;
        s.persist_off = 0;
        s.persist_after_ms = 0;
        s.load_fd = -1;
        s.load_total = 0;
        s.records = [Record::zero(); MAX_RECORDS];
        s.get_ops = 0;
        s.put_ops = 0;
        s.list_ops = 0;
        s.rotate_ops = 0;
        s.decrypt_failures = 0;
        s.records_count = 0;
        s.bytes_stored = 0;

        dev_log(sys, 3, b"[sstore] init".as_ptr(), 13);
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

        if s.phase == PHASE_LOAD {
            // Load the store file before serving requests. On FS
            // answer::RETRY this holds (requests backpressure) and retries
            // when the provider wakes it. Once loaded, the requests that
            // waited are served in this same step.
            let held = step_load(s, sys);
            if s.phase == PHASE_LOAD {
                return held;
            }
        }

        // KEK updates first, so a same-step PUT uses the latest epoch.
        let mut worked = drain_key_updates(s, sys);

        // Advance the store-file rewrite in flight, or start an owed one.
        step_persist(s, sys);

        for _ in 0..MAX_REQS_PER_STEP {
            if !chan::can_read(sys, s.in_requests) {
                break;
            }
            // Every request produces exactly one reply; don't consume a
            // request we cannot answer.
            if !chan::can_write(sys, s.out_replies) {
                break;
            }
            let (msg_type, plen) = chan::channel_read_msg(sys, s.in_requests, &mut s.msg_buf);
            worked = true;
            if msg_type == 0 {
                continue;
            }
            handle_request(s, sys, msg_type, plen as usize);
        }

        // A budget's worth of requests may have left more, and a request may
        // have owed a rewrite: both go in the next pass. A rewrite owed after
        // a failure waits out its back-off.
        if worked {
            dev_wake_self(sys);
        } else if s.dirty && !s.no_fs && s.persist_stage == PST_IDLE {
            let now = dev_millis(sys);
            if now >= s.persist_after_ms {
                dev_wake_self(sys);
            } else {
                let ms = (s.persist_after_ms - now).min(PERSIST_RETRY_MS);
                dev_wake_in(
                    sys,
                    u32::try_from(ms.saturating_mul(1000)).unwrap_or(u32::MAX),
                );
            }
        }
        StepReturn::Continue
    }
}

// ── KEK intake ──────────────────────────────────────────────

/// Drain `key_update`, keeping the latest MSG_KEY_EPOCH
/// (`[epoch u32 LE][kek 32B]`).
///
/// True when it read a record: the step then runs again for what is left.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn drain_key_updates(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    if s.in_key_update < 0 {
        return false;
    }
    let mut read = false;
    for _ in 0..4 {
        if !chan::can_read(sys, s.in_key_update) {
            break;
        }
        let mut buf = [0u8; 64];
        let (msg_type, plen) = chan::channel_read_msg(sys, s.in_key_update, &mut buf);
        read = true;
        if msg_type != auth_wire::MSG_KEY_EPOCH || (plen as usize) < 36 {
            continue;
        }
        s.kek_epoch = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        s.kek.copy_from_slice(&buf[4..36]);
        s.has_kek = true;
    }
    read
}

/// Next unique nonce for the current KEK: `[epoch u32 LE][ctr u64 LE]`.
fn next_nonce(s: &mut ModuleState) -> [u8; secret_record::NONCE_LEN] {
    s.nonce_ctr = s.nonce_ctr.wrapping_add(1);
    let mut nonce = [0u8; secret_record::NONCE_LEN];
    nonce[..4].copy_from_slice(&s.kek_epoch.to_le_bytes());
    nonce[4..].copy_from_slice(&s.nonce_ctr.to_le_bytes());
    nonce
}

// ── Request handling ────────────────────────────────────────

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_request(s: &mut ModuleState, sys: &SyscallTable, msg_type: u8, plen: usize) {
    // Correlation id is the first field of every request; a payload too
    // short even for that is dropped (no way to address a reply).
    if plen < 4 {
        return;
    }
    let corr = u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);

    match msg_type {
        auth_wire::MSG_SECRET_GET => handle_get(s, sys, corr, plen),
        auth_wire::MSG_SECRET_PUT => handle_put(s, sys, corr, plen),
        auth_wire::MSG_SECRET_LIST => handle_list(s, sys, corr, plen),
        auth_wire::MSG_SECRET_ROTATE => handle_rotate(s, sys, corr, plen),
        auth_wire::MSG_SECRET_DERIVE => handle_derive(s, sys, corr, plen),
        _ => {}
    }
}

fn find_record(s: &ModuleState, id: &[u8]) -> Option<usize> {
    s.records
        .iter()
        .position(|r| r.used && &r.id[..usize::from(r.id_len)] == id)
}

/// `MSG_SECRET_GET` = `[corr u32][id f8]` → `MSG_SECRET_VALUE`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_get(s: &mut ModuleState, sys: &SyscallTable, corr: u32, plen: usize) {
    s.get_ops = s.get_ops.saturating_add(1);
    let mut r = PayloadReader::new(&s.msg_buf[..plen]);
    let _ = r.u32();
    let Ok(id_field) = r.field8() else {
        reply_value(s, sys, corr, auth_wire::ST_MALFORMED, &[], &[], &[]);
        return;
    };
    let mut id = [0u8; MAX_ID_LEN];
    if id_field.len() > MAX_ID_LEN {
        reply_value(s, sys, corr, auth_wire::ST_MALFORMED, &[], &[], &[]);
        return;
    }
    id[..id_field.len()].copy_from_slice(id_field);
    let id = &id[..id_field.len()];

    let Some(idx) = find_record(s, id) else {
        reply_value(s, sys, corr, auth_wire::ST_NOT_FOUND, id, &[], &[]);
        return;
    };
    if !s.has_kek {
        reply_value(s, sys, corr, auth_wire::ST_NO_KEY, id, &[], &[]);
        return;
    }

    // Copy the sealed bytes out of the table so the RecordView borrow
    // doesn't pin `s.records` while we build the reply.
    let mut sealed = [0u8; SLOT_LEN];
    let sealed_len = usize::from(s.records[idx].len);
    sealed[..sealed_len].copy_from_slice(&s.records[idx].data[..sealed_len]);

    let mut ver = [0u8; MAX_VER_LEN];
    let mut ver_len = 0usize;
    let mut value = [0u8; MAX_VALUE_LEN];
    let opened = match secret_record::RecordView::parse(&sealed[..sealed_len]) {
        Ok(view) => {
            ver_len = view.version_id.len().min(MAX_VER_LEN);
            ver[..ver_len].copy_from_slice(&view.version_id[..ver_len]);
            view.open_into(aead_open, &s.kek, &mut value).ok()
        }
        Err(_) => None,
    };
    match opened {
        Some(n) => {
            let mut v = [0u8; MAX_VALUE_LEN];
            v[..n].copy_from_slice(&value[..n]);
            reply_value(s, sys, corr, auth_wire::ST_OK, id, &ver[..ver_len], &v[..n]);
        }
        None => {
            s.decrypt_failures = s.decrypt_failures.saturating_add(1);
            reply_value(s, sys, corr, auth_wire::ST_DECRYPT_FAILED, id, &[], &[]);
        }
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hmac(HashAlg::Sha256, key, message, &mut out);
    out
}

/// `MSG_SECRET_DERIVE` = `[corr u32][id f8][context f16]` →
/// `MSG_SECRET_VALUE` whose value is the secret's derivation for the
/// context (`secret_derive.rs`); the secret itself is never returned.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_derive(s: &mut ModuleState, sys: &SyscallTable, corr: u32, plen: usize) {
    s.get_ops = s.get_ops.saturating_add(1);
    let mut r = PayloadReader::new(&s.msg_buf[..plen]);
    let _ = r.u32();
    let (Ok(id_field), Ok(context)) = (r.field8(), r.field16()) else {
        reply_value(s, sys, corr, auth_wire::ST_MALFORMED, &[], &[], &[]);
        return;
    };
    if id_field.len() > MAX_ID_LEN || context.len() > secret_derive::CONTEXT_MAX {
        reply_value(s, sys, corr, auth_wire::ST_MALFORMED, &[], &[], &[]);
        return;
    }
    let mut id = [0u8; MAX_ID_LEN];
    id[..id_field.len()].copy_from_slice(id_field);
    let id = &id[..id_field.len()];
    let mut ctx = [0u8; secret_derive::CONTEXT_MAX];
    ctx[..context.len()].copy_from_slice(context);
    let ctx = &ctx[..context.len()];
    let Some(idx) = find_record(s, id) else {
        reply_value(s, sys, corr, auth_wire::ST_NOT_FOUND, id, &[], &[]);
        return;
    };
    if !s.has_kek {
        reply_value(s, sys, corr, auth_wire::ST_NO_KEY, id, &[], &[]);
        return;
    }
    let mut sealed = [0u8; SLOT_LEN];
    let sealed_len = usize::from(s.records[idx].len);
    sealed[..sealed_len].copy_from_slice(&s.records[idx].data[..sealed_len]);
    let mut ver = [0u8; MAX_VER_LEN];
    let mut ver_len = 0usize;
    let mut value = [0u8; MAX_VALUE_LEN];
    let opened = match secret_record::RecordView::parse(&sealed[..sealed_len]) {
        Ok(view) => {
            ver_len = view.version_id.len().min(MAX_VER_LEN);
            ver[..ver_len].copy_from_slice(&view.version_id[..ver_len]);
            view.open_into(aead_open, &s.kek, &mut value).ok()
        }
        Err(_) => None,
    };
    let derived = opened.and_then(|n| secret_derive::derive(hmac_sha256, &value[..n], ctx));
    // The opened secret leaves no copy behind.
    value.fill(0);
    match derived {
        Some(d) => reply_value(s, sys, corr, auth_wire::ST_OK, id, &ver[..ver_len], &d),
        None => {
            s.decrypt_failures = s.decrypt_failures.saturating_add(1);
            reply_value(s, sys, corr, auth_wire::ST_DECRYPT_FAILED, id, &[], &[]);
        }
    }
}

/// `MSG_SECRET_PUT` = `[corr u32][id f8][ver f8][value f16]` → ACK.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_put(s: &mut ModuleState, sys: &SyscallTable, corr: u32, plen: usize) {
    s.put_ops = s.put_ops.saturating_add(1);

    let (id, ver, value) = {
        let mut r = PayloadReader::new(&s.msg_buf[..plen]);
        let _ = r.u32();
        let (Ok(id), Ok(ver), Ok(value)) = (r.field8(), r.field8(), r.field16()) else {
            reply_ack(s, sys, corr, auth_wire::ST_MALFORMED);
            return;
        };
        (id, ver, value)
    };
    if id.is_empty()
        || id.len() > MAX_ID_LEN
        || ver.len() > MAX_VER_LEN
        || value.len() > MAX_VALUE_LEN
    {
        reply_ack(s, sys, corr, auth_wire::ST_MALFORMED);
        return;
    }
    if !s.has_kek {
        reply_ack(s, sys, corr, auth_wire::ST_NO_KEY);
        return;
    }

    // Copy fields off msg_buf before mutating state.
    let mut id_b = [0u8; MAX_ID_LEN];
    id_b[..id.len()].copy_from_slice(id);
    let id_len = id.len();
    let mut ver_b = [0u8; MAX_VER_LEN];
    ver_b[..ver.len()].copy_from_slice(ver);
    let ver_len = ver.len();
    let mut val_b = [0u8; MAX_VALUE_LEN];
    val_b[..value.len()].copy_from_slice(value);
    let val_len = value.len();

    let idx = match find_record(s, &id_b[..id_len]) {
        Some(i) => i,
        None => match s.records.iter().position(|r| !r.used) {
            Some(i) => i,
            None => {
                reply_ack(s, sys, corr, auth_wire::ST_FULL);
                return;
            }
        },
    };

    let nonce = next_nonce(s);
    let mut sealed = [0u8; SLOT_LEN];
    let sealed_len = match secret_record::seal_into(
        aead_seal,
        &s.kek,
        &nonce,
        &id_b[..id_len],
        &ver_b[..ver_len],
        &val_b[..val_len],
        &mut sealed,
    ) {
        Ok(n) => n,
        Err(_) => {
            reply_ack(s, sys, corr, auth_wire::ST_MALFORMED);
            return;
        }
    };

    store_record(s, idx, &id_b[..id_len], &sealed[..sealed_len], 1);
    persist(s, sys);
    reply_ack(s, sys, corr, auth_wire::ST_OK);
}

/// `MSG_SECRET_LIST` = `[corr u32][prefix f8]` → `MSG_SECRET_LIST_PAGE`
/// `[corr][count u8][{id f8} x count][more u8]`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_list(s: &mut ModuleState, sys: &SyscallTable, corr: u32, plen: usize) {
    s.list_ops = s.list_ops.saturating_add(1);
    let mut prefix = [0u8; MAX_ID_LEN];
    let prefix_len = {
        let mut r = PayloadReader::new(&s.msg_buf[..plen]);
        let _ = r.u32();
        match r.field8() {
            Ok(p) if p.len() <= MAX_ID_LEN => {
                prefix[..p.len()].copy_from_slice(p);
                p.len()
            }
            _ => 0,
        }
    };
    let prefix = &prefix[..prefix_len];

    let mut payload = [0u8; 2560];
    let mut w = PayloadWriter::new(&mut payload);
    let _ = w.u32(corr);
    let _ = w.u8(0); // count, patched below
    let mut count: u8 = 0;
    let mut more: u8 = 0;
    for rec in s.records.iter().filter(|r| r.used) {
        let id = &rec.id[..usize::from(rec.id_len)];
        if !id.starts_with(prefix) {
            continue;
        }
        if count == u8::MAX || w.field8(id).is_err() {
            more = 1;
            break;
        }
        count += 1;
    }
    let _ = w.u8(more);
    let n = w.len();
    payload[4] = count;
    chan::channel_write_msg(
        sys,
        s.out_replies,
        auth_wire::MSG_SECRET_LIST_PAGE,
        &payload[..n],
    );
}

/// `MSG_SECRET_ROTATE` = `[corr u32][id f8]` → ACK. Re-seals the record
/// under the current KEK with a fresh nonce and a bumped version
/// counter (version_id becomes the counter's ascii decimal).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn handle_rotate(s: &mut ModuleState, sys: &SyscallTable, corr: u32, plen: usize) {
    s.rotate_ops = s.rotate_ops.saturating_add(1);
    let mut id = [0u8; MAX_ID_LEN];
    let id_len = {
        let mut r = PayloadReader::new(&s.msg_buf[..plen]);
        let _ = r.u32();
        match r.field8() {
            Ok(f) if !f.is_empty() && f.len() <= MAX_ID_LEN => {
                id[..f.len()].copy_from_slice(f);
                f.len()
            }
            _ => {
                reply_ack(s, sys, corr, auth_wire::ST_MALFORMED);
                return;
            }
        }
    };
    let id = &id[..id_len];

    let Some(idx) = find_record(s, id) else {
        reply_ack(s, sys, corr, auth_wire::ST_NOT_FOUND);
        return;
    };
    if !s.has_kek {
        reply_ack(s, sys, corr, auth_wire::ST_NO_KEY);
        return;
    }

    let mut sealed = [0u8; SLOT_LEN];
    let sealed_len = usize::from(s.records[idx].len);
    sealed[..sealed_len].copy_from_slice(&s.records[idx].data[..sealed_len]);

    let mut value = [0u8; MAX_VALUE_LEN];
    let opened = match secret_record::RecordView::parse(&sealed[..sealed_len]) {
        Ok(view) => view.open_into(aead_open, &s.kek, &mut value).ok(),
        Err(_) => None,
    };
    let Some(val_len) = opened else {
        s.decrypt_failures = s.decrypt_failures.saturating_add(1);
        reply_ack(s, sys, corr, auth_wire::ST_DECRYPT_FAILED);
        return;
    };

    let new_ver = s.records[idx].ver_ctr.saturating_add(1);
    let mut ver_buf = [0u8; MAX_VER_LEN];
    let ver_len = fmt_ver_dec(new_ver, &mut ver_buf);

    let nonce = next_nonce(s);
    let mut resealed = [0u8; SLOT_LEN];
    let resealed_len = match secret_record::seal_into(
        aead_seal,
        &s.kek,
        &nonce,
        id,
        &ver_buf[..ver_len],
        &value[..val_len],
        &mut resealed,
    ) {
        Ok(n) => n,
        Err(_) => {
            reply_ack(s, sys, corr, auth_wire::ST_MALFORMED);
            return;
        }
    };

    store_record(s, idx, id, &resealed[..resealed_len], new_ver);
    persist(s, sys);
    reply_ack(s, sys, corr, auth_wire::ST_OK);
}

/// Place a sealed record in slot `idx` and refresh the aggregate
/// metrics (`records`, `bytes_stored`).
fn store_record(s: &mut ModuleState, idx: usize, id: &[u8], sealed: &[u8], ver_ctr: u32) {
    let rec = &mut s.records[idx];
    rec.used = true;
    rec.ver_ctr = ver_ctr;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "sealed fits SLOT_LEN < u16::MAX"
    )]
    {
        rec.len = sealed.len() as u16;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "id bounded by MAX_ID_LEN (64)"
    )]
    {
        rec.id_len = id.len() as u8;
    }
    rec.id[..id.len()].copy_from_slice(id);
    rec.data[..sealed.len()].copy_from_slice(sealed);

    let mut count = 0u32;
    let mut bytes = 0u32;
    for r in s.records.iter().filter(|r| r.used) {
        count += 1;
        bytes += u32::from(r.len);
    }
    s.records_count = count;
    s.bytes_stored = bytes;
}

/// Ascii-decimal formatter for version counters. Returns digit count.
/// (Named apart from the SDK runtime's `fmt_u32_dec`, which lands at
/// the crate root via `include!`.)
fn fmt_ver_dec(mut v: u32, out: &mut [u8; MAX_VER_LEN]) -> usize {
    let mut digits = [0u8; 10];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let n = digits.len() - i;
    out[..n].copy_from_slice(&digits[i..]);
    n
}

// ── Replies ─────────────────────────────────────────────────

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn reply_ack(s: &mut ModuleState, sys: &SyscallTable, corr: u32, status: u8) {
    let mut payload = [0u8; 8];
    let mut w = PayloadWriter::new(&mut payload);
    let _ = w.u32(corr);
    let _ = w.u8(status);
    let n = w.len();
    chan::channel_write_msg(sys, s.out_replies, auth_wire::MSG_SECRET_ACK, &payload[..n]);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn reply_value(
    s: &mut ModuleState,
    sys: &SyscallTable,
    corr: u32,
    status: u8,
    id: &[u8],
    ver: &[u8],
    value: &[u8],
) {
    let mut payload = [0u8; 2048];
    let mut w = PayloadWriter::new(&mut payload);
    let _ = w.u32(corr);
    let _ = w.u8(status);
    let _ = w.field8(id);
    let _ = w.field8(ver);
    let _ = w.field16(value);
    let n = w.len();
    chan::channel_write_msg(
        sys,
        s.out_replies,
        auth_wire::MSG_SECRET_VALUE,
        &payload[..n],
    );
}

// ── Persistence ─────────────────────────────────────────────

/// One-time boot load of `secrets/store.bin`, resumable across steps:
/// the FD and the bytes read so far persist, so answer::RETRY (on OPEN or
/// mid-read) holds the module in PHASE_LOAD (requests backpressure) and
/// the next step continues where this one stopped. A missing file starts
/// empty; a read that fails part-way degrades to memory-only rather
/// than serving — and later overwriting — a truncated store.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn step_load(s: &mut ModuleState, sys: &SyscallTable) -> StepReturn {
    if s.load_fd < 0 {
        let mut path = [0u8; 32];
        path[..STORE_PATH.len()].copy_from_slice(STORE_PATH);
        let fd = (sys.provider_call)(
            -1,
            FS_OPEN,
            path.as_mut_ptr(),
            STORE_PATH.len(),
            core::ptr::null_mut(),
            0,
        );
        if fs_pending(fd) {
            // Not now (mount not up, entry not cached) — ask again next step.
            return StepReturn::Continue;
        }
        if fd < 0 {
            // No file yet (fresh deployment) or no provider. Start empty;
            // the write path decides memory-only degradation on its own.
            s.phase = PHASE_NORMAL;
            return StepReturn::Continue;
        }
        s.load_fd = fd;
        s.load_total = 0;
    }

    // Read while bytes move; a short count is not end of file (only 0 is).
    while s.load_total < FILE_BUF_LEN {
        let r = (sys.provider_call)(
            s.load_fd,
            FS_READ,
            core::ptr::null_mut(),
            0,
            s.file_buf.as_mut_ptr().add(s.load_total),
            FILE_BUF_LEN - s.load_total,
        );
        if fs_pending(r) {
            // Sectors still being fetched; keep the FD and progress.
            return StepReturn::Continue;
        }
        if r < 0 || r as usize > FILE_BUF_LEN - s.load_total {
            (sys.provider_call)(
                s.load_fd,
                FS_CLOSE,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            s.load_fd = -1;
            s.no_fs = true;
            s.no_fs_logged = true;
            dev_log(
                sys,
                2,
                b"[sstore] store read failed; memory-only".as_ptr(),
                39,
            );
            s.phase = PHASE_NORMAL;
            return StepReturn::Continue;
        }
        if r == 0 {
            break;
        }
        s.load_total += r as usize;
    }
    (sys.provider_call)(
        s.load_fd,
        FS_CLOSE,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
    s.load_fd = -1;
    let total = s.load_total;

    if total >= FILE_HDR && s.file_buf[..4] == FILE_MAGIC {
        let body_len =
            u32::from_le_bytes([s.file_buf[4], s.file_buf[5], s.file_buf[6], s.file_buf[7]])
                as usize;
        let end = FILE_HDR + body_len.min(total.saturating_sub(FILE_HDR));
        let mut off = FILE_HDR;
        let mut slot = 0usize;
        while off < end && slot < MAX_RECORDS {
            // Copy each candidate out so the parse borrow doesn't pin
            // `s.file_buf` while `store_record` mutates `s`.
            let avail = (end - off).min(SLOT_LEN);
            let mut sealed = [0u8; SLOT_LEN];
            sealed[..avail].copy_from_slice(&s.file_buf[off..off + avail]);
            let Ok(view) = secret_record::RecordView::parse(&sealed[..avail]) else {
                // Torn tail / corrupt record — stop loading here.
                break;
            };
            let (enc_len, id_len) = (view.encoded_len, view.id.len());
            if id_len == 0 || id_len > MAX_ID_LEN {
                break;
            }
            let mut id = [0u8; MAX_ID_LEN];
            id[..id_len].copy_from_slice(view.id);
            let ver_ctr = parse_dec_u32(view.version_id).unwrap_or(1);
            store_record(s, slot, &id[..id_len], &sealed[..enc_len], ver_ctr);
            off += enc_len;
            slot += 1;
        }
    }

    s.phase = PHASE_NORMAL;
    StepReturn::Continue
}

/// Best-effort ascii-decimal parse (rotate counters round-trip).
fn parse_dec_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    let mut v: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

/// Owe a rewrite of the whole store file and start it as far as the
/// provider allows this step (see [`step_persist`]).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn persist(s: &mut ModuleState, sys: &SyscallTable) {
    s.dirty = true;
    step_persist(s, sys);
}

/// Snapshot the records into `file_buf` as `[magic][body_len][records...]`
/// and return the image length.
unsafe fn build_image(s: &mut ModuleState) -> usize {
    let mut total = FILE_HDR;
    for i in 0..MAX_RECORDS {
        if !s.records[i].used {
            continue;
        }
        let len = usize::from(s.records[i].len);
        let (rec_ptr, dst_ptr) = (
            s.records[i].data.as_ptr(),
            s.file_buf.as_mut_ptr().add(total),
        );
        // Disjoint state fields (records vs file_buf); lengths bounded
        // by FILE_BUF_LEN = FILE_HDR + MAX_RECORDS * SLOT_LEN.
        core::ptr::copy_nonoverlapping(rec_ptr, dst_ptr, len);
        total += len;
    }
    s.file_buf[..4].copy_from_slice(&FILE_MAGIC);
    let body_len = (total - FILE_HDR) as u32;
    s.file_buf[4..8].copy_from_slice(&body_len.to_le_bytes());
    total
}

/// Release the rewrite's FD and settle the stage. `retry` owes another
/// rewrite (from a fresh image) after a real failure of this one.
unsafe fn persist_end(s: &mut ModuleState, sys: &SyscallTable, retry: bool) {
    if s.persist_fd >= 0 {
        (sys.provider_call)(
            s.persist_fd,
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.persist_fd = -1;
    }
    s.persist_stage = PST_IDLE;
    if retry {
        s.dirty = true;
        s.persist_after_ms = dev_millis(sys).saturating_add(PERSIST_RETRY_MS);
    }
}

/// Advance the store-file rewrite: OPEN_CREATE → SEEK(0) → WRITE (by
/// short counts) → FSYNC (re-asked until it decides) → CLOSE. Each stage
/// that answers `RETRY`/`IN_PROGRESS` is asked again on a later step,
/// resuming where it stopped. The image is snapshotted once per rewrite,
/// so records changed meanwhile only mark the next one owed (`dirty`).
/// The file is durable only on FSYNC's 0, never on CLOSE. On a hard open
/// failure the store degrades to memory-only permanently (logged once).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn step_persist(s: &mut ModuleState, sys: &SyscallTable) {
    if s.no_fs {
        s.dirty = false;
        return;
    }
    loop {
        match s.persist_stage {
            PST_IDLE => {
                if !s.dirty || dev_millis(sys) < s.persist_after_ms {
                    return;
                }
                s.persist_total = build_image(s);
                s.persist_off = 0;
                s.dirty = false;
                s.persist_stage = PST_OPEN;
            }
            PST_OPEN => {
                let mut path = [0u8; 32];
                path[..STORE_PATH.len()].copy_from_slice(STORE_PATH);
                let fd = (sys.provider_call)(
                    -1,
                    FS_OPEN_CREATE,
                    path.as_mut_ptr(),
                    STORE_PATH.len(),
                    core::ptr::null_mut(),
                    0,
                );
                if fs_pending(fd) {
                    return;
                }
                if fd < 0 {
                    // Hard failure — no write-capable provider. Memory-only
                    // from here on; say so exactly once.
                    s.persist_stage = PST_IDLE;
                    s.no_fs = true;
                    s.dirty = false;
                    if !s.no_fs_logged {
                        s.no_fs_logged = true;
                        dev_log(sys, 2, b"[sstore] no fs; memory-only".as_ptr(), 27);
                    }
                    return;
                }
                s.persist_fd = fd;
                s.persist_stage = PST_SEEK;
            }
            PST_SEEK => {
                // OPEN_CREATE position is provider-defined; pin to 0 for a rewrite.
                let mut seek = abi::contracts::storage::fs::seek::encode(0);
                let rc = (sys.provider_call)(
                    s.persist_fd,
                    FS_SEEK,
                    seek.as_mut_ptr(),
                    seek.len(),
                    core::ptr::null_mut(),
                    0,
                );
                if fs_pending(rc) {
                    return;
                }
                if rc < 0 {
                    persist_end(s, sys, true);
                    return;
                }
                s.persist_stage = PST_WRITE;
            }
            PST_WRITE => {
                if s.persist_off >= s.persist_total {
                    s.persist_stage = PST_FSYNC;
                    continue;
                }
                let left = s.persist_total - s.persist_off;
                let w = (sys.provider_call)(
                    s.persist_fd,
                    FS_WRITE,
                    core::ptr::null_mut(),
                    0,
                    s.file_buf.as_mut_ptr().add(s.persist_off),
                    left,
                );
                if fs_pending(w) {
                    return;
                }
                if w <= 0 || w as usize > left {
                    // Failed write: rewrite from a fresh image next step.
                    persist_end(s, sys, true);
                    return;
                }
                s.persist_off += w as usize;
            }
            _ => {
                let rc = (sys.provider_call)(
                    s.persist_fd,
                    FS_FSYNC,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                );
                if fs_pending(rc) {
                    return;
                }
                // Durable on 0; a failed fence owes the rewrite again.
                persist_end(s, sys, rc != 0);
                return;
            }
        }
    }
}

// WASM entry wrappers (module_init_wasm / module_step_wasm). Emits
// nothing on non-wasm targets; on wasm32 it adapts the PIC exports
// above to the browser kernel's calling convention.
fluxor_rt::wasm_entry!();
