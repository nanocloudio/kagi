//! Named secrets for an application: the `secret` contract, over the
//! platform's root key and the graph's `fs`.
//!
//! ## Keys
//!
//! Items are sealed under one key, derived from the platform's root for this
//! module type (`SEAL_KEY_DERIVE`, context `items`). The derived key goes
//! straight into the graph's `key_vault`, which draws every nonce, and is
//! wiped here. It is the same key in every graph of one user, so a command
//! and a running node open the same items with nothing shared but the
//! directory. A platform with no root key is answered `NO_DEVICE`: nothing
//! is kept unsealed in its place.
//!
//! ## Items
//!
//! One file each in the directory `dir` names, sealed whole
//! (`modules/common/keychain_item.rs`):
//!
//! ```text
//! ["FXKC"][format:u8 = 1][0:u8 ×3][nonce:12][sealed item][tag:16]
//! ```
//!
//! The associated data is the file's first 8 bytes and the item's name, so a
//! file moved to another name does not open. An old file put back does: the
//! platform keeps no counter to tell it by. File names carry the items'
//! names in the clear.
//!
//! An item is written under a temporary name, fenced, and renamed onto its
//! own, so a reader finds the old item or the new one. Two writers of one
//! item both succeed and the later rename stands.
//!
//! ## Who may read what
//!
//! `app` names the application the graph is, and `operator` the person's own
//! tool. The launcher fills `app` in; where one user runs both, this is a
//! rule between cooperating applications and not a boundary, since anything
//! that user runs reaches the same root.
//!
//! ## Pacing
//!
//! A file system may answer `RETRY` or `IN_PROGRESS`, so one request is a
//! job that stops where it was and goes on when its caller asks again with
//! the same request. There is one at a time: another caller is answered
//! `BUSY`, until the job's caller is gone or has not asked for a second.
//!
//! Every caller answered "later" waits on the keychain. The keychain in turn
//! waits on the provider that answered it "later", and is stepped when that
//! provider can go on: its step then lets its own callers ask again. A caller
//! answered `BUSY` is also let ask again once the job's caller has been
//! silent for [`IDLE_MS`].

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::key_vault;
use abi::contracts::secret;
use abi::contracts::storage::fs as fsop;
use abi::kernel_abi::{answer, query_key, seal};

#[path = "../../common/keychain_item.rs"]
pub mod keychain_item;
use keychain_item::{file_name, item_name, Item, Refused, ITEM_MAX, TEMP};

const MAGIC: [u8; 8] = *b"FXKC\x01\0\0\0";
const NONCE: usize = MAGIC.len();
/// Where the sealed item starts.
const BODY: usize = NONCE + key_vault::aead::NONCE_LEN;
const FILE_MAX: usize = BODY + ITEM_MAX + key_vault::aead::TAG_LEN;
const AAD_MAX: usize = MAGIC.len() + secret::NAME_MAX;

const DIR_MAX: usize = 144;
/// `dir_len` of a `dir` longer than [`DIR_MAX`].
const DIR_TOO_LONG: u8 = DIR_MAX as u8 + 1;
/// `~` and eight hex digits.
const TEMP_LEN: usize = 9;
const PATH_MAX: usize = DIR_MAX + 1 + secret::NAME_MAX + TEMP_LEN;

/// A caller that has not asked for this long has given its request up.
const IDLE_MS: u64 = 1000;
/// One `READDIR` answer.
const DIR_BATCH: usize = 1024;

/// What an item cannot be published without.
const PUBLISH: u32 = fsop::caps::OPEN_CREATE
    | fsop::caps::WRITE
    | fsop::caps::FSYNC
    | fsop::caps::RENAME
    | fsop::caps::MKDIR
    | fsop::caps::UNLINK
    | fsop::caps::FSYNC_NAME;

/// Where a job stopped.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum At {
    Idle,
    // Reading the item.
    Open,
    Read,
    /// The item, or its absence, is in hand: the op decides.
    Decide,
    // Publishing it.
    MakeDir,
    Create,
    Write,
    Fence,
    Rename,
    // Removing it.
    Unlink,
    FenceName,
    // Listing.
    List,
}

#[repr(C)]
struct Job {
    at: At,
    /// Whether `buf` holds an item read and opened.
    found: bool,
    /// The caller's occupancy (`CALLER_MODULE`) and the request it made.
    who: [u8; 8],
    request: u64,
    asked_ms: u64,
    /// The file or directory open beneath, or -1.
    file: i32,
    /// Bytes moved, the bytes there are, or the item's length once open.
    done: usize,
    len: usize,
    /// How much of `dir` has been made.
    made: usize,
    temp: [u8; TEMP_LEN],
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    /// The items' key in the vault; -1 until the first request needs it.
    key: i32,
    /// The root's provenance; `NONE` when the platform has no root key.
    root: u8,
    operator: u8,
    dir_len: u8,
    app_len: u8,
    dir: [u8; DIR_MAX],
    app: [u8; secret::APP_MAX],
    job: Job,
    /// The item's file, the item opened in place at [`BODY`].
    buf: [u8; FILE_MAX],
}

impl State {
    fn sys(&self) -> &SyscallTable {
        // SAFETY: set in `module_new` from the kernel's table.
        unsafe { &*self.syscalls }
    }

    fn app(&self) -> &[u8] {
        &self.app[..usize::from(self.app_len)]
    }

    fn dir(&self) -> &[u8] {
        &self.dir[..usize::from(self.dir_len)]
    }
}

fn call(sys: &SyscallTable, handle: i32, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    let span = |b: &mut [u8]| {
        if b.is_empty() {
            (core::ptr::null_mut(), 0)
        } else {
            (b.as_mut_ptr(), b.len())
        }
    };
    let ((ap, al), (dp, dl)) = (span(arg), span(data));
    // SAFETY: both spans are exclusive borrows, live for the call.
    unsafe { (sys.provider_call)(handle, op, ap, al, dp, dl) }
}

fn query(sys: &SyscallTable, key: u32, out: &mut [u8]) -> i32 {
    // SAFETY: `out` is an exclusive borrow, live for the call.
    unsafe { (sys.provider_query)(-1, key, out.as_mut_ptr(), out.len()) }
}

fn log(s: &State, level: u8, msg: &[u8]) {
    // SAFETY: `msg` is live for the call.
    unsafe { dev_log(s.sys(), level, msg.as_ptr(), msg.len()) };
}

fn now_ms(s: &State) -> u64 {
    // SAFETY: the kernel's table.
    unsafe { dev_millis(s.sys()) }
}

/// Zero bytes that held a secret, where the compiler may not drop it.
fn wipe(b: &mut [u8]) {
    for x in b {
        // SAFETY: a live exclusive reference.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
}

/// The answers a job waits on.
const fn waiting(rc: i32) -> bool {
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

fn fnv(mut h: u64, b: &[u8]) -> u64 {
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

// ── The key ─────────────────────────────────────────────────────────────────

/// `[provenance][key]` of the items' key, or the kernel's refusal.
fn derive(sys: &SyscallTable) -> Result<[u8; seal::OUT_LEN], i32> {
    const CTX: &[u8] = b"items";
    let mut a = [0u8; seal::OUT_LEN];
    a[0] = CTX.len() as u8;
    a[1..1 + CTX.len()].copy_from_slice(CTX);
    let rc = call(sys, -1, abi::kernel_abi::SEAL_KEY_DERIVE, &mut a, &mut []);
    if rc == seal::OUT_LEN as i32 {
        Ok(a)
    } else {
        Err(rc)
    }
}

/// The items' key, in the vault.
fn key(s: &mut State) -> Result<i32, i32> {
    if s.key >= 0 {
        return Ok(s.key);
    }
    if s.root == seal::provenance::NONE {
        return Err(answer::NO_DEVICE);
    }
    let mut k = derive(s.sys()).map_err(|_| answer::NO_DEVICE)?;
    let usage = key_vault::usage::SEAL | key_vault::usage::OPEN;
    let mut arg = key_vault::store::encode(key_vault::suite::AEAD_KEY, usage);
    let rc = call(s.sys(), -1, key_vault::STORE, &mut arg, &mut k[1..]);
    wipe(&mut k);
    if rc >= 0 {
        s.key = rc;
    } else if !waiting(rc) {
        log(
            s,
            1,
            b"[keychain] the key vault did not take the items' key",
        );
    }
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rc)
    }
}

fn aad<'o>(name: &[u8], out: &'o mut [u8; AAD_MAX]) -> &'o [u8] {
    let n = MAGIC.len() + name.len();
    out[..MAGIC.len()].copy_from_slice(&MAGIC);
    out[MAGIC.len()..n].copy_from_slice(name);
    &out[..n]
}

/// Open the `len`-byte file in `buf`, the item left at [`BODY`]: its length.
fn unseal(s: &mut State, name: &[u8], len: usize) -> Result<usize, i32> {
    let key = key(s)?;
    if !(BODY + key_vault::aead::TAG_LEN..=FILE_MAX).contains(&len) || s.buf[..NONCE] != MAGIC {
        return Err(answer::IO_FAILED);
    }
    let mut nonce = [0u8; key_vault::aead::NONCE_LEN];
    nonce.copy_from_slice(&s.buf[NONCE..BODY]);
    let (mut ab, mut arg) = ([0u8; AAD_MAX], [0u8; key_vault::aead::MAX_ARG]);
    let sealed = len - BODY;
    let n = key_vault::aead::encode(&mut arg, &nonce, sealed as u32, aad(name, &mut ab))
        .ok_or(answer::IO_FAILED)?;
    // SAFETY: the table outlives the module; its borrow is apart from `buf`.
    let sys = unsafe { &*s.syscalls };
    let rc = call(
        sys,
        key,
        key_vault::AEAD_OPEN,
        &mut arg[..n],
        &mut s.buf[BODY..len],
    );
    if waiting(rc) {
        return Err(answer::RETRY);
    }
    let plain = usize::try_from(rc).map_err(|_| answer::IO_FAILED)?;
    Item::parse(&mut s.buf[BODY..BODY + ITEM_MAX], plain).ok_or(answer::IO_FAILED)?;
    Ok(plain)
}

/// Seal the `len`-byte item at [`BODY`] in place: the file's length.
fn seal_item(s: &mut State, name: &[u8], len: usize) -> Result<usize, i32> {
    let key = key(s)?;
    let (mut ab, mut arg) = ([0u8; AAD_MAX], [0u8; key_vault::aead::MAX_ARG]);
    let unset = [0u8; key_vault::aead::NONCE_LEN];
    let n = key_vault::aead::encode(&mut arg, &unset, len as u32, aad(name, &mut ab))
        .ok_or(answer::INVALID)?;
    let end = BODY + len + key_vault::aead::TAG_LEN;
    // SAFETY: the table outlives the module; its borrow is apart from `buf`.
    let sys = unsafe { &*s.syscalls };
    let rc = call(
        sys,
        key,
        key_vault::AEAD_SEAL,
        &mut arg[..n],
        &mut s.buf[BODY..end],
    );
    if rc < 0 {
        return Err(rc);
    }
    let nonce = key_vault::aead::nonce(&arg).ok_or(answer::IO_FAILED)?;
    s.buf[..NONCE].copy_from_slice(&MAGIC);
    s.buf[NONCE..BODY].copy_from_slice(&nonce);
    Ok(end)
}

// ── Files ───────────────────────────────────────────────────────────────────

struct Path {
    b: [u8; PATH_MAX],
    n: usize,
}

/// The path of item `name`'s file, `temp` after it.
fn path(s: &State, name: &[u8], temp: &[u8]) -> Result<Path, i32> {
    let mut p = Path {
        b: [0; PATH_MAX],
        n: 0,
    };
    let dir = s.dir().len();
    p.b[..dir].copy_from_slice(s.dir());
    p.b[dir] = b'/';
    let at = dir
        + 1
        + file_name(name, &mut p.b[dir + 1..])
            .ok_or(answer::INVALID)?
            .len();
    p.n = at + temp.len();
    p.b.get_mut(at..p.n)
        .ok_or(answer::INVALID)?
        .copy_from_slice(temp);
    Ok(p)
}

fn path_op(s: &State, op: u32, name: &[u8], temp: &[u8]) -> i32 {
    match path(s, name, temp) {
        Ok(mut p) => call(s.sys(), -1, op, &mut p.b[..p.n], &mut []),
        Err(e) => e,
    }
}

fn close(s: &mut State) {
    if s.job.file >= 0 {
        // SAFETY: a handle this module holds.
        unsafe { (s.sys().provider_close)(s.job.file) };
        s.job.file = -1;
    }
}

/// Whether the file system can publish an item durably; an error while it
/// cannot say yet.
fn durable(s: &State) -> Result<bool, i32> {
    let mut caps = [0u8; 4];
    let rc = call(s.sys(), -1, fsop::CAPS, &mut caps, &mut []);
    if waiting(rc) {
        return Err(rc);
    }
    Ok(rc == 0 && u32::from_le_bytes(caps) & PUBLISH == PUBLISH)
}

// ── The job ─────────────────────────────────────────────────────────────────

/// Let the job go: its file, its temporary name and the secret it held.
fn end(s: &mut State, name: &[u8]) {
    close(s);
    // A job that stopped between creating its file and renaming it leaves
    // that file; a reader never takes it for an item.
    if matches!(s.job.at, At::Write | At::Fence | At::Rename) {
        let temp = s.job.temp;
        path_op(s, fsop::UNLINK, name, &temp);
    }
    s.job.at = At::Idle;
    wipe(&mut s.buf);
}

/// Read `name`'s file and open it: on `Ok`, `job.found` says whether there is
/// one and `job.len` how long the item is.
fn load(s: &mut State, name: &[u8]) -> Result<(), i32> {
    loop {
        match s.job.at {
            At::Open => {
                key(s)?;
                let rc = path_op(s, fsop::OPEN, name, &[]);
                if rc == answer::NOT_FOUND {
                    s.job.found = false;
                    s.job.at = At::Decide;
                    return Ok(());
                }
                if rc < 0 {
                    return Err(rc);
                }
                (s.job.file, s.job.done) = (rc, 0);
                s.job.at = At::Read;
            }
            At::Read => {
                // One byte more than the longest item, so a longer file is
                // seen to be one.
                while s.job.done < FILE_MAX {
                    let (file, done) = (s.job.file, s.job.done);
                    // SAFETY: the table outlives the module; its borrow is
                    // apart from `buf`.
                    let sys = unsafe { &*s.syscalls };
                    let rc = call(sys, file, fsop::READ, &mut [], &mut s.buf[done..]);
                    if rc < 0 {
                        return Err(rc);
                    }
                    if rc == 0 {
                        break;
                    }
                    s.job.done += rc as usize;
                }
                s.job.len = unseal(s, name, s.job.done)?;
                close(s);
                s.job.found = true;
                s.job.at = At::Decide;
                return Ok(());
            }
            _ => return Ok(()),
        }
    }
}

/// Publish the item in `buf`: from [`At::MakeDir`] to its rename.
fn publish(s: &mut State, name: &[u8]) -> Result<i32, i32> {
    loop {
        let rc = match s.job.at {
            At::MakeDir => {
                // Each directory of `dir`, outermost first; one that is there
                // already is no refusal, and the file's creation says whether
                // the last one is.
                while s.job.made < s.dir().len() {
                    let from = s.job.made + 1;
                    let end = s.dir()[from..]
                        .iter()
                        .position(|&c| c == b'/')
                        .map_or(s.dir().len(), |n| from + n);
                    let mut p = [0u8; DIR_MAX];
                    p[..end].copy_from_slice(&s.dir()[..end]);
                    let rc = call(s.sys(), -1, fsop::MKDIR, &mut p[..end], &mut []);
                    if waiting(rc) {
                        return Err(rc);
                    }
                    s.job.made = end;
                }
                let mut r = [0u8; 4];
                // SAFETY: `r` is this frame's own.
                if unsafe { dev_csprng_fill(s.sys(), r.as_mut_ptr(), r.len()) } < 0 {
                    return Err(answer::IO_FAILED);
                }
                s.job.temp[0] = TEMP;
                for (i, b) in r.iter().enumerate() {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    s.job.temp[1 + 2 * i] = HEX[usize::from(b >> 4)];
                    s.job.temp[2 + 2 * i] = HEX[usize::from(b & 15)];
                }
                s.job.at = At::Create;
                0
            }
            At::Create => {
                let temp = s.job.temp;
                let rc = path_op(s, fsop::OPEN_CREATE, name, &temp);
                if rc >= 0 {
                    (s.job.file, s.job.done) = (rc, 0);
                    s.job.at = At::Write;
                }
                // The directory is there by now, so it is the name the file
                // system has no room for.
                if rc == answer::NOT_FOUND {
                    return Err(answer::INVALID);
                }
                rc
            }
            At::Write => {
                let (file, done, len) = (s.job.file, s.job.done, s.job.len);
                if done == len {
                    s.job.at = At::Fence;
                    continue;
                }
                // SAFETY: the table outlives the module; its borrow is apart
                // from `buf`.
                let sys = unsafe { &*s.syscalls };
                let rc = call(sys, file, fsop::WRITE, &mut [], &mut s.buf[done..len]);
                if rc == 0 {
                    return Err(answer::NO_SPACE);
                }
                s.job.done += usize::try_from(rc).unwrap_or(0);
                rc
            }
            At::Fence => {
                let rc = call(s.sys(), s.job.file, fsop::FSYNC, &mut [], &mut []);
                if rc >= 0 {
                    close(s);
                    s.job.at = At::Rename;
                }
                rc
            }
            At::Rename => {
                let (from, to) = (path(s, name, &s.job.temp)?, path(s, name, &[])?);
                let mut a = [0u8; 4 + 2 * PATH_MAX];
                let mut n = 0;
                for p in [&from, &to] {
                    a[n..n + 2].copy_from_slice(&(p.n as u16).to_le_bytes());
                    a[n + 2..n + 2 + p.n].copy_from_slice(&p.b[..p.n]);
                    n += 2 + p.n;
                }
                let rc = call(s.sys(), -1, fsop::RENAME, &mut a[..n], &mut []);
                if rc >= 0 {
                    s.job.at = At::Decide;
                    return Ok(0);
                }
                rc
            }
            _ => return Err(answer::INVALID),
        };
        if rc < 0 {
            return Err(rc);
        }
    }
}

/// Remove `name`'s file, and fence its name's removal.
fn unlink(s: &mut State, name: &[u8]) -> Result<i32, i32> {
    if s.job.at == At::Unlink {
        let rc = path_op(s, fsop::UNLINK, name, &[]);
        if rc < 0 {
            return Err(rc);
        }
        s.job.at = At::FenceName;
    }
    match path_op(s, fsop::FSYNC_NAME, name, &[]) {
        rc if rc < 0 => Err(rc),
        _ => Ok(0),
    }
}

// ── The ops ─────────────────────────────────────────────────────────────────

/// Whether the items named `name` are this application's own.
fn own(s: &State, name: &[u8]) -> bool {
    s.operator != 0
        || name
            .strip_prefix(s.app())
            .is_some_and(|rest| s.app_len > 0 && rest.first() == Some(&b'/'))
}

/// The item `job` read, for an op that reads it.
fn readable<'a>(
    buf: &'a mut [u8; FILE_MAX],
    job: &Job,
    own: bool,
    app: &[u8],
) -> Result<Item<'a>, i32> {
    let absent = if own {
        answer::NOT_FOUND
    } else {
        answer::DENIED
    };
    if !job.found {
        return Err(absent);
    }
    let item = Item::parse(&mut buf[BODY..BODY + ITEM_MAX], job.len).ok_or(answer::IO_FAILED)?;
    if own || item.allows(app) {
        Ok(item)
    } else {
        Err(answer::DENIED)
    }
}

fn read_op(s: &mut State, op: u32, name: &[u8], field: &[u8], data: &mut [u8]) -> Result<i32, i32> {
    let own = own(s, name);
    load(s, name)?;
    let (mut app, n) = ([0u8; secret::APP_MAX], usize::from(s.app_len));
    app.copy_from_slice(&s.app);
    let item = readable(&mut s.buf, &s.job, own, &app[..n])?;
    if op == secret::FIELDS {
        return item
            .describe(data)
            .map(|n| n as i32)
            .ok_or(answer::SHORT_BUFFER);
    }
    let v = item.get(field).ok_or(answer::NOT_FOUND)?;
    data.get_mut(..v.len())
        .ok_or(answer::SHORT_BUFFER)?
        .copy_from_slice(v);
    Ok(v.len() as i32)
}

/// What a write does to the item.
enum Edit<'a> {
    Put(&'a [u8]),
    Remove(&'a [u8]),
    Allow(bool, &'a [u8]),
}

fn write_op(s: &mut State, name: &[u8], edit: &Edit<'_>) -> Result<i32, i32> {
    if s.job.at == At::Open && !durable(s)? {
        return Err(answer::READ_ONLY);
    }
    load(s, name)?;
    if s.job.at == At::Decide {
        let creates = matches!(edit, Edit::Put(_));
        if !s.job.found && !creates {
            return Err(answer::NOT_FOUND);
        }
        let whole = matches!(edit, Edit::Remove(f) if f.is_empty());
        let body = &mut s.buf[BODY..BODY + ITEM_MAX];
        let mut item = if s.job.found {
            Item::parse(body, s.job.len)
        } else {
            Item::empty(body)
        }
        .ok_or(answer::IO_FAILED)?;
        let done = match edit {
            Edit::Put(fields) => item.put(fields),
            Edit::Remove(f) if !whole && !item.remove(f) => return Err(answer::NOT_FOUND),
            Edit::Remove(_) => Ok(()),
            Edit::Allow(true, app) => item.allow(app),
            Edit::Allow(false, app) => {
                item.deny(app);
                Ok(())
            }
        };
        done.map_err(|e| match e {
            Refused::Full => answer::NO_SPACE,
            Refused::Malformed => answer::INVALID,
        })?;
        if whole || item.is_empty() {
            s.job.at = At::Unlink;
        } else {
            item.next_revision();
            let len = item.len();
            s.job.len = match seal_item(s, name, len) {
                Ok(n) => n,
                Err(rc) => {
                    // The item in hand is edited already: a seal that waits
                    // is asked for again from the file.
                    if waiting(rc) {
                        s.job.at = At::Open;
                    }
                    return Err(rc);
                }
            };
            s.job.made = 0;
            s.job.at = At::MakeDir;
        }
    }
    if matches!(s.job.at, At::Unlink | At::FenceName) {
        unlink(s, name)
    } else {
        publish(s, name)
    }
}

/// `LIST`: names from the directory, gathered in `buf` so that a walk that
/// waits goes on where it stopped. `job.done` is the entries passed and
/// `job.len` the bytes gathered.
fn list_op(s: &mut State, arg: &mut [u8], data: &mut [u8]) -> Result<i32, i32> {
    let (from, prefix) = secret::list::parse(arg).ok_or(answer::INVALID)?;
    if data.len() < secret::LIST_MIN {
        return Err(answer::SHORT_BUFFER);
    }
    let room = data.len().min(FILE_MAX);
    if s.job.at == At::Open {
        let mut d = [0u8; DIR_MAX];
        let n = s.dir().len();
        d[..n].copy_from_slice(s.dir());
        let rc = call(s.sys(), -1, fsop::OPENDIR, &mut d[..n], &mut []);
        // No directory yet: nothing has been stored.
        if rc == answer::NOT_FOUND {
            return Ok(0);
        }
        if rc < 0 {
            return Err(rc);
        }
        (s.job.file, s.job.done, s.job.len) = (rc, 0, 0);
        s.job.at = At::List;
    }
    'walk: loop {
        let mut batch = [0u8; DIR_BATCH];
        let rc = call(s.sys(), s.job.file, fsop::READDIR, &mut [], &mut batch);
        if rc < 0 {
            return Err(rc);
        }
        if rc == 0 {
            break;
        }
        let mut rest = batch.get(2..rc as usize).ok_or(answer::IO_FAILED)?;
        while let [n, kind, after @ ..] = rest {
            let (file, next) = after
                .split_at_checked(usize::from(*n))
                .ok_or(answer::IO_FAILED)?;
            rest = next;
            let mut nb = [0u8; secret::NAME_MAX];
            let name = (*kind == 0 && s.job.done >= from as usize)
                .then(|| item_name(file, &mut nb))
                .flatten()
                .filter(|n| own(s, n) && n.starts_with(prefix));
            if let Some(name) = name {
                let (at, end) = (s.job.len, s.job.len + 1 + name.len());
                if end > room {
                    break 'walk;
                }
                s.buf[at] = name.len() as u8;
                s.buf[at + 1..end].copy_from_slice(name);
                s.job.len = end;
            }
            s.job.done += 1;
        }
    }
    let (n, passed) = (s.job.len, s.job.done as u32);
    data[..n].copy_from_slice(&s.buf[..n]);
    secret::list::set_cursor(arg, passed);
    Ok(n as i32)
}

fn describe_op(s: &State, arg: &mut [u8]) -> Result<i32, i32> {
    let o = arg.get_mut(..secret::DESCRIBE_LEN).ok_or(answer::INVALID)?;
    let mut flags = 0;
    if durable(s)? {
        flags |= secret::flags::DURABLE;
    }
    if s.operator != 0 {
        flags |= secret::flags::OPERATOR;
    }
    o.copy_from_slice(&[s.root, flags, 0, 0]);
    Ok(0)
}

/// One ask of a request that reads or writes storage.
fn run(s: &mut State, op: u32, arg: &mut [u8], data: &mut [u8]) -> Result<i32, i32> {
    if op == secret::LIST {
        return list_op(s, arg, data);
    }
    if op == secret::ALLOW {
        let (on, app, name) = secret::allow::parse(arg).ok_or(answer::INVALID)?;
        if s.operator == 0 {
            return Err(answer::DENIED);
        }
        return write_op(s, name, &Edit::Allow(on, app));
    }
    let (name, field) = secret::reference::parse(arg).ok_or(answer::INVALID)?;
    match (op, field.is_empty()) {
        (secret::GET, false) | (secret::FIELDS, true) => read_op(s, op, name, field, data),
        (secret::PUT, true) if !data.is_empty() => {
            if !own(s, name) {
                return Err(answer::DENIED);
            }
            write_op(s, name, &Edit::Put(data))
        }
        (secret::DELETE, _) => {
            if !own(s, name) {
                return Err(answer::DENIED);
            }
            write_op(s, name, &Edit::Remove(field))
        }
        _ => Err(answer::INVALID),
    }
}

/// The name a request is about, for the file its job may have to remove.
fn subject(op: u32, arg: &[u8]) -> &[u8] {
    match op {
        secret::LIST => &[],
        secret::ALLOW => secret::allow::parse(arg).map_or(&[], |r| r.2),
        _ => secret::reference::parse(arg).map_or(&[], |r| r.0),
    }
}

fn live(s: &State, who: &[u8; 8]) -> bool {
    let mut r = *who;
    query(s.sys(), query_key::MODULE_LIVE, &mut r) == 1
}

fn dispatch(s: &mut State, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    if op == secret::DESCRIBE {
        return match describe_op(s, arg) {
            Err(rc) if waiting(rc) => answer::RETRY,
            Ok(rc) | Err(rc) => rc,
        };
    }
    if !matches!(
        op,
        secret::GET | secret::PUT | secret::DELETE | secret::LIST | secret::FIELDS | secret::ALLOW
    ) {
        return answer::UNKNOWN_OP;
    }
    let mut me = [0u8; 12];
    if query(s.sys(), query_key::CALLER_MODULE, &mut me) != me.len() as i32 {
        return answer::DENIED;
    }
    let mut who = [0u8; 8];
    who.copy_from_slice(&me[..8]);
    let mut request = fnv(fnv(0xcbf2_9ce4_8422_2325, &op.to_le_bytes()), arg);
    if op == secret::PUT {
        request = fnv(request, data);
    }
    let now = now_ms(s);
    if s.job.at != At::Idle && (s.job.who != who || s.job.request != request) {
        // Another's job is let finish; this caller's own last request, or
        // one nobody is asking for, gives way.
        let theirs = s.job.who != who;
        let idle = now.wrapping_sub(s.job.asked_ms);
        if theirs && live(s, &s.job.who) && idle < IDLE_MS {
            // Stepped when the job's caller has been silent for IDLE_MS, to
            // let this caller ask again.
            let us = (IDLE_MS - idle).saturating_mul(1000);
            // SAFETY: the kernel's table.
            unsafe { dev_wake_in(s.sys(), u32::try_from(us).unwrap_or(u32::MAX)) };
            return answer::BUSY;
        }
        // Its name is not kept: a file it was writing stays, as one no
        // reader takes for an item.
        s.job.at = At::Idle;
        close(s);
        wipe(&mut s.buf);
    }
    if s.job.at == At::Idle {
        s.job = Job {
            at: At::Open,
            who,
            request,
            ..Job::IDLE
        };
    }
    s.job.asked_ms = now;
    let rc = match run(s, op, arg, data) {
        Err(rc) if waiting(rc) => return answer::RETRY,
        Ok(rc) | Err(rc) => rc,
    };
    if rc == answer::IO_FAILED {
        log(s, 1, b"[keychain] an item did not open, or storage failed");
    } else if rc == answer::DENIED {
        log(s, 2, b"[keychain] refused: not this application's item");
    }
    let mut nb = [0u8; secret::NAME_MAX];
    let n = {
        let name = subject(op, arg);
        nb[..name.len()].copy_from_slice(name);
        name.len()
    };
    end(s, &nb[..n]);
    rc
}

impl Job {
    const IDLE: Job = Job {
        at: At::Idle,
        found: false,
        who: [0; 8],
        request: 0,
        asked_ms: 0,
        file: -1,
        done: 0,
        len: 0,
        made: 0,
        temp: [0; TEMP_LEN],
    };
}

// ── Params ──────────────────────────────────────────────────────────────────

mod params_def {
    use super::secret::APP_MAX;
    use super::{p_u8, State};

    fluxor_rt::define_params! {
        State;

        1, dir, str, 0, max super::DIR_MAX
            => |s, d, len| { super::set_dir(s, d, len); };
        2, app, str, 0, max APP_MAX
            => |s, d, len| { super::set_app(s, d, len); };
        3, operator, u8, 0, enum { no=0, yes=1 }
            => |s, d, len| { s.operator = p_u8(d, len, 0, 0); };
    }
}

fn set_dir(s: &mut State, d: *const u8, len: usize) {
    if len > DIR_MAX {
        s.dir_len = DIR_TOO_LONG;
        return;
    }
    if d.is_null() || len == 0 {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    let v = unsafe { core::slice::from_raw_parts(d, len) };
    let mut end = v.len();
    while end > 1 && v[end - 1] == b'/' {
        end -= 1;
    }
    s.dir[..end].copy_from_slice(&v[..end]);
    s.dir_len = end as u8;
}

fn set_app(s: &mut State, d: *const u8, len: usize) {
    if d.is_null() || len == 0 || len > secret::APP_MAX {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    s.app[..len].copy_from_slice(unsafe { core::slice::from_raw_parts(d, len) });
    s.app_len = len as u8;
}

// ── Exported PIC module interface ───────────────────────────────────────────

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return answer::NO_MEMORY;
    }
    // SAFETY: the loader's block, sized for `State`, zeroed before use; the
    // zero bytes are a valid `State` (`At::Idle` is 0).
    let s = unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        &mut *state.cast::<State>()
    };
    s.syscalls = syscalls.cast::<SyscallTable>();
    s.key = -1;
    s.job = Job::IDLE;
    params_def::set_defaults(s);
    if !params.is_null() && params_len > 0 {
        // SAFETY: the params blob the loader hands, `params_len` bytes.
        unsafe { params_def::parse_tlv(s, params, params_len) };
    }
    if s.dir_len == 0 || s.dir_len == DIR_TOO_LONG || s.dir[0] == b'$' {
        log(
            s,
            1,
            b"[keychain] refusing to construct: `dir` names no directory",
        );
        return answer::INVALID;
    }
    if s.operator == 0 && !secret::app_ok(s.app()) {
        log(
            s,
            1,
            b"[keychain] refusing to construct: `app` is not an application's name",
        );
        return answer::INVALID;
    }
    // Asked for now, before any step has a deadline: the first ask may open
    // the platform's root, which a host does through its own tools.
    match derive(s.sys()) {
        Ok(mut k) => {
            s.root = k[0];
            wipe(&mut k);
        }
        Err(_) => log(
            s,
            2,
            b"[keychain] this platform has no root key: secrets can be neither kept nor read",
        ),
    }
    0
}

/// A provider is called, never stepped for work. It is stepped when a
/// provider it waits on can go on, or a `BUSY` caller's wait is over: either
/// way its own callers may now ask again.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::Continue;
    }
    // SAFETY: this module's own state, which `module_new` initialised.
    let s = unsafe { &*state.cast::<State>() };
    if !s.syscalls.is_null() {
        // SAFETY: the kernel's table.
        unsafe { dev_notify_waiters(s.sys()) };
    }
    StepReturn::Continue
}

/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised, `arg` points to `arg_len` bytes and
/// `data` to `data_len` bytes (either may be null when its length is 0),
/// valid for the call and disjoint.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(
    not(feature = "host-test"),
    link_section = ".text.module_provider_dispatch"
)]
pub unsafe extern "C" fn module_provider_dispatch(
    state: *mut u8,
    _handle: i32,
    op: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    if state.is_null() {
        return answer::INVALID;
    }
    // SAFETY: this module's own state, and the caller's spans, valid and
    // disjoint for the call.
    let (s, a, d) = unsafe {
        let a: &mut [u8] = if arg.is_null() || arg_len == 0 {
            &mut []
        } else {
            core::slice::from_raw_parts_mut(arg, arg_len)
        };
        let d: &mut [u8] = if data.is_null() || data_len == 0 {
            &mut []
        } else {
            core::slice::from_raw_parts_mut(data, data_len)
        };
        (&mut *state.cast::<State>(), a, d)
    };
    if s.syscalls.is_null() {
        return answer::INVALID;
    }
    dispatch(s, op, a, d)
}
