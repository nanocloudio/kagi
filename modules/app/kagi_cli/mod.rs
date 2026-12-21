//! `kagi`: the person's own tool for the secrets their applications keep.
//!
//!   kagi store <name>                     prompt for the value
//!   kagi store <name> <value>             the value as an argument
//!   kagi store <name> <field>=<value> …   several fields; `-` prompts
//!   kagi get <name>[.<field>] [--reveal]
//!   kagi list [prefix]
//!   kagi rm <name>[.<field>]
//!   kagi allow <app> <name>
//!   kagi deny <app> <name>
//!   kagi status
//!
//! A field is secret unless it is one of [`PLAIN_FIELDS`], and a secret one is
//! printed only with `--reveal`. That is a habit to catch a slip, not a proof
//! of who is asking.
//!
//! `-` reads one line, unechoed on a terminal; `@-` reads standard input to
//! its end, for a key or a certificate.
//!
//! Exit status: 0 done, 1 refused or absent, 2 the command was not understood.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::secret::{self, field::Field, kind};
use abi::kernel_abi::{answer, seal::provenance};

const PORT_INPUT: u8 = 0;
const PORT_OUTPUT: u8 = 1;

const ARGV_MAX: usize = 16384;
/// Every field of one `store`, as the contract takes them.
const FIELDS_BUF: usize = 16384;
const OUT_MAX: usize = 8192;
const ERR_MAX: usize = 1024;
/// How long, in ms, to wait for argv: none is ever written for a run given
/// none.
const ARGV_WAIT_MS: u64 = 2000;

// What a person may see without asking twice.
fluxor_rt::name_table!(PLAIN_FIELDS = [b"host", b"port", b"username"]);
const PLAIN_FIELD_COUNT: usize = 3;

// Why a request was refused, for the person who made it: [`why`] picks one.
fluxor_rt::name_table!(
    REASONS = [
        b"the keychain refused the request",
        b"there is no such item or field",
        b"not allowed",
        b"this account has no root key: run `fluxor vault init`",
        b"this storage cannot keep an item durably",
        b"the item is full, or the storage is",
        b"the item does not open: it was altered, or sealed under another root key",
        b"no keychain is composed",
        b"this storage has no room for a name that long",
    ]
);

const HELP: &[u8] = b"kagi keeps secrets for your applications\n\
\n\
  kagi store <name>                    prompt for the value\n\
  kagi store <name> <field>=<value> .. store fields; password=- prompts\n\
  kagi store <name> <value>            stays in your shell's history\n\
  kagi get <name>[.<field>] [--reveal] show an item, or one field\n\
  kagi list [prefix]                   names only\n\
  kagi rm <name>[.<field>]             remove an item, or one field\n\
  kagi allow <app> <name>              let an application read an item\n\
  kagi deny <app> <name>               stop it\n\
  kagi status                          where the root key is and what it is worth\n\
\n\
  Names are lower case, digits, _ and -, grouped with /: mail/work.\n\
  '-' reads one line; '@-' reads standard input to its end.\n";

const OK: i32 = 0;
const REFUSED: i32 = 1;
const USAGE: i32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum At {
    Argv,
    /// Collecting `store`'s fields, some from standard input.
    Store,
    Ask,
    Deliver,
    Done,
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    args: i32,
    stdin: i32,
    stdout: i32,
    stderr: i32,
    exit: i32,
    at: At,
    /// `dev_millis` when the wait for argv began; 0 before the first step.
    argv_since_ms: u64,
    argv_len: usize,
    /// The argument `store` is at, and whether its prompt is out.
    arg: usize,
    prompted: bool,
    /// The value being read from standard input, at the end of `fields`.
    typed: usize,
    fields_len: usize,
    /// Where a command of several asks is: `list`'s cursor, `get`'s field.
    stage: u32,
    info_len: usize,
    code: i32,
    out_len: usize,
    err_len: usize,
    info: [u8; secret::FIELDS_ANSWER_MAX],
    argv: [u8; ARGV_MAX],
    fields: [u8; FIELDS_BUF],
    value: [u8; secret::VALUE_MAX],
    out: [u8; OUT_MAX],
    err: [u8; ERR_MAX],
}

impl State {
    fn sys(&self) -> &SyscallTable {
        // SAFETY: set in `module_new` from the kernel's table.
        unsafe { &*self.syscalls }
    }

    fn say(&mut self, b: &[u8]) {
        let n = b.len().min(OUT_MAX - self.out_len);
        self.out[self.out_len..self.out_len + n].copy_from_slice(&b[..n]);
        self.out_len += n;
    }

    fn complain(&mut self, parts: &[&[u8]]) {
        for b in parts {
            let n = b.len().min(ERR_MAX - self.err_len);
            self.err[self.err_len..self.err_len + n].copy_from_slice(&b[..n]);
            self.err_len += n;
        }
    }
}

fn wipe(b: &mut [u8]) {
    for x in b {
        // SAFETY: a live exclusive reference.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
}

/// Argument `i` of the record: where it is in `argv`.
fn arg(argv: &[u8], i: usize) -> Option<&[u8]> {
    let argv = argv.strip_suffix(&[0]).unwrap_or(argv);
    if argv.is_empty() {
        return None;
    }
    argv.split(|&c| c == 0).nth(i)
}

fn ask(s: &State, op: u32, arg: &mut [u8], data: &mut [u8]) -> Option<i32> {
    let span = |b: &mut [u8]| {
        if b.is_empty() {
            (core::ptr::null_mut(), 0)
        } else {
            (b.as_mut_ptr(), b.len())
        }
    };
    let ((ap, al), (dp, dl)) = (span(arg), span(data));
    // SAFETY: both spans are exclusive borrows, live for the call.
    let rc = unsafe { (s.sys().provider_call)(-1, op, ap, al, dp, dl) };
    (!matches!(rc, answer::RETRY | answer::BUSY | answer::IN_PROGRESS)).then_some(rc)
}

/// The one of [`REASONS`] that says what `rc` means.
fn why(rc: i32) -> &'static [u8] {
    REASONS.get(match rc {
        answer::NOT_FOUND => 1,
        answer::DENIED => 2,
        answer::NO_DEVICE => 3,
        answer::READ_ONLY => 4,
        answer::NO_SPACE => 5,
        answer::IO_FAILED => 6,
        answer::UNKNOWN_OP | answer::NO_UNIT => 7,
        answer::INVALID => 8,
        _ => 0,
    })
}

/// Whether `text` writes a field after its name.
fn has_field(text: &[u8]) -> bool {
    // Not `contains`: it calls the platform's `memchr`, which a module has none
    // of.
    for &c in text {
        if c == b'.' {
            return true;
        }
    }
    false
}

fn fail(s: &mut State, about: &[u8], rc: i32) -> i32 {
    s.complain(&[b"kagi: ", about, b": ", why(rc), b"\n"]);
    REFUSED
}

fn usage(s: &mut State, what: &[u8]) -> i32 {
    s.complain(&[b"kagi: ", what, b"\nTry `kagi help`.\n"]);
    USAGE
}

/// A command's outcome: its exit status, or `None` to be asked again.
type Outcome = Option<i32>;

// ── store ───────────────────────────────────────────────────────────────────

/// Where a field's value comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source<'a> {
    Given(&'a [u8]),
    Line,
    All,
}

/// The `i`th field `store` was given after its name. `field` is the one the
/// name itself wrote; a lone argument is then its value whatever it holds.
fn store_field<'a>(
    argv: &'a [u8],
    i: usize,
    named: Option<&'a [u8]>,
) -> Result<Option<(&'a [u8], Source<'a>)>, &'static [u8]> {
    let source = |v: &'a [u8]| match v {
        b"-" => Source::Line,
        b"@-" => Source::All,
        v => Source::Given(v),
    };
    let only = arg(argv, 3).is_none();
    let Some(a) = arg(argv, 2 + i) else {
        // `store <name>`: prompt.
        let lone = (i == 0).then(|| (named.unwrap_or(secret::VALUE), Source::Line));
        return Ok(lone);
    };
    if let Some(field) = named {
        return if only {
            Ok(Some((field, source(a))))
        } else {
            Err(b"a name with a field takes one value")
        };
    }
    let split = a
        .iter()
        .position(|&c| c == b'=')
        .map(|at| (&a[..at], &a[at + 1..]))
        .filter(|(f, _)| secret::field_ok(f));
    match split {
        Some((f, v)) => Ok(Some((f, source(v)))),
        None if only => Ok(Some((secret::VALUE, source(a)))),
        None => Err(b"several values are given as <field>=<value>"),
    }
}

/// Add a field to what `store` will put.
fn add_field(s: &mut State, name: &[u8], value_len: usize) -> bool {
    let kind = if (0..PLAIN_FIELD_COUNT).any(|i| PLAIN_FIELDS.get(i) == name) {
        kind::PLAIN
    } else {
        kind::SECRET
    };
    let f = Field {
        kind,
        name,
        value: &s.value[..value_len],
    };
    let n = secret::field::encode(&mut s.fields[s.fields_len..], &f);
    s.fields_len += n.unwrap_or(0);
    n.is_some()
}

/// Read a value from standard input into `value`: its length once whole.
/// `Err` when the person gave up or it is too long.
fn read_value(s: &mut State, all: bool) -> Result<Option<usize>, &'static [u8]> {
    loop {
        // One byte at a time for a line, so what follows it is left for the
        // next prompt.
        let mut chunk = [0u8; 256];
        let want = if all { chunk.len() } else { 1 };
        // SAFETY: `chunk` is this frame's own.
        let n = unsafe { (s.sys().channel_read)(s.stdin, chunk.as_mut_ptr(), want) };
        if n <= 0 {
            // SAFETY: the kernel's table and this module's own channel.
            let status = unsafe { stream_status(s.sys(), s.stdin) };
            if matches!(status, StreamStatus::Open) {
                return Ok(None);
            }
            // Hung up, but what was written before may still be queued.
            // SAFETY: `chunk` is this frame's own.
            let n = unsafe { (s.sys().channel_read)(s.stdin, chunk.as_mut_ptr(), want) };
            if n <= 0 {
                return if s.typed == 0 {
                    Err(b"no value was given on standard input")
                } else {
                    Ok(Some(s.typed))
                };
            }
            take(s, &chunk[..n as usize])?;
            wipe(&mut chunk);
            continue;
        }
        if !all {
            match chunk[0] {
                b'\r' | b'\n' => {
                    return if s.typed == 0 {
                        Err(b"an empty value is not stored")
                    } else {
                        Ok(Some(s.typed))
                    };
                }
                // Backspace and delete, as the terminal sends them.
                0x08 | 0x7f => {
                    s.typed = s.typed.saturating_sub(1);
                    continue;
                }
                0x04 => return Err(b"nothing was stored"),
                _ => {}
            }
        }
        take(s, &chunk[..n as usize])?;
        wipe(&mut chunk);
    }
}

fn take(s: &mut State, b: &[u8]) -> Result<(), &'static [u8]> {
    let end = s.typed + b.len();
    s.value
        .get_mut(s.typed..end)
        .ok_or(b"the value is longer than 4096 bytes" as &[u8])?
        .copy_from_slice(b);
    s.typed = end;
    Ok(())
}

fn store(s: &mut State, argv: &[u8]) -> Outcome {
    let Some(text) = arg(argv, 1) else {
        return Some(usage(s, b"store what? `kagi store <name>`"));
    };
    let Some((name, field)) = secret::split(text) else {
        return Some(usage(
            s,
            b"a name is lower case, digits, _ and -, grouped with /",
        ));
    };
    let named = has_field(text).then_some(field);
    while s.at == At::Store {
        let (field, source) = match store_field(argv, s.arg, named) {
            Err(e) => return Some(usage(s, e)),
            Ok(None) => {
                s.at = At::Ask;
                break;
            }
            Ok(Some(f)) => f,
        };
        match source {
            Source::Given(v) => {
                if v.is_empty() {
                    return Some(usage(s, b"an empty value is not stored"));
                }
                if take(s, v).is_err() {
                    return Some(usage(s, b"the value is longer than 4096 bytes"));
                }
            }
            Source::Line | Source::All => {
                if source == Source::Line && !s.prompted {
                    s.complain(&[name, b" ", field, b": "]);
                    s.prompted = true;
                }
                flush(s, false);
                match read_value(s, source == Source::All) {
                    Ok(None) => return None,
                    Ok(Some(_)) => {}
                    Err(e) => {
                        s.complain(&[b"\n"]);
                        return Some(usage(s, e));
                    }
                }
                if s.prompted {
                    s.complain(&[b"\n"]);
                    s.prompted = false;
                }
            }
        }
        let fits = add_field(s, field, s.typed);
        let typed = s.typed;
        wipe(&mut s.value[..typed]);
        s.typed = 0;
        s.arg += 1;
        if !fits {
            return Some(usage(s, b"the fields are longer than one item holds"));
        }
    }
    let mut a = [0u8; secret::reference::ARG_MAX];
    let n = secret::reference::encode(&mut a, name, &[])?;
    let len = s.fields_len;
    // SAFETY: `fields` is not otherwise borrowed while the call runs; the
    // table it goes through is the kernel's.
    let data = unsafe { core::slice::from_raw_parts_mut(s.fields.as_mut_ptr(), len) };
    let rc = ask(s, secret::PUT, &mut a[..n], data)?;
    wipe(&mut s.fields[..len]);
    if rc < 0 {
        return Some(fail(s, name, rc));
    }
    s.say(b"stored ");
    s.say(name);
    s.say(b"\n");
    Some(OK)
}

// ── get ─────────────────────────────────────────────────────────────────────

/// Field `i` of a `FIELDS` answer: its kind and name.
fn listed(info: &[u8], i: usize) -> Option<(u8, &[u8])> {
    let mut at = 2;
    for n in 0..usize::from(*info.first()?) {
        let end = at + 2 + usize::from(*info.get(at + 1)?);
        let name = info.get(at + 2..end)?;
        if n == i {
            return Some((info[at], name));
        }
        at = end;
    }
    None
}

/// Application `i` of a `FIELDS` answer.
fn allowed(info: &[u8], i: usize) -> Option<&[u8]> {
    let mut at = 2;
    for _ in 0..usize::from(*info.first()?) {
        at += 2 + usize::from(*info.get(at + 1)?);
    }
    for n in 0..usize::from(*info.get(1)?) {
        let end = at + 1 + usize::from(*info.get(at)?);
        if n == i {
            return info.get(at + 1..end);
        }
        at = end;
    }
    None
}

fn read_field(s: &mut State, name: &[u8], field: &[u8]) -> Option<i32> {
    let mut a = [0u8; secret::reference::ARG_MAX];
    let n = secret::reference::encode(&mut a, name, field)?;
    // SAFETY: `value` is not otherwise borrowed while the call runs.
    let data = unsafe { core::slice::from_raw_parts_mut(s.value.as_mut_ptr(), secret::VALUE_MAX) };
    ask(s, secret::GET, &mut a[..n], data)
}

fn say_value(s: &mut State, len: usize) {
    let v = s.value;
    s.say(&v[..len]);
    if v[..len].last() != Some(&b'\n') {
        s.say(b"\n");
    }
    wipe(&mut s.value);
}

fn get(s: &mut State, argv: &[u8]) -> Outcome {
    let mut text: Option<&[u8]> = None;
    let mut reveal = false;
    for i in 1.. {
        match arg(argv, i) {
            None => break,
            Some(b"--reveal") => reveal = true,
            Some(a) if text.is_none() && !a.starts_with(b"-") => text = Some(a),
            Some(_) => return Some(usage(s, b"get takes one name and --reveal")),
        }
    }
    let Some(text) = text else {
        return Some(usage(s, b"get what? `kagi get <name>`"));
    };
    let Some((name, field)) = secret::split(text) else {
        return Some(usage(
            s,
            b"that is not a name: `kagi get mail/work.username`",
        ));
    };
    if s.info_len == 0 {
        let mut a = [0u8; secret::reference::ARG_MAX];
        let n = secret::reference::encode(&mut a, name, &[])?;
        let mut info = [0u8; secret::FIELDS_ANSWER_MAX];
        let rc = ask(s, secret::FIELDS, &mut a[..n], &mut info)?;
        if rc < 0 {
            return Some(fail(s, name, rc));
        }
        s.info = info;
        s.info_len = rc as usize;
    }
    let info = s.info;
    let info = &info[..s.info_len];
    let fields = (0..).map_while(|i| listed(info, i));
    let found = fields.clone().find(|(_, f)| *f == field);
    // One field, or an item that is a single value.
    if has_field(text) || (info[0] == 1 && found.is_some()) {
        let Some((k, _)) = found else {
            return Some(fail(s, text, answer::NOT_FOUND));
        };
        if k != kind::PLAIN && !reveal {
            s.complain(&[
                b"kagi: ",
                text,
                b" is secret; show it with `kagi get ",
                text,
                b" --reveal`\n",
            ]);
            return Some(REFUSED);
        }
        let rc = read_field(s, name, field)?;
        if rc < 0 {
            return Some(fail(s, text, rc));
        }
        say_value(s, rc as usize);
        return Some(OK);
    }
    // The whole item, its secret fields named and not shown.
    while let Some((k, f)) = listed(info, s.stage as usize) {
        if k == kind::PLAIN || reveal {
            // Room for the longest line, so a value is never cut.
            if s.out_len + 3 + secret::FIELD_MAX + secret::VALUE_MAX > OUT_MAX && !flush(s, false) {
                return None;
            }
            let rc = read_field(s, name, f)?;
            if rc < 0 {
                return Some(fail(s, name, rc));
            }
            s.say(f);
            s.say(b"=");
            say_value(s, rc as usize);
        } else {
            s.say(f);
            s.say(b" (secret)\n");
        }
        s.stage += 1;
    }
    for app in (0..).map_while(|i| allowed(info, i)) {
        s.say(b"allowed: ");
        s.say(app);
        s.say(b"\n");
    }
    Some(OK)
}

// ── The other commands ──────────────────────────────────────────────────────

fn list(s: &mut State, argv: &[u8]) -> Outcome {
    let prefix = arg(argv, 1).unwrap_or(&[]);
    loop {
        if OUT_MAX - s.out_len < OUT_MAX / 2 && !flush(s, false) {
            return None;
        }
        let mut a = [0u8; secret::list::ARG_MAX];
        let Some(n) = secret::list::encode(&mut a, s.stage, prefix) else {
            return Some(usage(s, b"the prefix is longer than a name"));
        };
        let mut page = [0u8; 1024];
        let rc = ask(s, secret::LIST, &mut a[..n], &mut page)?;
        if rc < 0 {
            return Some(fail(s, b"list", rc));
        }
        if rc == 0 {
            return Some(OK);
        }
        s.stage = secret::list::parse(&a[..n])?.0;
        let mut rest = &page[..rc as usize];
        while let [n, after @ ..] = rest {
            let (name, next) = after.split_at_checked(usize::from(*n))?;
            s.say(name);
            s.say(b"\n");
            rest = next;
        }
    }
}

fn remove(s: &mut State, argv: &[u8]) -> Outcome {
    let (Some(text), None) = (arg(argv, 1), arg(argv, 2)) else {
        return Some(usage(s, b"rm takes one name"));
    };
    let Some((name, field)) = secret::split(text) else {
        return Some(usage(s, b"that is not a name"));
    };
    let field = if has_field(text) { field } else { &[] };
    let mut a = [0u8; secret::reference::ARG_MAX];
    let n = secret::reference::encode(&mut a, name, field)?;
    let rc = ask(s, secret::DELETE, &mut a[..n], &mut [])?;
    if rc < 0 {
        return Some(fail(s, text, rc));
    }
    s.say(b"removed ");
    s.say(text);
    s.say(b"\n");
    Some(OK)
}

fn allow(s: &mut State, argv: &[u8], on: bool) -> Outcome {
    let (Some(app), Some(name), None) = (arg(argv, 1), arg(argv, 2), arg(argv, 3)) else {
        return Some(usage(
            s,
            b"give an application and a name: `kagi allow conclave mail/work`",
        ));
    };
    let mut a = [0u8; secret::allow::ARG_MAX];
    let Some(n) = secret::allow::encode(&mut a, on, app, name) else {
        return Some(usage(s, b"that is not an application and a name"));
    };
    let rc = ask(s, secret::ALLOW, &mut a[..n], &mut [])?;
    if rc < 0 {
        return Some(fail(s, name, rc));
    }
    s.say(app);
    s.say(if on { b" may read " } else { b" may not read " });
    s.say(name);
    s.say(b"\n");
    Some(OK)
}

fn status(s: &mut State) -> Outcome {
    let mut d = [0u8; secret::DESCRIBE_LEN];
    let rc = ask(s, secret::DESCRIBE, &mut d, &mut [])?;
    if rc < 0 {
        return Some(fail(s, b"status", rc));
    }
    match d[0] {
        provenance::DEVICE_UNIQUE => s.say(b"root key: bound to this device\n"),
        provenance::HOST_READABLE => {
            s.say(b"root key: kept by this host; programs you run can reach it\n");
        }
        _ => s.say(b"root key: none; run `fluxor vault init`\n"),
    }
    s.say(if d[1] & secret::flags::DURABLE != 0 {
        b"storage: durable\n"
    } else {
        b"storage: cannot keep items durably\n"
    });
    let usable = d[0] != provenance::NONE && d[1] & secret::flags::DURABLE != 0;
    Some(if usable { OK } else { REFUSED })
}

fn run(s: &mut State) -> Outcome {
    // SAFETY: `argv` is written once, before the first command step, and is
    // not touched again until the run is over.
    let argv = unsafe { core::slice::from_raw_parts(s.argv.as_ptr(), s.argv_len) };
    match arg(argv, 0) {
        None | Some(b"help" | b"--help" | b"-h") => {
            s.say(HELP);
            Some(OK)
        }
        Some(b"store") => store(s, argv),
        Some(b"get") => get(s, argv),
        Some(b"list" | b"ls") => list(s, argv),
        Some(b"rm") => remove(s, argv),
        Some(b"allow") => allow(s, argv, true),
        Some(b"deny") => allow(s, argv, false),
        Some(b"status") => status(s),
        Some(other) => {
            s.complain(&[b"kagi: no command `", other, b"`\nTry `kagi help`.\n"]);
            Some(USAGE)
        }
    }
}

// ── Output ──────────────────────────────────────────────────────────────────

fn send(sys: &SyscallTable, chan: i32, buf: &mut [u8], len: &mut usize) -> bool {
    if *len == 0 || chan < 0 {
        return true;
    }
    // SAFETY: `buf` holds `len` bytes, live for the call.
    let n = unsafe { (sys.channel_write)(chan, buf.as_ptr(), *len) };
    let n = usize::try_from(n).unwrap_or(0).min(*len);
    buf.copy_within(n..*len, 0);
    wipe(&mut buf[*len - n..*len]);
    *len -= n;
    *len == 0
}

/// Write what is waiting; whether all of it went. `last` adds the status.
fn flush(s: &mut State, last: bool) -> bool {
    // SAFETY: the table outlives the module; its borrow is apart from the
    // buffers.
    let sys = unsafe { &*s.syscalls };
    let err = send(sys, s.stderr, &mut s.err, &mut s.err_len);
    let out = send(sys, s.stdout, &mut s.out, &mut s.out_len);
    if !(err && out) {
        return false;
    }
    if last {
        let code = s.code.to_le_bytes();
        // SAFETY: `code` is this frame's own.
        return unsafe { (sys.channel_write)(s.exit, code.as_ptr(), code.len()) } > 0;
    }
    true
}

// ── Exported PIC module interface ───────────────────────────────────────────

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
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
    // zero bytes are a valid `State` (`At::Argv` is 0).
    let s = unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        &mut *state.cast::<State>()
    };
    s.syscalls = syscalls.cast::<SyscallTable>();
    (s.args, s.stdout) = (in_chan, out_chan);
    // SAFETY: the kernel's table, asking for this module's own ports.
    unsafe {
        s.stdin = dev_channel_port(s.sys(), PORT_INPUT, 1);
        s.exit = dev_channel_port(s.sys(), PORT_OUTPUT, 1);
        s.stderr = dev_channel_port(s.sys(), PORT_OUTPUT, 2);
    }
    0
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::Done;
    }
    // SAFETY: the instance block `module_new` initialised.
    let s = unsafe { &mut *state.cast::<State>() };
    if s.syscalls.is_null() {
        return StepReturn::Done;
    }
    if s.at == At::Argv {
        // SAFETY: `argv` is this module's own, `ARGV_MAX` bytes.
        let n = unsafe { (s.sys().channel_read)(s.args, s.argv.as_mut_ptr(), ARGV_MAX) };
        if n <= 0 {
            // SAFETY: the kernel's table.
            let now = unsafe { dev_millis(s.sys()) };
            if s.argv_since_ms == 0 {
                s.argv_since_ms = now.max(1);
            }
            let waited = now.saturating_sub(s.argv_since_ms);
            if waited < ARGV_WAIT_MS {
                // The argv record steps the module; this ends the wait for
                // a run given none.
                let us = (ARGV_WAIT_MS - waited).saturating_mul(1000);
                // SAFETY: the kernel's table.
                unsafe { dev_wake_in(s.sys(), u32::try_from(us).unwrap_or(u32::MAX)) };
                return StepReturn::Continue;
            }
        }
        s.argv_len = usize::try_from(n).unwrap_or(0);
        s.at = At::Store;
    }
    if matches!(s.at, At::Store | At::Ask) {
        let Some(code) = run(s) else {
            return StepReturn::Continue;
        };
        s.code = code;
        s.at = At::Deliver;
        wipe(&mut s.argv);
        wipe(&mut s.value);
        wipe(&mut s.fields);
    }
    if s.at == At::Deliver {
        if !flush(s, true) {
            return StepReturn::Continue;
        }
        s.at = At::Done;
    }
    StepReturn::Done
}
