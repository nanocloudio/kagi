//! Keychain probe — what a board's keychain does, said on telemetry.
//!
//! Every round it asks the graph's `secret` provider three things and says the
//! final answers on one line:
//!
//!   [keychain_probe] root=<provenance> durable=<0|1> put=<rc> get=<rc>
//!
//! `DESCRIBE` gives `root` and `durable`; `put` stores `board/probe` and `get`
//! reads it back, each the raw answer (0 or a length on success), with
//! ` read-back=same` when the value came back whole. A board with no device
//! key answers `root=0` and refuses both with `NO_DEVICE` (-19).
//!
//! A request the provider answers "later" (`RETRY`, `BUSY`, `IN_PROGRESS`) is
//! asked again, the same way, when the provider steps the probe again, as
//! the contract says. The line is a beat, every two seconds, not one line at
//! start: a one-shot line does not survive the UDP telemetry attach.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::secret::{self, field::Field, kind};
use abi::kernel_abi::answer;

/// Microseconds from one round's end to the next's start.
const EVERY_US: u64 = 2_000_000;
const NAME: &[u8] = b"board/probe";
const VALUE: &[u8] = b"probe-value";

/// The request a round is at.
const DESCRIBE: u8 = 0;
const PUT: u8 = 1;
const GET: u8 = 2;
const RESTING: u8 = 3;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out: i32,
    at: u8,
    next_us: u64,
    described: i32,
    describe: [u8; secret::DESCRIBE_LEN],
    stored: i32,
    got: i32,
    value: [u8; 32],
    beats: u32,
}

fluxor_rt::module_facts! { state: State }

/// Ask the provider once: `None` while it answers "later".
///
/// # Safety
/// A valid syscall table.
unsafe fn ask(sys: &SyscallTable, op: u32, arg: &mut [u8], data: &mut [u8]) -> Option<i32> {
    let (dp, dl) = if data.is_empty() {
        (core::ptr::null_mut(), 0)
    } else {
        (data.as_mut_ptr(), data.len())
    };
    let rc = (sys.provider_call)(-1, op, arg.as_mut_ptr(), arg.len(), dp, dl);
    (!matches!(rc, answer::RETRY | answer::BUSY | answer::IN_PROGRESS)).then_some(rc)
}

/// Ask the request the round is at; `true` once it has its final answer.
///
/// # Safety
/// A valid syscall table and an exclusively borrowed state.
unsafe fn step_round(s: &mut State, sys: &SyscallTable) -> bool {
    let mut a = [0u8; secret::reference::ARG_MAX];
    match s.at {
        DESCRIBE => {
            let mut d = [0u8; secret::DESCRIBE_LEN];
            let Some(rc) = ask(sys, secret::DESCRIBE, &mut d, &mut []) else {
                return false;
            };
            (s.described, s.describe) = (rc, d);
        }
        PUT => {
            let mut fields = [0u8; 32];
            let f = Field {
                kind: kind::SECRET,
                name: secret::VALUE,
                value: VALUE,
            };
            let n = secret::field::encode(&mut fields, &f).unwrap_or(0);
            let an = secret::reference::encode(&mut a, NAME, &[]).unwrap_or(0);
            let Some(rc) = ask(sys, secret::PUT, &mut a[..an], &mut fields[..n]) else {
                return false;
            };
            s.stored = rc;
        }
        GET => {
            let an = secret::reference::encode(&mut a, NAME, secret::VALUE).unwrap_or(0);
            let mut v = [0u8; 32];
            let Some(rc) = ask(sys, secret::GET, &mut a[..an], &mut v) else {
                return false;
            };
            (s.got, s.value) = (rc, v);
        }
        _ => {}
    }
    true
}

/// Append `label` and a signed decimal.
///
/// # Safety
/// `buf` has room for the label and 11 characters at `at`.
unsafe fn put(buf: &mut [u8], at: &mut usize, label: &[u8], v: i32) {
    buf[*at..*at + label.len()].copy_from_slice(label);
    *at += label.len();
    if v < 0 {
        buf[*at] = b'-';
        *at += 1;
    }
    *at += fmt_u32_raw(buf.as_mut_ptr().add(*at), v.unsigned_abs());
}

/// Say the round's answers.
///
/// # Safety
/// A valid syscall table and an exclusively borrowed state.
unsafe fn beat(s: &mut State, sys: &SyscallTable) {
    // Compared by hand: slice equality calls the platform's `memcmp`, which
    // a module has none of.
    let mut same = s.got == VALUE.len() as i32;
    for (x, y) in s.value.iter().zip(VALUE) {
        same &= x == y;
    }

    let mut line = [0u8; 128];
    let mut at = 0;
    if s.described < 0 {
        put(
            &mut line,
            &mut at,
            b"[keychain_probe] describe=",
            s.described,
        );
    } else {
        let d = s.describe;
        put(
            &mut line,
            &mut at,
            b"[keychain_probe] root=",
            i32::from(d[0]),
        );
        put(
            &mut line,
            &mut at,
            b" durable=",
            i32::from(d[1] & secret::flags::DURABLE),
        );
    }
    put(&mut line, &mut at, b" put=", s.stored);
    put(&mut line, &mut at, b" get=", s.got);
    if same {
        let ok = b" read-back=same";
        line[at..at + ok.len()].copy_from_slice(ok);
        at += ok.len();
    }
    dev_log(sys, 3, line.as_ptr(), at);

    s.value = [0; 32];
    s.beats = s.beats.saturating_add(1);
    let pulse = [0x4bu8];
    (sys.channel_write)(s.out, pulse.as_ptr(), 1);
}

#[no_mangle]
#[link_section = ".text.module_new"]
pub extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return answer::INVALID;
    }
    // SAFETY: per the module ABI, `state` is an exclusively borrowed block of
    // `state_size` bytes, zeroed, and `syscalls` a live table.
    unsafe {
        let s = &mut *state.cast::<State>();
        s.syscalls = syscalls.cast::<SyscallTable>();
        s.out = out_chan;
        s.at = DESCRIBE;
        s.next_us = 0;
        dev_log(&*s.syscalls, 3, b"[keychain_probe] up".as_ptr(), 19);
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: per the module ABI, `state` is the block `module_new` set up,
    // and the table it holds is live.
    unsafe {
        let s = &mut *state.cast::<State>();
        let sys = &*s.syscalls;
        if s.at == RESTING {
            let now = dev_micros(sys);
            if now < s.next_us {
                rest(sys, s.next_us - now);
                return StepReturn::Continue;
            }
            s.at = DESCRIBE;
        }
        // Each request as soon as the last has its answer; one the provider
        // answers "later" waits for the provider to step the probe again.
        while s.at < RESTING && step_round(s, sys) {
            s.at += 1;
        }
        if s.at == RESTING {
            beat(s, sys);
            s.next_us = dev_micros(sys) + EVERY_US;
            rest(sys, EVERY_US);
        }
    }
    StepReturn::Continue
}

/// Wake the probe `us` from now, for the next round.
///
/// # Safety
/// A valid syscall table.
unsafe fn rest(sys: &SyscallTable, us: u64) {
    dev_wake_in(sys, u32::try_from(us).unwrap_or(u32::MAX));
}
