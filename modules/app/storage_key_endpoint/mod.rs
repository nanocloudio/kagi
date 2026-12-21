//! The storage-key service's network edge: `POST /storage-key`, for the
//! operations a node sends. The routing is `modules/common/
//! storage_key_endpoint.rs`; this module moves records.
//!
//! It is a PROVIDER of the workspace exchange contract toward wave's `http`
//! (`request_in` / `response_out`) and the REQUESTER of the `storage_key`
//! module's exchange (`service_out` / `service_in`): each admitted request
//! becomes one exchange with the service, its body the `msg::REQUEST`
//! envelope, and the service's `msg::REPLY` payload is the HTTP answer.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/http_endpoint.rs"]
pub mod http_endpoint;

use abi::contracts::exchange::{self as x, ExchangeId};
use abi::contracts::exchange_http as http;

#[path = "../../common/auth_wire.rs"]
pub mod auth_wire;
#[path = "../../common/chan.rs"]
pub mod chan;
#[path = "../../common/wake.rs"]
pub mod wake;
use wake::Wake;
#[path = "../../common/storage_key_endpoint.rs"]
pub mod endpoint;
/// The vault's record layouts the mounted storage-key fragments read. This
/// module makes no vault call, so it takes the layouts and not the contract.
mod key_vault {
    pub use fluxor_abi::contracts::key_vault::attest_key;
    pub use fluxor_abi::contracts::key_vault::custody;
    pub use fluxor_abi::contracts::key_vault::share;
    pub use fluxor_abi::contracts::key_vault::suite;
    pub use fluxor_abi::contracts::key_vault::usage;
}
#[path = "../../common/state_wire.rs"]
pub mod state_wire;
#[path = "../../common/storage_key.rs"]
pub mod storage_key;
#[path = "../../common/storage_key_service.rs"]
pub mod storage_key_service;
#[path = "../../common/typed_exchange.rs"]
pub mod typed_exchange;

use typed_exchange::Answer;

use storage_key_service::msg;

const PORT_INPUT: u8 = 0;
const PORT_OUTPUT: u8 = 1;
/// Requests admitted per step. The service holds four operations at once and
/// answers a fifth busy, so there is nothing to gain from draining the port
/// faster than it can decide.
const MAX_REQUESTS_PER_STEP: usize = 4;
const BUF: usize = x::RECORD_MAX;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    request_in: i32,
    response_out: i32,
    service_out: i32,
    service_in: i32,
    resolved: u32,
    timeout_ms: u32,
    table: endpoint::Table,
    /// Monotonic; numbers the exchanges this endpoint opens with the service.
    next_call: u64,
    /// The one call owed to `service_out`, and the record it lives in.
    call_outbox: ExchangeOutbox,
    call_buf: [u8; BUF],
    /// Requests being collected: an exchange's body may be streamed, so a
    /// request is answered once its body is whole.
    exch: http_endpoint::Requests,
    /// One response or body-credit record owed to `response_out`.
    ///
    /// Three places in this module answer — a service reply, a timeout, and a
    /// refusal of the request itself — and all three share the one slot: what
    /// is owed is placed before anything else is read. See
    /// [`ExchangeOutbox`] for why a dropped answer is the worst failure
    /// available here.
    outbox: ExchangeOutbox,
    /// The answer a record `response_out` or `service_out` can never carry
    /// was refused with; 0 when none was. Nothing more is sent once it is
    /// set, and the step fails with it.
    refused: i32,
    buf: [u8; BUF],
    out: [u8; BUF],
}

mod params_def {
    use super::p_u32;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, timeout_ms, u32, 30000
            => |s, d, len| { s.timeout_ms = p_u32(d, len, 0, 30000); };
    }
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state`/`syscalls` are the loader-owned
/// instance arena and syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return -1;
    }
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    s.request_in = in_chan;
    s.response_out = out_chan;
    s.service_out = -1;
    s.service_in = -1;
    s.table = endpoint::Table::new();
    s.exch = http_endpoint::Requests::new();
    s.outbox = ExchangeOutbox::new();
    s.call_outbox = ExchangeOutbox::new();
    s.refused = 0;
    s.next_call = 1;
    params_def::set_defaults(s);
    params_def::parse_tlv(s, params, params_len);
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: as `module_new`.
    unsafe {
        let s = &mut *(state as *mut State);
        let sys = &*s.syscalls;
        if s.resolved == 0 {
            s.service_out = dev_channel_port(sys, PORT_OUTPUT, 1);
            s.service_in = dev_channel_port(sys, PORT_INPUT, 1);
            s.resolved = 1;
        }
        // Every port is the module's to serve: with one unwired, nothing it
        // takes could be answered.
        if s.request_in < 0 || s.response_out < 0 || s.service_out < 0 || s.service_in < 0 {
            return StepReturn::Done;
        }
        let mut worked = false;
        // A call still held goes before anything new is sent. It does NOT
        // stop the answers below being read: this module sits in a cycle with
        // the service, and the service's answers reach it through whatever
        // carries them to every requester at once. An endpoint that stopped
        // reading answers while its own call waited would hold the one answer
        // a sibling requester is waiting for; the service cannot write its
        // next answer past that, so it stops reading requests — including the
        // call this endpoint is holding. Each waits on the next and nothing
        // moves. Reading answers is never what is blocked, because reading one
        // only ever produces a response to the node, which has its own outbox.
        call_free(s, sys);
        // Answers first: they free slots and answer waiting nodes.
        while out_free(s, sys) && chan::can_read(sys, s.service_in) {
            let n = (sys.channel_read)(s.service_in, s.buf.as_mut_ptr(), BUF);
            if n <= 0 {
                break;
            }
            worked = true;
            let record = s.buf;
            match typed_exchange::read_answer(&record[..n as usize]) {
                Answer::Message {
                    id: call,
                    msg_type,
                    payload,
                } => {
                    let Some((id, credit)) = s.table.answer(&call) else {
                        continue;
                    };
                    if msg_type == msg::REPLY {
                        respond(s, sys, &id, credit, 200, payload);
                    } else {
                        respond(s, sys, &id, credit, http::status::BAD_GATEWAY, &[]);
                    }
                }
                // The service refused the exchange itself, or it ended with
                // no answer: the node is told the service's status verbatim.
                Answer::Failed { id: call, status } => {
                    if let Some((id, credit)) = s.table.answer(&call) {
                        respond(s, sys, &id, credit, status, &[]);
                    }
                }
                // No LINK of its own to act on: a request the service drops
                // past a DOWN is answered by the timeout below.
                Answer::Link { .. } | Answer::Ignored => {}
            }
        }
        let now = dev_millis(sys);
        while out_free(s, sys) {
            let Some((id, credit)) = s.table.expire(now, u64::from(s.timeout_ms)) else {
                break;
            };
            respond(s, sys, &id, credit, 504, &[]);
            worked = true;
        }
        for _ in 0..MAX_REQUESTS_PER_STEP {
            if !out_free(s, sys) || !call_free(s, sys) {
                break;
            }
            if !chan::can_read(sys, s.request_in) {
                break;
            }
            // One exchange record per read: the edge is a mailbox.
            let n = (sys.channel_read)(s.request_in, s.buf.as_mut_ptr(), BUF);
            if n < x::HDR as i32 {
                break;
            }
            worked = true;
            let outcome = {
                let State { exch, buf, .. } = &mut *s;
                exch.accept(buf.get(..n as usize).unwrap_or(&[]))
            };
            // Request-body credit the collector owes: the server forwards a
            // body only up to what this endpoint has granted.
            if let Some((gid, bytes)) = s.exch.take_grant() {
                if let Some(n) = http_endpoint::write_grant(&gid, bytes, &mut s.out) {
                    out_send(s, sys, n);
                }
            }
            if let Some((rid, why)) = s.exch.take_refusal() {
                respond(s, sys, &rid, 0, http::canonical_status(why.outcome()), &[]);
            }
            if let Ok(Some(at)) = outcome {
                handle(s, sys, at, now);
            }
        }
        // A record a port can never carry: holding it would wait for a drain
        // that cannot help.
        if s.refused != 0 {
            return StepReturn::error(s.refused);
        }
        if worked {
            return StepReturn::Burst;
        }
        // A request unanswered past the timeout is answered 504; while an
        // answer is held, the drained channel steps the module instead.
        if !s.outbox.holding() {
            let mut wake = Wake::new(now);
            if let Some(at) = s.table.next_expiry_ms(u64::from(s.timeout_ms)) {
                wake.at(at);
            }
            wake.arm(sys);
        }
        StepReturn::Continue
    }
}

/// One HTTP request: refused here, or carried to the service as an exchange
/// of this endpoint's own.
unsafe fn handle(s: &mut State, sys: &SyscallTable, at: usize, now: u64) {
    let Some(req) = s.exch.request(at) else {
        return;
    };
    let (id, credit, method) = (req.id, req.resp_credit, req.verb);
    let mut path = [0u8; 32];
    let pl = req.target.len().min(path.len());
    path[..pl].copy_from_slice(&req.target[..pl]);
    let path = &path[..if req.target.len() > 32 { 0 } else { pl }];
    // The body is copied out of the collector so its slot is free before
    // the call is written.
    let body_len = req.body.len();
    let mut payload = [0u8; http_endpoint::MAX_BODY];
    if body_len > payload.len() || body_len > typed_exchange::CALL_MAX - auth_wire::ENVELOPE {
        s.exch.release(at);
        respond(s, sys, &id, credit, 400, &[]);
        return;
    }
    payload[..body_len].copy_from_slice(req.body);
    s.exch.release(at);
    let call = typed_exchange::call_id(s.next_call, s.service_out);
    match s
        .table
        .admit(method, path, &id, credit, &payload[..body_len], &call, now)
    {
        Ok(()) => {
            s.next_call = s.next_call.wrapping_add(1);
            let sealed = auth_wire::write_envelope(
                msg::REQUEST,
                &payload[..body_len],
                &mut s.call_buf[typed_exchange::CALL_AT..],
            )
            .ok()
            .and_then(|n| typed_exchange::seal_call(&call, n, &mut s.call_buf));
            match sealed {
                // Placed now or held for the next step: owed either way.
                Some(n) => {
                    if s.refused == 0 {
                        if let Err(rc) = s.call_outbox.send(sys, s.service_out, &s.call_buf, n) {
                            s.refused = rc;
                        }
                    }
                }
                None => {
                    // Release the slot the admit took: no answer will come.
                    let _ = s.table.answer(&call);
                    respond(s, sys, &id, credit, 503, &[]);
                }
            }
        }
        Err(refusal) => respond(s, sys, &id, credit, refusal.status(), &[]),
    }
}

unsafe fn respond(
    s: &mut State,
    sys: &SyscallTable,
    id: &ExchangeId,
    credit: u32,
    status: u16,
    body: &[u8],
) {
    const CT: &[u8] = b"application/octet-stream";
    let Some(total) = http_endpoint::write_response(id, status, CT, body, credit, &mut s.out)
    else {
        return;
    };
    out_send(s, sys, total);
}

/// Whether an answer can be written now: the one held, if any, has left. A
/// held answer that can never land is recorded in `refused`, and nothing is
/// written behind it.
unsafe fn out_free(s: &mut State, sys: &SyscallTable) -> bool {
    if s.refused != 0 {
        return false;
    }
    match s.outbox.flush(sys, s.response_out, &s.out) {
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
unsafe fn out_send(s: &mut State, sys: &SyscallTable, n: usize) {
    if s.refused != 0 {
        return;
    }
    if let Err(rc) = s.outbox.send(sys, s.response_out, &s.out, n) {
        s.refused = rc;
    }
}

/// Whether a call can be written now: the one held, if any, has left. A held
/// call that can never land is recorded in `refused`.
unsafe fn call_free(s: &mut State, sys: &SyscallTable) -> bool {
    if s.refused != 0 {
        return false;
    }
    match s.call_outbox.flush(sys, s.service_out, &s.call_buf) {
        Ok(clear) => clear,
        Err(rc) => {
            s.refused = rc;
            false
        }
    }
}
