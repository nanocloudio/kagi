//! A module's next wake, gathered over one step.
//!
//! A module is stepped when an input it reads is written, an output it
//! found full drains, a provider it waits on completes, or the one wake
//! window it armed comes due. What a step leaves waiting on the clock is
//! reported to one [`Wake`]: a deadline on the module's millisecond clock
//! ([`Wake::at`], [`Wake::within`]), or work left for the next pass
//! ([`Wake::again`]). The step arms the result once, before it returns
//! `Continue`.
//!
//! A deadline is reported only while the check that reads it would act when
//! it passes; a deadline left in the past steps the module on every pass.

use super::abi::SyscallTable;

/// The longest window armed at once, in ms. A later deadline is re-armed
/// from the step this window brings.
const MAX_WAIT_MS: u64 = 600_000;

/// The earliest deadline and whether work is owed the next pass.
pub struct Wake {
    now: u64,
    at: u64,
    again: bool,
}

impl Wake {
    /// Nothing pending, measured from `now_ms` (`dev_millis`).
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        Self {
            now: now_ms,
            at: u64::MAX,
            again: false,
        }
    }

    /// Step the module by `at_ms` on its millisecond clock.
    pub fn at(&mut self, at_ms: u64) {
        if at_ms < self.at {
            self.at = at_ms;
        }
    }

    /// Step the module `ms` from now: for a deadline kept on another clock,
    /// given as the time left until it.
    pub fn within(&mut self, ms: u64) {
        self.at(self.now.saturating_add(ms));
    }

    /// Step the module again in the next pass.
    pub fn again(&mut self) {
        self.again = true;
    }

    /// Arm the kernel wake: the next pass when work is owed or a deadline
    /// has passed, else the window for the earliest deadline, else cancel
    /// any window armed before.
    ///
    /// # Safety
    /// `sys` must be the valid table the kernel gave this module.
    pub unsafe fn arm(&self, sys: &SyscallTable) {
        if self.again || self.at <= self.now {
            super::dev_wake_self(sys);
        } else if self.at == u64::MAX {
            super::dev_wake_at(sys, 0, 0);
        } else {
            let ms = (self.at - self.now).min(MAX_WAIT_MS);
            let ms = u32::try_from(ms).unwrap_or(u32::MAX);
            super::dev_wake_in(sys, ms.saturating_mul(1000));
        }
    }
}
