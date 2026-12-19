// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::{Bus, RESET_TIMER0, RESET_TIMER1};

impl Bus {
    /// Advance TIMER0 and TIMER1 by additional microseconds for a live USB host.
    /// The caller supplies only the time missing from cycle execution. No CPU,
    /// DMA, PIO or flash work is retired and reset timers stay stopped.
    pub fn advance_usb_timers(&mut self, elapsed_us: u32) {
        if !self.is_held_in_reset_bit(RESET_TIMER0) {
            self.timer0.advance_us(elapsed_us);
            let bits = self.timer0.poll_alarms();
            self.raise_timer_irqs(bits);
        }
        if !self.is_held_in_reset_bit(RESET_TIMER1) {
            self.timer1.advance_us(elapsed_us);
            let bits = self.timer1.poll_alarms();
            self.raise_timer_irqs(bits);
        }
    }
}

#[cfg(test)]
#[path = "usb_timers_tests.rs"]
mod tests;
