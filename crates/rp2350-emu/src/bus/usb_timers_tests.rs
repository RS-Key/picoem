// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::bus::{IRQ_TIMER0_IRQ_0, IRQ_TIMER1_IRQ_0};
use crate::peripherals::timer::{ALARM0_OFFSET, INTE_OFFSET, TIMERAWL_OFFSET};

#[test]
fn raises_shared_timer_irqs_on_both_cores() {
    let mut bus = Bus::new();
    bus.resets_state = 0;
    for timer in [&mut bus.timer0, &mut bus.timer1] {
        timer.write32(ALARM0_OFFSET, 20, 0);
        timer.write32(INTE_OFFSET, 1, 0);
    }
    bus.advance_usb_timers(19);
    for core in 0..2 {
        assert_eq!(bus.atomics.take_irq_pending(core), 0);
    }
    bus.advance_usb_timers(1);
    for core in 0..2 {
        assert_eq!(
            bus.atomics.take_irq_pending(core),
            (1 << IRQ_TIMER0_IRQ_0) | (1 << IRQ_TIMER1_IRQ_0)
        );
    }
}

#[test]
fn respects_each_reset_gate() {
    let mut bus = Bus::new();
    bus.resets_state = 1 << RESET_TIMER0;
    bus.advance_usb_timers(10);
    bus.resets_state = 1 << RESET_TIMER1;
    bus.advance_usb_timers(15);
    assert_eq!(bus.timer0.read32(TIMERAWL_OFFSET), 15);
    assert_eq!(bus.timer1.read32(TIMERAWL_OFFSET), 10);
}
