// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

/// OUT PINS, 1 side 0; NOP side 1: MSB first, 8-bit autopull, joined TX FIFO.
fn shifter() -> PioBlock {
    let mut pio = PioBlock::new();
    pio.write32(0x048, 0x6001, 0);
    pio.write32(0x04C, 0xB042, 0);
    pio.write32(0x0DC, (1 << 29) | (1 << 20) | (10 << 10) | 11, 0);
    pio.write32(0x0CC, 1 << 12, 0);
    pio.write32(0x0D0, (1 << 30) | (8 << 25) | (1 << 17), 0);
    for byte in [0xA5u32, 0x01, 0xFE, 0x3C] {
        pio.write32(0x010, byte << 24, 0);
    }
    pio.set_sm_enabled(0, true);
    pio
}

#[test]
fn a_byte_shifted_at_once_leaves_what_its_sixteen_clocks_leave() {
    let (mut clocked, mut whole) = (shifter(), shifter());
    for clock in 0..16 {
        // A machine that never shifted has no last word to follow.
        assert_eq!(whole.shift_byte(0), None, "clock {clock}");
        clocked.step_with_pins(0);
        whole.step_with_pins(0);
    }
    assert_eq!(whole.shift_byte(0), Some(0x01));
    assert_eq!(whole.shift_byte(0), Some(0xFE));
    for _ in 0..32 {
        clocked.step_with_pins(0);
    }
    // The last word clock by clock, then the stall: every edge has to agree.
    for clock in 0..24 {
        assert_eq!(whole.pad_out, clocked.pad_out, "clock {clock}");
        assert_eq!(whole.sm[0].osr, clocked.sm[0].osr, "clock {clock}");
        assert_eq!(whole.sm[0].pc_visits, clocked.sm[0].pc_visits);
        clocked.step_with_pins(0);
        whole.step_with_pins(0);
    }
    assert_eq!(whole.shift_byte(0), None, "nothing is queued");
    assert_eq!(whole.read32(0x008), clocked.read32(0x008), "FDEBUG");
}
