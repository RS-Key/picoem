// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! RP2350 DS-3 §3.2.1, tables 369–370. IRQ wires feed both the NVIC
//! and the per-core NMI mux. Software writes to ISPR never drive a wire.

use crate::irq::{IRQ_COUNT, PERIPH_IRQ_MASK};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(crate) const MASK0: u32 = 0xe008_0000;
pub(crate) const MASK1: u32 = MASK0 + 4;
const IMPLEMENTED: u64 = (1 << IRQ_COUNT) - 1;

#[derive(Debug, Default)]
pub(crate) struct NmiInput {
    mask: AtomicU64,
    levels: AtomicU64,
    pending: AtomicBool,
    rcp: AtomicBool,
}

impl NmiInput {
    pub fn reset(&self) {
        self.mask.store(0, Ordering::Release);
        self.levels.store(0, Ordering::Release);
        self.pending.store(false, Ordering::Release);
        self.rcp.store(false, Ordering::Release);
    }

    pub fn read(&self, addr: u32) -> u32 {
        (self.mask.load(Ordering::Acquire) >> ((addr - MASK0) * 8)) as u32
    }

    pub fn write(&self, addr: u32, word: u32) {
        // Only the owning processor writes the route. Sample it at assertion.
        let shift = (addr - MASK0) * 8;
        let old = self.mask.load(Ordering::Acquire);
        let new =
            ((old & !(u64::from(u32::MAX) << shift)) | (u64::from(word) << shift)) & IMPLEMENTED;
        self.mask.store(new, Ordering::Release);
        let high = self.levels.load(Ordering::Acquire);
        if high & old == 0 && high & new != 0 {
            self.pending.store(true, Ordering::Release);
        }
    }

    // SIO publishes levels on the owning worker, other devices emit pulses.
    pub fn sample_sio(&self, high: u64) {
        let mask = self.mask.load(Ordering::Acquire);
        let old = self.levels.load(Ordering::Relaxed);
        if high != old {
            self.levels.store(high, Ordering::Release);
            if high & mask != 0 && old & mask == 0 {
                self.pending.store(true, Ordering::Release);
            }
        }
    }

    pub fn pulse(&self, wires: u64) {
        let mask = self.mask.load(Ordering::Acquire);
        if wires & PERIPH_IRQ_MASK & mask != 0 && self.levels.load(Ordering::Acquire) & mask == 0 {
            self.pending.store(true, Ordering::Release);
        }
    }

    pub fn rcp_failure(&self, local: bool) {
        // The issuing CPU handles its synchronous fault directly.
        if !self.rcp.swap(true, Ordering::AcqRel) && !local {
            self.pending.store(true, Ordering::Release);
        }
    }

    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    pub fn acknowledge(&self) {
        self.pending.swap(false, Ordering::AcqRel);
    }
}
