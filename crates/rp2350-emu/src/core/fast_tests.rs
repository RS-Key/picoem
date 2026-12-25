// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::{Config, Emulator};

const FLASH: u32 = 0x1000_0000;
const SRAM: u32 = 0x2000_0000;
/// Where the generated code goes: flash across the wait-state banks, and SRAM.
const HOMES: [u32; 3] = [FLASH + 0x100, FLASH + 0x8_0100, SRAM + 0x1_0000];
const DATA: u32 = SRAM + 0x2_0000;
const BKPT: u16 = 0xBE00;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    }

    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
}

fn board() -> Emulator {
    let mut emu = Emulator::new(Config::default());
    let mut rng = Rng(7);
    let flash: Vec<u8> = (0..0x10_0000).map(|_| rng.next() as u8).collect();
    emu.load_flash(&flash);
    for at in (0..SRAM_SIZE as u32).step_by(4) {
        emu.bus.memory.sram_write32(at, rng.next());
    }
    emu
}

/// Put `code` at `home`, and the core in front of it with `regs`.
fn place(emu: &mut Emulator, home: u32, code: &[u16], regs: &[u32; 16], xpsr: u32) {
    let bytes: Vec<u8> = code.iter().flat_map(|hw| hw.to_le_bytes()).collect();
    if home >> 28 == 1 {
        emu.bus.write_flash(home - FLASH, &bytes);
    } else {
        let at = (home - SRAM) as usize;
        emu.bus.memory.sram_bytes_mut()[at..at + bytes.len()].copy_from_slice(&bytes);
    }
    let core = &mut emu.cores.expect_arm_mut()[0];
    core.invalidate_decode_cache_regions(crate::bus::invalidation_regions::BULK);
    emu.bus.pending_invalidation_regions = 0;
    emu.bus.pending_cache_invalidations.clear();
    emu.bus.code_map.clear();
    emu.bus.last_fetch_addr = u32::MAX;
    core.regs.r = *regs;
    core.regs.xpsr = xpsr;
    core.regs.set_pc(home);
    core.it_state = 0;
    core.cycles = 0;
    core.exclusive_address = None;
}

/// Run blocks on one board and `step` on the other for as long, and compare.
/// Returns the cycles the blocks took on.
fn race(fast: &mut Emulator, slow: &mut Emulator, budget: u64, what: &str) -> u64 {
    let core = &mut fast.cores.expect_arm_mut()[0];
    core.run_blocks(&mut fast.bus, budget);
    let ran = core.cycles;
    let reference = &mut slow.cores.expect_arm_mut()[0];
    while reference.cycles < ran {
        reference.step(&mut slow.bus);
        slow.bus.pending_cache_invalidations.clear();
    }
    assert_eq!(core.cycles, reference.cycles, "cycles: {what}");
    assert_eq!(core.regs.r, reference.regs.r, "registers: {what}");
    assert_eq!(core.regs.xpsr, reference.regs.xpsr, "flags: {what}");
    assert_eq!(core.it_state, reference.it_state, "ITSTATE: {what}");
    assert_eq!(
        core.exclusive_address, reference.exclusive_address,
        "{what}"
    );
    assert_eq!(fast.bus.last_fetch_addr, slow.bus.last_fetch_addr, "{what}");
    let same = fast.bus.memory.sram_bytes() == slow.bus.memory.sram_bytes();
    assert!(same, "SRAM: {what}");
    ran
}

fn registers(rng: &mut Rng) -> [u32; 16] {
    let mut regs = [0; 16];
    for r in &mut regs {
        *r = match rng.below(8) {
            0 => rng.next(),
            1 => rng.below(64),
            2 => FLASH + rng.below(0x8_0000),
            3 => DATA + rng.below(0x1000),
            _ => DATA + rng.below(0x400) * 4,
        };
    }
    regs[13] = DATA + 0x800 + rng.below(64) * 4;
    regs
}

/// SSAT #32 and a BFI that ends before it starts: `step` overflows on them, and a
/// debug build panics there.
fn overflows_in_step(hw0: u16, hw1: u16) -> bool {
    let (last, first) = (hw1 & 0x1F, (hw1 >> 10 & 0x1C) | (hw1 >> 6 & 3));
    match hw0 & 0xFBF0 {
        0xF300 | 0xF320 => last == 31,
        0xF360 => last < first,
        _ => false,
    }
}

/// Append an instruction the blocks run themselves, and return its kind.
fn instruction(emu: &Emulator, rng: &mut Rng, code: &mut Vec<u16>) -> Kind {
    let core = &emu.cores.expect_arm()[0];
    loop {
        let narrow = rng.below(2) == 0;
        // Alone in an IT block narrow instructions leave the flags.
        let in_it = narrow && rng.below(4) == 0;
        let mut hw0 = if narrow {
            rng.next() % 0xE800
        } else {
            0xE800 + rng.next() % 0x1800
        } as u16;
        let mut hw1 = rng.next() as u16;
        match rng.below(16) {
            // Registers without a shift, and table branches: rare by chance.
            0..4 => hw1 &= !0x70F0,
            4 if !narrow => (hw0, hw1) = (0xE8D0 | hw0 & 15, 0xF000 | hw1 & 0x1F),
            _ => {}
        }
        let kind = if narrow {
            core.decode16(&emu.bus, HOMES[2], hw0, in_it).kind
        } else {
            core.decode32(&emu.bus, HOMES[2], hw0, hw1).kind
        };
        if !narrow && overflows_in_step(hw0, hw1) {
            continue;
        }
        // Most random jumps leave the code; IT is a kind of NOP here.
        if kind == Kind::Slow || (kind.may_jump() && rng.below(4) != 0) {
            continue;
        }
        if in_it {
            code.push(0xBFE8);
        }
        code.push(hw0);
        if !narrow {
            code.push(hw1);
        }
        return kind;
    }
}

/// Returns the cycles that ran and the kinds that took part.
fn race_random_code(seed: u64, rounds: u32, longest: u32) -> (u64, Vec<u8>) {
    let (mut fast, mut slow) = (board(), board());
    let mut rng = Rng(seed);
    let mut ran = 0;
    let mut kinds = Vec::new();
    for _ in 0..rounds {
        let mut code = Vec::new();
        for _ in 0..1 + rng.below(longest) {
            kinds.push(instruction(&fast, &mut rng, &mut code) as u8);
            if rng.below(8) == 0 {
                code.push(0xBF01 + (rng.next() % 0xEF) as u16);
            }
        }
        code.extend([BKPT; 4]);
        let home = HOMES[rng.below(3) as usize] + rng.below(8) * 2;
        let regs = registers(&mut rng);
        let xpsr = 1 << 24 | rng.next() & 0xF800_0000;
        for emu in [&mut fast, &mut slow] {
            place(emu, home, &code, &regs, xpsr);
        }
        let budget = u64::from(1 + rng.below(200));
        ran += race(
            &mut fast,
            &mut slow,
            budget,
            &format!("{home:#x} {code:04x?} {regs:x?}"),
        );
    }
    kinds.sort_unstable();
    kinds.dedup();
    (ran, kinds)
}

#[test]
fn one_random_instruction_does_what_step_does() {
    let (ran, kinds) = race_random_code(0x1234_5678_9ABC_DEF1, 60_000, 1);
    assert!(ran > 60_000, "{ran}");
    // The kinds before Nop are the ones a block adds itself.
    let missing: Vec<u8> = (Kind::Nop as u8..=Kind::Ble as u8)
        .filter(|kind| !kinds.contains(kind))
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn random_blocks_do_what_step_does() {
    let (ran, _) = race_random_code(0xFEDC_BA98_7654_3211, 20_000, 24);
    assert!(ran > 100_000, "{ran}");
}

const RESETS_CLR: u32 = 0x4002_3000;
const PIO0: u32 = 0x5020_0000;

/// A board with core 0 in front of `code` in SRAM and core 1 halted.
fn program(code: &[u16], regs: &[(usize, u32)]) -> Emulator {
    let mut emu = board();
    let mut all = [0; 16];
    all[13] = DATA + 0x800;
    for &(r, value) in regs {
        all[r] = value;
    }
    place(&mut emu, HOMES[2], code, &all, 1 << 24);
    emu.bus.atomics.set_halted(1);
    emu
}

fn reg(emu: &Emulator, r: usize) -> u32 {
    emu.core(0).regs.r[r]
}

#[test]
fn a_store_over_decoded_code_is_seen_by_the_next_pass() {
    // loop: movs r0, #1; strh r2, [r1]; adds r3, r3, r0; b loop
    let code = [0x2001, 0x800A, 0x181B, 0xE7FB];
    let mut emu = program(&code, &[(1, HOMES[2]), (2, 0x2005)]);
    emu.step().unwrap();
    assert_eq!(reg(&emu, 0), 5, "movs r0, #5 replaced it");
    assert_eq!(reg(&emu, 3) % 5, 1, "one pass added 1");
}

#[test]
fn a_block_does_not_read_past_a_new_mpu_region_or_accessctrl_rule() {
    // ldr r0, [r1]; ldr r0, [r1]; b .-4
    let code = [0x6808, 0x6808, 0xE7FC];
    let run = |emu: &mut Emulator| {
        let core = &mut emu.cores.expect_arm_mut()[0];
        let before = core.cycles;
        core.run_blocks(&mut emu.bus, before + 100);
        core.cycles - before
    };
    let mut emu = program(&code, &[(1, DATA)]);
    assert!(run(&mut emu) >= 100);
    let core = &mut emu.cores.expect_arm_mut()[0];
    core.ppb.mpu_regions[0] = (DATA, DATA | 1);
    core.ppb.mpu_regions[1] = (DATA + 0x20, (DATA + 0x20) | 1);
    core.ppb.mpu_ctrl = 0b101;
    core.flush_blocks();
    assert!(run(&mut emu) >= 100, "the region allows it");
    emu.cores.expect_arm_mut()[0].regs.r[1] = DATA + 0x20 - 2;
    assert!(
        run(&mut emu) < 100,
        "a word over a region's edge is for step()"
    );

    let mut emu = program(&code, &[(1, DATA)]);
    assert!(run(&mut emu) >= 100);
    const SRAM0: u32 = 0x4006_001C;
    emu.bus.write32(SRAM0, 0xACCE_0000, 0);
    assert_eq!(run(&mut emu), 0, "no window into a closed bank");
}

#[test]
fn an_mpu_write_through_the_ppb_flushes_the_blocks() {
    let mut emu = program(&[0x3001, 0xE7FD], &[]);
    emu.step().unwrap();
    let core = &mut emu.cores.expect_arm_mut()[0];
    assert!(core.fast.as_ref().is_some_and(|f| f.ops.len() > 1));
    core.ppb_write32(0xE000_ED94, 0);
    assert!(core.fast.as_ref().is_some_and(|f| f.ops.len() == 1));
}

#[test]
fn a_step_grows_only_while_one_core_computes() {
    // adds r0, #1; b .-2
    let code = [0x3001, 0xE7FD];
    let mut emu = program(&code, &[]);
    emu.step().unwrap();
    assert_eq!(emu.elapsed, emu.step_quantum);
    emu.burst = 1024;
    let before = emu.clock.cycles;
    emu.step().unwrap();
    assert!((1024..1024 + 2 * MAX_BLOCK as u32).contains(&emu.elapsed));
    assert_eq!(emu.clock.cycles - before, u64::from(emu.elapsed));
    let slept = emu.core(1).cycles();
    assert_eq!(slept, emu.clock.cycles, "the sleeper keeps time");

    emu.bus.atomics.clear_halted(1);
    emu.step().unwrap();
    assert_eq!(
        emu.elapsed, emu.step_quantum,
        "two running cores interleave"
    );

    // ldr r2, [r1] from SIO in the loop: nothing past the quantum.
    let mut emu = program(&[0x680A, 0xE7FD], &[(1, 0xD000_0000)]);
    emu.burst = 1024;
    emu.step().unwrap();
    assert!(emu.elapsed < emu.step_quantum + 16);
}

/// CH0 moves `count` bytes from `DATA` into PIO0's first TX FIFO.
fn feed(emu: &mut Emulator, count: u32) {
    let resets = 1 << crate::bus::RESET_DMA | 1 << crate::bus::RESET_PIO0;
    emu.bus.write32(RESETS_CLR, resets, 0);
    emu.bus.write32(DMA_BASE, DATA, 0);
    emu.bus.write32(DMA_BASE + 4, PIO0 + 0x10, 0);
    emu.bus.write32(DMA_BASE + 8, count, 0);
    // EN, byte, INCR_READ, chained to itself, TREQ PIO0_TX0.
    emu.bus.write32(DMA_BASE + 0xC, 1 | 1 << 4, 0);
}

#[test]
fn a_dma_wait_is_skipped_only_when_the_loop_changes_nothing() {
    // ldr r0, [r1, #12]; lsls r0, r0, #5; str r0, [r2]; bmi .-6
    let wait = [0x68C8, 0x0140, 0x6010, 0xD4FB, BKPT];
    let turn = 2 + 1 + 2 + 1;
    let regs = [(1, DMA_BASE), (2, DATA + 0x400)];
    let mut emu = program(&wait, &regs);
    feed(&mut emu, 100);
    emu.step_quantum = 6400;
    emu.step().unwrap();
    assert!(emu.core(0).waits_on_dma());
    let core = emu.core(0);
    assert!((6400..6400 + 2 * turn).contains(&core.cycles));
    if cfg!(not(feature = "verify-blocks")) {
        assert!(core.counters.decode_execute_cycles < 100, "it skipped");
    }

    // Stores of single instructions are not traced, so the wait has to be shown anew.
    emu.step_quantum = 1;
    for _ in 0..8 {
        emu.step().unwrap();
    }
    assert!(!emu.core(0).waits_on_dma());

    // A turn that counts in a register or in SRAM is not skipped, and counts what
    // single instructions count in the same time.
    // ldr r0, [r1, #12]; adds r3, #1; lsls r0, r0, #5; bmi .-6
    let register: &[u16] = &[0x68C8, 0x3301, 0x0140, 0xD4FB, BKPT];
    // The same around ldr r3, [r2]; adds r3, #1; str r3, [r2]; movs r3, #0
    let memory: &[u16] = &[0x68C8, 0x6813, 0x3301, 0x6013, 0x2300, 0x0140, 0xD4F8, BKPT];
    for code in [register, memory] {
        let count = |quantum: u32| {
            let mut emu = program(code, &regs);
            emu.bus.memory.sram_write32(DATA + 0x400 - SRAM, 0);
            feed(&mut emu, 100);
            emu.step_quantum = quantum;
            while emu.clock.cycles < 6400 {
                emu.step().unwrap();
            }
            assert!(!emu.core(0).waits_on_dma());
            reg(&emu, 3) + emu.bus.memory.sram_read32(DATA + 0x400 - SRAM)
        };
        let (blocks, single) = (count(6400), count(1));
        assert!(
            single > 100 && blocks.abs_diff(single) <= 1,
            "{blocks} {single}"
        );
    }
}

#[test]
fn a_fifo_filled_at_once_holds_what_single_transfers_put_there() {
    for count in [1, 3, 4, 5, 100] {
        let (mut bulk, mut single) = (program(&[BKPT], &[]), program(&[BKPT], &[]));
        for emu in [&mut bulk, &mut single] {
            feed(emu, count);
        }
        let busy = bulk.bus.refill_from_dma();
        for _ in 0..crate::dma::NUM_CHANNELS {
            single.bus.tick_dma();
        }
        assert_eq!(busy, count > 4, "{count}");
        for offset in (0..0x10).step_by(4).chain([0x400]) {
            let read = |emu: &Emulator| emu.bus.dma.read32(offset);
            assert_eq!(read(&bulk), read(&single), "DMA {offset:#x}, {count} bytes");
        }
        let depth = |emu: &mut Emulator| emu.bus.pio[0].read32(0x00C);
        assert_eq!(depth(&mut bulk), depth(&mut single));
        for _ in 0..count.min(4) {
            let pop = |emu: &mut Emulator| emu.bus.pio[0].pop_tx(0);
            assert_eq!(pop(&mut bulk), pop(&mut single), "{count} bytes");
        }
    }
}
