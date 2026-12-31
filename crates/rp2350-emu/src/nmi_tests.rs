// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use crate::bus::ppb::{ICSR_NMIPENDSET, Ppb};
use crate::irq::{IRQ_SIO_IRQ_FIFO, IRQ_TRNG_IRQ};
use crate::{Bus, CortexM33};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const MASK0: u32 = 0xe008_0000;
const MASK1: u32 = MASK0 + 4;
const ICSR: u32 = 0xe000_ed04;
const BASE: u32 = 0x2000_0000;
const PC: u32 = BASE + 0x200;
const HANDLER: u32 = BASE + 0x300;
const FIFO: u32 = 1 << IRQ_SIO_IRQ_FIFO;
const TRNG: u32 = 1 << (IRQ_TRNG_IRQ - 32);

fn core(bus: &mut Bus, id: u8) -> CortexM33 {
    let mut cpu = CortexM33::new(id, Arc::clone(&bus.atomics));
    cpu.ppb.vtor = BASE;
    cpu.regs.set_pc(PC);
    cpu.regs.xpsr = 1 << 24;
    let sp = BASE + 0x8000 + u32::from(id) * 0x1000;
    cpu.regs.r[13] = sp;
    cpu.regs.msp = sp;
    cpu.regs.primask = 1;
    bus.write32(BASE + 8, HANDLER | 1, 0);
    bus.write16(PC, 0xbf00, 0);
    bus.write16(HANDLER, 0xbf00, 0);
    bus.write16(HANDLER + 2, 0x4770, 0);
    cpu
}

#[test]
fn words_are_core_local_and_do_not_alias_other_ppb_windows() {
    let mut p = Ppb::default();
    for (reg, expected) in [(MASK0, u32::MAX), (MASK1, 0xfffff)] {
        assert_eq!(p.read32(reg), 0);
        p.write32(reg, u32::MAX);
        assert_eq!(p.read32(reg), expected);
        p.write32(reg - 0x80000, 0);
        assert_eq!(p.read32(reg - 0x80000), 0);
        assert_eq!(p.read32(reg), expected);
    }
    assert_eq!(p.read32(MASK0), u32::MAX);
}

#[test]
fn shared_source_selects_one_core_even_with_nvic_disabled_and_masks_set() {
    for selected in 0..=1 {
        let mut bus = Bus::new();
        let mut cpus = [core(&mut bus, 0), core(&mut bus, 1)];
        let cpu = &mut cpus[selected];
        cpu.regs.faultmask = 1;
        cpu.bus_write32(MASK1, TRNG, &mut bus);
        bus.assert_irq_shared(IRQ_TRNG_IRQ);
        assert!(cpu.exception_due());
        assert!(cpu.wfi_wakeup_pending());
        assert!(cpu.wfe_wakeup_pending(0));
        assert_ne!(cpu.ppb.read32(ICSR) & ICSR_NMIPENDSET, 0);
        let sp = cpu.regs.msp;
        cpu.step(&mut bus);
        assert_eq!(cpu.regs.ipsr(), 2);
        assert_eq!(cpu.regs.pc(), HANDLER);
        assert_eq!(cpu.ppb.read32(ICSR) & ICSR_NMIPENDSET, 0);
        assert_eq!(cpu.ppb.nvic_ispr[1].load(Ordering::Acquire), TRNG);
        cpu.step(&mut bus);
        cpu.step(&mut bus);
        assert_eq!((cpu.regs.ipsr(), cpu.regs.pc(), cpu.regs.msp), (0, PC, sp));
        let peer = &mut cpus[1 - selected];
        peer.step(&mut bus);
        assert_eq!((peer.regs.ipsr(), peer.regs.pc()), (0, PC + 2));
        assert_eq!(peer.ppb.read32(MASK1), 0);
    }
}

#[test]
fn pending_software_irq_is_not_a_wire_and_pulses_survive_deassertion() {
    let mut bus = Bus::new();
    let mut cpu = core(&mut bus, 0);
    cpu.ppb.write32(MASK0, FIFO);
    cpu.bus_write32(0xe000_e200, FIFO, &mut bus);
    cpu.step(&mut bus);
    assert_eq!(cpu.regs.ipsr(), 0);
    bus.assert_irq_core(0, IRQ_SIO_IRQ_FIFO);
    bus.clear_irq_core(0, IRQ_SIO_IRQ_FIFO);
    cpu.ppb.write32(MASK0, 0);
    cpu.step(&mut bus);
    assert_eq!(cpu.regs.ipsr(), 2);
}

#[test]
fn an_active_nmi_cannot_preempt_itself() {
    let mut bus = Bus::new();
    let mut cpu = core(&mut bus, 0);
    cpu.ppb.write32(ICSR, ICSR_NMIPENDSET);
    cpu.step(&mut bus);
    assert_eq!(cpu.regs.ipsr(), 2);
    let sp = cpu.regs.msp;
    cpu.ppb.write32(ICSR, ICSR_NMIPENDSET);
    cpu.step(&mut bus);
    assert_eq!((cpu.regs.pc(), cpu.regs.msp), (HANDLER + 2, sp));
    assert_ne!(cpu.ppb.read32(ICSR) & ICSR_NMIPENDSET, 0);
    cpu.step(&mut bus);
    assert_eq!((cpu.regs.pc(), cpu.regs.msp), (HANDLER, sp));
    cpu.step(&mut bus);
    cpu.step(&mut bus);
    assert_eq!((cpu.regs.ipsr(), cpu.regs.pc()), (0, PC));
}

#[test]
fn replacing_a_warm_core_discards_only_its_own_routes_and_requests() {
    let mut bus = Bus::new();
    let mut a = core(&mut bus, 0);
    let mut b = core(&mut bus, 1);
    a.ppb.write32(MASK1, TRNG);
    b.ppb.write32(MASK1, TRNG);
    bus.assert_irq_shared(IRQ_TRNG_IRQ);
    drop(a);
    let mut replacement = core(&mut bus, 0);
    assert_eq!(replacement.ppb.read32(MASK1), 0);
    replacement.step(&mut bus);
    assert_eq!(replacement.regs.ipsr(), 0);
    b.step(&mut bus);
    assert_eq!(b.regs.ipsr(), 2);
}

#[test]
fn sio_level_is_sampled_for_the_addressed_core_only() {
    use crate::irq::IRQ_SIO_IRQ_BELL;
    let mut bus = Bus::new();
    let mut a = core(&mut bus, 0);
    let mut b = core(&mut bus, 1);
    let bell = 1 << IRQ_SIO_IRQ_BELL;
    a.ppb.write32(MASK0, bell);
    bus.sio.doorbell_pending[1] = 1;
    bus.tick_peripherals(1);
    assert!(!a.wfi_wakeup_pending());
    assert!(!b.wfi_wakeup_pending());
    b.ppb.write32(MASK0, bell);
    assert!(b.wfi_wakeup_pending());
    b.step(&mut bus);
    bus.tick_peripherals(1);
    assert_eq!(b.ppb.read32(ICSR) & ICSR_NMIPENDSET, 0);
    bus.sio.doorbell_pending[1] = 0;
    bus.tick_peripherals(1);
    bus.sio.doorbell_pending[1] = 1;
    bus.tick_peripherals(1);
    assert_ne!(b.ppb.read32(ICSR) & ICSR_NMIPENDSET, 0);
    assert!(!b.exception_due());
}

#[test]
fn software_spare_and_icpr_writes_are_separate_from_hardware_delivery() {
    let mut bus = Bus::new();
    let mut cpu = core(&mut bus, 0);
    cpu.ppb.write32(MASK1, u32::MAX);
    cpu.bus_write32(0xe000_e204, TRNG | (1 << 15), &mut bus);
    bus.atomics.assert_irq(0, 47);
    assert!(!cpu.exception_due());
    bus.assert_irq_shared(IRQ_TRNG_IRQ);
    cpu.bus_write32(0xe000_e284, u32::MAX, &mut bus);
    assert!(cpu.exception_due());
    cpu.ppb.write32_ns(MASK1, 0);
    assert_eq!(cpu.ppb.read32_ns(MASK1), 0);
    assert_eq!(cpu.ppb.read32(MASK1), 0xfffff);
    assert_eq!(cpu.ppb.read32_ns(ICSR) & ICSR_NMIPENDSET, 0);
}

#[test]
fn rcp_integrity_signal_reaches_the_other_cpu_without_a_route() {
    let mut bus = Bus::new();
    let mut a = core(&mut bus, 0);
    let mut b = core(&mut bus, 1);
    a.ppb.cpacr |= 3 << 14;
    bus.write16(PC, 0xee00, 0);
    bus.write16(PC + 2, 0x0720, 0);
    a.step(&mut bus);
    assert_eq!(a.regs.ipsr(), 2);
    assert_eq!(b.ppb.read32(MASK0), 0);
    assert!(b.exception_due());
    b.step(&mut bus);
    assert_eq!(b.regs.ipsr(), 2);
}

#[test]
fn observed_interrupts_keep_the_same_frame_and_execution() {
    use crate::observe::{Kind, Master, Region};
    use std::sync::Mutex;
    let run = |observe: bool| {
        let mut bus = Bus::new();
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        if observe {
            bus.start_observing(move |e| {
                log.lock().unwrap().push(e);
                true
            })
            .unwrap();
        }
        let mut result = Vec::new();
        for id in 0..2 {
            let mut cpu = core(&mut bus, id);
            for _ in 0..2 {
                cpu.ppb.write32(ICSR, ICSR_NMIPENDSET);
                for _ in 0..3 {
                    cpu.step(&mut bus);
                    result.push((cpu.regs.pc(), cpu.regs.ipsr(), cpu.regs.msp, cpu.cycles));
                }
            }
        }
        if observe {
            let counts = bus.stop_observing().unwrap();
            let e = events.lock().unwrap();
            assert_eq!(counts.offered as usize, e.len());
            assert_eq!(counts.dropped, 0);
            assert!(
                e.iter()
                    .enumerate()
                    .all(|(i, x)| x.sequence == i as u64 + 1)
            );
            for id in 0..2 {
                let on_core = |k| {
                    e.iter()
                        .filter(|x| x.master == Master::Cpu(id) && x.kind == k)
                        .count()
                };
                assert_eq!(on_core(Kind::Vector(2)), 2);
                assert_eq!(on_core(Kind::Fetch), 4);
                assert_eq!(on_core(Kind::Return), 2);
                assert_eq!(on_core(Kind::Write), 16);
                assert!(e.iter().any(|x| x.master == Master::Cpu(id)
                    && x.kind == Kind::Fetch
                    && x.address == HANDLER
                    && x.secure == Some(true)
                    && matches!(x.region, Region::Sram(_))));
            }
        }
        result
    };
    assert_eq!(run(false), run(true));
}

#[test]
fn lost_flash_events_and_aliases_are_visible() {
    use crate::observe::{Kind, Master, Region};
    let mut bus = Bus::new();
    bus.load_flash(&[0; 32]);
    bus.start_observing(|e| {
        assert_eq!(e.region, Region::Xip(4));
        e.kind != Kind::FlashChange
    })
    .unwrap();
    assert!(bus.start_observing(|_| true).is_err());
    for address in [0x1000_0004, 0x1400_0004, 0x1c00_0004] {
        bus.record(Master::Cpu(0), Kind::Fetch, address, 2, true);
    }
    assert_eq!(bus.write_flash(4, &[7; 4]), 4);
    let counts = bus.stop_observing().unwrap();
    assert_eq!((counts.offered, counts.dropped), (4, 1));
}

#[test]
fn blocks_and_reference_agree_on_masked_interrupts_and_sleep() {
    fn run(
        blocks: bool,
        wide: bool,
        irq: usize,
        enabled: bool,
        nmi: bool,
    ) -> (u32, u32, u32, u32, bool, u64) {
        let mut bus = Bus::new();
        let mut pair = [core(&mut bus, 0), core(&mut bus, 1)];
        pair[1].halt();
        let cpu = &mut pair[0];
        let word = irq / 32;
        let bit = 1 << (irq % 32);
        if enabled {
            cpu.ppb.nvic_iser[word].store(bit, Ordering::Relaxed);
        }
        if nmi {
            cpu.ppb.write32(MASK0 + 4 * word as u32, bit);
        }
        bus.write16(PC, 0xb672, 0);
        bus.write16(PC + 2, 0x2003, 0);
        bus.write16(PC + 4, if wide { 0xf3af } else { 0xbf30 }, 0);
        bus.write16(PC + 6, if wide { 0x8003 } else { 0xbf20 }, 0);
        bus.write16(PC + 8, 0xbf20, 0);
        bus.assert_irq_shared(irq as u32);
        crate::step_pair_arm(&mut pair, &mut bus, 48, blocks);
        let c = &pair[0];
        assert_eq!(c.regs.r[0], 3);
        assert!(c.is_halted() || c.is_wfe_waiting());
        (
            c.regs.pc(),
            c.regs.msp,
            c.regs.ipsr(),
            c.regs.primask,
            c.is_halted(),
            c.cycles,
        )
    }
    for irq in [0, IRQ_TRNG_IRQ as usize] {
        for wide in [false, true] {
            for (enabled, nmi) in [(true, true), (false, true), (true, false), (false, false)] {
                assert_eq!(
                    run(false, wide, irq, enabled, nmi),
                    run(true, wide, irq, enabled, nmi)
                );
            }
        }
    }
}
