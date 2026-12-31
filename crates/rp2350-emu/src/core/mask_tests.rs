// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn unprivileged_thread_cannot_change_or_read_exception_masks_in_either_bank() {
    for secure in [true, false] {
        let mut cpu = CortexM33::for_test(0);
        if !secure {
            cpu.transition_to_nonsecure();
        }
        cpu.regs.control = 1;
        cpu.execute_one(0xb673);
        assert_eq!((cpu.regs.primask, cpu.regs.faultmask), (0, 0));
        cpu.regs.primask = 1;
        cpu.regs.faultmask = 1;
        cpu.regs.basepri = 0x80;
        cpu.regs.primask_ns = 1;
        cpu.regs.faultmask_ns = 1;
        cpu.regs.basepri_ns = 0x60;
        cpu.execute_one(0xb663);
        for reg in [16, 17, 19, 0x90, 0x91, 0x93] {
            cpu.regs.r[0] = 9;
            cpu.execute_one_wide(0xf3ef, 0x8000 | reg);
            assert_eq!(cpu.regs.r[0], 0);
            cpu.execute_one_wide(0xf380, 0x8800 | reg);
        }
        cpu.execute_one_wide(0xf380, 0x8814);
        assert_eq!(cpu.regs.control & 1, 1);
        assert_eq!(
            (cpu.regs.primask, cpu.regs.faultmask, cpu.regs.basepri),
            (1, 1, 0x80)
        );
        assert_eq!(
            (
                cpu.regs.primask_ns,
                cpu.regs.faultmask_ns,
                cpu.regs.basepri_ns
            ),
            (1, 1, 0x60)
        );
    }
}

#[test]
fn masks_follow_the_current_security_bank() {
    let mut cpu = CortexM33::for_test(0);
    cpu.execute_one(0xb672);
    cpu.transition_to_nonsecure();
    assert_eq!((cpu.regs.primask, cpu.regs.primask_ns), (0, 1));
    cpu.regs.r[0] = 0;
    cpu.execute_one_wide(0xf380, 0x8890);
    cpu.execute_one(0xb671);
    cpu.transition_to_secure();
    assert_eq!((cpu.regs.primask, cpu.regs.faultmask), (1, 0));
    assert_eq!((cpu.regs.primask_ns, cpu.regs.faultmask_ns), (0, 1));
}

#[test]
fn configurable_exception_return_releases_only_the_handler_faultmask() {
    for exception in [2, 11] {
        let mut cpu = CortexM33::for_test(0);
        let mut bus = Bus::with_atomics(Arc::clone(&cpu.atomics));
        cpu.ppb.vtor = 0x2000_0000;
        cpu.regs.msp = 0x2000_2000;
        cpu.regs.r[13] = cpu.regs.msp;
        bus.write32(cpu.ppb.vtor + u32::from(exception) * 4, 0x2000_0101, 0);
        cpu.regs.faultmask_ns = 1;
        cpu.test_enter_exception(exception, &mut bus);
        cpu.execute_one(0xb671);
        assert_eq!(cpu.regs.faultmask, u32::from(exception != 2));
        cpu.regs.faultmask = 1;
        cpu.test_exit_exception(cpu.regs.lr(), &mut bus);
        assert_eq!(cpu.regs.faultmask, u32::from(exception == 2));
        assert_eq!(cpu.regs.faultmask_ns, 1);
    }
}
