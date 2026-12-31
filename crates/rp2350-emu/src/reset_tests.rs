// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::peripherals::powman::{POWMAN_BASE as P, POWMAN_PASSWORD as PASSWORD};
use crate::peripherals::watchdog::WATCHDOG_BASE as W;

#[test]
fn chip_and_soft_resets_select_different_domains() {
    let mut bus = Bus::new();
    bus.write32(P + 0xa8, PASSWORD | 2, 0);
    for off in (0xb0..=0xdc).step_by(4) {
        bus.write32(P + off, 0xd000_0000 | off, 0);
    }
    bus.write32(W + 0x28, 91, 0);
    for (cause, reason, scratch, next, aon) in [
        (Cause::WatchdogTimer, 1, 91, 2, true),
        (Cause::WatchdogForce, 2, 91, 2, true),
        (Cause::Core1, 2, 91, 2, true),
        (Cause::SysResetReq, 0, 91, 2, true),
        (Cause::CorePowerDown, 0, 0, 2, true),
        (Cause::PowmanPsm, 0, 0, 1, true),
        (Cause::PowerOn, 0, 0, 0, false),
    ] {
        let mut fresh = Bus::new();
        fresh.restore_scratch(&bus, cause);
        assert_eq!(fresh.read32(W + 8, 0), reason);
        assert_eq!(fresh.read32(W + 0x28, 0), scratch);
        assert_eq!(fresh.read32(P + 0xa8, 0), next);
        for off in (0xb0..=0xdc).step_by(4) {
            assert_eq!(
                fresh.read32(P + off, 0),
                if aon { 0xd000_0000 | off } else { 0 }
            );
        }
        bus = fresh;
    }
}

#[test]
fn otp_controller_selection_and_locks_share_the_psm_stage() {
    use Effect::*;
    for (cause, expected) in [
        (Cause::Core1, (Retain, Retain)),
        (Cause::SysResetReq, (Retain, Retain)),
        (Cause::WatchdogTimer, (Unknown, Unknown)),
        (Cause::WatchdogForce, (Unknown, Unknown)),
        (Cause::PowerOn, (Reload, Clear)),
        (Cause::PowmanPsm, (Reload, Clear)),
        (Cause::CorePowerDown, (Reload, Clear)),
    ] {
        let pair = |d: Domains| (d.otp_locks, d.otp_controller);
        assert_eq!(pair(cause.domains()), expected);
        for (mask, selected) in [
            (0x01ff_fffc, (Retain, Retain)),
            (0x01ff_fffe, (Reload, Clear)),
        ] {
            assert_eq!(
                pair(cause.domains_with_wdsel(mask)),
                if expected.0 == Unknown {
                    selected
                } else {
                    expected
                }
            );
        }
    }
}
