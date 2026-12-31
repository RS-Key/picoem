// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! RP2350 reset effects for explicit model transitions. See RESET.md.

use crate::bus::Bus;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cause {
    PowerOn,
    WatchdogTimer,
    WatchdogForce,
    SysResetReq,
    Core1,
    PowmanPsm,
    CorePowerDown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    Clear,
    Retain,
    Reload,
    Latch,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Domains {
    pub watchdog: Effect,
    pub aon: Effect,
    pub powman_bootdis: Effect,
    pub otp_bootdis: Effect,
    pub otp_locks: Effect,
    pub bootram: Effect,
    pub boot_locks: Effect,
    pub sram: Effect,
    pub core0: Effect,
    pub core1: Effect,
}

impl Cause {
    /// Watchdog variants select soft resets, not watchdog chip-level resets.
    pub fn domains(self) -> Domains {
        use Effect::*;
        let local = Domains {
            watchdog: Retain,
            aon: Retain,
            powman_bootdis: Retain,
            otp_bootdis: Retain,
            otp_locks: Retain,
            bootram: Retain,
            boot_locks: Retain,
            sram: Retain,
            core0: Retain,
            core1: Clear,
        };
        let chip = Domains {
            watchdog: Clear,
            aon: Retain,
            powman_bootdis: Latch,
            otp_bootdis: Retain,
            otp_locks: Reload,
            bootram: Unknown,
            boot_locks: Clear,
            sram: Unknown,
            core0: Clear,
            core1: Clear,
        };
        match self {
            Self::PowerOn => Domains {
                aon: Clear,
                powman_bootdis: Clear,
                otp_bootdis: Clear,
                sram: Clear,
                bootram: Clear,
                ..chip
            },
            Self::Core1 => local,
            Self::SysResetReq => Domains {
                core0: Clear,
                core1: Retain,
                ..local
            },
            Self::WatchdogTimer | Self::WatchdogForce => Domains {
                watchdog: Retain,
                powman_bootdis: Retain,
                otp_locks: Unknown,
                boot_locks: Unknown,
                ..chip
            },
            Self::PowmanPsm => chip,
            Self::CorePowerDown => Domains {
                otp_bootdis: Latch,
                powman_bootdis: Retain,
                ..chip
            },
        }
    }
}

impl Bus {
    /// Restore only the built-in watchdog and always-on scratch domains.
    /// Mounted devices have their own storage and must be restored separately.
    pub fn restore_scratch(&mut self, old: &Self, cause: Cause) {
        self.watchdog.restart_from(&old.watchdog, cause);
        self.powman.restore_scratch(&old.powman, cause.domains());
    }
}

#[cfg(test)]
#[path = "reset_tests.rs"]
mod tests;
