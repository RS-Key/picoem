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
    pub otp_controller: Effect,
    pub bootram: Effect,
    pub boot_locks: Effect,
    pub sram: Effect,
    pub core0: Effect,
    pub core1: Effect,
}

/// DS-3 Table 564, WDSEL. Only the OTP stage is resolved here.
const WDSEL_OTP: u32 = 1 << 1;

impl Cause {
    /// Resolve an observed watchdog selection. Leave unrelated domains unchanged.
    pub fn domains_with_wdsel(self, wdsel: u32) -> Domains {
        let mut domains = self.domains();
        if matches!(self, Self::WatchdogTimer | Self::WatchdogForce) {
            (domains.otp_locks, domains.otp_controller) = if wdsel & WDSEL_OTP != 0 {
                (Effect::Reload, Effect::Clear)
            } else {
                (Effect::Retain, Effect::Retain)
            };
        }
        domains
    }

    /// Watchdog variants select soft resets, not watchdog chip-level resets.
    pub fn domains(self) -> Domains {
        use Effect::*;
        let local = Domains {
            watchdog: Retain,
            aon: Retain,
            powman_bootdis: Retain,
            otp_bootdis: Retain,
            otp_locks: Retain,
            otp_controller: Retain,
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
            otp_controller: Clear,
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
                otp_controller: Unknown,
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
