// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Optional, serial Arm execution ledger. Events carry addresses, never data.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Master {
    Cpu(u8),
    Dma(u8),
    Flash,
    Debugger,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Fetch,
    Read,
    Write,
    Vector(u16),
    Return,
    SecurityChange,
    FlashChange,
    /// Completion after device dispatch, separate from an issued Read/Write.
    Mmio {
        write: bool,
        privileged: bool,
        fault: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Region {
    Rom,
    Sram(u8),
    Xip(u32),
    XipRam,
    BootRam,
    Ppb,
    Io,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    pub sequence: u64,
    pub master: Master,
    pub kind: Kind,
    pub address: u32,
    pub bytes: u32,
    pub secure: Option<bool>,
    pub region: Region,
}

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counts {
    pub offered: u64,
    pub dropped: u64,
}

pub(crate) struct Observer {
    pub(crate) sink: Box<dyn FnMut(Event) -> bool + Send>,
    pub(crate) counts: Counts,
    pub(crate) last: [Option<bool>; 2],
}

impl Observer {
    pub(crate) fn emit(
        &mut self,
        master: Master,
        kind: Kind,
        address: u32,
        bytes: u32,
        secure: Option<bool>,
        region: Region,
    ) {
        self.counts.offered += 1;
        if !(self.sink)(Event {
            sequence: self.counts.offered,
            master,
            kind,
            address,
            bytes,
            secure,
            region,
        }) {
            self.counts.dropped += 1;
        }
    }

    pub(crate) fn flash(&mut self, offset: u32, len: usize) {
        if len != 0 {
            self.emit(
                Master::Flash,
                Kind::FlashChange,
                0x1000_0000 + offset,
                len as u32,
                None,
                Region::Xip(offset),
            );
        }
    }
}

impl crate::bus::Bus {
    /// Start a ledger. Return false from the callback for every rejected event.
    pub fn start_observing(
        &mut self,
        sink: impl FnMut(Event) -> bool + Send + 'static,
    ) -> Result<(), &'static str> {
        if self.observer.is_some() {
            return Err("observer already active");
        }
        self.observer = Some(Box::new(Observer {
            sink: Box::new(sink),
            counts: Counts::default(),
            last: [None; 2],
        }));
        Ok(())
    }

    pub fn observation_counts(&self) -> Option<Counts> {
        self.observer.as_ref().map(|o| o.counts)
    }

    pub fn stop_observing(&mut self) -> Option<Counts> {
        self.observer.take().map(|o| o.counts)
    }

    #[cold]
    pub(crate) fn record(
        &mut self,
        master: Master,
        kind: Kind,
        addr: u32,
        width: u32,
        secure: bool,
    ) {
        let region = match addr >> 28 {
            0 if addr < self.memory.rom_bytes().len() as u32 => Region::Rom,
            1 if Self::is_xip_sram_window(addr)
                || (Self::is_xip_sram(addr) && (!self.flash_loaded || kind == Kind::Write)) =>
            {
                Region::XipRam
            }
            1 if self.flash_loaded && matches!(addr >> 24, 0x10 | 0x14 | 0x1c) => {
                Region::Xip(addr & 0x00ff_ffff)
            }
            2 => crate::memory::bank_for_address(addr).map_or(Region::Unknown, Region::Sram),
            14 if Self::is_boot_ram(addr) => Region::BootRam,
            14 => Region::Ppb,
            4 | 5 | 13 => Region::Io,
            _ => Region::Unknown,
        };
        let Some(observer) = &mut self.observer else {
            return;
        };
        if let Master::Cpu(id) = master
            && kind == Kind::Fetch
            && observer.last[id as usize]
                .replace(secure)
                .is_some_and(|s| s != secure)
        {
            observer.emit(master, Kind::SecurityChange, addr, 0, Some(secure), region);
        }
        observer.emit(master, kind, addr, width, Some(secure), region);
    }
}
