// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Pre-decoded blocks for the serial model. A block runs only instructions whose
//! every effect is on the registers, SRAM or read-only memory; anything else ends
//! the run in front of itself and is left to [`CortexM33::step`], which stays the
//! reference. Registers, flags, cycles and memory match it after every run.

use super::execute::sign_extend;
use super::execute_thumb32::{barrel_shift, extract_imm12, thumb_expand_imm_c};
use super::{CortexM33, ROM_HOOK_PC_END};
use crate::bus::{Bus, accessctrl::Access};
use crate::dma::DMA_BASE;
use crate::memory::{ROM_SIZE, SRAM_SIZE};

/// Entries of the block table; a power of two.
const MAP: usize = 1 << 14;
/// Instructions in one block, which also bounds how far a run passes its target.
const MAX_BLOCK: usize = 64;
/// Decoded operations kept before the cache starts over.
const MAX_OPS: usize = 1 << 19;
const WINDOWS: usize = 64;
const PAGE: u32 = 0x1000;
/// The DMA registers without their atomic aliases.
const DMA_REGISTERS: u32 = 0x1000;
/// The SRAM one word of the code map covers.
const PIECE: u32 = 128;

macro_rules! kinds {
    ($($name:ident)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub(crate) enum Kind { $($name),* }
    };
}

// I: immediate, R: register, X: shifted register; S: sets the flags.
kinds! {
    Slow Chain Cond Nop Pure16 Pure32
    AndI AndIS AndR AndRS AndX AndXS
    BicI BicIS BicR BicRS BicX BicXS
    OrrI OrrIS OrrR OrrRS OrrX OrrXS
    OrnI OrnIS OrnR OrnRS OrnX OrnXS
    EorI EorIS EorR EorRS EorX EorXS
    AddI AddIS AddR AddRS AddX AddXS
    AdcI AdcIS AdcR AdcRS AdcX AdcXS
    SbcI SbcIS SbcR SbcRS SbcX SbcXS
    SubI SubIS SubR SubRS SubX SubXS
    RsbI RsbIS RsbR RsbRS RsbX RsbXS
    MovI MovIS MovR MovRS MvnR MvnRS Movt
    LslI LslIS LsrI LsrIS AsrI AsrIS RorI RorIS Shift ShiftS
    Sxth Sxtb Uxth Uxtb Ubfx Sbfx Bfi
    Mul MulS Mla Mls Umull Smull Umlal Smlal Umaal Udiv Sdiv
    Clz Rbit Rev Rev16 Revsh
    LdrI LdrhI LdrbI LdrshI LdrsbI StrI StrhI StrbI
    LdrR LdrhR LdrbR LdrshR LdrsbR StrR StrhR StrbR
    LdrA Index Ldrd Strd Ldm LdmPc Stm Ldrex Strex
    B Bl Bx Blx Cbz Cbnz Tbb Tbh
    Beq Bne Bcs Bcc Bmi Bpl Bvs Bvc Bhi Bls Bge Blt Bgt Ble
}

impl Kind {
    fn may_jump(self) -> bool {
        self as u8 >= Kind::LdmPc as u8 && !matches!(self, Kind::Stm | Kind::Ldrex | Kind::Strex)
    }
}

const BRANCHES: [Kind; 14] = [
    Kind::Beq,
    Kind::Bne,
    Kind::Bcs,
    Kind::Bcc,
    Kind::Bmi,
    Kind::Bpl,
    Kind::Bvs,
    Kind::Bvc,
    Kind::Bhi,
    Kind::Bls,
    Kind::Bge,
    Kind::Blt,
    Kind::Bgt,
    Kind::Ble,
];

#[derive(Clone, Copy, Debug)]
pub(crate) struct Op {
    kind: Kind,
    cy: u8,
    rd: u8,
    rn: u8,
    rm: u8,
    /// Shift amount, flag rule, access width or the cycles of a taken branch.
    aux: u8,
    aux2: u8,
    imm: u32,
    /// Where `imm`, a branch target, was decoded; 0 until it is taken once.
    link: u32,
}

impl Op {
    fn new(kind: Kind, cy: u8) -> Self {
        Self {
            kind,
            cy,
            rd: 0,
            rn: 0,
            rm: 0,
            aux: 0,
            aux2: 0,
            imm: 0,
            link: 0,
        }
    }
    fn d(mut self, r: u16) -> Self {
        self.rd = (r & 15) as u8;
        self
    }
    fn n(mut self, r: u16) -> Self {
        self.rn = (r & 15) as u8;
        self
    }
    fn m(mut self, r: u16) -> Self {
        self.rm = (r & 15) as u8;
        self
    }
    fn imm(mut self, v: u32) -> Self {
        self.imm = v;
        self
    }
    fn aux(mut self, v: u32) -> Self {
        self.aux = v as u8;
        self
    }
    fn aux2(mut self, v: u32) -> Self {
        self.aux2 = v as u8;
        self
    }
}

/// What the cold paths need to know about an operation.
#[derive(Clone, Copy)]
struct Origin {
    pc: u32,
    /// ITSTATE in front of the instruction.
    it: u8,
    wide: bool,
}

impl Origin {
    /// The address `Bus::set_last_fetch_addr` gets for it.
    fn last_fetch(&self) -> u32 {
        if self.wide {
            self.pc.wrapping_add(2)
        } else {
            self.pc
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backing {
    Sram,
    Rom,
    Xip,
}

/// Addresses one context may use alike, and where they are backed.
#[derive(Clone, Copy)]
struct Window {
    first: u32,
    len: u32,
    offset: u32,
    backing: Backing,
}

const CLOSED: Window = Window {
    first: 0,
    len: 0,
    offset: 0,
    backing: Backing::Sram,
};

impl Window {
    #[inline(always)]
    fn slot(addr: u32) -> usize {
        (((addr >> 12) ^ (addr >> 24)) as usize) % WINDOWS
    }

    #[inline(always)]
    fn find(&self, addr: u32, size: u32) -> Option<usize> {
        let at = addr.wrapping_sub(self.first);
        (u64::from(at) + u64::from(size) <= u64::from(self.len))
            .then(|| self.offset.wrapping_add(at) as usize)
    }
}

/// What a run and [`CortexM33::step`] have to agree on.
#[cfg(feature = "verify-blocks")]
#[derive(Debug, PartialEq)]
struct Snapshot {
    regs: [u32; 16],
    xpsr: u32,
    it: u8,
    cycles: u64,
    last_fetch: u32,
    sram_writes: u64,
    exclusive: Option<u32>,
}

pub(crate) struct Fast {
    ops: Vec<Op>,
    origins: Vec<Origin>,
    /// Block entry and its operation, by address and context.
    map: Box<[(u32, u32); MAP]>,
    reads: [[Window; WINDOWS]; 4],
    writes: [[Window; WINDOWS]; 4],
    access_generation: u32,
    code_generation: u32,
}

impl Fast {
    pub(crate) fn new() -> Self {
        let op = Op::new(Kind::Slow, 0);
        let origin = Origin {
            pc: 0,
            it: 0,
            wide: false,
        };
        Self {
            ops: vec![op],
            origins: vec![origin],
            map: Box::new([(u32::MAX, 0); MAP]),
            reads: [[CLOSED; WINDOWS]; 4],
            writes: [[CLOSED; WINDOWS]; 4],
            access_generation: 0,
            code_generation: 0,
        }
    }

    pub(crate) fn flush(&mut self) {
        if self.ops.len() > 1 {
            self.ops.truncate(1);
            self.origins.truncate(1);
            self.map.fill((u32::MAX, 0));
        }
        self.reads = [[CLOSED; WINDOWS]; 4];
        self.writes = [[CLOSED; WINDOWS]; 4];
    }

    fn close_writes(&mut self) {
        self.writes = [[CLOSED; WINDOWS]; 4];
    }

    fn slot(key: u32) -> usize {
        ((key >> 1) ^ (key >> 15) ^ (key << 5)) as usize % MAP
    }
}

/// SRAM halfwords that were decoded, one bit each: a store to one of them ends
/// every decoded block, and a write window leaves out their whole word of bits.
pub(crate) struct CodeMap {
    halfwords: Box<[u64]>,
    /// Counts the pieces that became code: write windows from before are stale.
    pub(crate) generation: u32,
    /// A store reached decoded code.
    pub(crate) written: bool,
}

impl CodeMap {
    pub(crate) fn new() -> Self {
        Self {
            halfwords: vec![0; SRAM_SIZE.div_ceil(PIECE as usize)].into_boxed_slice(),
            generation: 0,
            written: false,
        }
    }

    fn at(addr: u32) -> Option<(usize, u64)> {
        let offset = addr & 0x00FF_FFFF;
        (addr >> 28 == 2 && offset < SRAM_SIZE as u32)
            .then_some(((offset / PIECE) as usize, 1 << (offset / 2 % 64)))
    }

    pub(crate) fn mark(&mut self, addr: u32) {
        if let Some((piece, bit)) = Self::at(addr) {
            if self.halfwords[piece] == 0 {
                self.generation = self.generation.wrapping_add(1);
            }
            self.halfwords[piece] |= bit;
        }
    }

    fn piece_has_code(&self, addr: u32) -> bool {
        Self::at(addr).is_some_and(|(piece, _)| self.halfwords[piece] != 0)
    }

    #[inline]
    pub(crate) fn wrote(&mut self, addr: u32) {
        if let Some((piece, bit)) = Self::at(addr) {
            self.written |= self.halfwords[piece] & bit != 0;
        }
    }

    pub(crate) fn clear(&mut self) {
        self.halfwords.fill(0);
        self.generation = self.generation.wrapping_add(1);
        self.written = false;
    }
}

/// The wait state a jump to `pc` pays, unless the prefetch buffer holds it.
#[inline(always)]
fn fetch_wait(pc: u32) -> u32 {
    u32::from(pc & 0x000F_FFFF < 0x8_0000 && (pc >> 2) & 3 == 2)
}

#[inline(always)]
fn jump_wait(target: u32, last: u32) -> u32 {
    let prefetched = target == last.wrapping_add(2) || target == last.wrapping_add(4);
    if prefetched { 0 } else { fetch_wait(target) }
}

/// The condition flags, unpacked: N is `n`'s top bit, Z is `z == 0`, V is `v`'s
/// top bit.
#[derive(Clone, Copy)]
struct Flags {
    n: u32,
    z: u32,
    c: u32,
    v: u32,
}

impl Flags {
    fn load(xpsr: u32) -> Self {
        Self {
            n: xpsr,
            z: !xpsr & (1 << 30),
            c: (xpsr >> 29) & 1,
            v: xpsr << 3,
        }
    }

    fn store(&self, xpsr: u32) -> u32 {
        (xpsr & 0x0FFF_FFFF)
            | (self.n & (1 << 31))
            | (u32::from(self.z == 0) << 30)
            | (self.c << 29)
            | ((self.v >> 31) << 28)
    }

    #[inline(always)]
    fn passes(&self, cond: u8) -> bool {
        let (n, z, c, v) = (self.n >> 31, self.z == 0, self.c != 0, self.v >> 31);
        match cond & 15 {
            0 => z,
            1 => !z,
            2 => c,
            3 => !c,
            4 => n != 0,
            5 => n == 0,
            6 => v != 0,
            7 => v == 0,
            8 => c && !z,
            9 => !c || z,
            10 => n == v,
            11 => n != v,
            12 => !z && n == v,
            13 => z || n != v,
            _ => true,
        }
    }
}

/// A run of [`CortexM33::run_blocks`] that keeps ending at one register read.
#[derive(Default)]
pub(crate) struct Poll {
    /// What the last run could not read itself.
    address: Option<u32>,
    /// Sums up the stores since the last poll, in order.
    stores: u64,
    seen: Option<Seen>,
}

/// A core in front of a poll, and what it stored on the way from the one before.
#[derive(Clone, Copy)]
struct Seen {
    regs: [u32; 16],
    xpsr: u32,
    exclusive: Option<u32>,
    stores: u64,
    value: u32,
    cycles: u64,
    /// The turn up to here did what the turn before it did.
    repeats: bool,
}

impl Seen {
    fn same(&self, other: &Self) -> bool {
        self.regs == other.regs
            && self.xpsr == other.xpsr
            && self.exclusive == other.exclusive
            && self.stores == other.stores
            && self.value == other.value
    }
}

fn trace_store(trace: u64, offset: usize, value: u64) -> u64 {
    const ODD: u64 = 0x9E37_79B9_7F4A_7C15;
    (trace.rotate_left(7) ^ value ^ ((offset as u64) << 32)).wrapping_mul(ODD)
}

/// Why a run ended, and where the core is.
enum Exit {
    /// In front of the operation at this index.
    Before(usize),
    /// At a branch target, from the operation at this index.
    Target(u32, usize),
    /// Between two instructions in sequence.
    Next(u32),
}

fn context(core: &CortexM33) -> usize {
    let privileged = core.regs.in_handler_mode() || core.regs.control & 1 == 0;
    usize::from(core.secure) | usize::from(privileged) << 1
}

impl CortexM33 {
    pub(crate) fn flush_blocks(&mut self) {
        if let Some(fast) = &mut self.fast {
            fast.flush();
        }
    }

    /// Whether [`Self::step`] would take an exception now.
    pub(crate) fn exception_due(&self) -> bool {
        use crate::bus::ppb::{ICSR_PENDSTSET, ICSR_PENDSVSET};
        use std::sync::atomic::Ordering::Relaxed;
        let system = ICSR_PENDSTSET | ICSR_PENDSVSET;
        let (pending, enabled) = (&self.ppb.nvic_ispr, &self.ppb.nvic_iser);
        let mut external = pending.iter().zip(enabled);
        (self.ppb.nmi_pending()
            || self.ppb.icsr & system != 0
            || external.any(|(p, e)| p.load(Relaxed) & e.load(Relaxed) != 0))
            && self.wfe_wakeup_pending(0)
    }

    /// Whether the MPU rules are the ones the windows were cut with.
    fn fast_ready(&self) -> bool {
        let ctrl = if self.secure {
            self.ppb.mpu_ctrl
        } else {
            self.ppb.ns.mpu_ctrl
        };
        let bypassed =
            ctrl & 3 == 1 && (matches!(self.regs.ipsr(), 2 | 3) || self.regs.faultmask != 0);
        self.it_state & 0xF == 0 && !bypassed && self.regs.pc() >> 28 <= 2
    }

    /// Run decoded blocks until `target` cycles or the first instruction that
    /// [`Self::step`] has to execute. The caller has taken pending exceptions.
    pub(crate) fn run_blocks(&mut self, bus: &mut Bus, target: u64) {
        if !self.fast_ready()
            || self.cycles >= target
            || bus.mmio_trace_enabled
            || bus.observer.is_some()
        {
            return;
        }
        let mut fast = std::mem::take(&mut self.fast).unwrap_or_else(|| Box::new(Fast::new()));
        if fast.access_generation != bus.accessctrl.generation || fast.ops.len() > MAX_OPS {
            fast.access_generation = bus.accessctrl.generation;
            fast.flush();
        }
        if fast.code_generation != bus.code_map.generation {
            fast.code_generation = bus.code_map.generation;
            fast.close_writes();
        }
        let budget = u32::try_from(target - self.cycles).unwrap_or(u32::MAX);
        #[cfg(feature = "verify-blocks")]
        let before = self.snapshot(bus);
        self.interpret(&mut fast, bus, budget);
        self.fast = Some(fast);
        #[cfg(feature = "verify-blocks")]
        self.verify(bus, before);
    }

    #[cfg(feature = "verify-blocks")]
    fn snapshot(&self, bus: &Bus) -> Snapshot {
        Snapshot {
            regs: self.regs.r,
            xpsr: self.regs.xpsr,
            it: self.it_state,
            cycles: self.cycles,
            last_fetch: bus.last_fetch_addr,
            sram_writes: self.counters.sram_writes,
            exclusive: self.exclusive_address,
        }
    }

    /// Undo a run, repeat it with [`Self::step`] and compare the two.
    #[cfg(feature = "verify-blocks")]
    fn verify(&mut self, bus: &mut Bus, before: Snapshot) {
        let after = self.snapshot(bus);
        let journal = std::mem::take(&mut self.journal);
        let read =
            |bus: &Bus, at: usize, len: usize| bus.memory.sram_bytes()[at..at + len].to_vec();
        let written: Vec<_> = journal
            .iter()
            .map(|(at, old)| read(bus, *at, old.len()))
            .collect();
        for (at, old) in journal.iter().rev() {
            bus.memory.sram_bytes_mut()[*at..*at + old.len()].copy_from_slice(old);
        }
        self.regs.r = before.regs;
        self.regs.xpsr = before.xpsr;
        self.it_state = before.it;
        self.cycles = before.cycles;
        self.counters.sram_writes = before.sram_writes;
        self.exclusive_address = before.exclusive;
        bus.last_fetch_addr = before.last_fetch;
        let ran = std::mem::take(&mut self.trail);
        let mut trail = Vec::new();
        while self.cycles < after.cycles {
            trail.push((self.regs.pc(), self.cycles - before.cycles));
            self.step(bus);
        }
        let reference = self.snapshot(bus);
        assert_eq!(after, reference, "step(): {trail:x?}, blocks: {ran:x?}");
        for ((at, old), new) in journal.iter().zip(written) {
            let stepped = read(bus, *at, old.len());
            assert_eq!(new, stepped, "SRAM at {at:#x} over {trail:x?}");
        }
    }

    /// Whether this core only waits for a DMA register to change.
    pub fn waits_on_dma(&self) -> bool {
        self.poll.seen.is_some_and(|seen| seen.repeats)
    }

    /// Single instructions leave no trace of their stores, so a turn has to start over.
    pub(crate) fn forget_dma_wait(&mut self) {
        self.poll.seen = None;
    }

    /// Called in front of an instruction the blocks refused. When it polls DMA, and
    /// the last turn of the loop left registers and SRAM as the turn before did, all
    /// turns up to `target` do: DMA moves only between the cores' quanta.
    pub(crate) fn skip_dma_wait(&mut self, bus: &Bus, target: u64) {
        let stores = std::mem::take(&mut self.poll.stores);
        let offset = self.poll.address.take().map(|a| a.wrapping_sub(DMA_BASE));
        let Some(offset) = offset.filter(|o| *o < DMA_REGISTERS) else {
            self.poll.seen = None;
            return;
        };
        let mut now = Seen {
            regs: self.regs.r,
            xpsr: self.regs.xpsr,
            exclusive: self.exclusive_address,
            stores,
            value: bus.dma.read32(offset & !3),
            cycles: self.cycles,
            repeats: false,
        };
        if let Some(before) = self.poll.seen {
            now.repeats = now.same(&before);
            let turn = self.cycles - before.cycles;
            if cfg!(feature = "verify-blocks") {
                let foretold = before.repeats && before.value == now.value;
                assert!(
                    !foretold || now.repeats,
                    "a DMA wait at {:#x} changed",
                    now.regs[15]
                );
            } else if now.repeats && turn != 0 {
                let turns = target.saturating_sub(self.cycles + 1) / turn;
                self.cycles += turns * turn;
                now.cycles = self.cycles;
            }
        }
        self.poll.seen = Some(now);
    }

    fn find_block(&self, fast: &mut Fast, bus: &mut Bus, ctx: usize, pc: u32) -> usize {
        let key = pc | (ctx as u32 & 1) | (ctx as u32 >> 1) << 31;
        let slot = Fast::slot(key);
        let (tag, at) = fast.map[slot];
        if tag == key {
            return at as usize;
        }
        self.decode_block(fast, bus, ctx, pc, key)
    }

    #[allow(clippy::cognitive_complexity)]
    fn interpret(&mut self, fast: &mut Fast, bus: &mut Bus, budget: u32) {
        let ctx = context(self);
        let start = self.regs.pc();
        let mut cy = jump_wait(start, bus.last_fetch_addr);
        let mut f = Flags::load(self.regs.xpsr);
        let mut stores = 0u64;
        let mut trace = self.poll.stores;
        self.poll.address = None;
        // The operation the current stretch started at, and the jump that led there.
        let mut entry = self.find_block(fast, bus, ctx, start);
        let mut jump = None;
        let mut at = entry;

        macro_rules! r {
            ($i:expr) => {
                self.regs.r[($i & 15) as usize]
            };
        }
        let exit = 'run: loop {
            let op = fast.ops[at];
            #[cfg(feature = "verify-blocks")]
            self.trail.push((fast.origins[at].pc, u64::from(cy), op));
            at += 1;

            macro_rules! refuse {
                () => {
                    break 'run Exit::Before(at - 1)
                };
            }
            macro_rules! window {
                ($table:ident, $addr:expr, $size:expr, $write:expr) => {{
                    let addr = $addr;
                    let slot = Window::slot(addr);
                    match fast.$table[ctx][slot].find(addr, $size) {
                        Some(offset) => (offset, fast.$table[ctx][slot].backing),
                        None => {
                            let window = self.window(bus, addr, $write);
                            let Some(offset) = window.find(addr, $size) else {
                                if !$write {
                                    self.poll.address = Some(addr);
                                }
                                refuse!()
                            };
                            fast.$table[ctx][slot] = window;
                            (offset, window.backing)
                        }
                    }
                }};
            }
            macro_rules! bytes {
                ($backing:expr) => {
                    match $backing {
                        Backing::Sram => bus.memory.sram_bytes(),
                        Backing::Rom => bus.memory.rom_bytes(),
                        Backing::Xip => bus.memory.xip_bytes(),
                    }
                };
            }
            macro_rules! load {
                ($addr:expr, $int:ty) => {{
                    const SIZE: usize = size_of::<$int>();
                    let (offset, backing) = window!(reads, $addr, SIZE as u32, false);
                    let Some(b) = bytes!(backing).get(offset..offset + SIZE) else {
                        refuse!()
                    };
                    let mut a = [0; SIZE];
                    a.copy_from_slice(b);
                    <$int>::from_le_bytes(a)
                }};
            }
            macro_rules! store {
                ($addr:expr, $value:expr, $int:ty) => {{
                    const SIZE: usize = size_of::<$int>();
                    let value = $value as $int;
                    let (offset, _) = window!(writes, $addr, SIZE as u32, true);
                    let sram = bus.memory.sram_bytes_mut();
                    let Some(b) = sram.get_mut(offset..offset + SIZE) else {
                        refuse!()
                    };
                    #[cfg(feature = "verify-blocks")]
                    self.journal.push((offset, b.to_vec()));
                    b.copy_from_slice(&value.to_le_bytes());
                    trace = trace_store(trace, offset, u64::from(value));
                    stores += SIZE.div_ceil(4) as u64;
                }};
            }
            macro_rules! nz {
                ($v:expr) => {{
                    let v: u32 = $v;
                    f.n = v;
                    f.z = v;
                }};
            }
            macro_rules! add {
                ($a:expr, $b:expr, $carry:expr) => {{
                    let (a, b): (u32, u32) = ($a, $b);
                    let wide = u64::from(a) + u64::from(b) + u64::from($carry);
                    let v = wide as u32;
                    nz!(v);
                    f.c = (wide >> 32) as u32;
                    f.v = (a ^ v) & (b ^ v);
                    v
                }};
            }
            macro_rules! done {
                () => {
                    cy += u32::from(op.cy)
                };
            }
            macro_rules! set {
                ($value:expr) => {{
                    let value = $value;
                    r!(op.rd) = value;
                    done!();
                    value
                }};
            }
            // Second operands. An immediate says in `aux` what it does to C.
            macro_rules! shifted {
                () => {
                    barrel_shift(r!(op.rm), op.aux2, u32::from(op.aux), f.c != 0)
                };
            }
            macro_rules! logic_imm {
                ($e:expr) => {{
                    let v: u32 = set!($e);
                    nz!(v);
                    if op.aux != 0 {
                        f.c = u32::from(op.aux - 1);
                    }
                }};
            }
            macro_rules! logic_shifted {
                ($f:expr) => {{
                    let (b, c) = shifted!();
                    let v: u32 = $f(r!(op.rn), b);
                    set!(v);
                    nz!(v);
                    f.c = u32::from(c);
                }};
            }
            macro_rules! follow {
                ($wait:expr) => {{
                    jump = Some(at - 1);
                    cy += $wait;
                    if cy >= budget {
                        break 'run Exit::Target(op.imm, at - 1);
                    }
                    at = op.link as usize;
                    if at == 0 {
                        let from = jump.unwrap_or(0);
                        at = self.find_block(fast, bus, ctx, op.imm);
                        fast.ops[from].link = at as u32;
                    }
                    entry = at;
                }};
            }
            macro_rules! branch_if {
                ($taken:expr) => {
                    if $taken {
                        follow!(u32::from(op.aux))
                    } else {
                        done!()
                    }
                };
            }
            // A computed target: only Thumb code in cached memory stays here.
            macro_rules! go {
                ($target:expr) => {{
                    let target: u32 = $target;
                    let from = at - 1;
                    done!();
                    cy += jump_wait(target, fast.origins[from].last_fetch());
                    jump = Some(from);
                    if cy >= budget {
                        break 'run Exit::Target(target, from);
                    }
                    at = self.find_block(fast, bus, ctx, target);
                    entry = at;
                }};
            }

            match op.kind {
                Kind::Slow => refuse!(),
                Kind::Chain => {
                    if cy >= budget {
                        break 'run Exit::Next(op.imm);
                    }
                    let from = at - 1;
                    at = op.link as usize;
                    if at == 0 {
                        at = self.find_block(fast, bus, ctx, op.imm);
                        fast.ops[from].link = at as u32;
                    }
                }
                Kind::Cond => {
                    if !f.passes(op.aux) {
                        at += 1;
                        cy += 1;
                    }
                }
                Kind::Nop => done!(),
                Kind::Pure16 | Kind::Pure32 => {
                    let origin = fast.origins[at - 1];
                    self.current_instr_addr = origin.pc;
                    self.regs.xpsr = f.store(self.regs.xpsr);
                    cy += if op.kind == Kind::Pure16 {
                        self.regs.set_pc(origin.pc.wrapping_add(2));
                        self.execute_thumb16(op.imm as u16, bus)
                    } else {
                        self.regs.set_pc(origin.pc.wrapping_add(4));
                        self.execute_thumb32((op.imm >> 16) as u16, op.imm as u16, bus)
                    };
                    f = Flags::load(self.regs.xpsr);
                }

                Kind::AndI => _ = set!(r!(op.rn) & op.imm),
                Kind::AndIS => logic_imm!(r!(op.rn) & op.imm),
                Kind::AndR => _ = set!(r!(op.rn) & r!(op.rm)),
                Kind::AndRS => nz!(set!(r!(op.rn) & r!(op.rm))),
                Kind::AndX => _ = set!(r!(op.rn) & shifted!().0),
                Kind::AndXS => logic_shifted!(|a: u32, b: u32| a & b),
                Kind::BicI => _ = set!(r!(op.rn) & !op.imm),
                Kind::BicIS => logic_imm!(r!(op.rn) & !op.imm),
                Kind::BicR => _ = set!(r!(op.rn) & !r!(op.rm)),
                Kind::BicRS => nz!(set!(r!(op.rn) & !r!(op.rm))),
                Kind::BicX => _ = set!(r!(op.rn) & !shifted!().0),
                Kind::BicXS => logic_shifted!(|a: u32, b: u32| a & !b),
                Kind::OrrI => _ = set!(r!(op.rn) | op.imm),
                Kind::OrrIS => logic_imm!(r!(op.rn) | op.imm),
                Kind::OrrR => _ = set!(r!(op.rn) | r!(op.rm)),
                Kind::OrrRS => nz!(set!(r!(op.rn) | r!(op.rm))),
                Kind::OrrX => _ = set!(r!(op.rn) | shifted!().0),
                Kind::OrrXS => logic_shifted!(|a: u32, b: u32| a | b),
                Kind::OrnI => _ = set!(r!(op.rn) | !op.imm),
                Kind::OrnIS => logic_imm!(r!(op.rn) | !op.imm),
                Kind::OrnR => _ = set!(r!(op.rn) | !r!(op.rm)),
                Kind::OrnRS => nz!(set!(r!(op.rn) | !r!(op.rm))),
                Kind::OrnX => _ = set!(r!(op.rn) | !shifted!().0),
                Kind::OrnXS => logic_shifted!(|a: u32, b: u32| a | !b),
                Kind::EorI => _ = set!(r!(op.rn) ^ op.imm),
                Kind::EorIS => logic_imm!(r!(op.rn) ^ op.imm),
                Kind::EorR => _ = set!(r!(op.rn) ^ r!(op.rm)),
                Kind::EorRS => nz!(set!(r!(op.rn) ^ r!(op.rm))),
                Kind::EorX => _ = set!(r!(op.rn) ^ shifted!().0),
                Kind::EorXS => logic_shifted!(|a: u32, b: u32| a ^ b),

                Kind::AddI => _ = set!(r!(op.rn).wrapping_add(op.imm)),
                Kind::AddIS => _ = set!(add!(r!(op.rn), op.imm, 0u32)),
                Kind::AddR => _ = set!(r!(op.rn).wrapping_add(r!(op.rm))),
                Kind::AddRS => _ = set!(add!(r!(op.rn), r!(op.rm), 0u32)),
                Kind::AddX => _ = set!(r!(op.rn).wrapping_add(shifted!().0)),
                Kind::AddXS => _ = set!(add!(r!(op.rn), shifted!().0, 0u32)),
                Kind::AdcI => _ = set!(r!(op.rn).wrapping_add(op.imm).wrapping_add(f.c)),
                Kind::AdcIS => _ = set!(add!(r!(op.rn), op.imm, f.c)),
                Kind::AdcR => _ = set!(r!(op.rn).wrapping_add(r!(op.rm)).wrapping_add(f.c)),
                Kind::AdcRS => _ = set!(add!(r!(op.rn), r!(op.rm), f.c)),
                Kind::AdcX => _ = set!(r!(op.rn).wrapping_add(shifted!().0).wrapping_add(f.c)),
                Kind::AdcXS => _ = set!(add!(r!(op.rn), shifted!().0, f.c)),
                Kind::SbcI => _ = set!(r!(op.rn).wrapping_add(!op.imm).wrapping_add(f.c)),
                Kind::SbcIS => _ = set!(add!(r!(op.rn), !op.imm, f.c)),
                Kind::SbcR => _ = set!(r!(op.rn).wrapping_add(!r!(op.rm)).wrapping_add(f.c)),
                Kind::SbcRS => _ = set!(add!(r!(op.rn), !r!(op.rm), f.c)),
                Kind::SbcX => _ = set!(r!(op.rn).wrapping_add(!shifted!().0).wrapping_add(f.c)),
                Kind::SbcXS => _ = set!(add!(r!(op.rn), !shifted!().0, f.c)),
                Kind::SubI => _ = set!(r!(op.rn).wrapping_sub(op.imm)),
                Kind::SubIS => _ = set!(add!(r!(op.rn), !op.imm, 1u32)),
                Kind::SubR => _ = set!(r!(op.rn).wrapping_sub(r!(op.rm))),
                Kind::SubRS => _ = set!(add!(r!(op.rn), !r!(op.rm), 1u32)),
                Kind::SubX => _ = set!(r!(op.rn).wrapping_sub(shifted!().0)),
                Kind::SubXS => _ = set!(add!(r!(op.rn), !shifted!().0, 1u32)),
                Kind::RsbI => _ = set!(op.imm.wrapping_sub(r!(op.rn))),
                Kind::RsbIS => _ = set!(add!(!r!(op.rn), op.imm, 1u32)),
                Kind::RsbR => _ = set!(r!(op.rm).wrapping_sub(r!(op.rn))),
                Kind::RsbRS => _ = set!(add!(!r!(op.rn), r!(op.rm), 1u32)),
                Kind::RsbX => _ = set!(shifted!().0.wrapping_sub(r!(op.rn))),
                Kind::RsbXS => _ = set!(add!(!r!(op.rn), shifted!().0, 1u32)),

                Kind::MovI => _ = set!(op.imm),
                Kind::MovIS => logic_imm!(op.imm),
                Kind::MovR => _ = set!(r!(op.rm)),
                Kind::MovRS => nz!(set!(r!(op.rm))),
                Kind::MvnR => _ = set!(!r!(op.rm)),
                Kind::MvnRS => nz!(set!(!r!(op.rm))),
                Kind::Movt => _ = set!((r!(op.rd) & 0xFFFF) | op.imm),

                // Amounts are 1..=32 (LSR, ASR) or 1..=31.
                Kind::LslI => _ = set!(r!(op.rm) << (op.aux & 31)),
                Kind::LslIS => {
                    let v = r!(op.rm);
                    f.c = (v >> ((32 - op.aux) & 31)) & 1;
                    nz!(set!(v << (op.aux & 31)));
                }
                Kind::LsrI => _ = set!((u64::from(r!(op.rm)) >> (op.aux & 63)) as u32),
                Kind::LsrIS => {
                    let v = r!(op.rm);
                    f.c = (v >> ((op.aux - 1) & 31)) & 1;
                    nz!(set!((u64::from(v) >> (op.aux & 63)) as u32));
                }
                Kind::AsrI => _ = set!((i64::from(r!(op.rm) as i32) >> (op.aux & 63)) as u32),
                Kind::AsrIS => {
                    let v = r!(op.rm);
                    f.c = (v >> ((op.aux - 1) & 31)) & 1;
                    nz!(set!((i64::from(v as i32) >> (op.aux & 63)) as u32));
                }
                Kind::RorI => _ = set!(r!(op.rm).rotate_right(u32::from(op.aux))),
                Kind::RorIS => {
                    let v = r!(op.rm).rotate_right(u32::from(op.aux));
                    f.c = v >> 31;
                    nz!(set!(v));
                }
                Kind::Shift => _ = set!(shift_by_register(r!(op.rn), r!(op.rm), op.aux, f.c).0),
                Kind::ShiftS => {
                    let (v, c) = shift_by_register(r!(op.rn), r!(op.rm), op.aux, f.c);
                    f.c = c;
                    nz!(set!(v));
                }

                Kind::Sxth => {
                    _ = set!(r!(op.rm).rotate_right(u32::from(op.aux)) as i16 as i32 as u32)
                }
                Kind::Sxtb => {
                    _ = set!(r!(op.rm).rotate_right(u32::from(op.aux)) as i8 as i32 as u32)
                }
                Kind::Uxth => _ = set!(r!(op.rm).rotate_right(u32::from(op.aux)) & 0xFFFF),
                Kind::Uxtb => _ = set!(r!(op.rm).rotate_right(u32::from(op.aux)) & 0xFF),
                Kind::Ubfx => _ = set!((r!(op.rn) >> (op.aux & 31)) & op.imm),
                Kind::Sbfx => {
                    let v = (r!(op.rn) >> (op.aux & 31)) & op.imm;
                    _ = set!(sign_extend(v, u32::from(op.aux2)));
                }
                Kind::Bfi => {
                    _ = set!((r!(op.rd) & !op.imm) | ((r!(op.rn) << (op.aux & 31)) & op.imm))
                }
                Kind::Mul => _ = set!(r!(op.rn).wrapping_mul(r!(op.rm))),
                Kind::MulS => nz!(set!(r!(op.rn).wrapping_mul(r!(op.rm)))),
                Kind::Mla => _ = set!(r!(op.rn).wrapping_mul(r!(op.rm)).wrapping_add(r!(op.aux))),
                Kind::Mls => _ = set!(r!(op.aux).wrapping_sub(r!(op.rn).wrapping_mul(r!(op.rm)))),
                // `aux` is RdHi.
                Kind::Umull | Kind::Smull | Kind::Umlal | Kind::Smlal | Kind::Umaal => {
                    let (n, m) = (r!(op.rn), r!(op.rm));
                    let (lo, hi) = (u64::from(r!(op.rd)), u64::from(r!(op.aux)));
                    let unsigned = || u64::from(n) * u64::from(m);
                    let signed = || (i64::from(n as i32) * i64::from(m as i32)) as u64;
                    let v = match op.kind {
                        Kind::Umull => unsigned(),
                        Kind::Smull => signed(),
                        Kind::Umlal => (hi << 32 | lo).wrapping_add(unsigned()),
                        Kind::Smlal => (hi << 32 | lo).wrapping_add(signed()),
                        _ => unsigned().wrapping_add(lo).wrapping_add(hi),
                    };
                    r!(op.rd) = v as u32;
                    r!(op.aux) = (v >> 32) as u32;
                    done!();
                }
                Kind::Udiv => {
                    let (a, b) = (r!(op.rn), r!(op.rm));
                    r!(op.rd) = a.checked_div(b).unwrap_or(0);
                    cy += division_cycles(a, b);
                }
                Kind::Sdiv => {
                    let (a, b) = (r!(op.rn) as i32, r!(op.rm));
                    r!(op.rd) = if b == 0 {
                        0
                    } else {
                        a.wrapping_div(b as i32) as u32
                    };
                    cy += division_cycles(a.unsigned_abs(), b);
                }
                Kind::Clz => _ = set!(r!(op.rm).leading_zeros()),
                Kind::Rbit => _ = set!(r!(op.rm).reverse_bits()),
                Kind::Rev => _ = set!(r!(op.rm).swap_bytes()),
                Kind::Rev16 => _ = set!(r!(op.rm).swap_bytes().rotate_right(16)),
                Kind::Revsh => _ = set!((r!(op.rm) as u16).swap_bytes() as i16 as i32 as u32),

                Kind::LdrI => _ = set!(load!(r!(op.rn).wrapping_add(op.imm), u32)),
                Kind::LdrhI => _ = set!(u32::from(load!(r!(op.rn).wrapping_add(op.imm), u16))),
                Kind::LdrbI => _ = set!(u32::from(load!(r!(op.rn).wrapping_add(op.imm), u8))),
                Kind::LdrshI => {
                    _ = set!(load!(r!(op.rn).wrapping_add(op.imm), u16) as i16 as i32 as u32)
                }
                Kind::LdrsbI => {
                    _ = set!(load!(r!(op.rn).wrapping_add(op.imm), u8) as i8 as i32 as u32)
                }
                Kind::StrI => {
                    store!(r!(op.rn).wrapping_add(op.imm), r!(op.rd), u32);
                    done!()
                }
                Kind::StrhI => {
                    store!(r!(op.rn).wrapping_add(op.imm), r!(op.rd), u16);
                    done!()
                }
                Kind::StrbI => {
                    store!(r!(op.rn).wrapping_add(op.imm), r!(op.rd), u8);
                    done!()
                }
                Kind::LdrR => _ = set!(load!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), u32)),
                Kind::LdrhR => {
                    let v = load!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), u16);
                    _ = set!(u32::from(v));
                }
                Kind::LdrbR => {
                    let v = load!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), u8);
                    _ = set!(u32::from(v));
                }
                Kind::LdrshR => {
                    let v = load!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), u16);
                    _ = set!(v as i16 as i32 as u32);
                }
                Kind::LdrsbR => {
                    let v = load!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), u8);
                    _ = set!(v as i8 as i32 as u32);
                }
                Kind::StrR => {
                    store!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), r!(op.rd), u32);
                    done!()
                }
                Kind::StrhR => {
                    store!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), r!(op.rd), u16);
                    done!()
                }
                Kind::StrbR => {
                    store!(r!(op.rn).wrapping_add(r!(op.rm) << op.aux), r!(op.rd), u8);
                    done!()
                }
                Kind::LdrA => _ = set!(load!(op.imm, u32)),
                // Pre- and post-indexed: `aux` is the access, `aux2` its P bit.
                Kind::Index => {
                    let base = r!(op.rn);
                    let next = base.wrapping_add(op.imm);
                    let addr = if op.aux2 != 0 { next } else { base };
                    match op.aux {
                        INDEX_LDR => r!(op.rd) = load!(addr, u32),
                        INDEX_LDRH => r!(op.rd) = u32::from(load!(addr, u16)),
                        INDEX_LDRB => r!(op.rd) = u32::from(load!(addr, u8)),
                        INDEX_LDRSH => r!(op.rd) = load!(addr, u16) as i16 as i32 as u32,
                        INDEX_LDRSB => r!(op.rd) = load!(addr, u8) as i8 as i32 as u32,
                        INDEX_STR => store!(addr, r!(op.rd), u32),
                        INDEX_STRH => store!(addr, r!(op.rd), u16),
                        _ => store!(addr, r!(op.rd), u8),
                    }
                    r!(op.rn) = next;
                    done!();
                }
                // `rm` is Rt2; `aux` the P bit, `aux2` the write-back.
                Kind::Ldrd => {
                    let next = r!(op.rn).wrapping_add(op.imm);
                    let addr = if op.aux != 0 { next } else { r!(op.rn) };
                    let v = load!(addr, u64);
                    r!(op.rd) = v as u32;
                    r!(op.rm) = (v >> 32) as u32;
                    if op.aux2 != 0 {
                        r!(op.rn) = next;
                    }
                    done!();
                }
                Kind::Strd => {
                    let next = r!(op.rn).wrapping_add(op.imm);
                    let addr = if op.aux != 0 { next } else { r!(op.rn) };
                    let v = u64::from(r!(op.rm)) << 32 | u64::from(r!(op.rd));
                    store!(addr, v, u64);
                    if op.aux2 != 0 {
                        r!(op.rn) = next;
                    }
                    done!();
                }
                // `imm` is the list and `aux` its bytes; `aux2` holds IA/DB and W.
                Kind::Ldm | Kind::LdmPc => {
                    let base = r!(op.rn);
                    let size = u32::from(op.aux);
                    let down = op.aux2 & MULTIPLE_DOWN != 0;
                    let addr = if down { base.wrapping_sub(size) } else { base };
                    let (offset, backing) = window!(reads, addr, size, false);
                    let Some(bytes) = bytes!(backing).get(offset..offset + size as usize) else {
                        refuse!()
                    };
                    let (words, _) = bytes.as_chunks::<4>();
                    let target = words.last().map_or(0, |b| u32::from_le_bytes(*b));
                    if op.kind == Kind::LdmPc && target >> 28 > 2 {
                        refuse!()
                    }
                    let mut list = op.imm & 0x7FFF;
                    for b in words {
                        if list == 0 {
                            break;
                        }
                        self.regs.r[(list.trailing_zeros() & 15) as usize] = u32::from_le_bytes(*b);
                        list &= list - 1;
                    }
                    if op.aux2 & MULTIPLE_WRITE_BACK != 0 {
                        r!(op.rn) = if down { addr } else { base.wrapping_add(size) };
                    }
                    if op.kind == Kind::LdmPc {
                        go!(target & !1)
                    } else {
                        done!()
                    }
                }
                Kind::Stm => {
                    let base = r!(op.rn);
                    let size = u32::from(op.aux);
                    let down = op.aux2 & MULTIPLE_DOWN != 0;
                    let addr = if down { base.wrapping_sub(size) } else { base };
                    let (offset, _) = window!(writes, addr, size, true);
                    let sram = bus.memory.sram_bytes_mut();
                    let Some(bytes) = sram.get_mut(offset..offset + size as usize) else {
                        refuse!()
                    };
                    #[cfg(feature = "verify-blocks")]
                    self.journal.push((offset, bytes.to_vec()));
                    let mut list = op.imm;
                    for b in bytes.as_chunks_mut::<4>().0 {
                        let v = self.regs.r[(list.trailing_zeros() & 15) as usize];
                        b.copy_from_slice(&v.to_le_bytes());
                        trace = trace_store(trace, offset, u64::from(v));
                        list &= list.wrapping_sub(1);
                    }
                    stores += u64::from(size / 4);
                    if op.aux2 & MULTIPLE_WRITE_BACK != 0 {
                        r!(op.rn) = if down { addr } else { base.wrapping_add(size) };
                    }
                    done!();
                }
                // `aux` is the width; `aux2` keeps the monitor's whole address.
                Kind::Ldrex => {
                    let addr = r!(op.rn).wrapping_add(op.imm);
                    r!(op.rd) = match op.aux {
                        1 => u32::from(load!(addr, u8)),
                        2 => u32::from(load!(addr, u16)),
                        _ => load!(addr, u32),
                    };
                    let mask = if op.aux2 != 0 { u32::MAX } else { !3 };
                    self.exclusive_address = Some(addr & mask);
                    done!();
                }
                Kind::Strex => {
                    let addr = r!(op.rn).wrapping_add(op.imm);
                    let mask = if op.aux2 != 0 { u32::MAX } else { !3 };
                    // SIO answers a cycle sooner, granted or not.
                    if addr >> 28 != 2 {
                        refuse!()
                    }
                    let granted = self.exclusive_address == Some(addr & mask);
                    if granted {
                        match op.aux {
                            1 => store!(addr, r!(op.rm), u8),
                            2 => store!(addr, r!(op.rm), u16),
                            _ => store!(addr, r!(op.rm), u32),
                        }
                    }
                    self.exclusive_address = None;
                    r!(op.rd) = u32::from(!granted);
                    done!();
                }

                Kind::B => follow!(u32::from(op.aux)),
                Kind::Bl => {
                    let origin = fast.origins[at - 1];
                    self.regs.set_lr(origin.pc.wrapping_add(4) | 1);
                    follow!(u32::from(op.aux))
                }
                Kind::Bx => {
                    let target = r!(op.rm);
                    if target >> 28 > 2 {
                        refuse!()
                    }
                    go!(target & !1)
                }
                Kind::Blx => {
                    let target = r!(op.rm);
                    if target >> 28 > 2 {
                        refuse!()
                    }
                    self.regs.set_lr(op.imm);
                    go!(target & !1)
                }
                Kind::Cbz => branch_if!(r!(op.rn) == 0),
                Kind::Cbnz => branch_if!(r!(op.rn) != 0),
                Kind::Tbb => {
                    let step = u32::from(load!(r!(op.rn).wrapping_add(r!(op.rm)), u8));
                    go!(op.imm.wrapping_add(step << 1))
                }
                Kind::Tbh => {
                    let step = u32::from(load!(r!(op.rn).wrapping_add(r!(op.rm) << 1), u16));
                    go!(op.imm.wrapping_add(step << 1))
                }
                Kind::Beq => branch_if!(f.z == 0),
                Kind::Bne => branch_if!(f.z != 0),
                Kind::Bcs => branch_if!(f.c != 0),
                Kind::Bcc => branch_if!(f.c == 0),
                Kind::Bmi => branch_if!(f.n >> 31 != 0),
                Kind::Bpl => branch_if!(f.n >> 31 == 0),
                Kind::Bvs => branch_if!(f.v >> 31 != 0),
                Kind::Bvc => branch_if!(f.v >> 31 == 0),
                Kind::Bhi => branch_if!(f.c != 0 && f.z != 0),
                Kind::Bls => branch_if!(f.c == 0 || f.z == 0),
                Kind::Bge => branch_if!((f.n ^ f.v) >> 31 == 0),
                Kind::Blt => branch_if!((f.n ^ f.v) >> 31 != 0),
                Kind::Bgt => branch_if!(f.z != 0 && (f.n ^ f.v) >> 31 == 0),
                Kind::Ble => branch_if!(f.z == 0 || (f.n ^ f.v) >> 31 != 0),
            }
        };

        let after_jump = |jump: Option<usize>| jump.map(|j| fast.origins[j].last_fetch());
        let (pc, last) = match exit {
            Exit::Next(pc) => (pc, Some(pc.wrapping_sub(2))),
            Exit::Target(pc, from) => (pc, after_jump(Some(from))),
            Exit::Before(op) => {
                let origin = fast.origins[op];
                self.it_state = origin.it;
                if origin.pc == fast.origins[entry].pc {
                    // `step` charges the wait state of this fetch itself.
                    let last = after_jump(jump).unwrap_or(bus.last_fetch_addr);
                    cy -= jump_wait(origin.pc, last);
                    (origin.pc, Some(last))
                } else {
                    (origin.pc, Some(origin.pc.wrapping_sub(2)))
                }
            }
        };
        if let Exit::Target(pc, from) = exit {
            cy -= jump_wait(pc, fast.origins[from].last_fetch());
        }
        if let Some(last) = last {
            bus.last_fetch_addr = last;
        }
        self.regs.set_pc(pc);
        self.regs.xpsr = f.store(self.regs.xpsr);
        self.cycles += u64::from(cy);
        self.counters.decode_execute_cycles += u64::from(cy);
        self.counters.sram_writes += stores;
        self.did_write_this_quantum |= stores != 0;
        self.poll.stores = trace;
    }

    /// The largest piece of `addr`'s page that this core may read, or write, as it
    /// may `addr`; empty when `addr` needs [`Self::step`].
    #[cold]
    fn window(&self, bus: &Bus, addr: u32, write: bool) -> Window {
        let page = addr & !(PAGE - 1);
        let (backing, offset, size) = match addr >> 24 {
            0x20 => (Backing::Sram, page & 0x00FF_FFFF, SRAM_SIZE),
            0x00 if !write => (Backing::Rom, page, ROM_SIZE),
            0x10 if !write && bus.flash_loaded => {
                (Backing::Xip, page & 0x00FF_FFFF, bus.memory.flash_size())
            }
            _ => return CLOSED,
        };
        let (mut first, mut end) = (page, page + PAGE);
        if addr - page + offset >= size as u32 {
            return CLOSED;
        }
        end = end.min(page + (size as u32 - offset));
        let mut cut = |edge: u32| {
            if edge <= addr {
                first = first.max(edge);
            } else {
                end = end.min(edge);
            }
        };
        let mpu = if self.secure {
            &self.ppb.mpu_regions
        } else {
            &self.ppb.ns.mpu_regions
        };
        for &(base, limit) in mpu.iter().chain(&self.ppb.sau_regions) {
            cut(base & !0x1F);
            cut((limit | 0x1F).saturating_add(1));
        }
        cut(0x7E00);
        if write {
            for at in (page..page + PAGE).step_by(PIECE as usize) {
                if bus.code_map.piece_has_code(at) {
                    cut(at);
                    cut(at + PIECE);
                }
            }
        }
        let privileged = self.regs.in_handler_mode() || self.regs.control & 1 == 0;
        let access = Access::core(self.id(), self.secure, privileged);
        // SRAM is striped over eight banks, word by word.
        let banks = (0..8).all(|bank| bus.accessctrl.permitted(page + bank * 4, access));
        let mpu_on = self.mpu_on();
        let (readable, writable, _) = self.mpu_access(addr, !self.secure, !privileged);
        let allowed = banks
            && (!mpu_on || if write { writable } else { readable })
            && (self.secure || self.security_attribution(addr).ns)
            && !(write && bus.code_map.piece_has_code(addr));
        if !allowed {
            return CLOSED;
        }
        Window {
            first,
            len: end - first,
            offset: offset + (first - page),
            backing,
        }
    }

    fn mpu_on(&self) -> bool {
        let ctrl = if self.secure {
            self.ppb.mpu_ctrl
        } else {
            self.ppb.ns.mpu_ctrl
        };
        ctrl & 1 != 0
    }

    /// The halfword at `pc`, when this core may execute it.
    fn fetch(&self, bus: &Bus, pc: u32) -> Option<u16> {
        let window = self.window(bus, pc, false);
        let offset = window.find(pc, 2)? as u32;
        let hooked = pc < ROM_HOOK_PC_END
            && (self.rom_call_hooks.iter().any(|(hook, _)| *hook == pc)
                || self.bootrom_reboot_hook_pc_s == Some(pc)
                || self.bootrom_reboot_hook_pc_ns == Some(pc));
        let regions = if self.secure {
            &self.ppb.mpu_regions
        } else {
            &self.ppb.ns.mpu_regions
        };
        let privileged = self.regs.in_handler_mode() || self.regs.control & 1 == 0;
        let (_, _, region) = self.mpu_access(pc, !self.secure, !privileged);
        let never = self.mpu_on() && region.is_some_and(|i| regions[i as usize].0 & 1 != 0);
        let attributed = self.secure || self.fetch_attribution(pc).ns;
        (!hooked && !never && attributed).then(|| match window.backing {
            Backing::Sram => bus.memory.sram_read16(offset),
            Backing::Rom => bus.memory.rom_read16(offset),
            Backing::Xip => bus.memory.xip_read16(offset),
        })
    }

    #[cold]
    fn decode_block(
        &self,
        fast: &mut Fast,
        bus: &mut Bus,
        ctx: usize,
        start: u32,
        key: u32,
    ) -> usize {
        let entry = fast.ops.len();
        let mut pc = start;
        let mut it = 0u8;
        let mut push = |op: Op, origin: Origin| {
            fast.ops.push(op);
            fast.origins.push(origin);
        };
        for count in 0.. {
            let mut origin = Origin {
                pc,
                it,
                wide: false,
            };
            if count >= MAX_BLOCK && it & 0xF == 0 {
                push(Op::new(Kind::Chain, 0).imm(pc), origin);
                break;
            }
            let slow = Op::new(Kind::Slow, 0);
            let Some(hw0) = self.fetch(bus, pc) else {
                push(slow, origin);
                break;
            };
            let wide = hw0 >= 0xE800;
            let hw1 = if wide {
                match self.fetch(bus, pc.wrapping_add(2)) {
                    Some(hw1) => hw1,
                    None => {
                        push(slow, origin);
                        break;
                    }
                }
            } else {
                0
            };
            origin.wide = wide;
            bus.code_map.mark(pc);
            bus.code_map.mark(pc.wrapping_add(2));
            let in_it = it & 0xF != 0;
            if !wide && hw0 & 0xFF00 == 0xBF00 && hw0 & 0xF != 0 && !in_it {
                push(Op::new(Kind::Nop, 1), origin);
                it = hw0 as u8;
                pc = pc.wrapping_add(2);
                continue;
            }
            let op = if wide {
                self.decode32(bus, pc, hw0, hw1)
            } else {
                self.decode16(bus, pc, hw0, in_it)
            };
            // `step` keeps ITSTATE across a jump out of the middle of an IT block.
            let op = if it & 7 != 0 && op.kind.may_jump() {
                slow
            } else {
                op
            };
            if in_it {
                push(Op::new(Kind::Cond, 0).aux(u32::from(it >> 4)), origin);
                it = if it & 7 == 0 {
                    0
                } else {
                    (it & 0xE0) | ((it << 1) & 0x1F)
                };
            }
            push(op, origin);
            let ends = matches!(
                op.kind,
                Kind::B | Kind::Bl | Kind::Bx | Kind::Blx | Kind::Tbb | Kind::Tbh | Kind::LdmPc
            );
            if op.kind == Kind::Slow || (ends && !in_it) {
                // A condition that fails steps over the last operation.
                if in_it {
                    let next = pc.wrapping_add(if wide { 4 } else { 2 });
                    let origin = Origin {
                        pc: next,
                        it,
                        wide: false,
                    };
                    let after = if it & 0xF == 0 {
                        Kind::Chain
                    } else {
                        Kind::Slow
                    };
                    push(Op::new(after, 0).imm(next), origin);
                }
                break;
            }
            pc = pc.wrapping_add(if wide { 4 } else { 2 });
        }
        if fast.code_generation != bus.code_map.generation {
            fast.code_generation = bus.code_map.generation;
            fast.close_writes();
        }
        let _ = ctx;
        fast.map[Fast::slot(key)] = (key, entry as u32);
        entry
    }

    /// A literal load is a constant when the literal cannot change under the block.
    fn literal(&self, bus: &Bus, rt: u16, addr: u32) -> Op {
        let window = self.window(bus, addr, false);
        match (window.find(addr, 4), window.backing) {
            (Some(offset), Backing::Xip) => Op::new(Kind::MovI, 2)
                .d(rt)
                .imm(bus.memory.xip_read32(offset as u32)),
            _ => Op::new(Kind::LdrA, 2).d(rt).imm(addr),
        }
    }

    fn decode16(&self, bus: &Bus, pc: u32, op: u16, in_it: bool) -> Op {
        let slow = Op::new(Kind::Slow, 0);
        let flags = |set: Kind, keep: Kind| if in_it { keep } else { set };
        let low = |shift: u16| (op >> shift) & 7;
        let imm5 = u32::from((op >> 6) & 0x1F);
        let imm8 = u32::from(op & 0xFF);
        let r8 = low(8);
        let read_pc = pc.wrapping_add(4);
        match op >> 11 {
            0b00000 if imm5 == 0 => Op::new(flags(Kind::MovRS, Kind::MovR), 1)
                .d(low(0))
                .m(low(3)),
            0b00000 => Op::new(flags(Kind::LslIS, Kind::LslI), 1)
                .d(low(0))
                .m(low(3))
                .aux(imm5),
            0b00001 | 0b00010 => {
                let kind = if op >> 11 == 1 {
                    flags(Kind::LsrIS, Kind::LsrI)
                } else {
                    flags(Kind::AsrIS, Kind::AsrI)
                };
                let amount = if imm5 == 0 { 32 } else { imm5 };
                Op::new(kind, 1).d(low(0)).m(low(3)).aux(amount)
            }
            0b00011 => {
                let kind = match (op >> 9) & 3 {
                    0 => flags(Kind::AddRS, Kind::AddR),
                    1 => flags(Kind::SubRS, Kind::SubR),
                    2 => flags(Kind::AddIS, Kind::AddI),
                    _ => flags(Kind::SubIS, Kind::SubI),
                };
                let third = low(6);
                Op::new(kind, 1)
                    .d(low(0))
                    .n(low(3))
                    .m(third)
                    .imm(u32::from(third))
            }
            0b00100 => Op::new(flags(Kind::MovIS, Kind::MovI), 1).d(r8).imm(imm8),
            0b00101 => Op::new(Kind::SubIS, 1).d(15).n(r8).imm(imm8),
            0b00110 => Op::new(flags(Kind::AddIS, Kind::AddI), 1)
                .d(r8)
                .n(r8)
                .imm(imm8),
            0b00111 => Op::new(flags(Kind::SubIS, Kind::SubI), 1)
                .d(r8)
                .n(r8)
                .imm(imm8),
            0b01000 if op & (1 << 10) == 0 => {
                let (rd, rm) = (low(0), low(3));
                let of = |kind| Op::new(kind, 1).d(rd).n(rd).m(rm);
                match (op >> 6) & 0xF {
                    0x0 => of(flags(Kind::AndRS, Kind::AndR)),
                    0x1 => of(flags(Kind::EorRS, Kind::EorR)),
                    0x2 => of(flags(Kind::ShiftS, Kind::Shift)).aux(0),
                    0x3 => of(flags(Kind::ShiftS, Kind::Shift)).aux(1),
                    0x4 => of(flags(Kind::ShiftS, Kind::Shift)).aux(2),
                    0x5 => of(flags(Kind::AdcRS, Kind::AdcR)),
                    0x6 => of(flags(Kind::SbcRS, Kind::SbcR)),
                    0x7 => of(flags(Kind::ShiftS, Kind::Shift)).aux(3),
                    0x8 => of(Kind::AndRS).d(15),
                    0x9 => of(flags(Kind::RsbIS, Kind::RsbI)).n(rm),
                    0xA => of(Kind::SubRS).d(15),
                    0xB => of(Kind::AddRS).d(15),
                    0xC => of(flags(Kind::OrrRS, Kind::OrrR)),
                    0xD => Op::new(flags(Kind::MulS, Kind::Mul), 2).d(rd).n(rd).m(rm),
                    0xE => of(flags(Kind::BicRS, Kind::BicR)),
                    _ => of(flags(Kind::MvnRS, Kind::MvnR)),
                }
            }
            0b01000 => {
                let rd = (op >> 4) & 8 | op & 7;
                let rm = (op >> 3) & 15;
                match (op >> 8) & 3 {
                    0 if rd == 15 => slow,
                    0 if rm == 15 => Op::new(Kind::AddI, 1).d(rd).n(rd).imm(read_pc),
                    0 => Op::new(Kind::AddR, 1).d(rd).n(rd).m(rm),
                    1 if rd == 15 || rm == 15 => slow,
                    1 => Op::new(Kind::SubRS, 1).d(15).n(rd).m(rm),
                    2 if rm == 15 && rd != 15 => Op::new(Kind::MovI, 1).d(rd).imm(read_pc),
                    2 if rd == 15 && rm != 15 => Op::new(Kind::Bx, 3).m(rm),
                    2 if rd != 15 => Op::new(Kind::MovR, 1).d(rd).m(rm),
                    // BXNS and BLXNS change the security state.
                    3 if op & 4 == 0 && rm != 15 => {
                        if op & 0x80 != 0 {
                            Op::new(Kind::Blx, 1).m(rm).imm(pc.wrapping_add(2) | 1)
                        } else {
                            Op::new(Kind::Bx, 1).m(rm)
                        }
                    }
                    _ => slow,
                }
            }
            0b01001 => self.literal(bus, r8, (read_pc & !3).wrapping_add(imm8 << 2)),
            0b01010 | 0b01011 => {
                let kind = match (op >> 9) & 7 {
                    0 => Kind::StrR,
                    1 => Kind::StrhR,
                    2 => Kind::StrbR,
                    3 => Kind::LdrsbR,
                    4 => Kind::LdrR,
                    5 => Kind::LdrhR,
                    6 => Kind::LdrbR,
                    _ => Kind::LdrshR,
                };
                Op::new(kind, 2).d(low(0)).n(low(3)).m(low(6))
            }
            0b01100 => Op::new(Kind::StrI, 2).d(low(0)).n(low(3)).imm(imm5 << 2),
            0b01101 => Op::new(Kind::LdrI, 2).d(low(0)).n(low(3)).imm(imm5 << 2),
            0b01110 => Op::new(Kind::StrbI, 2).d(low(0)).n(low(3)).imm(imm5),
            0b01111 => Op::new(Kind::LdrbI, 2).d(low(0)).n(low(3)).imm(imm5),
            0b10000 => Op::new(Kind::StrhI, 2).d(low(0)).n(low(3)).imm(imm5 << 1),
            0b10001 => Op::new(Kind::LdrhI, 2).d(low(0)).n(low(3)).imm(imm5 << 1),
            0b10010 => Op::new(Kind::StrI, 2).d(r8).n(13).imm(imm8 << 2),
            0b10011 => Op::new(Kind::LdrI, 2).d(r8).n(13).imm(imm8 << 2),
            0b10100 => Op::new(Kind::MovI, 1)
                .d(r8)
                .imm((read_pc & !3).wrapping_add(imm8 << 2)),
            0b10101 => Op::new(Kind::AddI, 1).d(r8).n(13).imm(imm8 << 2),
            0b10110 | 0b10111 => self.decode16_misc(pc, op, in_it),
            0b11000 | 0b11001 => {
                let load = op & (1 << 11) != 0;
                let back = !load || imm8 & (1 << r8) == 0;
                multiple(load, r8, imm8, false, back)
            }
            0b11010 | 0b11011 => {
                let cond = (op >> 8) & 0xF;
                let target = read_pc.wrapping_add(sign_extend(imm8 << 1, 9));
                match BRANCHES.get(usize::from(cond)) {
                    Some(&kind) => jump(kind, 1, 1, target, pc),
                    None => slow,
                }
            }
            0b11100 => {
                let offset = sign_extend(u32::from(op & 0x7FF) << 1, 12);
                let cycles = match offset as i32 {
                    0.. => 1,
                    -256..=-1 => 3,
                    _ => 5,
                };
                jump(
                    Kind::B,
                    cycles,
                    cycles.into(),
                    read_pc.wrapping_add(offset),
                    pc,
                )
            }
            _ => slow,
        }
    }

    fn decode16_misc(&self, pc: u32, op: u16, in_it: bool) -> Op {
        let slow = Op::new(Kind::Slow, 0);
        let (rd, rm) = (op & 7, (op >> 3) & 7);
        match (op >> 8) & 0xF {
            0b0000 => {
                let offset = u32::from(op & 0x7F) << 2;
                let kind = if op & 0x80 == 0 {
                    Kind::AddI
                } else {
                    Kind::SubI
                };
                Op::new(kind, 1).d(13).n(13).imm(offset)
            }
            0b0010 => {
                let kind = match (op >> 6) & 3 {
                    0 => Kind::Sxth,
                    1 => Kind::Sxtb,
                    2 => Kind::Uxth,
                    _ => Kind::Uxtb,
                };
                Op::new(kind, 1).d(rd).m(rm)
            }
            0b0100 | 0b0101 => {
                let list = u32::from(op & 0xFF) | u32::from(op >> 8 & 1) << 14;
                multiple(false, 13, list, true, true)
            }
            0b1100 | 0b1101 => {
                let list = u32::from(op & 0xFF) | u32::from(op >> 8 & 1) << 15;
                multiple(true, 13, list, false, true)
            }
            // CPSID only raises the priority: nothing pending gets in.
            0b0110 if op & 0x12 == 0x10 => Op::new(Kind::Pure16, 0).imm(u32::from(op)),
            0b1010 => match (op >> 6) & 3 {
                0 => Op::new(Kind::Rev, 1).d(rd).m(rm),
                1 => Op::new(Kind::Rev16, 1).d(rd).m(rm),
                3 => Op::new(Kind::Revsh, 1).d(rd).m(rm),
                _ => slow,
            },
            0b1111 if matches!(op & 0xFF, 0x00 | 0x10) => Op::new(Kind::Nop, 1),
            misc if misc & 5 == 1 && !in_it => {
                let offset = u32::from(op >> 9 & 1) << 6 | u32::from(op >> 3 & 0x1F) << 1;
                let kind = if op & (1 << 11) != 0 {
                    Kind::Cbnz
                } else {
                    Kind::Cbz
                };
                let target = pc.wrapping_add(4).wrapping_add(offset);
                jump(kind, 1, 2, target, pc).n(rd)
            }
            _ => slow,
        }
    }

    fn decode32(&self, bus: &Bus, pc: u32, hw0: u16, hw1: u16) -> Op {
        let op2 = (hw0 >> 4) & 0x7F;
        match (hw0 >> 11) & 3 {
            1 => match op2 >> 5 {
                0 if op2 & 4 == 0 => decode_multiple(hw0, hw1),
                0 => decode_dual(pc, hw0, hw1),
                1 => decode_shifted_register(hw0, hw1),
                _ => Op::new(Kind::Slow, 0),
            },
            2 if hw1 & 0x8000 != 0 => decode_branch(pc, hw0, hw1),
            2 if op2 & 0x20 == 0 => decode_modified_immediate(hw0, hw1),
            2 => decode_plain_immediate(pc, hw0, hw1),
            3 if op2 & 0x40 != 0 => Op::new(Kind::Slow, 0),
            3 if op2 & 0x20 == 0 => self.decode_single(bus, pc, hw0, hw1),
            3 if op2 & 0x10 == 0 => decode_register(hw0, hw1),
            3 if op2 & 0x08 == 0 => decode_multiply(hw0, hw1),
            3 => decode_long_multiply(hw0, hw1),
            _ => Op::new(Kind::Slow, 0),
        }
    }

    fn decode_single(&self, bus: &Bus, pc: u32, hw0: u16, hw1: u16) -> Op {
        let slow = Op::new(Kind::Slow, 0);
        let size = (hw0 >> 5) & 3;
        let load = hw0 & 0x10 != 0;
        let signed = hw0 & 0x100 != 0;
        let (rn, rt) = (hw0 & 15, hw1 >> 12);
        if load && rt == 15 && size != 2 {
            return Op::new(Kind::Nop, 1);
        }
        let access = match (size, signed, load) {
            (0, false, true) => INDEX_LDRB,
            (1, false, true) => INDEX_LDRH,
            (2, false, true) => INDEX_LDR,
            (0, true, true) => INDEX_LDRSB,
            (1, true, true) => INDEX_LDRSH,
            (0, false, false) => INDEX_STRB,
            (1, false, false) => INDEX_STRH,
            (2, false, false) => INDEX_STR,
            _ => return slow,
        };
        if rt == 15 {
            return slow;
        }
        let imm12 = u32::from(hw1 & 0xFFF);
        if rn == 15 {
            let base = pc.wrapping_add(4) & !3;
            let addr = if hw0 & 0x80 != 0 {
                base.wrapping_add(imm12)
            } else {
                base.wrapping_sub(imm12)
            };
            return if access == INDEX_LDR {
                self.literal(bus, rt, addr)
            } else {
                slow
            };
        }
        const IMMEDIATE: [Kind; 8] = [
            Kind::LdrI,
            Kind::LdrhI,
            Kind::LdrbI,
            Kind::LdrshI,
            Kind::LdrsbI,
            Kind::StrI,
            Kind::StrhI,
            Kind::StrbI,
        ];
        const REGISTER: [Kind; 8] = [
            Kind::LdrR,
            Kind::LdrhR,
            Kind::LdrbR,
            Kind::LdrshR,
            Kind::LdrsbR,
            Kind::StrR,
            Kind::StrhR,
            Kind::StrbR,
        ];
        let at = usize::from(access) & 7;
        if hw0 & 0x80 != 0 {
            return Op::new(IMMEDIATE[at], 2).d(rt).n(rn).imm(imm12);
        }
        if hw1 & 0x800 != 0 {
            let imm8 = u32::from(hw1 & 0xFF);
            let offset = if hw1 & 0x200 != 0 {
                imm8
            } else {
                imm8.wrapping_neg()
            };
            let before = hw1 & 0x400 != 0;
            return if hw1 & 0x100 != 0 || !before {
                Op::new(Kind::Index, 2)
                    .d(rt)
                    .n(rn)
                    .imm(offset)
                    .aux(u32::from(access))
                    .aux2(u32::from(before))
            } else {
                Op::new(IMMEDIATE[at], 2).d(rt).n(rn).imm(offset)
            };
        }
        let rm = hw1 & 15;
        if rm == 15 {
            return slow;
        }
        Op::new(REGISTER[at], 2)
            .d(rt)
            .n(rn)
            .m(rm)
            .aux(u32::from(hw1 >> 4 & 3))
    }
}

const INDEX_LDR: u8 = 0;
const INDEX_LDRH: u8 = 1;
const INDEX_LDRB: u8 = 2;
const INDEX_LDRSH: u8 = 3;
const INDEX_LDRSB: u8 = 4;
const INDEX_STR: u8 = 5;
const INDEX_STRH: u8 = 6;
const INDEX_STRB: u8 = 7;
const MULTIPLE_DOWN: u8 = 1;
const MULTIPLE_WRITE_BACK: u8 = 2;

/// A branch at `pc` (`last` is its last halfword) with its cycles when it falls
/// through and when it is taken.
fn jump(kind: Kind, not_taken: u8, taken: u32, target: u32, last: u32) -> Op {
    Op::new(kind, not_taken)
        .imm(target)
        .aux(taken + jump_wait(target, last))
}

fn multiple(load: bool, rn: u16, list: u32, down: bool, write_back: bool) -> Op {
    let count = list.count_ones();
    let pc = list >> 15 != 0;
    if count == 0 || (pc && !load) {
        return Op::new(Kind::Slow, 0);
    }
    let kind = match (load, pc) {
        (true, true) => Kind::LdmPc,
        (true, false) => Kind::Ldm,
        _ => Kind::Stm,
    };
    let modes =
        if down { MULTIPLE_DOWN } else { 0 } | if write_back { MULTIPLE_WRITE_BACK } else { 0 };
    Op::new(kind, 1 + count as u8 + if pc { 3 } else { 0 })
        .n(rn)
        .imm(list)
        .aux(count * 4)
        .aux2(u32::from(modes))
}

fn decode_multiple(hw0: u16, hw1: u16) -> Op {
    let load = hw0 & 0x10 != 0;
    let rn = hw0 & 15;
    let list = u32::from(hw1);
    let back = hw0 & 0x20 != 0 && (!load || list & (1 << rn) == 0);
    match (hw0 >> 7) & 3 {
        _ if rn == 15 => Op::new(Kind::Slow, 0),
        1 => multiple(load, rn, list, false, back),
        2 => multiple(load, rn, list, true, back),
        _ => Op::new(Kind::Slow, 0),
    }
}

fn decode_dual(pc: u32, hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let rn = hw0 & 15;
    let rt = hw1 >> 12;
    let imm8 = u32::from(hw1 & 0xFF) << 2;
    let load = hw0 & 0x10 != 0;
    if hw0 == 0xE97F || rn == 15 {
        return slow;
    }
    match hw0 & 0xFFF0 {
        0xE8D0 if rt == 15 && hw1 & 0xE0 == 0 => {
            let rm = hw1 & 15;
            if rm == 15 {
                return slow;
            }
            let kind = if hw1 & 0x10 != 0 {
                Kind::Tbh
            } else {
                Kind::Tbb
            };
            return Op::new(kind, 4).n(rn).m(rm).imm(pc.wrapping_add(4));
        }
        0xE850 if rt != 15 => return Op::new(Kind::Ldrex, 2).d(rt).n(rn).imm(imm8).aux2(1),
        0xE840 if rt != 15 && hw1 >> 8 & 15 != 15 => {
            return Op::new(Kind::Strex, 2)
                .d(hw1 >> 8)
                .n(rn)
                .m(rt)
                .imm(imm8)
                .aux2(1);
        }
        0xE850 | 0xE840 => return slow,
        0xE8C0 | 0xE8D0 => {
            let width = match hw1 >> 4 & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return slow,
            };
            if rt == 15 || hw1 >> 8 & 15 != 15 {
                return slow;
            }
            let exclusive = hw1 & 0x40 != 0;
            // LDA* and STL* have op3 bit 3 set; LDREXB/H and STREXB/H do not.
            if hw1 & 0x80 == 0 && (!exclusive || width == 4) {
                return slow;
            }
            if load && hw1 & 0x80 == 0 && hw1 & 15 != 15 {
                return slow;
            }
            if exclusive {
                return if load {
                    Op::new(Kind::Ldrex, 2).d(rt).n(rn).aux(width)
                } else if hw1 & 15 == 15 {
                    slow
                } else {
                    Op::new(Kind::Strex, 2).d(hw1).n(rn).m(rt).aux(width)
                };
            }
            let kind = match (load, width) {
                (true, 1) => Kind::LdrbI,
                (true, 2) => Kind::LdrhI,
                (true, _) => Kind::LdrI,
                (false, 1) => Kind::StrbI,
                (false, 2) => Kind::StrhI,
                (false, _) => Kind::StrI,
            };
            return Op::new(kind, 2).d(rt).n(rn);
        }
        _ => {}
    }
    let rt2 = hw1 >> 8 & 15;
    if rt == 15 || rt2 == 15 {
        return slow;
    }
    let offset = if hw0 & 0x80 != 0 {
        imm8
    } else {
        imm8.wrapping_neg()
    };
    Op::new(if load { Kind::Ldrd } else { Kind::Strd }, 3)
        .d(rt)
        .n(rn)
        .m(rt2)
        .imm(offset)
        .aux(u32::from(hw0 >> 8 & 1))
        .aux2(u32::from(hw0 >> 5 & 1))
}

/// `[AndI, AndIS, ...]` for a data-processing opcode.
fn data_processing(op: u16) -> Option<[Kind; 6]> {
    use Kind::*;
    Some(match op {
        0b0000 => [AndI, AndIS, AndR, AndRS, AndX, AndXS],
        0b0001 => [BicI, BicIS, BicR, BicRS, BicX, BicXS],
        0b0010 => [OrrI, OrrIS, OrrR, OrrRS, OrrX, OrrXS],
        0b0011 => [OrnI, OrnIS, OrnR, OrnRS, OrnX, OrnXS],
        0b0100 => [EorI, EorIS, EorR, EorRS, EorX, EorXS],
        0b1000 => [AddI, AddIS, AddR, AddRS, AddX, AddXS],
        0b1010 => [AdcI, AdcIS, AdcR, AdcRS, AdcX, AdcXS],
        0b1011 => [SbcI, SbcIS, SbcR, SbcRS, SbcX, SbcXS],
        0b1101 => [SubI, SubIS, SubR, SubRS, SubX, SubXS],
        0b1110 => [RsbI, RsbIS, RsbR, RsbRS, RsbX, RsbXS],
        _ => return None,
    })
}

/// Rd = PC discards the result, for the opcodes that have a compare form.
fn is_compare(op: u16, rd: u16, sets: bool) -> bool {
    rd == 15 && sets && matches!(op, 0b0000 | 0b0100 | 0b1000 | 0b1101)
}

fn pure32(hw0: u16, hw1: u16) -> Op {
    Op::new(Kind::Pure32, 0).imm(u32::from(hw0) << 16 | u32::from(hw1))
}

fn decode_shifted_register(hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let op = hw0 >> 5 & 15;
    let sets = hw0 & 0x10 != 0;
    let (rn, rd, rm) = (hw0 & 15, hw1 >> 8 & 15, hw1 & 15);
    let kind = hw1 >> 4 & 3;
    let amount = u32::from((hw1 >> 12 & 7) << 2 | hw1 >> 6 & 3);
    let compare = is_compare(op, rd, sets);
    if rm == 15 || (rd == 15 && !compare) {
        return slow;
    }
    if op == 0b0110 {
        return if rn == 15 || sets || kind & 1 != 0 {
            slow
        } else {
            pure32(hw0, hw1)
        };
    }
    let Some(forms) = data_processing(op) else {
        return slow;
    };
    if rn == 15 {
        let pick = |plain, flags| if sets { flags } else { plain };
        let (shift, amount) = match (kind, amount) {
            (0, 0) if op == 0b0010 => (pick(Kind::MovR, Kind::MovRS), 0),
            (0, 0) if op == 0b0011 => (pick(Kind::MvnR, Kind::MvnRS), 0),
            _ if op == 0b0011 => return pure32(hw0, hw1),
            _ if op != 0b0010 => return slow,
            (0, n) => (pick(Kind::LslI, Kind::LslIS), n),
            (1, n) => (pick(Kind::LsrI, Kind::LsrIS), if n == 0 { 32 } else { n }),
            (2, n) => (pick(Kind::AsrI, Kind::AsrIS), if n == 0 { 32 } else { n }),
            (_, 0) => return pure32(hw0, hw1),
            (_, n) => (pick(Kind::RorI, Kind::RorIS), n),
        };
        return Op::new(shift, 1).d(rd).m(rm).aux(amount);
    }
    let plain = kind == 0 && amount == 0;
    let form = if plain { 2 } else { 4 } + usize::from(sets);
    let cycles = if kind == 0 && amount <= 2 { 1 } else { 2 };
    Op::new(forms[form], cycles)
        .d(rd)
        .n(rn)
        .m(rm)
        .aux(amount)
        .aux2(u32::from(kind))
}

fn decode_modified_immediate(hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let op = hw0 >> 5 & 15;
    let sets = hw0 & 0x10 != 0;
    let (rn, rd) = (hw0 & 15, hw1 >> 8 & 15);
    let imm12 = extract_imm12(hw0, hw1);
    let (imm, carry) = thumb_expand_imm_c(imm12, false);
    let rotated = imm12 >> 10 & 3 != 0;
    let cycles = if rotated { 2 } else { 1 };
    // C stays, or takes the immediate's top bit.
    let rule = if rotated { 1 + u32::from(carry) } else { 0 };
    if rd == 15 && !is_compare(op, rd, sets) {
        return slow;
    }
    let Some(forms) = data_processing(op) else {
        return slow;
    };
    if rn == 15 {
        let kind = if sets { Kind::MovIS } else { Kind::MovI };
        return match op {
            0b0010 => Op::new(kind, cycles).d(rd).imm(imm).aux(rule),
            0b0011 => Op::new(kind, cycles).d(rd).imm(!imm).aux(rule),
            _ => slow,
        };
    }
    Op::new(forms[usize::from(sets)], cycles)
        .d(rd)
        .n(rn)
        .imm(imm)
        .aux(rule)
}

fn decode_plain_immediate(pc: u32, hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let (rn, rd) = (hw0 & 15, hw1 >> 8 & 15);
    let imm12 = extract_imm12(hw0, hw1);
    let imm16 = u32::from(rn) << 12 | imm12;
    let lsb = u32::from((hw1 >> 12 & 7) << 2 | hw1 >> 6 & 3);
    let low = u32::from(hw1 & 0x1F);
    let mask = |width: u32| ((1u64 << width) - 1) as u32;
    let base = pc.wrapping_add(4) & !3;
    if rd == 15 {
        return slow;
    }
    match hw0 >> 4 & 0x1F {
        0b00000 if rn == 15 => Op::new(Kind::MovI, 1).d(rd).imm(base.wrapping_add(imm12)),
        0b00000 => Op::new(Kind::AddI, 1).d(rd).n(rn).imm(imm12),
        0b01010 if rn == 15 => Op::new(Kind::MovI, 1).d(rd).imm(base.wrapping_sub(imm12)),
        0b01010 => Op::new(Kind::SubI, 1).d(rd).n(rn).imm(imm12),
        0b00100 => Op::new(Kind::MovI, 1).d(rd).imm(imm16),
        0b01100 => Op::new(Kind::Movt, 1).d(rd).imm(imm16 << 16),
        0b10110 if low < lsb => slow,
        0b10110 if rn == 15 => {
            let field = mask(low - lsb + 1) << lsb;
            Op::new(Kind::BicI, 1).d(rd).n(rd).imm(field)
        }
        0b10110 => Op::new(Kind::Bfi, 1)
            .d(rd)
            .n(rn)
            .imm(mask(low - lsb + 1) << lsb)
            .aux(lsb),
        _ if rn == 15 => slow,
        0b11100 => Op::new(Kind::Ubfx, 1)
            .d(rd)
            .n(rn)
            .imm(mask(low + 1))
            .aux(lsb),
        0b10100 => Op::new(Kind::Sbfx, 1)
            .d(rd)
            .n(rn)
            .imm(mask(low + 1))
            .aux(lsb)
            .aux2(low + 1),
        0b10000 | 0b10010 | 0b11000 | 0b11010 => pure32(hw0, hw1),
        _ => slow,
    }
}

fn decode_branch(pc: u32, hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let last = pc.wrapping_add(2);
    let read_pc = pc.wrapping_add(4);
    let bit = |half: u16, at: u16| u32::from(half >> at & 1);
    let (s, j1, j2) = (bit(hw0, 10), bit(hw1, 13), bit(hw1, 11));
    let imm11 = u32::from(hw1 & 0x7FF) << 1;
    if hw1 & 0x5000 != 0 {
        let imm = s << 24
            | (j1 ^ s ^ 1) << 23
            | (j2 ^ s ^ 1) << 22
            | u32::from(hw0 & 0x3FF) << 12
            | imm11;
        let target = read_pc.wrapping_add(sign_extend(imm, 25));
        let kind = if hw1 & 0x4000 != 0 { Kind::Bl } else { Kind::B };
        return jump(kind, 1, 1, target, last);
    }
    if hw0 >> 6 & 0xE != 0xE {
        let imm = s << 20 | j2 << 19 | j1 << 18 | u32::from(hw0 & 0x3F) << 12 | imm11;
        let target = read_pc.wrapping_add(sign_extend(imm, 21));
        return match BRANCHES.get(usize::from(hw0 >> 6 & 15)) {
            Some(&kind) => jump(kind, 1, 1, target, last),
            None => slow,
        };
    }
    match hw0 {
        0xF3AF if matches!(hw1 & 0xFF, 0 | 1) => Op::new(Kind::Nop, 1),
        0xF3BF if matches!(hw1 >> 4 & 15, 4 | 5) => Op::new(Kind::Nop, 1),
        // MRS only reads.
        _ if matches!(hw0 >> 4 & 0x7F, 0x3E | 0x3F) && hw1 >> 8 & 15 != 15 => pure32(hw0, hw1),
        _ => slow,
    }
}

fn decode_register(hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let (rn, rd, rm) = (hw0 & 15, hw1 >> 8 & 15, hw1 & 15);
    if rd == 15 || rm == 15 {
        return slow;
    }
    if hw0 & 0x80 != 0 {
        if hw1 & 0x80 == 0 {
            return if rn == 15 { slow } else { pure32(hw0, hw1) };
        }
        if hw0 & 0x10 == 0 {
            let known = matches!((hw0 >> 5 & 3, hw1 >> 4 & 3), (0, _) | (1, 0));
            return if known && rn != 15 {
                pure32(hw0, hw1)
            } else {
                slow
            };
        }
        let kind = match (hw0 >> 5 & 3, hw1 >> 4 & 3) {
            (0, 0) => Kind::Rev,
            (0, 1) => Kind::Rev16,
            (0, 2) => Kind::Rbit,
            (0, 3) => Kind::Revsh,
            (1, 0) => Kind::Clz,
            _ => return slow,
        };
        return Op::new(kind, 1).d(rd).m(rm);
    }
    if hw1 & 0x80 != 0 {
        let extend = hw0 >> 4 & 7;
        if extend > 5 {
            return slow;
        }
        let kind = match extend {
            0 => Kind::Sxth,
            1 => Kind::Uxth,
            4 => Kind::Sxtb,
            5 => Kind::Uxtb,
            _ => return pure32(hw0, hw1),
        };
        if rn != 15 {
            return pure32(hw0, hw1);
        }
        let turn = u32::from(hw1 >> 4 & 3) * 8;
        return Op::new(kind, 1).d(rd).m(rm).aux(turn);
    }
    if rn == 15 {
        return slow;
    }
    let kind = if hw0 & 0x10 != 0 {
        Kind::ShiftS
    } else {
        Kind::Shift
    };
    Op::new(kind, 1)
        .d(rd)
        .n(rn)
        .m(rm)
        .aux(u32::from(hw0 >> 5 & 3))
}

fn decode_multiply(hw0: u16, hw1: u16) -> Op {
    let (rn, ra, rd, rm) = (hw0 & 15, hw1 >> 12, hw1 >> 8 & 15, hw1 & 15);
    if rn == 15 || rd == 15 || rm == 15 {
        return Op::new(Kind::Slow, 0);
    }
    let of = |kind| Op::new(kind, 2).d(rd).n(rn).m(rm).aux(u32::from(ra));
    match (hw0 >> 4 & 7, hw1 >> 4 & 3) {
        (0, 0) if ra == 15 => of(Kind::Mul),
        (0, 0) => of(Kind::Mla),
        (0, 1) if ra != 15 => of(Kind::Mls),
        (0, _) => Op::new(Kind::Slow, 0),
        (6, _) if ra == 15 => Op::new(Kind::Slow, 0),
        _ => pure32(hw0, hw1),
    }
}

fn decode_long_multiply(hw0: u16, hw1: u16) -> Op {
    let slow = Op::new(Kind::Slow, 0);
    let (rn, lo, hi, rm) = (hw0 & 15, hw1 >> 12, hw1 >> 8 & 15, hw1 & 15);
    if rn == 15 || hi == 15 || rm == 15 {
        return slow;
    }
    let kind = match (hw0 >> 4 & 7, hw1 >> 4 & 15) {
        (1, 15) => return Op::new(Kind::Sdiv, 0).d(hi).n(rn).m(rm),
        (3, 15) => return Op::new(Kind::Udiv, 0).d(hi).n(rn).m(rm),
        _ if lo == 15 => return slow,
        (0, 0) => Kind::Smull,
        (2, 0) => Kind::Umull,
        (4, 0) => Kind::Smlal,
        (6, 0) => Kind::Umlal,
        (6, 6) => Kind::Umaal,
        (4, 8..=13) | (5, 12 | 13) => return pure32(hw0, hw1),
        _ => return slow,
    };
    Op::new(kind, 2).d(lo).n(rn).m(rm).aux(u32::from(hi))
}

/// LSL, LSR, ASR or ROR by a register's low byte, with the carry it leaves.
#[inline(always)]
fn shift_by_register(v: u32, by: u32, kind: u8, carry: u32) -> (u32, u32) {
    let n = by & 0xFF;
    if n == 0 {
        return (v, carry);
    }
    match kind {
        0 if n < 32 => (v << n, (v >> (32 - n)) & 1),
        0 => (0, if n == 32 { v & 1 } else { 0 }),
        1 if n < 32 => (v >> n, (v >> (n - 1)) & 1),
        1 => (0, if n == 32 { v >> 31 } else { 0 }),
        2 => {
            let n = n.min(32);
            let wide = i64::from(v as i32);
            ((wide >> n) as u32, ((wide >> (n - 1)) & 1) as u32)
        }
        _ => {
            let r = v.rotate_right(n & 31);
            (r, r >> 31)
        }
    }
}

fn division_cycles(dividend: u32, divisor: u32) -> u32 {
    let bits = 32 - dividend.leading_zeros();
    match (divisor, bits) {
        (0, _) => 1,
        (_, ..=20) => 5,
        _ => 5 + (bits - 20) * 7 / 11,
    }
}

#[cfg(test)]
#[path = "fast_tests.rs"]
mod tests;
