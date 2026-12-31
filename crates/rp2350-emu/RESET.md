<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RP2350 reset and exception experiments

The serial Arm model uses the [RP2350 datasheet](https://datasheets.raspberrypi.com/rp2350/rp2350-datasheet.pdf)
(DS-3 numbering below). The table describes the explicit experiment API.
Calling `Emulator::reset` alone still uses the original warm-start path.
`Cause::domains` separates reset cause from the state selected by a
host. `Bus::restore_scratch` transfers the built-in registers only.
A mount owns its own register state. For soft watchdog experiments
`domains_with_wdsel` resolves the OTP stage from bit 1 of PSM.WDSEL
(Table 564). With no selection the state remains unknown. This choice
does not resolve the ordering of an in-progress programming pulse.

The serial observer reports a separate `Mmio` completion after a mount
handles a transaction. It includes the effective master, privilege,
security, address, width, direction and device fault. An ACCESSCTRL
denial before dispatch has no device completion. Ticks have no issuer.
No register values are recorded.

| Domain | Power on | Soft watchdog | SYSRESETREQ on CPU 0 | Reset CPU 1 | POWMAN resets PSM | Core power down |
| --- | --- | --- | --- | --- | --- | --- |
| Watchdog reason, Table 1361 | 0 | 1 timer or 2 force | 0 | retain | 0 | 0 |
| Watchdog scratch, Tables 560 and 1362 | clear | retain | retain | retain | clear | clear |
| AON scratch and BOOT, Tables 554–555 and 560 | clear | retain | retain | retain | retain | retain |
| POWMAN BOOTDIS, §7.2 | clear | retain | retain | retain | latch | retain |
| OTP BOOTDIS, OTP register 0x160 | clear | retain | retain | retain | retain | latch |
| OTP software locks, Table 1452 | reload | depends on WDSEL | retain | retain | reload | reload |
| OTP controller and entered keys | clear | depends on WDSEL | retain | retain | clear | clear |
| BOOTRAM locks, §7.4 and BOOTRAM 0x800–0x828 | clear | depends on WDSEL | retain | retain | clear | clear |
| BOOTRAM data and SRAM0–9, Tables 560 and 564 | fresh | unknown | retain | retain | unknown | unknown |
| CPU state, §7.4 | both reset | both reset in this profile | CPU 0 | CPU 1 | both reset | both reset |

Fresh memory is zero-filled for repeatability. Physical power-up values are
unspecified. The two BOOTDIS events can be applied separately. Each
latch ORs NEXT into NOW and clears NEXT. A combined power sequence needs
an explicit ordering assumption. Soft watchdog denotes the selected
system reset, distinct from chip-level watchdog sources in Table 560.
Debug SYSRESETREQ represents a local warm reset experiment. The model
does not reconstruct a debugger session or every intermediate PSM state.

## Interrupts

The per-processor EPPB mask words at `0xe0080000` and `0xe0080004`
implement 32 and 20 bits (DS-3 Tables 369–370). Sources 46–51 have no
peripheral wires. ISPR writes and ICSR software requests stay distinct.
A wire can pend NMI without an enabled NVIC line. SIO supplies sampled
levels. Other devices use assertion pulses. RCP reports integrity
failure separately. The pending indication survives source deassertion
until acknowledgement. The model treats the mask words as Secure-only.
Confirm access attribution, pulse timing, simultaneous transitions and
reset effects on each chip revision. Threaded delivery remains unqualified.

## Independent FP control

From `tests/` with GNU Arm binutils and QEMU 11.0.3, repeat for MODE
0 through 4, using a fresh temporary output directory.

```sh
arm-none-eabi-as -mcpu=cortex-m33 -mthumb --defsym MODE=0 lazy_fp.s -o "$out/fp.o"
arm-none-eabi-ld -T lazy_fp.ld "$out/fp.o" -o "$out/fp.elf"
qemu-system-arm -machine mps2-an505 -nodefaults -nic none -monitor none \
  -serial stdio -display none -no-reboot -kernel "$out/fp.elf"
```

UART emits six hexadecimal words. They encode EXC_RETURN, initial LSPACT,
entry SP minus final SP (or CFSR on fault), CONTROL, LSPACT and IPSR.
Only CONTROL.FPCA is compared across implementations.

| MODE | EXC_RETURN | Initial LSPACT | Delta or CFSR | FPCA | Final LSPACT | IPSR |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | fffffff9 | 0 | −72 | 1 | 0 | 0 |
| 1 | ffffffe9 | 1 | 72 | 0 | 1 | 0 |
| 2 | fffffff9 | 0 | 0 | 0 | 0 | 0 |
| 3 | ffffffe9 | 1 | 0 | 1 | 0 | 0 |
| 4 | fffffff9 | 0 | 0x40000 | 0 | 0 | 6 |

The final case checks INVPC. This Cortex-M33 reference supplies no
RP2350 timing or silicon evidence.

## Observation boundary

`Bus::start_observing` selects serial instruction stepping. The ordinary
decode cache remains active. Optimized block execution and wait skipping
are disabled during observation. Counters start at one for each session.
The callback must return false on every dropped event. Reject gaps, any
nonzero dropped count and any unclassified fetch. Events contain no bus
data. Reads and writes describe attempts after CPU access checks, including
PPB and mounted MMIO. Vector and return records describe transfers. Tail
chaining can produce several vectors without a matching unstack each time.
Security changes compare successive instruction fetches on one processor.
DMA is labeled by channel. A flash event covers an actual backing update.
XIP offsets describe the modeled mapping. QMI register write addresses
alone cannot reconstruct a hardware remap, cache hit or physical flash bus.
Direct host memory edits, blocked accesses, hardware timing, Hazard3 and
threaded workers are outside this ledger. A serial trace covers one schedule.
