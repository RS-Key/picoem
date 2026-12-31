/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */
.syntax unified
.cpu cortex-m33
.fpu fpv5-sp-d16
.thumb
.section .entry,"ax",%progbits
.global vectors
vectors:
.word 0x103ff000, reset, fail, fail, fail, fail, fail, fail
.word 0,0,0,svc,fail,0,fail,fail
.thumb_func
reset:
ldr r0, =0xe000ed88
ldr r1, =0x00f00000
str r1, [r0]
ldr r0, =0xe000ef34
ldr r1, =0xc0000000
str r1, [r0]
ldr r0, =0xe000ed24
ldr r1, =0x70000
str r1, [r0]
dsb
isb
.if (MODE & 1)
vmov.f32 s0, #1.0
.endif
mov r8, sp
movs r9, #0
movs r10, #0
svc 0
mov r0, sp
sub r0, r8, r0
mrs r1, control
ldr r2, =0xe000ef34
ldr r2,[r2]
and r2, r2, #1
movs r3, #0
b output
.thumb_func
svc:
mov r9, lr
ldr r0,=0xe000ef34
ldr r10,[r0]
and r10,r10,#1
.if MODE < 2
eor lr, lr, #16
.elseif MODE == 4
orr lr,lr,#2
.endif
bx lr
.thumb_func
fail:
mrs r3, ipsr
ldr r0,=0xe000ed28
ldr r0,[r0]
movs r1,#0
movs r2,#0
output:
ldr r4,=0x50200000
movs r5,#1
str r5,[r4,#8]
.irp reg,r9,r10,r0,r1,r2,r3
movs r6,#8
1:
ror \reg,\reg,#28
and r5,\reg,#15
cmp r5,#9
it hi
addhi r5,r5,#7
add r5,r5,#48
2:
ldr r7,[r4,#4]
tst r7,#1
bne 2b
str r5,[r4]
subs r6,#1
bne 1b
.endr
dsb
ldr r0,=0xe000ed0c
ldr r1,=0x05fa0004
str r1,[r0]
dsb
b .
.ltorg
