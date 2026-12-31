/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */
ENTRY(vectors)
SECTIONS {
    .image 0x10000000 : { *(.entry) }
}
