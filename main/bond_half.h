/* The board is two Bluetooth devices, the pump and the CGM, sharing one bond
 * store: the CGM's bonds are kept under the remote address with BOND_CGM_NS
 * in its type byte (ble.c, "one bond store, two devices"). This picks one
 * half's bonds out of the store's entries, so that swapping one device can
 * forget its bonds and keep the other's. Pure C, host-tested.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BOND_CGM_NS 0x10

typedef struct {
    uint8_t type; /* as stored: the address type, with BOND_CGM_NS for the CGM's */
    uint8_t val[6];
} bond_addr_t;

/* Of n stored addresses (ours and theirs, so most appear twice), the distinct
 * ones of the CGM's half (cgm) or the pump's, with the mark taken off.
 * Writes at most cap to out; returns how many. */
size_t bond_half_pick(const bond_addr_t *in, size_t n, bool cgm, bond_addr_t *out, size_t cap);
