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

/* A stored peer key, as far as its IRK goes. */
typedef struct {
    bond_addr_t addr; /* as stored: marked for the CGM's */
    bool irk_present;
    uint8_t irk[16];
} bond_irk_t;

/* The CGM half's peers that gave an IRK, unmarked: the ones the host's own
 * restore at startup cannot give the controller (it rejects the marked
 * type: "failed to configure restored IRK"). Returns how many went to out. */
size_t bond_cgm_irks(const bond_irk_t *in, size_t n, bond_irk_t *out, size_t cap);
