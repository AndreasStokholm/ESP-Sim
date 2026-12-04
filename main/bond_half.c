/* See bond_half.h. SPDX-License-Identifier: GPL-3.0-or-later */
#include "bond_half.h"

#include <string.h>

size_t bond_half_pick(const bond_addr_t *in, size_t n, bool cgm, bond_addr_t *out, size_t cap)
{
    size_t m = 0;
    for (size_t i = 0; i < n && m < cap; i++) {
        if (((in[i].type & BOND_CGM_NS) != 0) != cgm) {
            continue;
        }
        bond_addr_t a = in[i];
        a.type &= (uint8_t)~BOND_CGM_NS;
        bool seen = false;
        for (size_t j = 0; j < m && !seen; j++) {
            seen = out[j].type == a.type && memcmp(out[j].val, a.val, 6) == 0;
        }
        if (!seen) {
            out[m++] = a;
        }
    }
    return m;
}

size_t bond_cgm_irks(const bond_irk_t *in, size_t n, bond_irk_t *out, size_t cap)
{
    size_t m = 0;
    for (size_t i = 0; i < n && m < cap; i++) {
        if (!(in[i].addr.type & BOND_CGM_NS) || !in[i].irk_present) {
            continue;
        }
        out[m] = in[i];
        out[m].addr.type &= (uint8_t)~BOND_CGM_NS;
        m++;
    }
    return m;
}
