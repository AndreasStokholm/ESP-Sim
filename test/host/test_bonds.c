/* Host tests for main/bond_half.c: which bonds a device swap forgets.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "bond_half.h"
#include "test.h"

int failures, checks;

static bond_addr_t A(uint8_t type, uint8_t last)
{
    bond_addr_t a = {type, {last, 2, 3, 4, 5, 6}};
    return a;
}

int main(void)
{
    /* A phone bonded to both halves (pump by passkey, CGM by PIN), a watch to
     * the CGM only, a second phone to the pump only. Each appears twice: our
     * keys and theirs. */
    bond_addr_t store[] = {
        A(0, 0x11), A(BOND_CGM_NS | 0, 0x11), A(BOND_CGM_NS | 1, 0x22), A(1, 0x33),
        A(0, 0x11), A(BOND_CGM_NS | 0, 0x11), A(BOND_CGM_NS | 1, 0x22), A(1, 0x33),
    };
    size_t n = sizeof store / sizeof store[0];
    bond_addr_t out[8];

    /* A CGM swap: the phone's and the watch's CGM bonds, unmarked, once each. */
    size_t m = bond_half_pick(store, n, true, out, 8);
    CHECK(m == 2);
    CHECK(out[0].type == 0 && out[0].val[0] == 0x11);
    CHECK(out[1].type == 1 && out[1].val[0] == 0x22);

    /* A pump swap: the two phones' pump bonds; the watch is not touched. */
    m = bond_half_pick(store, n, false, out, 8);
    CHECK(m == 2);
    CHECK(out[0].type == 0 && out[0].val[0] == 0x11);
    CHECK(out[1].type == 1 && out[1].val[0] == 0x33);

    /* Same address, other type: two devices. */
    bond_addr_t twins[] = {A(BOND_CGM_NS | 0, 0x44), A(BOND_CGM_NS | 1, 0x44)};
    CHECK(bond_half_pick(twins, 2, true, out, 8) == 2);
    CHECK(bond_half_pick(twins, 2, false, out, 8) == 0);

    /* Empty store, and a short out. */
    CHECK(bond_half_pick(store, 0, true, out, 8) == 0);
    CHECK(bond_half_pick(store, n, true, out, 1) == 1 && out[0].val[0] == 0x11);

    /* After a restart: the CGM half's IRKs the host could not restore. */
    bond_irk_t keys[4] = {
        {A(0, 0x11), true, {1}},                 /* a pump peer: the host restored it */
        {A(BOND_CGM_NS | 1, 0x22), true, {2}},   /* the Air's phone, random identity */
        {A(BOND_CGM_NS | 0, 0x33), false, {0}},  /* a CGM peer with no IRK: nothing to restore */
        {A(BOND_CGM_NS | 0, 0x44), true, {4}},
    };
    bond_irk_t got[4];
    size_t k = bond_cgm_irks(keys, 4, got, 4);
    CHECK(k == 2);
    CHECK(got[0].addr.type == 1 && got[0].addr.val[0] == 0x22 && got[0].irk[0] == 2);
    CHECK(got[1].addr.type == 0 && got[1].addr.val[0] == 0x44 && got[1].irk[0] == 4);
    CHECK(bond_cgm_irks(keys, 4, got, 1) == 1);
    CHECK(bond_cgm_irks(keys, 0, got, 4) == 0);

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
