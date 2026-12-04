/*
 * A recorded CareSens Air session to replay: what the simulated Air sends in
 * place of its synthetic values (its sensor info, the C0 02 start values and
 * each record's raw values), so that an app's own calculation can be checked
 * against known results.
 *
 * The file is made outside this repository and built into the firmware only
 * when the build is pointed at it (AIR_REPLAY_DIR, see the README): no
 * session data is kept here. This is only its loader.
 *
 * Format, little-endian, packed:
 *   "AIRRPL1\0" (8), u32 count, u32 start (Unix seconds), f32 vref, f32 eapp,
 *   u16 info_len, info_len bytes of sensor info (sent first in the C2 info),
 *   then count records of 70 bytes:
 *   u32 seq (1, 2, ...), u32 time (Unix seconds), u16 temperature (x100),
 *   30 x u16 raw values.
 *
 * TEST EQUIPMENT ONLY. SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AIR_REPLAY_MAGIC "AIRRPL1"
#define AIR_REPLAY_HEADER 26 /* magic, count, start, vref, eapp, info_len */
#define AIR_REPLAY_RECORD 70
#define AIR_REPLAY_INFO_MAX 724 /* the C2 info's body */

typedef struct {
    const uint8_t *data;
    size_t len;
    uint32_t count;
    uint32_t start;
    float vref, eapp;
    uint16_t info_len;
    const uint8_t *info;
    const uint8_t *records;
} air_replay_t;

typedef struct {
    uint32_t seq;
    uint32_t t;        /* Unix seconds in the recording */
    uint16_t temp_c100;
    uint16_t adc[30];
} air_replay_rec_t;

/* Checks the file and points r into it (it is not copied). False: not a
 * replay file, or its sizes do not add up. */
bool air_replay_open(air_replay_t *r, const uint8_t *data, size_t len);
/* Record k (1..count); false past the end. */
bool air_replay_record(const air_replay_t *r, uint32_t k, air_replay_rec_t *out);
