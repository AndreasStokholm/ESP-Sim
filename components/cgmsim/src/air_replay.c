/* See air_replay.h. SPDX-License-Identifier: GPL-3.0-or-later */
#include "air_replay.h"

#include <string.h>

static uint16_t u16_at(const uint8_t *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

static uint32_t u32_at(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static float f32_at(const uint8_t *p)
{
    uint32_t v = u32_at(p);
    float f;
    memcpy(&f, &v, 4);
    return f;
}

bool air_replay_open(air_replay_t *r, const uint8_t *data, size_t len)
{
    memset(r, 0, sizeof *r);
    if (!data || len < AIR_REPLAY_HEADER || memcmp(data, AIR_REPLAY_MAGIC, 8) != 0) {
        return false;
    }
    uint32_t count = u32_at(data + 8);
    uint16_t info_len = u16_at(data + 24);
    if (info_len > AIR_REPLAY_INFO_MAX || count == 0) {
        return false;
    }
    size_t want = AIR_REPLAY_HEADER + (size_t)info_len + (size_t)count * AIR_REPLAY_RECORD;
    if (len != want) {
        return false;
    }
    r->data = data;
    r->len = len;
    r->count = count;
    r->start = u32_at(data + 12);
    r->vref = f32_at(data + 16);
    r->eapp = f32_at(data + 20);
    r->info_len = info_len;
    r->info = data + AIR_REPLAY_HEADER;
    r->records = r->info + info_len;
    return true;
}

bool air_replay_record(const air_replay_t *r, uint32_t k, air_replay_rec_t *out)
{
    if (!r || !r->data || k < 1 || k > r->count) {
        return false;
    }
    const uint8_t *p = r->records + (size_t)(k - 1) * AIR_REPLAY_RECORD;
    out->seq = u32_at(p);
    out->t = u32_at(p + 4);
    out->temp_c100 = u16_at(p + 8);
    for (int i = 0; i < 30; i++) {
        out->adc[i] = u16_at(p + 10 + 2 * i);
    }
    return true;
}
