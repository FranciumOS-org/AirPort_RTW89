/* SPDX-License-Identifier: GPL-2.0 */
#ifndef OWLY_AWDL_MC_H
#define OWLY_AWDL_MC_H
#include <stdbool.h>
#include <stdint.h>

/*
 * Multichannel AWDL: while the station is associated on a channel AWDL does
 * not use, the radio visits the social channel (6) for some of the 16 AWDL
 * slots and spends the rest with the access point, which holds our traffic
 * because we tell it we are asleep (null frame with PM=1) before each visit.
 *
 * An AWDL slot is four 16 TU availability windows (64 TU). Slot n of the
 * sequence is (aw_sequence / 4) & 15, in the clock domain we advertise.
 * Pure policy, no kernel objects: tested by tools/hosttest/selftest.c.
 */
#define OWLY_MC_AW_US 16384u
#define OWLY_MC_SLOT_US (4u * OWLY_MC_AW_US)
/* Arrive this early on the social channel. The caller passes the measured
 * switch time plus a margin (a band change takes 12-21 ms on the
 * RTL8852BE); this is the floor. */
#define OWLY_MC_LEAD_US 3000u
#define OWLY_MC_LEAD_MAX_US 25000u

/* Interleaved order: alternate visits so the access point never waits
 * more than one slot (64 TU) for us while we stay at or under 8 slots. */
static const uint8_t owly_mc_order[16] = {0, 8, 4, 12, 2, 10, 6, 14,
                                          1, 9, 5, 13, 3, 11, 7, 15};

/* Choose the slots to spend on the social channel.
 * peer_slots: slots in which the followed peers are on the social channel,
 * 0 when no peer schedule is known (then every slot qualifies).
 * peers: number of AWDL peers heard recently; busy: AWDL data in flight. */
static inline uint16_t owly_mc_pick_slots(uint16_t peer_slots, unsigned peers,
                                          bool busy)
{
    const unsigned cap = busy ? 12u : peers ? 6u : 2u;
    uint16_t chosen = 0;
    unsigned n = 0;
    if (!peer_slots)
        peer_slots = 0xffffu;
    for (unsigned i = 0; i < 16u && n < cap; i++) {
        const unsigned slot = owly_mc_order[i];
        if (peer_slots & (1u << slot)) {
            chosen |= (uint16_t)(1u << slot);
            n++;
        }
    }
    /* Peers never on channel 6: still keep the discovery slots. */
    return chosen ? chosen : (uint16_t)((1u << 0) | (1u << 8));
}

/* Where we are in the 16-slot sequence. sequence/phase_us describe the
 * current AW (phase in [0, AW)). Returns the slot; *until_next_us is the
 * time to the next slot edge. */
static inline unsigned owly_mc_slot(uint16_t sequence, uint32_t phase_us,
                                    uint32_t *until_next_us)
{
    if (phase_us >= OWLY_MC_AW_US)
        phase_us = OWLY_MC_AW_US - 1u;
    if (until_next_us)
        *until_next_us = (3u - (sequence & 3u)) * OWLY_MC_AW_US +
                         (OWLY_MC_AW_US - phase_us);
    return (sequence / 4u) & 15u;
}

/* Should the radio be on the social channel now? True inside a chosen slot
 * and during the lead time before one. */
static inline bool owly_mc_want_social(uint16_t slots, unsigned slot,
                                       uint32_t until_next_us, uint32_t lead_us)
{
    if (slots & (1u << slot))
        return true;
    return until_next_us <= lead_us &&
           (slots & (1u << ((slot + 1u) & 15u)));
}

/* Delay until the next decision point: the lead before the next edge, or
 * just past the edge when the lead has already started. */
static inline uint32_t owly_mc_next_check_us(uint32_t until_next_us, uint32_t lead_us)
{
    if (until_next_us > lead_us + 500u)
        return until_next_us - lead_us;
    return until_next_us + 200u;
}

/* Lead from a smoothed switch time: 1/8 weight per sample, plus 2 ms. */
static inline uint32_t owly_mc_lead(uint32_t *avg_us, uint32_t sample_us)
{
    if (sample_us > OWLY_MC_LEAD_MAX_US)
        sample_us = OWLY_MC_LEAD_MAX_US;
    *avg_us = *avg_us ? *avg_us - *avg_us / 8u + sample_us / 8u : sample_us;
    uint32_t lead = *avg_us + 2000u;
    if (lead < OWLY_MC_LEAD_US)
        lead = OWLY_MC_LEAD_US;
    return lead > OWLY_MC_LEAD_MAX_US ? OWLY_MC_LEAD_MAX_US : lead;
}

/* An iPhone keeps slot 8 of the sequence on ch 6 even while it is awake on 149
 * (999.....699.....), and that is where its multicast goes: one burst every 16
 * slots, within 10 ms of the start of slot 8 (40 of 40 frames, MT7612U on ch 6).
 * After it has asked where AirDrop is, it still needs the TXT record of the
 * service, and asks for it there by multicast DNS. With AWDL on 149 we never
 * heard that and never answered, and AirDrop stayed at "Waiting" until the
 * iPhone gave up after 45 s, with the access point on 2.4 GHz and on 149 alike.
 * So for a while after unicast data was exchanged, listen on ch 6 in that slot. */
#define OWLY_MC_ASK_HOLD_US 50000000u
#define OWLY_MC_ASK_EARLY_US 12000u /* the burst can start this much early */
#define OWLY_MC_ASK_END_US 15000u   /* leave this long before the slot is over */

/* Is a transfer running? @frames: AWDL data frames so far, both ways. */
#define OWLY_MC_STREAM_WINDOW_US 500000u
#define OWLY_MC_STREAM_FRAMES 300u /* per window, about 0.9 MB/s */
#define OWLY_MC_STREAM_LINGER_US 2000000u
struct owly_mc_stream {
    bool on, primed;
    uint64_t tick_us, frames, busy_us;
};
static inline bool owly_mc_stream_step(struct owly_mc_stream *s, uint64_t now, uint64_t frames)
{
    if (!s->primed || now < s->tick_us || frames < s->frames) {
        s->primed = true;
        s->on = false;
        s->tick_us = now;
        s->frames = frames;
        return false;
    }
    if (now - s->tick_us < OWLY_MC_STREAM_WINDOW_US)
        return s->on;
    const uint64_t rate = (frames - s->frames) * OWLY_MC_STREAM_WINDOW_US / (now - s->tick_us);
    s->tick_us = now;
    s->frames = frames;
    if (rate >= OWLY_MC_STREAM_FRAMES) {
        s->on = true;
        s->busy_us = now;
    } else if (now - s->busy_us >= OWLY_MC_STREAM_LINGER_US) {
        s->on = false;
    }
    return s->on;
}

/* The slot to listen in, or -1. @ch6: the slots the peers spend on ch 6;
 * @unicast_us: when unicast data was last exchanged, 0 = never;
 * @streaming: a transfer is running, there is nothing left to ask. */
static inline int owly_mc_ask_slot(uint16_t ch6, uint64_t now, uint64_t unicast_us, bool streaming)
{
    if (!ch6 || !unicast_us || streaming ||
        (now > unicast_us && now - unicast_us > OWLY_MC_ASK_HOLD_US))
        return -1;
    if (ch6 & (1u << 8))
        return 8;
    int slot = 0;
    while (!(ch6 & (1u << slot)))
        slot++;
    return slot;
}

/* The visit plan @slots with room for listening in slot @ask: stay on the
 * social channel through the slot before it rather than touch the access point
 * for a few ms, and give the access point one more slot next to one it has. */
static inline uint16_t owly_mc_ask_plan(uint16_t slots, int ask)
{
    if (ask < 0)
        return slots;
    slots &= (uint16_t)~(1u << ask);
    if (!(slots & (1u << ((ask + 14) & 15))) || (slots & (1u << ((ask + 15) & 15))))
        return slots;
    slots |= (uint16_t)(1u << ((ask + 15) & 15));
    for (int i = 1; i < 14; i++) {
        const int at = (ask + i) & 15, next = (at + 1) & 15;
        if (!(slots & (1u << at)) && (slots & (1u << next)) && i + 1 < 14) {
            slots &= (uint16_t)~(1u << next);
            break;
        }
    }
    return slots;
}

enum owly_mc_place {
    OWLY_MC_AP,     /* on the access point's channel, AWDL waits */
    OWLY_MC_SOCIAL, /* on the AWDL channel (which may be the AP's: home) */
    OWLY_MC_ASK,    /* on ch 6, listening only */
};
static inline uint32_t owly_mc_ask_end_us(uint32_t lead_us)
{
    return lead_us > OWLY_MC_ASK_END_US ? lead_us : OWLY_MC_ASK_END_US;
}
/* Where the radio should be now. @ask: owly_mc_ask_slot(); @home: the AWDL
 * channel is the access point's own. */
static inline enum owly_mc_place owly_mc_where(uint16_t slots, int ask, bool home, unsigned slot,
                                               uint32_t until_next_us, uint32_t lead_us,
                                               uint32_t ask_lead_us)
{
    const unsigned next = (slot + 1u) & 15u;
    if (ask >= 0) {
        const uint32_t end = owly_mc_ask_end_us(lead_us);
        if (slot == (unsigned)ask) {
            if (until_next_us > end)
                return OWLY_MC_ASK;
            if (slots & (1u << next))
                return OWLY_MC_SOCIAL;
        } else if (next == (unsigned)ask && until_next_us <= ask_lead_us) {
            return OWLY_MC_ASK;
        }
    }
    return home || owly_mc_want_social(slots, slot, until_next_us, lead_us) ?
           OWLY_MC_SOCIAL : OWLY_MC_AP;
}
/* Delay until owly_mc_where() may answer differently. */
static inline uint32_t owly_mc_where_next_us(int ask, unsigned slot, uint32_t until_next_us,
                                             uint32_t lead_us, uint32_t ask_lead_us)
{
    uint32_t wait = owly_mc_next_check_us(until_next_us, lead_us);
    if (ask >= 0) {
        uint32_t edge = 0;
        if (((slot + 1u) & 15u) == (unsigned)ask)
            edge = ask_lead_us;
        else if (slot == (unsigned)ask)
            edge = owly_mc_ask_end_us(lead_us);
        if (edge && until_next_us > edge && until_next_us - edge < wait)
            wait = until_next_us - edge;
    }
    return wait;
}
#endif
