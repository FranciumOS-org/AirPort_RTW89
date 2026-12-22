/* SPDX-License-Identifier: GPL-2.0 */
#include "rtw89_driver_avail.hpp"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t read_u32_le(const uint8_t *buf, size_t off)
{
    return (uint32_t)buf[off] |
           ((uint32_t)buf[off + 1] << 8) |
           ((uint32_t)buf[off + 2] << 16) |
           ((uint32_t)buf[off + 3] << 24);
}

static uint64_t read_u64_le(const uint8_t *buf, size_t off)
{
    return (uint64_t)read_u32_le(buf, off) |
           ((uint64_t)read_u32_le(buf, off + 4) << 32);
}

static void test_wire_layout_and_init(void)
{
    Rtw89DriverAvailableEvent ev;
    memset(&ev, 0xA5, sizeof(ev));

    rtw89InitDriverAvailableEvent(&ev, true, "AirPort_RTW89 ready");

    const uint8_t *raw = reinterpret_cast<const uint8_t *>(&ev);
    assert(sizeof(ev) == 0xf8);
    assert(read_u32_le(raw, 0x00) == 1u);
    assert(read_u32_le(raw, 0x04) == 0u);
    assert(read_u32_le(raw, 0x08) == 1u);
    assert(read_u32_le(raw, 0x0c) == 0u);
    assert(read_u32_le(raw, 0x10) == 0xe0821803u);
    assert(read_u32_le(raw, 0x14) == 0u);
    assert(read_u32_le(raw, 0x18) == 0u);
    assert(strcmp(reinterpret_cast<const char *>(raw + 0x1c), "AirPort_RTW89 ready") == 0);
    /* Verify NUL termination at all three offsets airportd terminates/reads. */
    assert(raw[0x9b] == 0);
    assert(raw[0xcf] == 0);
    assert(raw[0xf3] == 0);
    assert(read_u32_le(raw, 0x9c) == 0u);
    assert(read_u64_le(raw, 0xa0) == 0u);
    assert(read_u64_le(raw, 0xa8) == 0u);
    assert(raw[0xb0] == 0);
    assert(read_u32_le(raw, 0xd0) == 0u);
    assert(raw[0xd4] == 0);
    assert(read_u32_le(raw, 0xf4) == 0u);

    /* Verify Tahoe airportd ABC skip condition:
     * (reason + 0x1f7de7fb) > 0xfffffffbu (unsigned 32-bit). */
    const uint32_t abcCheck = ev.reason + 0x1f7de7fbu;
    assert(abcCheck == 0xfffffffeu && abcCheck > 0xfffffffbu);

    /* Verify long reason strings truncate cleanly without losing trailing NUL. */
    char longReason[200];
    memset(longReason, 'R', sizeof(longReason) - 1);
    longReason[sizeof(longReason) - 1] = '\0';
    memset(&ev, 0x5A, sizeof(ev));
    rtw89InitDriverAvailableEvent(&ev, false, longReason);
    assert(ev.available == 0u);
    assert(strlen(ev.reason_string) == sizeof(ev.reason_string) - 1);
    assert(raw[0x9b] == 0);
    assert(read_u32_le(raw, 0x9c) == 0u);

    /* Null safety. */
    rtw89InitDriverAvailableEvent(nullptr, true, "ignored");
    rtw89InitDriverAvailableEvent(&ev, true, nullptr);
    assert(ev.available == 1u);
    assert(ev.reason_string[0] == '\0');
}

static void test_caps_announcement_gating(void)
{
    const uint64_t sec = 1000000000ULL;

    /* Initial burst allows early system daemons + airportd without suppression. */
    for (uint32_t i = 0; i < kRtw89DriverAvailCapsBurstLimit; i++)
        assert(rtw89ShouldAnnounceDriverAvailOnCaps(i, 10 * sec, 10 * sec + 1000));

    /* Once burst limit reached, enforce cooldown to avoid steady-state spam. */
    assert(!rtw89ShouldAnnounceDriverAvailOnCaps(kRtw89DriverAvailCapsBurstLimit,
                                                 10 * sec, 10 * sec));
    assert(!rtw89ShouldAnnounceDriverAvailOnCaps(kRtw89DriverAvailCapsBurstLimit,
                                                 10 * sec, 14 * sec + 999999999ULL));
    assert(rtw89ShouldAnnounceDriverAvailOnCaps(kRtw89DriverAvailCapsBurstLimit,
                                                10 * sec, 15 * sec));

    /* Clock monotonicity guard. */
    assert(!rtw89ShouldAnnounceDriverAvailOnCaps(kRtw89DriverAvailCapsBurstLimit,
                                                 20 * sec, 10 * sec));
}

int main(void)
{
    test_wire_layout_and_init();
    test_caps_announcement_gating();
    printf("driver_avail_test: OK\n");
    return 0;
}
