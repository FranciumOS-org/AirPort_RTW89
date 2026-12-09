/* SPDX-License-Identifier: GPL-2.0 */
/*
 * APPLE80211_M_DRIVER_AVAILABLE (0x37) event payload builder for AirPortRTW89Native.
 *
 * Verified against macOS Tahoe /usr/libexec/airportd
 * (_bsd_80211_event_callback, -[CWXPCInterfaceContext processDriverAvailability:],
 * -[CWXPCInterfaceContext driverAvailabilityAnalyticsReport:interfaceName:]) and
 * IO80211FamilyLegacy (IO80211Interface::postMessage / kev_post_msg).
 *
 * Pure freestanding C++ (no IOKit/macOS kernel dependencies) so the exact wire
 * size, field offsets, NUL termination, reason semantics, and CARD_CAPABILITIES
 * announcement throttling are unit-tested on the host under ASan/UBSan.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* kIO80211ReturnInitializing: tells airportd this is normal driver/interface
 * availability bring-up rather than a watchdog fault recovery, cleanly skipping
 * AutoBugCapture (ABC) snapshots and CWAnalytics watchdog telemetry while still
 * transitioning node->isDriverAvailable (0 -> 1) and triggering auto-join. */
static constexpr uint32_t kRtw89DriverAvailReasonInitializing = 0xe0821803u;
static constexpr uint32_t kRtw89DriverAvailVersion = 1u;

/* Allow an initial burst of CARD_CAPABILITIES-triggered announcements after
 * connect/wake so earlier callers (e.g. configd) cannot suppress airportd's
 * own _initInterface CARD_CAPABILITIES query, then throttle steady-state polls. */
static constexpr uint32_t kRtw89DriverAvailCapsBurstLimit = 16u;
static constexpr uint64_t kRtw89DriverAvailCapsCooldownNs = 5ULL * 1000 * 1000 * 1000;

struct Rtw89DriverAvailableEvent {
    uint32_t version;            /* 0x00: 1 (APPLE80211_VERSION) */
    uint32_t flags;              /* 0x04: 0 */
    uint32_t available;          /* 0x08: 1 = available, 0 = unavailable */
    uint32_t event_id;           /* 0x0c: 0 */
    uint32_t reason;             /* 0x10: kIO80211ReturnInitializing (0xe0821803) */
    uint32_t subreason;          /* 0x14: 0 */
    uint32_t minor_reason;       /* 0x18: 0 */
    char     reason_string[128]; /* 0x1c..0x9b: NUL-terminated ASCII reason */
    uint32_t _pad9c;             /* 0x9c: 0 */
    uint64_t program_counter;    /* 0xa0: 0 */
    uint64_t link_register;      /* 0xa8: 0 */
    char     trap_str1[32];      /* 0xb0..0xcf: fileName (empty, NUL-terminated) */
    uint32_t line_number;        /* 0xd0: 0 */
    char     trap_str2[32];      /* 0xd4..0xf3: functionName (empty, NUL-terminated) */
    uint32_t _padf4;             /* 0xf4..0xf7: struct alignment tail pad */
};

static_assert(sizeof(Rtw89DriverAvailableEvent) == 0xf8,
              "APPLE80211_M_DRIVER_AVAILABLE payload must be 248 (0xf8) bytes");
static_assert(offsetof(Rtw89DriverAvailableEvent, version) == 0x00, "version offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, flags) == 0x04, "flags offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, available) == 0x08, "available offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, event_id) == 0x0c, "event_id offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, reason) == 0x10, "reason offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, subreason) == 0x14, "subreason offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, minor_reason) == 0x18, "minor_reason offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, reason_string) == 0x1c, "reason_string offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, program_counter) == 0xa0, "program_counter offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, link_register) == 0xa8, "link_register offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, trap_str1) == 0xb0, "trap_str1 offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, line_number) == 0xd0, "line_number offset");
static_assert(offsetof(Rtw89DriverAvailableEvent, trap_str2) == 0xd4, "trap_str2 offset");

static inline void rtw89InitDriverAvailableEvent(Rtw89DriverAvailableEvent *ev,
                                                 bool available,
                                                 const char *reasonText)
{
    if (!ev)
        return;
    uint8_t *raw = reinterpret_cast<uint8_t *>(ev);
    for (size_t i = 0; i < sizeof(*ev); i++)
        raw[i] = 0;
    ev->version = kRtw89DriverAvailVersion;
    ev->available = available ? 1u : 0u;
    ev->reason = kRtw89DriverAvailReasonInitializing;
    if (reasonText) {
        size_t i = 0;
        for (; i + 1 < sizeof(ev->reason_string) && reasonText[i] != '\0'; i++)
            ev->reason_string[i] = reasonText[i];
        ev->reason_string[i] = '\0';
    }
}

static inline bool rtw89ShouldAnnounceDriverAvailOnCaps(uint32_t posts,
                                                        uint64_t lastPostNs,
                                                        uint64_t nowNs)
{
    if (posts < kRtw89DriverAvailCapsBurstLimit)
        return true;
    return nowNs >= lastPostNs && (nowNs - lastPostNs) >= kRtw89DriverAvailCapsCooldownNs;
}
