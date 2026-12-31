// SPDX-License-Identifier: GPL-2.0
#pragma once
#include <stdint.h>
#include "owly_native_scan_policy.h"
#include "tx6_scan_window.h"

// S1: requests arrive at irregular intervals. Measure the station's data
// traffic between requests, never count a cache hit as a hardware scan.
struct TX6ScanPolicy {
    uint64_t joinedAt = 0;
    uint64_t sampleAt = 0;
    uint64_t sampleFrames = 0;
    uint64_t lastRate = 0;

    void join(uint64_t now, uint64_t frames) {
        joinedAt = sampleAt = now;
        sampleFrames = frames;
        lastRate = 0;
    }

    enum Decision { Allow, Cooldown, ModerateTraffic, HeavyTraffic };

    Decision evaluate(uint64_t now, uint64_t frames, uint64_t lastStarted) {
        const uint64_t reference = lastStarted > joinedAt ? lastStarted : joinedAt;
        const bool fresh = sampleAt && now >= sampleAt && frames >= sampleFrames;
        const uint64_t delta = fresh ? frames - sampleFrames : 0;
        const uint64_t elapsed = fresh ? now - sampleAt : 0;
        // Short request bursts should not turn sub-millisecond jitter into
        // a spurious high rate. Accumulate at least one second of traffic.
        if (!fresh || elapsed >= 1000000000ULL) {
            // A pair of 32-bit frame totals times 1e9 fits in uint64_t.
            lastRate = fresh ? (delta * 1000000000ULL) / elapsed : 0;
            sampleAt = now;
            sampleFrames = frames;
        }
        if (!reference || now < reference) return Allow;
        const uint64_t age = now - reference;
        if (age < OWLY_NATIVE_SCAN_GAP_NS) return Cooldown;
        // A quick repeat must not bypass a hold from the previous sample.
        const uint64_t fps = lastRate;
        if (fps >= RTW89_SCAN_BUSY_FPS && age < RTW89_SCAN_BUSY_MAX_NS)
            return HeavyTraffic;
        if (fps >= 8 && age < 90000000000ULL)
            return ModerateTraffic;
        return Allow;
    }
};
