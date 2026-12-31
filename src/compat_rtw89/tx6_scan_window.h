// SPDX-License-Identifier: GPL-2.0
#ifndef TX6_SCAN_WINDOW_H
#define TX6_SCAN_WINDOW_H
#include <stdbool.h>
/* A single specified channel or an SSID is a directed request. */
static inline bool tx6_scan_broad(unsigned long name_len, unsigned long n_freqs)
{
    return name_len == 0 && n_freqs != 1;
}
static inline unsigned tx6_scan_offset(unsigned cursor, unsigned total)
{
    return cursor < total ? cursor : 0;
}
/* Two ordinary 45 TU slots fit in the AX 100 TU budget. Isolate passive,
 * DFS, 6 GHz and band transitions; never shorten a regulatory dwell. */
static inline unsigned tx6_scan_window(unsigned remaining, bool slow_first,
                                        bool slow_or_other_band_next)
{
    if (!remaining) return 0;
    return remaining > 1 && !slow_first && !slow_or_other_band_next ? 2 : 1;
}
static inline unsigned tx6_scan_next(unsigned from, unsigned count, unsigned total)
{
    return from < total && count < total - from ? from + count : 0;
}
#endif
