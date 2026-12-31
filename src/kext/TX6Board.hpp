// SPDX-License-Identifier: GPL-2.0
// Adapted from SXM081115/TX6-RTL8852CE, WiFi/TX6-0.8.0.patch.
// ASUS TX6 Pro / Foxconn RTL8852CE. Keep the PCI transition testable
// without giving the test process any hardware access.
#pragma once
#include <stdint.h>

namespace tx6wifi {
constexpr uint32_t kCard = 0xc85210ec;
constexpr uint32_t kSubsystem = 0xe110105b;
constexpr uint32_t kClassRev = 0x02800001;
constexpr uint32_t kBarLength = 0x100000;

template<class PCI> bool matches(PCI &pci) {
    return pci.configRead32(0x00) == kCard &&
           pci.configRead32(0x2c) == kSubsystem &&
           pci.configRead32(0x08) == kClassRev;
}

// Preserve the existing 20 ms settling period. Do not write a one to
// PME_Status (W1C) or continue to DMA after a failed config read.
template<class PCI, class Delay>
bool powerUp(PCI &pci, uint32_t pmcsr, Delay delay) {
    const uint16_t old = pci.extendedConfigRead16(pmcsr);
    if (old == 0xffff) return false;
    if ((old & 3) == 0) return true;
    pci.extendedConfigWrite16(pmcsr, old & ~0x8003u);
    for (unsigned i = 0; i < 5; ++i) {
        delay(20);
        if (!(pci.extendedConfigRead16(pmcsr) & 3) && matches(pci))
            return true;
    }
    return false;
}
}
