// SPDX-License-Identifier: GPL-2.0
// PCI fixture adapted from SXM081115/TX6-RTL8852CE, WiFi/TX6-0.8.0.patch.
#include "TX6Board.hpp"
#include "TX6ScanPolicy.hpp"
#include <cassert>
#include <cstdio>

struct Config {
    uint32_t pci = 0xc85210ec, sub = 0xe110105b, rev = 0x02800001;
    uint16_t status = 0x8103, sent = 0;
    unsigned reads = 0, writes = 0, elapsed = 0, readyAt = 60;
    uint32_t configRead32(unsigned offset) {
        return offset == 0 ? pci : offset == 0x2c ? sub : offset == 8 ? rev : ~0u;
    }
    uint16_t extendedConfigRead16(unsigned offset) {
        assert(offset == 0x44);
        ++reads;
        return elapsed >= readyAt ? 0x100 : status;
    }
    void extendedConfigWrite16(unsigned offset, uint16_t value) {
        assert(offset == 0x44);
        sent = value;
        ++writes;
    }
    bool run() {
        return tx6wifi::powerUp(*this, 0x44, [this](unsigned t) { elapsed += t; });
    }
};

static void scanTests() {
    assert(tx6_scan_broad(0, 0) && tx6_scan_broad(0, 3));
    assert(!tx6_scan_broad(0, 1) && !tx6_scan_broad(4, 0) && !tx6_scan_broad(4, 3));
    assert(tx6_scan_window(0, false, false) == 0);
    assert(tx6_scan_window(1, false, false) == 1);
    assert(tx6_scan_window(3, false, false) == 2);
    assert(tx6_scan_window(3, true, false) == 1);
    assert(tx6_scan_window(3, false, true) == 1);
    assert(tx6_scan_next(0, 2, 3) == 2 && tx6_scan_next(2, 1, 3) == 0);
    assert(tx6_scan_offset(2, 2) == 0 && tx6_scan_offset(2, 3) == 2);

    constexpr uint64_t sec = 1000000000ULL;
    TX6ScanPolicy policy;
    policy.join(sec, 0);
    assert(policy.evaluate(30 * sec, 0, 0) == TX6ScanPolicy::Cooldown);
    assert(policy.evaluate(31 * sec, 0, 0) == TX6ScanPolicy::Allow);
    assert(policy.evaluate(61 * sec, 240, 31 * sec) == TX6ScanPolicy::ModerateTraffic);
    assert(policy.evaluate(61 * sec + 1, 240, 31 * sec) == TX6ScanPolicy::ModerateTraffic);
    assert(policy.evaluate(121 * sec, 720, 31 * sec) == TX6ScanPolicy::Allow);
    assert(policy.evaluate(151 * sec, 2220, 121 * sec) == TX6ScanPolicy::HeavyTraffic);
    assert(policy.evaluate(421 * sec, 20000, 121 * sec) == TX6ScanPolicy::Allow);
    assert(policy.evaluate(422 * sec, 1, 121 * sec) == TX6ScanPolicy::Allow);
    policy = {};
    assert(policy.evaluate(500 * sec, 1, 0) == TX6ScanPolicy::Allow);
    puts("PASS: TX6 discovery windows, directed probes, pacing, counter reset and wake");
}

int main() {
    scanTests();
    Config pci;
    assert(tx6wifi::matches(pci));
    assert(pci.run() && pci.sent == 0x0100 && pci.writes == 1 && pci.elapsed == 60);
    pci = {};
    pci.status = 0x8100;
    assert(pci.run() && !pci.elapsed && !pci.writes);
    pci = {};
    pci.status = 0xffff;
    assert(!pci.run() && !pci.writes);
    pci = {};
    pci.readyAt = 120;
    assert(!pci.run() && pci.elapsed == 100 && pci.writes == 1);
    pci = {};
    pci.pci = 0x816810ec;
    assert(!tx6wifi::matches(pci));
    pci = {};
    pci.sub = 0x54711a3b;
    assert(!tx6wifi::matches(pci) && !pci.run());
    pci = {};
    pci.rev = 0x02800002;
    assert(!tx6wifi::matches(pci));
    puts("PASS: TX6 identity, D0, delayed D3 exit, PME, disconnected card and timeout");
}
