#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind RTLAirLink's bridge to the front built alongside it.

    bind_bridge.py UUID SRC_Plugin.cpp OUT_Plugin.cpp   write a copy with the UUID
    bind_bridge.py --check UUID BINARY                  the UUID is in it exactly once
    bind_bridge.py --check-bundle BUNDLE                the nested bridge is bound to the nested front

The bridge refuses to hook anything unless the loaded front has this UUID
(kFrontendUUID in Plugin.cpp), so it is written in at build time, as
RTLAirLink's build.py does.
"""
import re
import struct
import sys
from pathlib import Path


def raw(uuid):
    b = bytes.fromhex(uuid.replace('-', ''))
    if len(b) != 16:
        sys.exit('bind_bridge: not a UUID: %r' % uuid)
    return b


def macho_uuid(path):
    data = Path(path).read_bytes()
    if len(data) < 32 or struct.unpack_from('<I', data, 0)[0] != 0xfeedfacf:
        sys.exit('bind_bridge: not a thin 64-bit Mach-O: %s' % path)
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == 0x1b:  # LC_UUID
            if cmdsize < 24:
                break
            return data[off + 8:off + 24]
        off += cmdsize
    sys.exit('bind_bridge: no LC_UUID in %s' % path)


if len(sys.argv) == 3 and sys.argv[1] == '--check-bundle':
    bundle = Path(sys.argv[2])
    front = bundle / 'Contents/PlugIns/AirPortRTW89Front.kext/Contents/MacOS/AirPortRTW89Front'
    bridge = bundle / 'Contents/PlugIns/OwlyAirLinkBridge.kext/Contents/MacOS/OwlyAirLinkBridge'
    uuid = macho_uuid(front)
    n = bridge.read_bytes().count(uuid)
    if n != 1:
        sys.exit('bind_bridge: the bundled front UUID is in the bundled bridge %d times, not once' % n)
    h = uuid.hex()
    text = '-'.join([h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]])
    print('bind_bridge: bundle front %s is bound in the nested bridge' % text)
elif len(sys.argv) == 4 and sys.argv[1] == '--check':
    n = open(sys.argv[3], 'rb').read().count(raw(sys.argv[2]))
    if n != 1:
        sys.exit('bind_bridge: the front UUID is in the bridge %d times, not once' % n)
elif len(sys.argv) == 4:
    b = raw(sys.argv[1])
    text = open(sys.argv[2]).read()
    new = 'constexpr uint8_t kFrontendUUID[16] = {\n    ' + ','.join('0x%02x' % x for x in b) + '\n};'
    text, n = re.subn(r'constexpr uint8_t kFrontendUUID\[16\] = \{[^}]+\};', new, text)
    if n != 1:
        sys.exit('bind_bridge: kFrontendUUID found %d times in %s' % (n, sys.argv[2]))
    open(sys.argv[3], 'w').write(text)
else:
    sys.exit(__doc__)
