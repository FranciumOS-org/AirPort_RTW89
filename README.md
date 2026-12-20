# AirPort_RTW89

Native Wi-Fi on macOS for **Realtek rtw89 PCIe cards**, ported from the Linux
rtw89 driver. The card works from the Wi-Fi menu and System Settings like a
Mac's own.

> **Preview.** Works every day on the RTL8852BE it is developed on, and
> testers have it running on an RTL8852AE and an RTL8922DE. Other cards have
> not run it yet. Keep a USB stick that boots your current OpenCore EFI, in
> case macOS does not start.

## Supported cards

| Card | PCI ID (`10EC:`) | Wi-Fi | Status |
|---|---|---|---|
| RTL8852BE | `B852`, `B85B` | 6 | works |
| RTL8852AE | `8852`, `A85A` | 6 | works (testers) |
| RTL8922DE | `892D`, `882D`, `895D` | 7 | works (tester); 6 GHz and Wi-Fi 7 untested |
| RTL8852BTE | `B520` | 6 | works (tester), including AirDrop |
| RTL8851BE | `B851` | 6 | untested |
| RTL8852CE | `C852` | 6E | works (testers), including AirDrop |
| RTL8922AE | `8922`, `892B` | 7 | works (testers); 6 GHz tested |

USB versions of these cards are not supported.

## What works

- **Networks:** WPA3, WPA2 (Personal and Enterprise), open, phone hotspots.
  WPA/WPA2 mixed networks too, as a WPA2 station (their group frames are TKIP,
  decrypted by the driver).
- **Speed:** Wi-Fi 6, up to 80 MHz (about 500 Mb/s measured). The driver
  prefers a network's 5 GHz side when its signal is good.
- **6 GHz and Wi-Fi 7** on the cards that have them (new, untested on hardware).
- Wi-Fi menu, saved networks, scanning, restart and shutdown.
- **AirDrop, both ways, and Handoff** (on by default), with RTLAirLink's AWDL.
  Working on RTL8852BE, RTL8852BTE, and RTL8852CE on macOS Tahoe 26.7.x: the
  iPhone lists the Mac, transfers go both ways, and Handoff works. While joined
  to a network on another channel, the card visits AirDrop's channel (6, 44 or
  149) in between. Not on the RTL8851BE or RTL8852AE, which have no channel
  contexts for it. `-owlyeb1off` turns it off.
- **BroadTek.kext comes with it and is needed for AirDrop from an iPhone and
  for Handoff.** It is a separate Lilu plugin for the Bluetooth side
  ([BroadTek](https://github.com/FranciumOS-org/BroadTek), see
  [below](#broadtek)); without it the iPhone never lists the Mac.
- **160 and 320 MHz** channels where card and network both have them (untested on hardware).

**Not yet:** Instant Hotspot, Apple Watch unlock on Realtek Bluetooth (it
works on Intel Bluetooth through BroadTek 0.3.0, see [below](#broadtek)), Sidecar over Wi-Fi, iPhone
Mirroring (needs Apple's Secure Enclave, which a Hackintosh does not have),
Wi-Fi 7 multi-link. Sleep and wake are untested.

Tested on macOS Sequoia 15 and Tahoe 26.

## Requirements

- A Hackintosh booting with **OpenCore**, with **Lilu**.
- `Misc -> Security -> SecureBootModel` set to `Disabled` (the installer can do this).
- The **old Wi-Fi stack**, which macOS needs for this driver. Download all
  three (each link is a zip with the kext inside):
  - [IOSkywalkFamily.kext](https://github.com/dortania/OpenCore-Legacy-Patcher/raw/d9604c36a432eaf243ea18659ff4d208187452d7/payloads/Kexts/Wifi/IOSkywalkFamily-v1.2.0.zip)
  - [IO80211FamilyLegacy.kext](https://github.com/dortania/OpenCore-Legacy-Patcher/raw/d9604c36a432eaf243ea18659ff4d208187452d7/payloads/Kexts/Wifi/IO80211FamilyLegacy-v1.0.0.zip)
  - [AMFIPass.kext](https://github.com/dortania/OpenCore-Legacy-Patcher/raw/d9604c36a432eaf243ea18659ff4d208187452d7/payloads/Kexts/Acidanthera/AMFIPass-v1.4.1-RELEASE.zip)

  They come from OpenCore Legacy Patcher; they are Apple's and Dhinak G's, so
  this project does not include them.

## Installing

1. **Back up:** copy your OpenCore EFI to a USB stick and check it boots.
2. Download the three kexts above and unzip them into your **Downloads** folder.
3. Download `AirPort_RTW89-<version>.zip` from
   [Releases](https://github.com/FranciumOS-org/Airport_RTW89/releases) and unzip it.
4. Run the **Kext Installer** that comes with it:
   - **macOS:** double-click `Kext Installer.command` (first time: right-click -> Open).
   - **Windows:** double-click `Kext Installer.cmd`.
   - **Linux:** `sh "Kext Installer.sh"`.

   It finds your `config.plist`, shows what it will change, and asks before
   doing anything. Your old config is saved as `config.plist.pre-airport-rtw89`.
   If Python is missing, it offers to install it.
5. Restart. Wi-Fi shows up in the menu bar within about 30 seconds.

To **update**, run the Kext Installer from the new release.

<details>
<summary><b>Installing by hand</b></summary>

1. Copy `AirPort_RTW89.kext` and the three kexts into `EFI/OC/Kexts`.
2. Delete `IO80211FamilyLegacy.kext/Contents/PlugIns/AirPortBrcmNIC.kext`
   (it is for Broadcom cards).
3. In ProperTree, run **OC Snapshot**, then check the order in
   `Kernel -> Add`. It must be: Lilu, IOSkywalkFamily, IO80211FamilyLegacy,
   AMFIPass, AirPort_RTW89, then its plugin
   `AirPort_RTW89.kext/Contents/PlugIns/AirPortRTW89Front.kext`. Move entries
   if Snapshot put them elsewhere.
4. Add to `Kernel -> Block`: `Identifier` `com.apple.iokit.IOSkywalkFamily`,
   `Strategy` `Exclude`, `Arch` `x86_64`, `MinKernel` `23.0.0`, `Enabled` true.
5. Set `Misc -> Security -> SecureBootModel` to `Disabled`.
6. On macOS Tahoe, add `-amfipassbeta` to `boot-args`.
7. If the same EFI also boots Ventura or older, give the four kexts
   `MinKernel` `23.0.0`.
8. For AirDrop: copy `OwlyAirLinkBridge.kext` out of
   `AirPort_RTW89.kext/Contents/PlugIns` into `EFI/OC/Kexts` and add it right
   after Lilu, and add BroadTek as in [BroadTek](#broadtek). The bridge is
   bound to the front build in the same bundle, so replace the driver bundle
   and the bridge together (`sudo efi/install.sh` does both).

</details>

## BroadTek

AirDrop from an iPhone and Handoff need the Mac's Bluetooth LE adverts, and
on a non-Apple Bluetooth controller macOS sends them without the Mac's
private address, so the iPhone ignores them.
[BroadTek](https://github.com/FranciumOS-org/BroadTek) (a Lilu plugin, MIT
licence; `BroadTek.kext` is in the release zip next to `AirPort_RTW89.kext`) adds that
address to each advert set, and lets bluetoothd start advertising at all. The
Kext Installer copies it and adds it to `config.plist` with the boot-arg
`-broadtekp2poff` (which keeps it from hooking the same function as the
AirDrop bridge). By hand: copy it to `EFI/OC/Kexts`, add it to
`Kernel -> Add` right after Lilu, and add `-broadtekp2poff` to `boot-args`.

- It works on the HCI stream, not on any one chip, and was tested with the
  RTL8852BE's Bluetooth (RealtekBluetoothFirmware) and the Intel AX210's
  (IntelBluetoothFirmware), both with BlueToolFixup.
- **Apple Watch unlock** (BroadTek 0.3.0, Intel Bluetooth only): add
  `-broadtekrw` to `boot-args`, restart into macOS, then run
  `sudo "BroadTek Watch Unlock/install.sh"` from the release folder. It adds a
  small helper that hands your Watch's key, which iCloud Keychain has already
  put in your keychain, to BroadTek after every login. It needs AMFI off
  (`amfi_get_out_of_my_way=0x1`). See
  [BroadTek's README](https://github.com/FranciumOS-org/BroadTek#apple-watch-unlock).
- Its patch for bluetoothd is made for macOS Tahoe 26.7.x; on other versions
  it may not apply, and then iPhones will not list the Mac.
- `-broadtekoff` turns it off; `-broadtekadvaddroff` keeps it loaded without
  changing the adverts.

## Troubleshooting

- **macOS does not start:** boot from your backup USB stick, then remove the
  kexts or restore `config.plist.pre-airport-rtw89`. On macOS Tahoe 26.7.3
  (`25G342`), if the machine hangs at `boot-uuid-media` or hard-resets early
  with the legacy `IOSkywalkFamily` stack, also block
  `com.apple.driver.AppleSkywalkAVB` and `com.apple.driver.AppleEthernetRL` in
  `Kernel -> Block`.
- **Sequoia 15 AirDrop bridge:** `OwlyAirLinkBridge.kext` requires Lilu >= 1.7.3
  and `-lilubetaall` in `boot-args` on macOS Sequoia 15.
- **WPA3 causes trouble:** add the boot-arg `-rtw89nowpa3`.
- **Bluetooth/Wi-Fi coexistence:** on combo cards, coex treats a silent
  Bluetooth scoreboard as Bluetooth on so BLE Continuity/AirDrop adverts share
  the antenna. Add `-rtw89btstrict` to restore the Linux behaviour.
- **AirDrop does not list the other Mac/iPhone, or `OwlyEB1FrontendVerified`
  is `No`:** the `OwlyAirLinkBridge.kext` in EFI is probably from a different
  build than the front. `ioreg -l -w0 | grep OwlyEB1Frontend` shows
  `OwlyEB1FrontendUUIDExpected` and `...Actual`. Copy
  `OwlyAirLinkBridge.kext` out of the current driver bundle's
  `Contents/PlugIns` again, or rerun `sudo efi/install.sh`; restart afterwards.
- **Collect logs for a report:** download the tools zip
  (`AirPort_RTW89-<version>-tools.zip`) and run `sudo tools/collect_logs.sh`.
  It makes one zip with the driver's and macOS's Wi-Fi logs. Passwords are
  never included and MAC addresses are shortened, but network names can
  appear, so check before posting publicly.
- `tools/rtw89ctl status` (from the tools zip) shows the connection, channel and speed.

## Reporting

Open an issue at <https://github.com/FranciumOS-org/Airport_RTW89/issues>
with your card, macOS version and the log zip. [TESTING.md](TESTING.md) lists
what to try.

## Building

On macOS with the Command Line Tools:

```sh
make fetch-firmware   # once: Realtek's firmware, from linux-firmware
make release          # build/release/AirPort_RTW89-<version>.zip and the tools zip
```

All driver, tool and host-test outputs target x86_64, including builds on Apple
Silicon. If the host's `kmutil` cannot inspect the x86_64 target, use local target
files for an offline export check of the main kext:

```sh
RTW89_KDK='/path/to/target/System/Library' make kext
```

That directory must contain `Kernels/kernel` and the declared IOKit dependencies
under `Extensions/`, including the copies of injected families used by the target
EFI. This checks symbol availability, not KPI version compatibility or vtable
patching; those still need validation on the target machine. Without `RTW89_KDK`,
the existing `kmutil` check is used. For builds from an extracted source archive,
pass `SOURCE_COMMIT=<source commit>` so the bundle records its source without Git.

The build runs the driver's tests in userspace first (`make hosttest`). To
install a build on this machine: `sudo efi/install.sh` (see
[efi/README.md](efi/README.md)).

| Path | What |
|---|---|
| `src/kext/`, `src/front/` | The kext: PCI device and macOS Wi-Fi interface |
| `src/compat_rtw89/`, `src/compat/` | The Linux parts rtw89 needs, written for macOS (association, WPA2/WPA3, data path) |
| `third_party/` | Linux rtw89, Linux 802.11 headers, hostap and Mbed TLS (for WPA3), unmodified |
| `installer/`, `efi/` | The Kext Installer and the shell installer |
| `tools/` | `rtw89ctl`, the log collector, the tests |

## Licence

GPL-2.0 ([LICENSE](LICENSE)). Vendored code keeps its own licence: Linux rtw89
GPL-2.0 OR BSD-3-Clause, hostap BSD-3-Clause, Mbed TLS Apache-2.0 OR
GPL-2.0-or-later. The kext includes Realtek's firmware, redistributed under
[firmware/LICENCE.rtlwifi_firmware.txt](firmware/LICENCE.rtlwifi_firmware.txt).
See [CREDITS.md](CREDITS.md).
