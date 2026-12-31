// SPDX-License-Identifier: GPL-2.0
/*
 * Native Wi-Fi: the driver's side of the seam to AirPortRTW89Front
 * (src/front/rtw89_front_api.h). When the front is in the registry, the kext
 * does not publish an Ethernet interface of its own; it connects to the front
 * and answers what IO80211 asks: scan, join, state, and the data frames of the
 * Wi-Fi interface. The requests and their answers follow AirPort_RTW88's
 * controller (AirPort_RTW88's AirportRTW88.cpp), which follows
 * AirportItlwm; the structures are the old family's (Ventura), which is what
 * OpenCore puts back on later systems.
 */
#include "AirPortRTW89.hpp"
#include "rtw89_chips.h"
#include "rtw89_driver_avail.hpp"
#include "rtw89_scan_ioctl.hpp"
#include "TX6ScanPolicy.hpp"
#include "../rtw89_release.h"

#include <IOKit/80211/apple80211_ioctl.h>
#include <IOKit/80211/apple80211_var.h>
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOLib.h>
#include <libkern/version.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/kpi_mbuf.h>
#include <sys/systm.h>
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
#include "OwlyAwdlEntitlement.hpp"
#include <kern/task.h>
#endif

#define LOG(fmt, ...) IOLog("AirPort_RTW89: " fmt "\n", ##__VA_ARGS__)

static_assert(sizeof(struct apple80211_scan_result) == 1164, "scan result layout is not Ventura's");

/* enough bits for request numbers 0..511 */
#define RTW89_SEEN_WORDS 8

struct AirPort_RTW89::NativeState {
    struct rtw89_front_ops front = {};
    struct apple80211_scan_result scanResult = {};
    unsigned int scanCursor = 0;
    /* the list being read, strongest first: addresses, taken when reading
     * starts (scanCursor 0) */
    uint8_t scanOrder[128][6] = {};
    unsigned int scanOrderLen = 0;
    bool scanInProgress = false;
    bool slicedInFlight = false;
    bool scanBootstrapTried = false;
    uint64_t awdlScansDeferred = 0;
    uint64_t lastConnectedScan = 0;     /* uptime (ns) of the last scan while connected */
    TX6ScanPolicy stationScan;
    uint64_t scanAskedAt = 0;
    uint64_t scanAskedFrames = 0;
    uint64_t scansHeldBusy = 0;         /* requests answered from the cache because the link was busy */
    uint32_t authLower = APPLE80211_AUTHTYPE_OPEN;
    uint32_t authUpper = APPLE80211_AUTHTYPE_NONE;
    uint8_t countryCode[APPLE80211_MAX_CC_LEN] = { 'Z', 'Z', 0 };
    uint32_t driverAvailCapsPosts = 0;  /* CARD_CAPABILITIES-triggered 0x37 posts since connect/wake */
    uint64_t lastDriverAvailPost = 0;   /* uptime (ns) of last CARD_CAPABILITIES-triggered 0x37 post */
    uint32_t powerSave = APPLE80211_POWERSAVE_MODE_DISABLED;
    uint8_t rsnIe[64] = {};             /* set by IO80211 for the next join */
    uint8_t rsnIeLen = 0;
    uint8_t roamProfile[76] = {};
    bool roamProfileValid = false;
    volatile UInt32 assocRequests = 0;  /* ASSOCIATE requests that reached us */
    bool linkUp = false;
    bool wasJoining = false;
    uint32_t deauthReason = 0;
    /* The passphrase of the join being handed over, from the newer request
     * form (too long for apple80211_key); wiped once the join has started. */
    uint8_t joinPass[64] = {};
    uint8_t joinPassLen = 0;
    /* Request numbers already logged as not answered here, one bit each, so
     * that a request macOS repeats does not fill the log. */
    uint64_t seenUnhandled[RTW89_SEEN_WORDS] = {};
    /* OWLY_NATIVE_IDENTITY_BRIDGE_BEGIN: opaque Apple identity only. */
    struct rtw89_front_native_vif_state airlink = {};
    /* OWLY_NATIVE_IDENTITY_BRIDGE_END */
};

/* The first bytes of a buffer, for the log. */

/* True the first time @number is seen. The bitmap covers every request number
 * the family knows (the highest in apple80211_ioctl.h is 353); a number past
 * the end is logged once per sighting, which is the lesser evil. */
static bool firstSighting(uint64_t seen[RTW89_SEEN_WORDS], int number)
{
    unsigned int n = (unsigned int)number;

    if (number < 0 || n >= RTW89_SEEN_WORDS * 64)
        return true;
    if (seen[n / 64] & (1ULL << (n % 64)))
        return false;
    seen[n / 64] |= 1ULL << (n % 64);
    return true;
}

/* ------------------------------------------------------------------ */
/*  Small helpers                                                       */
/* ------------------------------------------------------------------ */

/*
 * Working memory from the heap. IO80211 calls back into the controller from
 * inside its own requests (a power change makes it ask for the BSSID before
 * the first call has returned), on a kernel stack of 16 KB: buffers on the
 * stack of the request handler overflowed it.
 */
/*
 * Whether macOS is told the card does SAE and protected management frames
 * (capability bytes 9 and 6, see APPLE80211_IOC_CARD_CAPABILITIES). Told so,
 * macOS sends WPA3 joins (and WPA2 ones) with the password itself, and picks
 * SAE on WPA2/WPA3 mixed networks too; the MLME falls back to WPA2 there if
 * SAE does not get through. Without it, WPA3-only networks are refused by
 * macOS before they reach the driver. Boot-arg -rtw89nowpa3 turns it off.
 */
static bool advertiseWPA3()
{
    static int state;   /* 0: not read yet, 1: on, 2: off */

    if (!state) {
        int dummy;

        state = PE_parse_boot_argn("-rtw89nowpa3", &dummy, sizeof(dummy)) ? 2 : 1;
    }
    return state == 1;
}


struct Scratch {
    void *p;
    size_t n;
    explicit Scratch(size_t size) : p(IOMallocZero(size)), n(size) {}
    ~Scratch() { if (p) { bzero(p, n); IOFree(p, n); } }
    uint8_t *bytes() const { return static_cast<uint8_t *>(p); }
    Scratch(const Scratch &) = delete;
    Scratch &operator=(const Scratch &) = delete;
};

static unsigned int channelOfFreq(unsigned int freq)
{
    if (freq == 2484)
        return 14;
    if (freq >= 2412 && freq <= 2472)
        return (freq - 2407) / 5;
    if (freq >= 5000 && freq < 5925)
        return (freq - 5000) / 5;
    if (freq == 5935)
        return 2;
    if (freq >= 5955 && freq <= 7115)       /* 6 GHz */
        return (freq - 5950) / 5;
    return 0;
}

/* 6 GHz: not in the SDK's list. Read off IO80211.framework (Sequoia), which
 * tests this bit before it treats a scan channel as 6 GHz (PSC or not). */
enum { kChannelFlag6GHz = 0x2000 };

/*
 * The joined access point's last beacon, as a whole frame after its length:
 * not in the SDK either. The family's getBeaconInfo asks for it with a
 * 0x404-byte buffer, and CoreWLAN's networkHiddenOrBroadcast, which airportd
 * runs after every join, looks for the SSID element in it from byte 0x28 (4 of
 * length, 24 of header, 12 of fixed fields). No answer, or no such element,
 * and the network is remembered as a hidden one.
 */
enum { kIocBeaconInfo = 346 };
struct BeaconInfo {
    uint32_t len;
    uint8_t frame[1024];
} __attribute__((packed));
static_assert(sizeof(BeaconInfo) == 0x404, "beacon info is not the family's size");

/*
 * The other way, for the channels macOS names in a scan request.  Its own
 * flags say which band, since channel numbers repeat across them; 0 for a
 * channel this driver would not scan anyway.
 */
static unsigned int freqOfChannel(unsigned int channel, unsigned int flags)
{
    if (flags & APPLE80211_C_FLAG_2GHZ) {
        if (channel == 14)
            return 2484;
        if (channel >= 1 && channel <= 13)
            return 2407 + 5 * channel;
        return 0;
    }
    if (flags & kChannelFlag6GHz) {
        if (channel == 2)
            return 5935;
        if (channel >= 1 && channel <= 233)
            return 5950 + 5 * channel;
        return 0;
    }
    if (flags & APPLE80211_C_FLAG_5GHZ) {
        if (channel >= 1 && channel <= 184)
            return 5000 + 5 * channel;
        return 0;
    }
    /* no band given: the one the number is unambiguous in */
    if (channel >= 1 && channel <= 14)
        return channel == 14 ? 2484 : 2407 + 5 * channel;
    if (channel >= 36 && channel <= 184)
        return 5000 + 5 * channel;
    return 0;
}

/* What apple80211Request() returns is an IOReturn or a small errno; the BSD
 * ioctl path wants an errno. */
static int errnoOf(SInt32 r)
{
    if (r >= 0 && r < 256)
        return r;
    switch (r) {
    case kIOReturnNoMemory:     return ENOMEM;
    case kIOReturnBadArgument:  return EINVAL;
    case kIOReturnUnsupported:  return ENOTSUP;
    case kIOReturnBusy:         return EBUSY;
    case kIOReturnNotReady:     return ENXIO;
    case kIOReturnNotFound:     return ENOENT;
    case kIOReturnNoSpace:      return ENOSPC;
    default:                    return EIO;
    }
}

/* Upper authentication types whose sign-in is 802.1X (WPA/WPA2-Enterprise). */
static const uint32_t kEnterpriseAuth = APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA2 |
                                        APPLE80211_AUTHTYPE_8021X | APPLE80211_AUTHTYPE_SHA256_8021X;
static const uint32_t kPersonalAuth = APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK |
                                      APPLE80211_AUTHTYPE_SHA256_PSK;

/* SAE (WPA3-Personal): the header's bit, and the one Sequoia's IO80211
 * framework builds for its SAE joins (Apple80211Associate2). */
static const uint32_t kSaeAuth = APPLE80211_AUTHTYPE_WPA3_SAE | 0x1000;

static bool isEnterprise(uint32_t upper)
{
    return (upper & kEnterpriseAuth) && !(upper & kPersonalAuth);
}

static bool isConnected(const struct rtw89_glue_link &link)
{
    return link.state == RTW89_GLUE_LINK_CONNECTED;
}

static bool isJoining(const struct rtw89_glue_link &link)
{
    return link.state == RTW89_GLUE_LINK_JOINING || link.state == RTW89_GLUE_LINK_ASSOCIATED;
}

/* The band comes from the frequency: 6 GHz reuses the channel numbers. */
static uint32_t channelFlags(unsigned int freq, unsigned int width)
{
    return APPLE80211_C_FLAG_ACTIVE |
           (width >= 80 ? APPLE80211_C_FLAG_80MHZ :
            width >= 40 ? APPLE80211_C_FLAG_40MHZ : APPLE80211_C_FLAG_20MHZ) |
           (freq < 3000 ? APPLE80211_C_FLAG_2GHZ :
            freq < 5925 ? APPLE80211_C_FLAG_5GHZ : kChannelFlag6GHz);
}

/* A network of the scan list in the form IO80211 wants. @fullIes: all of its
 * elements (up to the field's 1024 bytes), else only the RSN element. */
static void fillScanResult(const struct rtw89_glue_bss &bss, const uint8_t *ies, size_t iesLen,
                           uint16_t beaconInt, struct apple80211_scan_result *d, bool fullIes)
{
    bzero(d, sizeof(*d));
    d->version = APPLE80211_VERSION;
    d->asr_channel.version = APPLE80211_VERSION;
    d->asr_channel.channel = bss.channel;
    /* the AP's own width: macOS weighs it when it picks between networks */
    d->asr_channel.flags = channelFlags(bss.freq, bss.width ? bss.width : 20);
    d->asr_noise = -95;
    d->asr_rssi = bss.signal;
    d->asr_snr = (int16_t)(bss.signal - d->asr_noise);
    d->asr_beacon_int = (int16_t)beaconInt;
    d->asr_cap = (int16_t)bss.capability;
    memcpy(d->asr_bssid, bss.bssid, APPLE80211_ADDR_LEN);
    d->asr_ssid_len = bss.ssid_len > APPLE80211_MAX_SSID_LEN ? APPLE80211_MAX_SSID_LEN : bss.ssid_len;
    memcpy(d->asr_ssid, bss.ssid, d->asr_ssid_len);

    if (fullIes) {
        /* whole elements only: a cut one could trip macOS's parser */
        size_t n = 0;

        while (n + 2 <= iesLen && n + 2 + ies[n + 1] <= iesLen &&
               n + 2 + ies[n + 1] <= sizeof(d->asr_ie_data))
            n += 2 + ies[n + 1];
        memcpy(d->asr_ie_data, ies, n);
        d->asr_ie_len = (int16_t)n;
    }
    for (size_t pos = 0; pos + 2 <= iesLen;) {
        size_t n = (size_t)ies[pos + 1] + 2;

        if (n > iesLen - pos)
            break;
        if (!fullIes && ies[pos] == 48 && !d->asr_ie_len && n <= sizeof(d->asr_ie_data)) {
            memcpy(d->asr_ie_data, ies + pos, n);
            d->asr_ie_len = (int16_t)n;
        }
        if (ies[pos] == 1 || ies[pos] == 50) {
            for (size_t j = 2; j < n && d->asr_nrates < APPLE80211_MAX_RATES; j++)
                d->asr_rates[d->asr_nrates++] = ies[pos + j];
        }
        pos += n;
    }
}

/*
 * The join request as Sequoia (900 bytes) and Tahoe (908 bytes) send it. The
 * old family would cut it down to Ventura's structure, where mode and both
 * authentication fields are narrower. Only the shared first 108 bytes are
 * read (RTW88AssocWire in the reference).
 */
struct HostAssoc {
    uint32_t upper, ssidLen, keyLen, cipher;
    uint8_t ssid[32], bssid[6], key[64];
};

/* The newer request's key type when the key is the passphrase itself: what
 * macOS sends once the card says it does SAE (it then leaves deriving the
 * pairwise master key to the driver). Seen with WPA2-PSK. */
enum { kHostCipherPassphrase = 10 };
/* Bytes of the request read: up to the end of a 64-byte key at 76. */
enum { kHostAssocPrefix = 140 };

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static bool decodeHostAssoc(const uint8_t *p, struct HostAssoc *out)
{
    uint32_t upper = le32(p + 12), ssidLen = le32(p + 16), keyLen = le32(p + 64);

    /* the key's version at 60: none on an open network (seen on
     * TDSB-Guest, Sequoia's 900 bytes) */
    if (le32(p) != 1 || le32(p + 4) != 2 || le32(p + 8) != 1 ||
        (le32(p + 60) != 1 && !(le32(p + 60) == 0 && upper == 0 && keyLen == 0)))
        return false;
    const uint32_t cipher = le32(p + 68);
    /* SAE, alone or with WPA2-PSK (a mixed network) */
    const bool sae = (upper & kSaeAuth) && !(upper & ~(kSaeAuth | 8));
    const bool passphrase = (upper == 8 || sae) && cipher == kHostCipherPassphrase;

    if ((upper != 0 && upper != 8 && !sae && !isEnterprise(upper)) || !ssidLen || ssidLen > 32)
        return false;
    if (sae && !passphrase)
        return false;
    if (passphrase ? keyLen < 1 || keyLen > 64 : upper == 8 ? keyLen != 32 : keyLen != 0)
        return false;
    for (uint32_t i = 0; i < ssidLen; i++)
        if (!p[20 + i])
            return false;
    if (p[52] & 1)
        return false;
    bzero(out, sizeof(*out));
    out->upper = upper;
    out->ssidLen = ssidLen;
    out->keyLen = keyLen;
    out->cipher = cipher;
    memcpy(out->ssid, p + 20, ssidLen);
    memcpy(out->bssid, p + 52, 6);
    memcpy(out->key, p + 76, keyLen);
    return true;
}

/*
 * A join request in the newer form that decodeHostAssoc() does not take (WPA3
 * for one, whose layout is not known yet): log its shape so it can be worked
 * out, never its contents. Per 4-byte word, '.' is zero and '#' is not; the
 * fields that are not secret are printed as numbers.
 */
static void logHostAssocShape(const uint8_t *p, uint32_t len)
{
    char map[908 / 4 + 1];
    uint32_t words = len / 4, i;

    for (i = 0; i < words && i < sizeof(map) - 1; i++)
        map[i] = (p[4 * i] | p[4 * i + 1] | p[4 * i + 2] | p[4 * i + 3]) ? '#' : '.';
    map[i] = 0;
    LOG("join request not understood (%u bytes): head %u %u %u, upper auth 0x%x, name length %u, "
        "key length %u, key type %u", len, le32(p), le32(p + 4), le32(p + 8), le32(p + 12),
        le32(p + 16), le32(p + 64), le32(p + 68));
    for (i = 0; i < words; i += 64) {
        char part[65];
        uint32_t n = words - i < 64 ? words - i : 64;

        memcpy(part, map + i, n);
        part[n] = 0;
        LOG("join request words %3u-%3u (bytes %3u-%3u): %s", i, i + n - 1, 4 * i, 4 * (i + n) - 1,
            part);
    }
}

static bool assocLooksValid(const struct apple80211_assoc_data *d)
{
    const uint32_t personal = APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK |
                              APPLE80211_AUTHTYPE_SHA256_PSK;
    bool secure;

    if (!d || d->version != APPLE80211_VERSION)
        return false;
    if (d->ad_mode != APPLE80211_AP_MODE_UNKNOWN && d->ad_mode != APPLE80211_AP_MODE_INFRA &&
        d->ad_mode != APPLE80211_AP_MODE_ANY)
        return false;
    if (!d->ad_ssid_len || d->ad_ssid_len > APPLE80211_MAX_SSID_LEN)
        return false;
    for (uint32_t i = 0; i < d->ad_ssid_len; i++)
        if (!d->ad_ssid[i])
            return false;
    secure = (d->ad_auth_upper & personal) != 0;
    if (d->ad_auth_lower != APPLE80211_AUTHTYPE_OPEN)
        return false;
    if (isEnterprise(d->ad_auth_upper))
        return true;
    if (d->ad_auth_upper != APPLE80211_AUTHTYPE_NONE && !secure)
        return false;
    /* A personal network's password can come inline, as the key with cipher
     * type 10, instead of a 32-byte pairwise master key (macOS 26.7.1, 25G241,
     * whose associate request is 592 bytes). */
    if (secure && d->ad_key.key_cipher_type == kHostCipherPassphrase)
        return d->ad_key.key_len > 0 && d->ad_key.key_len <= sizeof(d->ad_key.key);
    return secure ? d->ad_key.key_len == 32 : d->ad_key.key_len == 0;
}

/* ------------------------------------------------------------------ */
/*  Coming and going                                                    */
/* ------------------------------------------------------------------ */

enum {
    kNativeEventLink = 1,
    kNativeEventScanDone = 2,
    kNativeEventScanAborted = 4,
    kNativeEventDriverAvailable = 8,
};

void AirPort_RTW89::nativeEventsCall(thread_call_param_t self, thread_call_param_t)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(self);

    OSIncrementAtomic(&me->_nativeRunning);
    if (!me->_nativeClosing)
        me->nativeEvents();
    OSDecrementAtomic(&me->_nativeRunning);
}

/* Any context. */
void AirPort_RTW89::nativeNotify(UInt32 events)
{
    if (!_native || _nativeClosing || !_nativeCall)
        return;
    OSBitOrAtomic(events, &_nativeEvents);
    if (__atomic_load_n(&_frontReady, __ATOMIC_ACQUIRE))
        thread_call_enter(_nativeCall);
}

void AirPort_RTW89::nativeEvents()
{
    UInt32 events;

    do {
        events = _nativeEvents;
    } while (!OSCompareAndSwap(events, 0, &_nativeEvents));
    if (!_native || !_ns)
        return;

    if ((events & kNativeEventDriverAvailable) && !_halting && !_asleep)
        nativeDriverAvailable(true);
    if (events & (kNativeEventScanDone | kNativeEventScanAborted)) {
        UInt32 result = events & kNativeEventScanAborted ? 1 : 0;

        _ns->scanInProgress = false;
        _ns->scanCursor = 0;
        nativePost(APPLE80211_M_SCAN_DONE, &result, sizeof(result));
    }
    if (events & kNativeEventLink) {
        struct rtw89_glue_link link;

        rtw89_glue_link(&link);
        nativeLink(link);
    }
}

/* interface->postMessage(), once the front has handed over its functions */
void AirPort_RTW89::nativePost(unsigned int msg, void *data, size_t len)
{
    if (_ns && _ns->front.post_message)
        _ns->front.post_message(_ns->front.ctx, msg, data, len);
}

void AirPort_RTW89::nativeDriverAvailable(bool available)
{
    if (!_native || !_ns || _nativeClosing)
        return;
    Scratch buf(sizeof(Rtw89DriverAvailableEvent));
    Rtw89DriverAvailableEvent *ev = reinterpret_cast<Rtw89DriverAvailableEvent *>(buf.p);

    if (!ev)
        return;
    rtw89InitDriverAvailableEvent(ev, available,
                                  available ? "AirPort_RTW89 ready" : "AirPort_RTW89 unavailable");
    nativePost(APPLE80211_M_DRIVER_AVAILABLE, ev, sizeof(*ev));
}

void AirPort_RTW89::nativeNotifyDriverAvailable()
{
    nativeNotify(kNativeEventDriverAvailable);
}

// Called from wakeRadio under _commandLock, before availability is posted.
// No call into the front is allowed while that lock is held.
void AirPort_RTW89::nativeResetScanState()
{
    if (_ns) {
        /* Clear pre-sleep scan throttling so macOS reconnects immediately
         * after S3 resume instead of waiting for a stale scan gap. */
        _ns->scanInProgress = false;
        _ns->scanBootstrapTried = false;
        _ns->slicedInFlight = false;
        _ns->lastConnectedScan = 0;
        _ns->scanAskedAt = 0;
        _ns->stationScan = TX6ScanPolicy{};
        _ns->driverAvailCapsPosts = 0;
        _ns->lastDriverAvailPost = 0;
    }
}

void AirPort_RTW89::nativePowerChanged()
{
    nativePost(APPLE80211_M_POWER_CHANGED);
}

/* Whether a front personality is in the catalogue: injected by OpenCore, so it
 * will start, if it has not already. */
bool AirPort_RTW89::frontExpected()
{
    OSDictionary *matching = OSDictionary::withCapacity(1);
    const OSString *cls = OSString::withCString(RTW89_FRONT_CLASS);
    bool found = false;

    if (matching && cls && matching->setObject(gIOClassKey, cls)) {
        SInt32 generation = 0;
        OSOrderedSet *drivers = gIOCatalogue->findDrivers(matching, &generation);

        found = drivers && drivers->getCount() > 0;
        OSSafeReleaseNULL(drivers);
    }
    OSSafeReleaseNULL(cls);
    OSSafeReleaseNULL(matching);
    return found;
}

/* Called from start(), after the probe. True: the front is there and now
 * ours; the kext must not publish its own interface. */
bool AirPort_RTW89::connectFront()
{
    OSDictionary *matching = serviceMatching(RTW89_FRONT_CLASS);
    const OSSymbol *name = OSSymbol::withCString(RTW89_FRONT_CONNECT);
    struct rtw89_back_ops back = {};
    IOService *front = nullptr;
    IOReturn ret;

    if (matching) {
        /* Loaded by hand, the front is already running if it is there at all.
         * Both injected at boot, it may start after this driver: it waits for
         * the injected Wi-Fi family. Wait for it then, but only if OpenCore
         * put its personality in the catalogue, so the Ethernet-style mode
         * does not hold up the boot. */
        uint64_t wait = frontExpected() ? 30ULL * 1000 * 1000 * 1000 : 100ULL * 1000 * 1000;

        front = waitForMatchingService(matching, wait);
        matching->release();
        if (!front && wait > 100ULL * 1000 * 1000)
            LOG("the front is installed but did not start within 30 s");
    }
    if (!front || !name || front->getProvider() != _pci) {
        OSSafeReleaseNULL(name);
        OSSafeReleaseNULL(front);
        return false;
    }

    _ns = new NativeState;
    _nativeCall = _ns ? thread_call_allocate(nativeEventsCall, this) : nullptr;
    if (!_nativeCall) {
        delete _ns;
        _ns = nullptr;
        name->release();
        front->release();
        return false;
    }
    back.version = RTW89_FRONT_API_VERSION;
    back.ctx = this;
    back.get_mac = backGetMac;
    back.set_mac = backSetMac;
    back.request = backRequest;
    back.ioctl = backIoctl;
    back.ioctl_set = backIoctlSet;
    back.enable = backEnable;
    back.output = backOutput;
    back.power = backPower;
    back.log = backLog;
    back.vif_event = backVifEvent;
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
    back.native_output=backNativeOutput;
    back.native_window=backNativeWindow;
#endif

    __atomic_store_n(&_frontReady, false, __ATOMIC_RELEASE);
    _native = true;         /* the callbacks below may come during the call */
    ret = front->callPlatformFunction(name, true, &back, &_ns->front, nullptr, nullptr);
    name->release();
    if (ret != kIOReturnSuccess) {
        LOG("the front refused the connection: 0x%x", ret);
        _native = false;
        /* No nativeEventsCall was queued during negotiation. */
        thread_call_free(_nativeCall);
        _nativeCall = nullptr;
        delete _ns;
        _ns = nullptr;
        front->release();
        return false;
    }
    _front = front;
#if defined(OWLY_ABI6_FRONT_BRIDGE) && OWLY_ABI6_FRONT_BRIDGE
    /* No RX callback may enter until both halves of ABI v6 are connected. */
    IOLockLock(_owlyRxGateLock);
    _nativeClosing = false;
    const bool rxGateOpened = owly_abi6_gate_open(&_owlyRxGate);
    IOLockUnlock(_owlyRxGateLock);
    if (!rxGateOpened) {
        LOG("ABI6 RX gate refused open; disconnecting incomplete frontend");
        disconnectFront();
        return false;
    }
#endif
    /* Replay notifications raised synchronously by the connect call.
     * A refused front must never have a queued callback using its state. */
    __atomic_store_n(&_frontReady, true, __ATOMIC_RELEASE);
    nativeNotify(0);  /* Schedule a drain even if there are no new event bits. */
    _dataReady = true;
    /* macOS decides when to join and when to join again */
    rtw89_glue_set_rejoin(false);
    LOG("connected to %s: native Wi-Fi", RTW89_FRONT_CLASS);
    return true;
}

#if defined(OWLY_ABI6_FRONT_BRIDGE) && OWLY_ABI6_FRONT_BRIDGE
/* Borrowed radio data is deep-copied and drained before disconnect. P1's
 * verified frontend owns native RX; older feature modes remain observers. */
bool AirPort_RTW89::awdlHandoff(uint32_t kind, const uint8_t *raw, size_t len,
                                const uint8_t src[6], const uint8_t dst[6],
                                uint8_t channel,int8_t rssi,uint64_t received_us)
{
    /* Lock-protected callback admission. _ns may be deleted only AFTER
     * disconnectFront has CLOSED the gate and drained admitted callbacks.
     * Never call the frontend while holding this lock: Apple can reenter us.
     * RX runs on the rtw89 receive thread, not interrupt top half. */
    bool (*handoff)(void *, const struct owly_abi6_packet *) = nullptr;
    void *ctx = nullptr;
    if (!_owlyRxGateLock) return false;
    IOLockLock(_owlyRxGateLock);
    if (!_halting && !_asleep && _native && _ns &&
        _ns->front.owly_rx_handoff && owly_abi6_gate_enter(&_owlyRxGate)) {
        handoff = _ns->front.owly_rx_handoff;
        ctx = _ns->front.ctx;
    }
    IOLockUnlock(_owlyRxGateLock);
    if (!handoff) return false;

    bool ok = false;
    /* Gate B never compiled this branch. In Gate C2, avoid putting a
     * 1.5KiB packet on the 16KiB kernel RX stack. */
    if (raw && src && dst && len <= OWLY_ABI6_PACKET_MAX) {
        struct owly_abi6_packet *packet =
            static_cast<struct owly_abi6_packet *>(IOMalloc(sizeof(struct owly_abi6_packet)));
        if (packet) {
            if (owly_abi6_packet_make(packet, kind, raw, len, src, dst)) {
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
                packet->channel=channel;packet->rssi=rssi;packet->received_us=received_us;
#else
                (void)channel;(void)rssi;(void)received_us;
#endif
                ok = handoff(ctx, packet);
            }
            IOFree(packet, sizeof(struct owly_abi6_packet));
        }
    }

    IOLockLock(_owlyRxGateLock);
    (void)owly_abi6_gate_leave(&_owlyRxGate);
    IOLockUnlock(_owlyRxGateLock);
    return ok;
}
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
bool AirPort_RTW89::nativeRx(void *ctx,uint32_t kind,const uint8_t *raw,size_t len,
    const uint8_t src[6],const uint8_t dst[6],uint8_t channel,int8_t rssi,uint64_t received_us)
{
    return ctx && static_cast<AirPort_RTW89 *>(ctx)->awdlHandoff(kind,raw,len,src,dst,channel,rssi,received_us);
}
uint32_t AirPort_RTW89::backNativeOutput(void *ctx,mbuf_t m)
{
    auto *self=static_cast<AirPort_RTW89 *>(ctx);
    if(!m)return kIOReturnOutputDropped;
    size_t n=mbuf_pkthdr_len(m);int rc=-ENETDOWN;
    if(self && self->_native && self->_ns && !self->_nativeClosing &&
       !self->_halting && !self->_asleep && self->_ns->airlink.enabled && n>=14 && n<=2062) {
        Scratch copied(n);
        if(copied.p && !mbuf_copydata(m,0,n,copied.p))rc=rtw89_glue_native_output(copied.bytes(),n);
    }
    mbuf_freem(m); /* all statuses consume once; bounded queue copies before returning */
    if(self)self->setProperty("OwlyNativeTXEnqueueResult",static_cast<unsigned long long>(static_cast<uint32_t>(rc)),32);
    return rc ? kIOReturnOutputDropped : kIOReturnOutputSuccess;
}
int AirPort_RTW89::backNativeWindow(void *ctx,struct owly_link_window *out)
{
    auto *self=static_cast<AirPort_RTW89 *>(ctx);
    if(!out)return -EINVAL;
    bzero(out,sizeof(*out));
    if(!self || !self->_native || !self->_ns || self->_nativeClosing || self->_halting ||
       self->_asleep || !self->_ns->airlink.enabled)return -ENETDOWN;
    return rtw89_glue_native_window(out);
}
#endif
bool AirPort_RTW89::awdlRxAction(void *ctx, const uint8_t src[6],
                                 unsigned int subtype, unsigned int social_mask,
                                 const uint8_t *raw, size_t len)
{
    (void)subtype; (void)social_mask;
    /* Address 1 is the 802.11 receiver; packet src came from validated parser. */
    return static_cast<AirPort_RTW89 *>(ctx)->awdlHandoff(
        OWLY_ABI6_PACKET_ACTION, raw, len, src, raw ? raw + 4 : nullptr);
}
#if defined(OWLY_ABI6_C3_SCAN_OBSERVER) && OWLY_ABI6_C3_SCAN_OBSERVER
bool AirPort_RTW89::awdlRxScanSignature(void *ctx, const uint8_t src[6],
                                         const uint8_t *raw, size_t len)
{
    if (!ctx || !src || !raw || len < 31u) return false;
    /* Borrow only; awdlHandoff makes a deep copy and drains on teardown. */
    return static_cast<AirPort_RTW89 *>(ctx)->awdlHandoff(
        OWLY_ABI6_PACKET_C3_SCAN_SIGNATURE, raw, len, src, raw+4);
}
#endif
bool AirPort_RTW89::awdlRxIPv6(void *ctx, const uint8_t dst[6],
                               const uint8_t src[6], const uint8_t *ip6, size_t len)
{
    return static_cast<AirPort_RTW89 *>(ctx)->awdlHandoff(
        OWLY_ABI6_PACKET_IPV6, ip6, len, src, dst);
}
#endif

void AirPort_RTW89::disconnectFront()
{
    const OSSymbol *name;

#if defined(OWLY_ABI6_FRONT_BRIDGE) && OWLY_ABI6_FRONT_BRIDGE
    /* Close admission under same lock as enter(), BEFORE _ns can be freed.
     * Do NOT hold gate during wait: active callback must be able to leave. */
    if (_owlyRxGateLock) {
        IOLockLock(_owlyRxGateLock);
        owly_abi6_gate_close(&_owlyRxGate);
        _nativeClosing = true;
        IOLockUnlock(_owlyRxGateLock);
        unsigned int ms = 0;
        for (;;) {
            IOLockLock(_owlyRxGateLock);
            const bool drained = owly_abi6_gate_drained(&_owlyRxGate);
            IOLockUnlock(_owlyRxGateLock);
            if (drained) break;
            IOSleep(1);
            if (++ms % 5000 == 0)
                LOG("ABI6 RX gate draining callbacks (%u ms)", ms);
        }
    } else {
        _nativeClosing = true;
    }
#else
    _nativeClosing = true;
#endif
    if (!_front) return;
    if (_ns && _ns->front.set_apple_rsn)
        _ns->front.set_apple_rsn(_ns->front.ctx, false);
    if (_nativeCall) {
        /* nothing new is queued now; let one that is running finish */
        thread_call_cancel(_nativeCall);
        IOSleep(10);
        while (_nativeRunning)
            IOSleep(1);
        thread_call_free(_nativeCall);
        _nativeCall = nullptr;
    }
    if (_ns->linkUp) {
        _ns->linkUp = false;
        _ns->front.set_link(_ns->front.ctx, false, 0, 0);
    }
    nativePost(APPLE80211_M_POWER_CHANGED);
    name = OSSymbol::withCString(RTW89_FRONT_DISCONNECT);
    if (name) {
        /* returns when no call from the front is in progress any more */
        _front->callPlatformFunction(name, true, nullptr, nullptr, nullptr, nullptr);
        name->release();
    }
    _native = false;
    _front->release();
    _front = nullptr;
    delete _ns;
    _ns = nullptr;
}

/* ------------------------------------------------------------------ */
/*  From the driver: frames, link, scans                                */
/* ------------------------------------------------------------------ */

void AirPort_RTW89::nativeRxFrame(const uint8_t *frame, size_t len)
{
    mbuf_t m = _ns->front.alloc_packet(_ns->front.ctx, (unsigned int)len);

    if (!m)
        return;
    if (mbuf_copyback(m, 0, len, frame, MBUF_DONTWAIT) != 0) {
        mbuf_freem(m);
        return;
    }
    _ns->front.input_packet(_ns->front.ctx, m);
}

void AirPort_RTW89::nativeTxWake()
{
    _ns->front.tx_wake(_ns->front.ctx);
}

/* The link state changed (publishLink() has the new one). */
void AirPort_RTW89::nativeLink(const struct rtw89_glue_link &link)
{
    bool up = isConnected(link);
    bool joining = isJoining(link);

    if (up && !_ns->linkUp) {
        uint64_t mbit = link.mode >= 3 ? (link.width >= 80 ? 1201 : link.width >= 40 ? 574 : 287) :
                        link.mode == 2 ? (link.width >= 80 ? 866 : link.width >= 40 ? 400 : 173) :
                        link.mode == 1 ? (link.width >= 40 ? 300 : 144) : 54;

        _ns->linkUp = true;
        _ns->front.set_link(_ns->front.ctx, true, mbit * 1000000ULL, 0);
        /* the join macOS asked for is complete: associated and keys in place */
        nativePost(APPLE80211_M_ASSOC_DONE, nullptr, 0);
        LOG("native link up");
    } else if (!up && _ns->linkUp) {
        /* -2000 - reason: the AP sent us off */
        _ns->deauthReason = link.last_error <= -2000 ? (uint32_t)(-2000 - link.last_error) : 0;
        _ns->linkUp = false;
        _ns->front.set_link(_ns->front.ctx, false, 0, _ns->deauthReason);
        if (_ns->deauthReason)
            nativePost(APPLE80211_M_DEAUTH_RECEIVED, nullptr, 0);
        nativePost(APPLE80211_M_LINK_CHANGED, nullptr, 0);
        LOG("native link down");
    } else if (!up && !joining && _ns->wasJoining) {
        /* a join that did not get there: macOS is waiting to hear */
        nativePost(APPLE80211_M_ASSOC_DONE, nullptr, 0);
        LOG("native join failed (%d)", link.last_error);
    }
    _ns->wasJoining = joining;
}

/* A driver thread, with its locks held. */
void AirPort_RTW89::scanDone(void *ctx, bool aborted)
{
    static_cast<AirPort_RTW89 *>(ctx)->nativeNotify(aborted ? kNativeEventScanAborted :
                                                              kNativeEventScanDone);
}

/* ------------------------------------------------------------------ */
/*  From the front: rtw89_back_ops                                      */
/* ------------------------------------------------------------------ */

void AirPort_RTW89::backGetMac(void *ctx, uint8_t mac[6])
{
    struct rtw89_glue_info info = {};

    rtw89_glue_get_info(&info);
    memcpy(mac, info.mac, 6);
}

int AirPort_RTW89::backSetMac(void *ctx, const uint8_t mac[6])
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);
    int ret;

    IOLockLock(me->_commandLock);
    ret = rtw89_glue_set_mac(mac);
    IOLockUnlock(me->_commandLock);
    LOG("station address set to %02x:%02x:%02x:%02x:%02x:%02x: %d", mac[0], mac[1], mac[2],
        mac[3], mac[4], mac[5], ret);
    return ret;
}

int AirPort_RTW89::backEnable(void *ctx, bool on)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);
    int ret = 0;

    IOLockLock(me->_commandLock);
    if (on) {
        if (me->_halting)
            ret = -100;
        else if (me->_asleep)
            ret = -101;
        else if (!me->_wokeRadioOff)
            ret = me->radioUp();
    } else {
        rtw89_glue_down();
    }
    IOLockUnlock(me->_commandLock);
    LOG("interface %s: %d", on ? "enabled" : "disabled", ret);
    if (on && ret == 0)
        me->nativeNotifyDriverAvailable();
    return ret;
}

/* OWLY_NATIVE_IDENTITY_BRIDGE_BEGIN
 * Fail-closed lifecycle handshake. Callback returns true only if backend
 * accepted the transition. No Skywalk queue or data path is connected.
 * The opaque VIF cookie must never be dereferenced here.
 */
bool AirPort_RTW89::backVifEvent(void *ctx, void *vif, uint32_t role, uint32_t event,
                                  const uint8_t request_mac[6])
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);
    if (!me || !me->_ns || !vif || role != RTW89_FRONT_ROLE_AIRLINK_OBSERVED ||
        me->_nativeClosing || me->_halting || me->_asleep)
        return false;
    NativeState *ns = me->_ns;
#if defined(OWLY_AWDL_SERVICE_LIFECYCLE) && OWLY_AWDL_SERVICE_LIFECYCLE
    if (event == RTW89_FRONT_VIF_SERVICE_READY) {
        const bool ready = !request_mac && ns->airlink.cookie == vif &&
            ns->airlink.role == role && rtw89_glue_awdl_service_ready();
        me->setProperty("OwlyServiceBackendReadyLast", ready);
        return ready; /* No identity, enabled bit, template or radio mutation. */
    }
#endif
    /* Check the identity transition BEFORE touching the radio. */
    struct rtw89_front_native_vif_state next = ns->airlink;
    if (!rtw89_front_native_vif_update(&next, vif, role, event)) {
        LOG("OWLY backend VIF: identity transition rejected event=%u", (unsigned)event);
        return false;
    }

    int rc = 0;
    if (event == RTW89_FRONT_VIF_CREATED) {
        /* This is now a hardware transaction, not a cookie-only ACK. */
        if (!request_mac) return false;
        rc = rtw89_glue_awdl_vif_create(request_mac);
    } else if (event == RTW89_FRONT_VIF_ENABLED) {
        /* An Apple re-enable can prepare a new native sync transaction. */
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
        if (!ns->airlink.enabled) rc = rtw89_glue_awdl_vif_enable();
        else
#endif
        if (!rtw89_glue_awdl_vif_present()) rc = -1;
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
    } else if (event == RTW89_FRONT_VIF_DISABLED) {
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
        rc = rtw89_glue_awdl_vif_disable();
#else
        rc = rtw89_glue_awdl_sync_enable(false);
#endif
#endif
    } else if (event == RTW89_FRONT_VIF_DESTROYED) {
        rc = rtw89_glue_awdl_vif_destroy();
    }
    if (rc != 0) {
        LOG("OWLY backend VIF: hardware transition rejected event=%u rc=%d",
            (unsigned)event, rc);
        return false;
    }
    ns->airlink = next;
    if (event == RTW89_FRONT_VIF_CREATED)
        LOG("OWLY backend VIF: second P2P-client added; no AWDL RF TX or Skywalk");
    else if (event == RTW89_FRONT_VIF_DESTROYED)
        LOG("OWLY backend VIF: second P2P-client removed");
    return true;
}
/* OWLY_NATIVE_IDENTITY_BRIDGE_END */

void AirPort_RTW89::backPower(void *ctx, bool on)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);

    /*
     * IOKit powers IOPCIDevice and AirPortRTW89Front back on before
     * broadcasting kIOMessageSystemHasPoweredOn, and IOEthernetInterface
     * immediately calls AirPortRTW89Front::enable() in
     * controllerDidChangePowerState(). Waking the radio here (once IOPCIDevice
     * is back in D0) ensures enable() succeeds and IFF_RUNNING is restored
     * instead of failing with -101 while _asleep is still set.
     */
    if (on && me)
        me->wakeRadio();
}

uint32_t AirPort_RTW89::backOutput(void *ctx, mbuf_t m)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);
    size_t len = mbuf_pkthdr_len(m);
    uint8_t *frame = nullptr;
    void *handle;
    uint32_t result = kIOReturnOutputDropped;

    OSIncrementAtomic(&me->_txBusy);
    if (!me->_dataReady || !me->_ns->linkUp) {
        mbuf_freem(m);
    } else if (!rtw89_glue_tx_room()) {
        /* not consumed: the queue offers it again after tx_wake() */
        result = kIOReturnOutputStall;
    } else {
        if ((handle = rtw89_glue_tx_alloc(len, &frame))) {
            if (mbuf_copydata(m, 0, len, frame) == 0) {
                if (rtw89_glue_tx(handle) == 0)
                    result = kIOReturnOutputSuccess;
            } else {
                rtw89_glue_tx_cancel(handle);
            }
        }
        mbuf_freem(m);
    }
    OSDecrementAtomic(&me->_txBusy);
    return result;
}

/*
 * One line of the front's log, put in the same ring as ours so that the two
 * halves of an event read in order. The driver is built with IOLog redefined
 * to the ring's own function, so this is simply IOLog; the front is not, and
 * its own IOLog reaches nothing on a kext loaded from the EFI.
 */
void AirPort_RTW89::backLog(void *ctx, const char *line)
{
    if (line)
        IOLog("%s\n", line);
}

/*
 * A packet the family sent to awdl0. Unlike backOutput() above there is no
 * queue behind this and nothing to stall against: AWDL frames go out inside
 * availability windows, so a packet that cannot go now is dropped rather than
 * offered again later, when its window has passed anyway.
 */

int AirPort_RTW89::backRequest(void *ctx, unsigned int type, int number, void *interface, void *data)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);

    if (type != SIOCGA80211 && type != SIOCSA80211)
        return kIOReturnBadArgument;
    if (!data && number != APPLE80211_IOC_DISASSOCIATE)
        return kIOReturnBadArgument;
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
    if (me->_ns && interface && interface==me->_ns->airlink.cookie &&
        me->_ns->airlink.role==RTW89_FRONT_ROLE_AIRLINK_OBSERVED &&
        !me->_nativeClosing && !me->_halting && !me->_asleep)
        return me->nativeAwdlSyncRequest(type==SIOCSA80211,number,data);
#endif
    return me->nativeRequest(type == SIOCSA80211, number, data);
}

/*
 * The BSD ioctl in front of apple80211Request(). The old family unpacks most
 * requests itself; the exceptions are the ones whose layout differs on newer
 * systems or which it does not pass on (AirPort_RTW88's apple80211_ioctl()).
 */
int AirPort_RTW89::nativeScanHostPayload(unsigned int number, const void *payload,
                                         uint32_t length, const char *entry)
{
    Scratch decoded(sizeof(apple80211_scan_data));
    if (!decoded.p)
        return ENOMEM;
    auto &scan = *static_cast<apple80211_scan_data *>(decoded.p);
    if (!rtw89DecodeHostScan(number, payload, length, scan)) {
        LOG("native scan bridge rejected: %s, type %u, wire size %u", entry, number, length);
        return EINVAL;
    }
    LOG("native scan bridge: %s, type %u, wire size %u, target length %u, channels %u",
        entry, number, length, scan.ssid_len, scan.num_channels);
    return errnoOf(nativeRequest(true, APPLE80211_IOC_SCAN_REQ, &scan));
}

int AirPort_RTW89::backIoctl(void *ctx, void *interface, void *vif, void *ifnet, unsigned long cmd,
                             void *data, bool *handled)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);
    struct rtw89_front_ops *front = &me->_ns->front;
    struct apple80211req *req = static_cast<struct apple80211req *>(data);
    bool isGet = cmd == SIOCGA80211 || (req && rtw89ScanGet40(cmd, (unsigned int)req->req_type));
    bool isSet = cmd == SIOCSA80211 || (req && rtw89ScanSet40(cmd, (unsigned int)req->req_type));

    /* requests can arrive while the front is still attaching the interface,
     * before it has handed over its functions: those are the family's */
    if (!front->super_ioctl || !front->interface) {
        *handled = false;
        return 0;
    }
    *handled = true;
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
    int awdlResult=0;
    if (me->nativeAwdlGetEnvelope(interface,vif,cmd,data,&awdlResult))
        return awdlResult;
#endif
    if (version_major < 23 || !req || (!isGet && !isSet) || vif || interface != front->interface)
        return front->super_ioctl(front->ctx, interface, vif, ifnet, cmd, data);

    /* the wrapper is the family's to change: take what is needed first */
    const uint32_t reqType = (uint32_t)req->req_type;
    const uint32_t reqVal = (uint32_t)req->req_val;
    const uint32_t len = req->req_len;
    const user_addr_t reqData = (user_addr_t)req->req_data;

    /*
     * The join request macOS sends: 856 bytes on Sonoma, 900 on Sequoia, 908
     * on Tahoe.  Only the size differs -- the first kHostAssocPrefix bytes,
     * which is all that is read, are laid out the same in all three -- so
     * Sonoma was failing to associate for want of its number being listed
     * (issue #4).
     */
    if (isSet && reqType == APPLE80211_IOC_ASSOCIATE &&
        (len == 856 || len == 900 || len == 908) && reqData) {
        uint8_t prefix[kHostAssocPrefix];
        struct HostAssoc host;

        if (copyin(reqData, prefix, sizeof(prefix)) == 0 && decodeHostAssoc(prefix, &host)) {
            Scratch assocBuf(sizeof(struct apple80211_assoc_data));
            struct apple80211_assoc_data &assoc = *static_cast<struct apple80211_assoc_data *>(assocBuf.p);
            SInt32 r;

            assoc.version = APPLE80211_VERSION;
            assoc.ad_mode = APPLE80211_AP_MODE_INFRA;
            assoc.ad_auth_lower = APPLE80211_AUTHTYPE_OPEN;
            assoc.ad_auth_upper = host.upper;
            assoc.ad_ssid_len = host.ssidLen;
            memcpy(assoc.ad_ssid, host.ssid, host.ssidLen);
            memcpy(assoc.ad_bssid.octet, host.bssid, 6);
            assoc.ad_key.version = APPLE80211_VERSION;
            assoc.ad_key.key_cipher_type = host.cipher;
            if (host.cipher == kHostCipherPassphrase) {
                /* longer than apple80211_key's buffer: carried beside it */
                memcpy(me->_ns->joinPass, host.key, host.keyLen);
                me->_ns->joinPassLen = (uint8_t)host.keyLen;
            } else {
                assoc.ad_key.key_len = host.keyLen;
                memcpy(assoc.ad_key.key, host.key, host.keyLen);
            }
            r = me->nativeRequest(true, APPLE80211_IOC_ASSOCIATE, &assoc);
            bzero(me->_ns->joinPass, sizeof(me->_ns->joinPass));
            me->_ns->joinPassLen = 0;
            bzero(&assoc, sizeof(assoc));
            bzero(&host, sizeof(host));
            bzero(prefix, sizeof(prefix));
            return errnoOf(r);
        }
        bzero(prefix, sizeof(prefix));
        {
            Scratch whole(len);

            if (whole.p && copyin(reqData, whole.p, len) == 0)
                logHostAssocShape(whole.bytes(), len);
        }
    }

    const bool scanBridge = (isGet && reqType == APPLE80211_IOC_SCAN_RESULT) ||
                            (isSet && (reqType == APPLE80211_IOC_SCAN_REQ ||
                                       reqType == APPLE80211_IOC_SCAN_REQ_MULTIPLE));
    const bool scalarPowerSave = isSet && len == 0 && reqType == APPLE80211_IOC_POWERSAVE;
    const bool scalarDisassociate = isSet && len == 0 && reqType == APPLE80211_IOC_DISASSOCIATE;
    const bool channelsBridge = isGet && reqType == APPLE80211_IOC_CHANNELS_INFO;

    if (!scanBridge && !scalarPowerSave && !scalarDisassociate && !channelsBridge) {
        const UInt32 before = me->_ns->assocRequests;
        int sr = front->super_ioctl(front->ctx, interface, vif, ifnet, cmd, data);

        /* a join the family turned down before it got to us */
        if (isSet && reqType == APPLE80211_IOC_ASSOCIATE && (sr == ENOTSUP || sr == EOPNOTSUPP) &&
            me->_ns->assocRequests == before && len >= sizeof(struct apple80211_assoc_data) &&
            len <= 64U * 1024U && reqData) {
            Scratch assocBuf(sizeof(struct apple80211_assoc_data));
            struct apple80211_assoc_data &assoc = *static_cast<struct apple80211_assoc_data *>(assocBuf.p);

            if (copyin(reqData, &assoc, sizeof(assoc)) == 0 && assocLooksValid(&assoc))
                sr = errnoOf(me->nativeRequest(true, APPLE80211_IOC_ASSOCIATE, &assoc));
            bzero(&assoc, sizeof(assoc));
        }
        return sr;
    }

    if (len > 64U * 1024U)
        return EINVAL;
    if (len == 0) {
        if (scalarPowerSave) {
            me->_ns->powerSave = reqVal;
            return 0;
        }
        if (!scalarDisassociate)
            return front->super_ioctl(front->ctx, interface, vif, ifnet, cmd, data);
        return errnoOf(me->nativeRequest(true, reqType, nullptr));
    }
    if (!reqData)
        return EFAULT;

    if (channelsBridge) {
        if (len < sizeof(struct apple80211_channels_info))
            return EINVAL;
        void *out = IOMallocZero(len);
        if (!out)
            return ENOMEM;
        int e = errnoOf(me->nativeRequest(false, reqType, out));
        if (!e)
            e = copyout(out, reqData, len);
        IOFree(out, len);
        return e;
    }

    if (isGet && reqType == APPLE80211_IOC_SCAN_RESULT) {
        struct apple80211_scan_result *result = nullptr;
        int e = errnoOf(me->nativeRequest(false, reqType, &result));

        if (e)
            return e;
        if (!result)
            return ENOENT;
        void *out = IOMallocZero(len);
        if (!out)
            return ENOMEM;
        memcpy(out, result, len < sizeof(*result) ? len : sizeof(*result));
        e = copyout(out, reqData, len);
        IOFree(out, len);
        return e;
    }

    /* the scan requests */
    if (len < (reqType == APPLE80211_IOC_SCAN_REQ ? sizeof(struct apple80211_scan_data) :
                                                    sizeof(struct apple80211_scan_multiple_data)))
        return EINVAL;
    void *payload = IOMallocZero(len);
    if (!payload)
        return ENOMEM;
    int e = copyin(reqData, payload, len);
    if (!e && rtw89HostScanLayout(reqType, len))
        e = me->nativeScanHostPayload(reqType, payload, len, "bsd");
    else if (!e)
        e = errnoOf(me->nativeRequest(true, reqType, payload));
    IOFree(payload, len);
    return e;
}

/* The other way requests come in on newer systems: already split into get
 * and set, with either the wrapper or the unpacked structure as @data. */
int AirPort_RTW89::backIoctlSet(void *ctx, void *interface, void *vif, void *skywalk, void *data,
                                bool *handled)
{
    AirPort_RTW89 *me = static_cast<AirPort_RTW89 *>(ctx);
    struct rtw89_front_ops *front = &me->_ns->front;
    const UInt32 before = me->_ns->assocRequests;
    int sr;

    if (!front->super_ioctl_set || !front->interface) {
        *handled = false;
        return 0;
    }
    *handled = true;
    if (data && interface == front->interface && !vif) {
        struct apple80211req *req = static_cast<struct apple80211req *>(data);

        /* This SET entry has no ioctl command word. Handle the known host
         * layouts before the legacy family reads its sixteen-slot structure. */
        if (version_major >= 23 && rtw89HostScanLayout((unsigned int)req->req_type, req->req_len)) {
            if (!req->req_data)
                return EFAULT;
            Scratch payload(req->req_len);
            if (!payload.p)
                return ENOMEM;
            int error = copyin((user_addr_t)req->req_data, payload.p, req->req_len);
            if (!error)
                return me->nativeScanHostPayload((unsigned int)req->req_type,
                                                 payload.p, req->req_len, "split-set");
            // An internal family request may already own a kernel buffer.
            // Do not dereference it speculatively; retain the original parser.
            LOG("native scan bridge deferred: split-set copyin error %d", error);
            *handled = false;
            return 0;
        }

        if (req->req_type == APPLE80211_IOC_POWERSAVE && req->req_len == 0 &&
            req->req_val >= APPLE80211_POWERSAVE_MODE_DISABLED &&
            req->req_val <= APPLE80211_POWERSAVE_MODE_MAX_POWERSAVE) {
            me->_ns->powerSave = (uint32_t)req->req_val;
            return 0;
        }
    }

    sr = front->super_ioctl_set(front->ctx, interface, vif, skywalk, data);
    if (me->_ns->assocRequests != before || !data)
        return sr;

    if (assocLooksValid(static_cast<struct apple80211_assoc_data *>(data)))
        return me->nativeRequest(true, APPLE80211_IOC_ASSOCIATE, data);

    struct apple80211req *req = static_cast<struct apple80211req *>(data);
    if (req->req_type == APPLE80211_IOC_ASSOCIATE &&
        req->req_len >= sizeof(struct apple80211_assoc_data) && req->req_len <= 64U * 1024U &&
        req->req_data) {
        Scratch assocBuf(sizeof(struct apple80211_assoc_data));
            struct apple80211_assoc_data &assoc = *static_cast<struct apple80211_assoc_data *>(assocBuf.p);

        if (copyin((user_addr_t)req->req_data, &assoc, sizeof(assoc)) == 0 &&
            assocLooksValid(&assoc))
            sr = me->nativeRequest(true, APPLE80211_IOC_ASSOCIATE, &assoc);
        bzero(&assoc, sizeof(assoc));
    }
    return sr;
}

/* ------------------------------------------------------------------ */
/*  apple80211Request(): one item, get or set                           */
/* ------------------------------------------------------------------ */

/*
 * A join for a network not heard yet: a phone's hotspot that Instant Hotspot
 * has only just turned on, which the sliced scans while connected may take
 * minutes to reach. One scan over every channel, also probing for it by name,
 * then the caller tries again. The old link is already down (the join left
 * it), so nothing is slowed. Called with _commandLock held; the scan's end is
 * seen through rtw89_glue_scanning(), which does not take it. True when the
 * network was heard.
 */
bool AirPort_RTW89::joinAfterScan(const uint8_t *ssid, uint32_t ssidLen)
{
    struct rtw89_glue_bss bss;
    unsigned int i;
    int ret, waited;

    for (waited = 0; rtw89_glue_scanning() && waited < 8000; waited += 100)
        IOSleep(100);
    _ns->slicedInFlight = false;
    _ns->scanInProgress = true;
    ret = rtw89_glue_scan_for(ssid, ssidLen);
    if (ret) {
        _ns->scanInProgress = false;
        LOG("no scan for the network asked for: %d", ret);
        return false;
    }
    for (waited = 0; rtw89_glue_scanning() && waited < 10000; waited += 100)
        IOSleep(100);
    for (i = 0; rtw89_glue_scan_entry(i, &bss, nullptr, 0, nullptr, nullptr); i++)
        if (bss.ssid_len == ssidLen && !memcmp(bss.ssid, ssid, ssidLen)) {
            LOG("the network asked for heard after a scan of its own (%u MHz, %d dBm)",
                bss.freq, bss.signal);
            return true;
        }
    LOG("the network asked for not heard after a scan of its own");
    return false;
}

int AirPort_RTW89::nativeAssociate(void *data)
{
    struct apple80211_assoc_data *d = static_cast<struct apple80211_assoc_data *>(data);
    static const uint8_t zero[6] = {};
    const uint32_t personal = APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK |
                              APPLE80211_AUTHTYPE_SHA256_PSK | kSaeAuth;
    struct rtw89_glue_link link;
    const uint8_t *bssid, *pmk = nullptr, *password = nullptr;
    size_t passwordLen = 0;
    bool secure, enterprise, fromPassphrase = false;
    int ret;

    OSIncrementAtomic(&_ns->assocRequests);
    if (!d || d->version != APPLE80211_VERSION || !d->ad_ssid_len ||
        d->ad_ssid_len > APPLE80211_MAX_SSID_LEN)
        return kIOReturnBadArgument;

    secure = (d->ad_auth_upper & personal) != 0;
    enterprise = isEnterprise(d->ad_auth_upper);
    if (d->ad_auth_lower != APPLE80211_AUTHTYPE_OPEN ||
        (d->ad_auth_upper != APPLE80211_AUTHTYPE_NONE && !secure && !enterprise)) {
        LOG("join turned down: lower auth %u, upper auth 0x%x, key length %u, key type %u",
            d->ad_auth_lower, d->ad_auth_upper, d->ad_key.key_len, d->ad_key.key_cipher_type);
        return kIOReturnUnsupported;
    }
    /* The key handshake is the driver's, also after an 802.1X sign-in:
     * IO80211's supplicant is only started by its own handling of this
     * request, which newer systems' form of it never reaches. Without it
     * IO80211 passes the sign-in's master key down (CIPHER_KEY). */
    if (_ns->front.set_apple_rsn)
        _ns->front.set_apple_rsn(_ns->front.ctx, false);
    if (enterprise) {
        /* nothing to check: the keys come later */
    } else if (secure && _ns->joinPassLen) {
        /* the password itself (macOS sends it so to a card that does SAE):
         * SAE with it, or the WPA2 pairwise master key derived from it */
        fromPassphrase = true;
        password = _ns->joinPass;
        passwordLen = _ns->joinPassLen;
    } else if (secure && d->ad_key.key_cipher_type == kHostCipherPassphrase) {
        /* The same password, but inside the request itself: macOS 26.7.1
         * (25G241) sends a 592-byte associate request whose key is the
         * passphrase (cipher type 10) rather than a PMK. Taken as a 32-byte
         * PMK it failed the 4-way handshake on every join. Never read past
         * the key buffer. */
        if (!d->ad_key.key_len || d->ad_key.key_len > sizeof(d->ad_key.key)) {
            LOG("join: inline password of %u bytes refused", d->ad_key.key_len);
            return kIOReturnBadArgument;
        }
        password = d->ad_key.key;
        passwordLen = d->ad_key.key_len;
        fromPassphrase = true;
        LOG("join: the request carries the password itself, %u bytes", d->ad_key.key_len);
    } else if (secure) {
        /* IO80211 hands over the pairwise master key; the 4-way handshake is
         * the driver's */
        if (d->ad_key.key_len != 32)
            return kIOReturnUnsupported;
        pmk = d->ad_key.key;
    } else if (d->ad_key.key_len) {
        return kIOReturnUnsupported;
    }
    bssid = memcmp(d->ad_bssid.octet, zero, 6) ? d->ad_bssid.octet : nullptr;

    IOLockLock(_commandLock);
    rtw89_glue_link(&link);
    if ((isConnected(link) || isJoining(link)) && strlen(link.ssid) == d->ad_ssid_len &&
        !memcmp(link.ssid, d->ad_ssid, d->ad_ssid_len) &&
        (!bssid || !memcmp(bssid, link.bssid, 6) || !memcmp(bssid, link.asked_bssid, 6))) {
        /* the same request again while it is being carried out */
        IOLockUnlock(_commandLock);
        return kIOReturnSuccess;
    }
    if (link.state != RTW89_GLUE_LINK_DOWN)
        rtw89_glue_leave();
    _ns->authLower = d->ad_auth_lower;
    _ns->authUpper = d->ad_auth_upper;
    if (enterprise) {
        /* our own RSN element: the handshake that repeats it is ours */
        const uint8_t *ie = nullptr;
        size_t ieLen = 0;

        ret = rtw89_glue_join_ext(d->ad_ssid, d->ad_ssid_len, bssid, ie, ieLen);
        if (ret == -2 && bssid)
            ret = rtw89_glue_join_ext(d->ad_ssid, d->ad_ssid_len, nullptr, ie, ieLen);
    } else if (fromPassphrase) {
        const char *pass = (const char *)password;

        ret = rtw89_glue_join_password(d->ad_ssid, d->ad_ssid_len, bssid, pass, passwordLen);
        if (ret == -2 && bssid)
            ret = rtw89_glue_join_password(d->ad_ssid, d->ad_ssid_len, nullptr, pass,
                                           passwordLen);
    } else {
        ret = rtw89_glue_join_pmk(d->ad_ssid, d->ad_ssid_len, bssid, pmk);
        if (ret == -2 && bssid) /* that access point is not in the list: any of the network's */
            ret = rtw89_glue_join_pmk(d->ad_ssid, d->ad_ssid_len, nullptr, pmk);
    }
    if (ret == -2 && joinAfterScan(d->ad_ssid, d->ad_ssid_len)) {
        /* heard now: the same join again */
        if (enterprise)
            ret = rtw89_glue_join_ext(d->ad_ssid, d->ad_ssid_len, nullptr, nullptr, 0);
        else if (fromPassphrase)
            ret = rtw89_glue_join_password(d->ad_ssid, d->ad_ssid_len, nullptr,
                                           (const char *)password, passwordLen);
        else
            ret = rtw89_glue_join_pmk(d->ad_ssid, d->ad_ssid_len, nullptr, pmk);
    }
    if (_tx6 && !ret) {
        uint64_t now;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now);
        _ns->stationScan.join(now, (uint64_t)link.tx_frames + link.rx_frames);
    }
    IOLockUnlock(_commandLock);
    LOG("join requested by macOS (%s, upper auth 0x%x, %u-byte name): %d",
        enterprise ? "802.1X" : !secure ? "open" :
        (d->ad_auth_upper & kSaeAuth) ? "WPA3, password" : fromPassphrase ? "WPA2, passphrase" : "WPA2",
        d->ad_auth_upper, d->ad_ssid_len, ret);
    if (ret == -2)
        return ENOENT;
    return ret ? kIOReturnError : kIOReturnSuccess;
}

int AirPort_RTW89::nativeRequest(bool isSet, int number, void *data)
{
    struct rtw89_glue_link link;

    rtw89_glue_link(&link);

    switch (number) {
    case APPLE80211_IOC_SSID: {
        struct apple80211_ssid_data *d = static_cast<struct apple80211_ssid_data *>(data);

        if (isSet)
            return kIOReturnSuccess;    /* the join request carries the name */
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->ssid_len = (uint32_t)strnlen(link.ssid, sizeof(d->ssid_bytes));
        memcpy(d->ssid_bytes, link.ssid, d->ssid_len);
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_AUTH_TYPE: {
        struct apple80211_authtype_data *d = static_cast<struct apple80211_authtype_data *>(data);

        if (isSet) {
            _ns->authLower = d->authtype_lower;
            _ns->authUpper = d->authtype_upper;
            if (_ns->front.set_apple_rsn)
                _ns->front.set_apple_rsn(_ns->front.ctx, false);
        } else {
            bzero(d, sizeof(*d));
            d->version = APPLE80211_VERSION;
            d->authtype_lower = _ns->authLower;
            d->authtype_upper = _ns->authUpper;
        }
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_ASSOCIATE:
        return isSet ? nativeAssociate(data) : kIOReturnUnsupported;

    case APPLE80211_IOC_DISASSOCIATE:
        if (!isSet)
            return kIOReturnUnsupported;
        /* sent as part of preparing a join as well: not while one is under way */
        if (isJoining(link))
            return kIOReturnSuccess;
        IOLockLock(_commandLock);
        rtw89_glue_leave();
        IOLockUnlock(_commandLock);
        return kIOReturnSuccess;

    case APPLE80211_IOC_CIPHER_KEY: {
        struct apple80211_key *key = static_cast<struct apple80211_key *>(data);
        uint64_t rsc = 0;
        bool pairwise;
        int ret;

        if (!isSet)
            return kIOReturnUnsupported;
        if (key->version != APPLE80211_VERSION)
            return kIOReturnBadArgument;
        /* 6 the PMK, 9 the whole master session key (64 bytes, running on
         * into the padding), of which the PMK is the first half */
        if (key->key_cipher_type == APPLE80211_CIPHER_PMK || key->key_cipher_type == 9) {
            /* the 802.1X sign-in is through: its master key, for our handshake */
            if (!key->key_len)
                return kIOReturnSuccess;        /* forget the last one: done on leaving */
            if (key->key_len < 32 || key->key_len > 64) {
                LOG("master key from the sign-in (type %u) with %u bytes: not usable",
                    key->key_cipher_type, key->key_len);
                return kIOReturnBadArgument;
            }
            ret = rtw89_glue_set_pmk(key->key, 32);
            LOG("master key from the sign-in (type %u, %u bytes): %d", key->key_cipher_type,
                key->key_len, ret);
            /* -67: nothing to use it for now; the next join brings it again */
            return ret && ret != -67 ? kIOReturnError : kIOReturnSuccess;
        }
        if (key->key_cipher_type == APPLE80211_CIPHER_PMKSA)
            return kIOReturnSuccess;        /* no cache of earlier sign-ins */
        if (key->key_len > APPLE80211_KEY_BUFF_LEN) {
            LOG("key of type %u from IO80211 with %u bytes: too long", key->key_cipher_type,
                key->key_len);
            return kIOReturnBadArgument;
        }
        if (key->key_cipher_type == APPLE80211_CIPHER_NONE)
            return kIOReturnSuccess;
        if (key->key_cipher_type != APPLE80211_CIPHER_AES_CCM) {
            LOG("key of type %u from IO80211 (flags 0x%x, %u bytes): not supported",
                key->key_cipher_type, key->key_flags, key->key_len);
            return kIOReturnUnsupported;
        }
        /* as AirportItlwm reads them: flags 4 the pairwise key, 0 a group key */
        if (key->key_flags != 4 && key->key_flags != 0)
            return kIOReturnUnsupported;
        pairwise = key->key_flags == 4;
        for (unsigned int i = 0; i < key->key_rsc_len && i < 6; i++)
            rsc |= (uint64_t)key->key_rsc[i] << (8 * i);
        ret = rtw89_glue_set_key(pairwise, pairwise ? 0 : key->key_index, key->key, key->key_len, rsc);
        LOG("%s key from IO80211 (index %u, %u bytes): %d", pairwise ? "pairwise" : "group",
            key->key_index, key->key_len, ret);
        /* -67: the handshake of this connection is the driver's own, the
         * key is not needed */
        if (ret && ret != -67)
            return kIOReturnError;
        nativePost(APPLE80211_M_RSN_HANDSHAKE_DONE);
        return kIOReturnSuccess;
    }

    case APPLE80211_IOC_RSN_IE:
    case APPLE80211_IOC_AP_IE_LIST: {
        struct rtw89_glue_bss bss;
        Scratch iesBuf(1024);
        uint8_t *ies = iesBuf.bytes();
        size_t len = 0;

        if (number == APPLE80211_IOC_RSN_IE) {
            struct apple80211_rsn_ie_data *d = static_cast<struct apple80211_rsn_ie_data *>(data);
            size_t own;

            if (isSet) {
                /* the element IO80211's supplicant wants us to associate with */
                _ns->rsnIeLen = 0;
                if (d->len >= 2 && d->len <= sizeof(_ns->rsnIe) && d->ie[0] == 48) {
                    memcpy(_ns->rsnIe, d->ie, d->len);
                    _ns->rsnIeLen = (uint8_t)d->len;
                }
                return kIOReturnSuccess;
            }
            /* ours, as sent: a handshake has to repeat it */
            own = rtw89_glue_assoc_rsn_ie(d->ie, sizeof(d->ie));
            if (own) {
                d->version = APPLE80211_VERSION;
                d->len = (uint16_t)own;
                return kIOReturnSuccess;
            }
        }
        if (isSet)
            return kIOReturnUnsupported;
        if (link.state == RTW89_GLUE_LINK_DOWN ||
            !rtw89_glue_find_bss(link.bssid, &bss, ies, 1024, &len, nullptr))
            return kIOReturnNotFound;
        for (size_t pos = 0; pos + 2 <= len; pos += (size_t)ies[pos + 1] + 2) {
            size_t n = (size_t)ies[pos + 1] + 2;

            if (n > len - pos)
                break;
            if (ies[pos] != 48)
                continue;
            if (number == APPLE80211_IOC_RSN_IE) {
                struct apple80211_rsn_ie_data *d = static_cast<struct apple80211_rsn_ie_data *>(data);

                if (n > sizeof(d->ie))
                    return kIOReturnNoSpace;
                d->version = APPLE80211_VERSION;
                d->len = (uint16_t)n;
                memcpy(d->ie, ies + pos, n);
            } else {
                struct apple80211_ap_ie_data *d = static_cast<struct apple80211_ap_ie_data *>(data);

                if (!d->ie_data || n > d->len)
                    return kIOReturnNoSpace;
                d->version = APPLE80211_VERSION;
                d->len = (uint32_t)n;
                memcpy(d->ie_data, ies + pos, n);
            }
            return kIOReturnSuccess;
        }
        return kIOReturnNotFound;
    }

    case APPLE80211_IOC_SCAN_REQ:
    case APPLE80211_IOC_SCAN_REQ_MULTIPLE: {
        uint8_t wantSsid[APPLE80211_MAX_SSID_LEN];
        uint16_t wantFreqs[APPLE80211_MAX_CHANNELS];
        size_t wantSsidLen = 0, nWantFreqs = 0;
        int ret;

        if (!isSet)
            return kIOReturnUnsupported;
        // Decide whether requests can be coalesced only after parsing
        // the target and serializing with the hardware submission.
        /*
         * What was actually asked for. Until now the request was thrown away
         * and every scan was a wildcard one: macOS says which network and
         * which channel when it switches a phone's hotspot on, and looking
         * everywhere instead is both slower and, while connected, liable to
         * be answered out of the cache below before the hotspot is ever
         * heard (issue #7).
         */
        if (number == APPLE80211_IOC_SCAN_REQ) {
            const struct apple80211_scan_data *d =
                static_cast<const struct apple80211_scan_data *>(data);
            uint32_t n = d->num_channels;

            if (d->ssid_len > 0 && d->ssid_len <= sizeof(wantSsid)) {
                wantSsidLen = d->ssid_len;
                memcpy(wantSsid, d->ssid, wantSsidLen);
            }
            if (n > APPLE80211_MAX_CHANNELS)
                n = APPLE80211_MAX_CHANNELS;
            for (uint32_t i = 0; i < n && nWantFreqs < sizeof(wantFreqs) / sizeof(wantFreqs[0]); i++) {
                uint16_t freq = (uint16_t)freqOfChannel(d->channels[i].channel,
                                                        d->channels[i].flags);

                if (freq)
                    wantFreqs[nWantFreqs++] = freq;
            }
        }

        // An explicit name or single frequency can be a phone hotspot
        // or a join probe. Never hold either one behind a station timer.
        const bool wildcard = !wantSsidLen && !nWantFreqs;
        const bool broad = _tx6 ? tx6_scan_broad(wantSsidLen, nWantFreqs) : wildcard;
        bool awdlBusy = false;
        const bool awdlProtected = rtw89_glue_awdl_scan_protect(&awdlBusy);
        setProperty("OwlyNativeScanProtected", awdlProtected);
        setProperty("OwlyNativeScanBusy", awdlBusy);

        IOLockLock(_commandLock);
        if (_ns->scanInProgress) {
            // A partial background slice cannot answer a new directed probe.
            const bool retry = !broad && _ns->slicedInFlight;
            IOLockUnlock(_commandLock);
            return retry ? kIOReturnBusy : kIOReturnSuccess;
        }
        _ns->scanCursor = 0;
        rtw89_glue_link(&link);
        uint64_t now;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now);
        const bool connected = isConnected(link);
        const bool paced = (broad && connected) || (wildcard && awdlProtected);
        bool busy = false, hold = false;
        if (connected && broad) {
            const uint64_t frames = (uint64_t)link.tx_frames + link.rx_frames;
            if (_tx6) {
                const auto decision = _ns->stationScan.evaluate(now, frames, _ns->lastConnectedScan);
                hold = decision != TX6ScanPolicy::Allow;
                busy = decision == TX6ScanPolicy::ModerateTraffic ||
                       decision == TX6ScanPolicy::HeavyTraffic;
            } else {
                busy = rtw89_station_scan_busy(now, _ns->scanAskedAt, frames, _ns->scanAskedFrames);
                _ns->scanAskedAt = now;
                _ns->scanAskedFrames = frames;
                hold = rtw89_station_scan_cached(busy, now, _ns->lastConnectedScan);
            }
        }
        const bool deferPeer = paced && awdlProtected &&
            owly_native_scan_cached(true, awdlBusy, now, _ns->lastConnectedScan);
        if ((broad && isJoining(link)) || deferPeer || hold) {
            UInt32 result = 0;
            if (busy && !awdlProtected)
                setProperty("RTW89ScansHeldBusy", ++_ns->scansHeldBusy, 64);
            if (deferPeer) {
                setProperty("OwlyNativeScansDeferred", ++_ns->awdlScansDeferred, 64);
                _ns->scanBootstrapTried = true;
            }
            IOLockUnlock(_commandLock);
            // A post can synchronously re-enter us.
            nativePost(APPLE80211_M_SCAN_DONE, &result, sizeof(result));
            return kIOReturnSuccess;
        }
        _ns->slicedInFlight = _tx6 && paced;
        _ns->scanInProgress = true;
        if (wantSsidLen || nWantFreqs)
            ret = rtw89_glue_scan_directed(wantSsidLen ? wantSsid : nullptr, wantSsidLen,
                                           nWantFreqs ? wantFreqs : nullptr, nWantFreqs);
        else
            ret = rtw89_glue_scan();
        if (ret)
            _ns->scanInProgress = false;
        else if (paced)
            _ns->lastConnectedScan = now;
        IOLockUnlock(_commandLock);
        if (ret)
            return ret == -16 ? kIOReturnBusy : kIOReturnError;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_SCANCACHE_CLEAR:
        if (!isSet)
            return kIOReturnUnsupported;
        _ns->scanCursor = 0;
        _ns->scanBootstrapTried = false;
        return kIOReturnSuccess;

    case APPLE80211_IOC_SCAN_RESULT: {
        struct apple80211_scan_result **out = static_cast<struct apple80211_scan_result **>(data);
        struct rtw89_glue_bss bss;
        Scratch iesBuf(1024);
        uint8_t *ies = iesBuf.bytes();
        uint16_t beaconInt = 100;
        size_t len = 0;

        if (isSet)
            return kIOReturnUnsupported;
        *out = nullptr;
        /*
         * Strongest first: the menu shows the networks in the order they
         * come. The order is fixed when reading starts, each network then
         * looked up by its address (it may have gone meanwhile).
         */
        if (_ns->scanCursor == 0) {
            Scratch listBuf(128 * sizeof(struct rtw89_glue_bss));
            struct rtw89_glue_bss *list = reinterpret_cast<struct rtw89_glue_bss *>(listBuf.bytes());
            unsigned int n = list ? rtw89_glue_scan_results(list, 128) : 0;

            for (unsigned int i = 1; i < n; i++) {
                struct rtw89_glue_bss key = list[i];
                unsigned int j = i;

                for (; j > 0 && list[j - 1].signal < key.signal; j--)
                    list[j] = list[j - 1];
                list[j] = key;
            }
            for (unsigned int i = 0; i < n; i++)
                memcpy(_ns->scanOrder[i], list[i].bssid, 6);
            _ns->scanOrderLen = n;
        }
        /* hidden networks have no name to show */
        while (_ns->scanCursor < _ns->scanOrderLen) {
            if (!rtw89_glue_find_bss(_ns->scanOrder[_ns->scanCursor++], &bss, ies, 1024, &len,
                                     &beaconInt) || !bss.ssid_len)
                continue;
            /* all elements: without HT/VHT/HE ones macOS takes every network
             * for 802.11a/g */
            fillScanResult(bss, ies, len, beaconInt, &_ns->scanResult, true);
            *out = &_ns->scanResult;
            return kIOReturnSuccess;
        }
        if (_ns->scanInProgress && _ns->scanCursor == 0)
            return kIOReturnBusy;
        /* newer systems may only ever read the list: one scan of our own
         * when it is empty */
        if (_ns->scanCursor == 0 && !_ns->scanBootstrapTried &&
            link.state == RTW89_GLUE_LINK_DOWN && rtw89_glue_is_up()) {
            int ret;

            _ns->scanBootstrapTried = true;
            bool awdlBusy=false;
            const bool awdlProtected=rtw89_glue_awdl_scan_protect(&awdlBusy);
            uint64_t now;
            absolutetime_to_nanoseconds(mach_absolute_time(), &now);
            if(owly_native_scan_cached(awdlProtected,awdlBusy,now,_ns->lastConnectedScan)) {
                setProperty("OwlyNativeScanProtected",awdlProtected);
                setProperty("OwlyNativeScanBusy",awdlBusy);
                setProperty("OwlyNativeScansDeferred",++_ns->awdlScansDeferred,64);
                return 5; /* no new results; do not restart RF scan from GET */
            }
            IOLockLock(_commandLock);
            if (_ns->scanInProgress) {
                IOLockUnlock(_commandLock);
                return kIOReturnBusy;
            }
            _ns->slicedInFlight = _tx6 && awdlProtected;
            _ns->scanInProgress = true;
            ret = rtw89_glue_scan();
            if (ret)
                _ns->scanInProgress = false;
            else if (awdlProtected)
                _ns->lastConnectedScan = now;
            IOLockUnlock(_commandLock);
            if (ret)
                return kIOReturnError;
            return kIOReturnBusy;
        }
        _ns->scanCursor = 0;
        return 5;       /* the end of the list */
    }
    case APPLE80211_IOC_CURRENT_NETWORK: {
        struct rtw89_glue_bss bss = {};
        Scratch iesBuf(1024);
        uint8_t *ies = iesBuf.bytes();
        uint16_t beaconInt = 100;
        size_t len = 0;

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return kIOReturnNotReady;
        if (!rtw89_glue_find_bss(link.bssid, &bss, ies, 1024, &len, &beaconInt)) {
            /* not in the list any more: from what the connection itself knows */
            memcpy(bss.bssid, link.bssid, 6);
            bss.ssid_len = (uint8_t)strnlen(link.ssid, 32);
            memcpy(bss.ssid, link.ssid, bss.ssid_len);
            bss.channel = (uint8_t)channelOfFreq(link.freq);
            bss.signal = link.signal;
        }
        fillScanResult(bss, ies, len, beaconInt, static_cast<struct apple80211_scan_result *>(data),
                       true);
        return kIOReturnSuccess;
    }
    case kIocBeaconInfo: {
        BeaconInfo *d = static_cast<BeaconInfo *>(data);
        struct rtw89_glue_bss bss = {};
        Scratch iesBuf(1024);
        uint8_t *ies = iesBuf.bytes();
        uint16_t beaconInt = 100;
        size_t len = 0, at = 36, n = 0;

        if (isSet || !d)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return kIOReturnNotReady;
        bzero(d, sizeof(*d));
        if (!ies || !rtw89_glue_find_bss(link.bssid, &bss, ies, 1024, &len, &beaconInt))
            len = 0;
        else
            /* whole elements only, as many as fit */
            while (n + 2 <= len && n + 2 + ies[n + 1] <= len &&
                   at + n + 2 + ies[n + 1] <= sizeof(d->frame))
                n += 2 + ies[n + 1];
        /* Not in the list any more, or nothing kept of it: the name the
         * connection knows, which is what the check compares with. */
        if (!n) {
            size_t ssidLen = strnlen(link.ssid, 32);

            d->frame[at] = 0;
            d->frame[at + 1] = (uint8_t)ssidLen;
            memcpy(d->frame + at + 2, link.ssid, ssidLen);
            at += 2 + ssidLen;
        } else {
            memcpy(d->frame + at, ies, n);
            at += n;
        }
        d->frame[0] = 0x80;                     /* beacon */
        memset(d->frame + 4, 0xff, 6);          /* broadcast */
        memcpy(d->frame + 10, link.bssid, 6);
        memcpy(d->frame + 16, link.bssid, 6);
        d->frame[32] = (uint8_t)beaconInt;
        d->frame[33] = (uint8_t)(beaconInt >> 8);
        d->frame[34] = (uint8_t)bss.capability;
        d->frame[35] = (uint8_t)(bss.capability >> 8);
        d->len = (uint32_t)at;
        return kIOReturnSuccess;
    }

    case APPLE80211_IOC_STATE: {
        struct apple80211_state_data *d = static_cast<struct apple80211_state_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->state = isConnected(link) ? APPLE80211_S_RUN :
                   link.state == RTW89_GLUE_LINK_ASSOCIATED ? APPLE80211_S_ASSOC :
                   link.state == RTW89_GLUE_LINK_JOINING ? APPLE80211_S_AUTH :
                   _ns->scanInProgress ? APPLE80211_S_SCAN : APPLE80211_S_INIT;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_CHANNEL: {
        struct apple80211_channel_data *d = static_cast<struct apple80211_channel_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->channel.version = APPLE80211_VERSION;
        d->channel.channel = channelOfFreq(link.freq);
        d->channel.flags = channelFlags(link.freq, link.width);
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_BSSID: {
        struct apple80211_bssid_data *d = static_cast<struct apple80211_bssid_data *>(data);

        if (isSet)
            return kIOReturnSuccess;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        memcpy(d->bssid.octet, link.bssid, 6);
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_RSSI: {
        struct apple80211_rssi_data *d = static_cast<struct apple80211_rssi_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->num_radios = 1;
        d->rssi_unit = APPLE80211_UNIT_DBM;
        d->rssi[0] = d->aggregate_rssi = link.signal;
        d->rssi_ext[0] = d->aggregate_rssi_ext = link.signal;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_NOISE: {
        struct apple80211_noise_data *d = static_cast<struct apple80211_noise_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->num_radios = 1;
        d->noise_unit = APPLE80211_UNIT_DBM;
        d->noise[0] = d->aggregate_noise = -95;
        d->noise_ext[0] = d->aggregate_noise_ext = -95;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_RATE: {
        struct apple80211_rate_data *d = static_cast<struct apple80211_rate_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->num_radios = 1;
        d->rate[0] = link.tx_rate.kbps / 1000;      /* Mb/s */
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_RATE_SET: {
        struct apple80211_rate_set_data *d = static_cast<struct apple80211_rate_set_data *>(data);
        struct rtw89_glue_bss bss;
        Scratch iesBuf(1024);
        uint8_t *ies = iesBuf.bytes();
        size_t len = 0;

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link) ||
            !rtw89_glue_find_bss(link.bssid, &bss, ies, 1024, &len, nullptr))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        for (size_t pos = 0; pos + 2 <= len; pos += (size_t)ies[pos + 1] + 2) {
            size_t n = (size_t)ies[pos + 1] + 2;

            if (n > len - pos)
                break;
            if (ies[pos] != 1 && ies[pos] != 50)
                continue;
            for (size_t j = 2; j < n && d->num_rates < APPLE80211_MAX_RATES; j++) {
                struct apple80211_rate *r = &d->rates[d->num_rates++];

                r->version = APPLE80211_VERSION;
                r->rate = ies[pos + j] & 0x7f;
                r->flags = ies[pos + j] & 0x80 ? APPLE80211_RATE_FLAG_BASIC : APPLE80211_RATE_FLAG_NONE;
            }
        }
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_MCS_INDEX_SET: {
        struct apple80211_mcs_index_set_data *d =
            static_cast<struct apple80211_mcs_index_set_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        for (unsigned int mcs = 0; mcs < 8U * (link.nss ? link.nss : 1); mcs++)
            d->mcs_set_map[mcs / 8] |= (uint8_t)(1U << (mcs % 8));
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_MCS: {
        struct apple80211_mcs_data *d = static_cast<struct apple80211_mcs_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->index = link.tx_rate.mcs;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_TX_NSS:
    case APPLE80211_IOC_NSS: {
        struct apple80211_nss_data *d = static_cast<struct apple80211_nss_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->nss = link.nss ? link.nss : 2;
        return kIOReturnSuccess;
    }

    case APPLE80211_IOC_OP_MODE: {
        struct apple80211_opmode_data *d = static_cast<struct apple80211_opmode_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->op_mode = APPLE80211_M_STA;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_HT_CAPABILITY: {
        /* Legacy configure needs the complete IE to build its own TLV7.
         * GET154 used to fall through to Unsupported, leaving HT length 0.
         */
        if (isSet) return kIOReturnUnsupported;
        static_assert(sizeof(apple80211_ht_capability)==32,"Legacy GET154 ABI");
        const int rc=rtw89_glue_awdl_ht_capability(data,sizeof(apple80211_ht_capability));
        setProperty("OwlyAWDLHTCapabilityResult",static_cast<unsigned long long>(static_cast<uint32_t>(-rc)),32);
        if (!rc) setProperty("OwlyAWDLHTCapabilityIE",static_cast<uint8_t *>(data)+4,28);
        return rc ? -rc : kIOReturnSuccess;
    }
    case APPLE80211_IOC_PHY_MODE: {
        struct apple80211_phymode_data *d = static_cast<struct apple80211_phymode_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        /* every rtw89 chip does 802.11ax. The list ends there: an 802.11be
         * link is reported as 802.11ax, the family has no bit for it. */
        d->phy_mode = APPLE80211_MODE_11A | APPLE80211_MODE_11B | APPLE80211_MODE_11G |
                      APPLE80211_MODE_11N | APPLE80211_MODE_11AC | APPLE80211_MODE_11AX;
        d->active_phy_mode = link.state == RTW89_GLUE_LINK_DOWN ? APPLE80211_MODE_AUTO :
                             link.mode >= 3 ? APPLE80211_MODE_11AX :
                             link.mode == 2 ? APPLE80211_MODE_11AC :
                             link.mode == 1 ? APPLE80211_MODE_11N :
                             link.freq > 3000 ? APPLE80211_MODE_11A : APPLE80211_MODE_11G;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_CARD_CAPABILITIES: {
        struct apple80211_capability_data *d =
            static_cast<struct apple80211_capability_data *>(data);
        static const unsigned int caps[] = {
            APPLE80211_CAP_TKIP, APPLE80211_CAP_AES_CCM, APPLE80211_CAP_WPA2,
            APPLE80211_CAP_TKIPMIC, APPLE80211_CAP_SHSLOT, APPLE80211_CAP_SHPREAMBLE,
        };

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        for (unsigned int cap : caps)
            d->capabilities[cap / 8] |= (uint8_t)(1U << (cap % 8));
        /* the rest as AirportItlwm publishes it for this family */
        d->capabilities[2] = 0xFF;
        d->capabilities[3] = 0x2B;
        d->capabilities[4] = 0xAD;
        d->capabilities[5] = 0x8C;
        d->capabilities[6] = 0x8C;
        d->capabilities[7] = 0x84;
        /*
         * The family's structure carries 12 capability bytes, not the 8 of
         * the header here (measured: macOS reads 12 back, the last 4 zero),
         * and the front passes the family's buffer straight through. Byte 9
         * is where Sequoia's IO80211 framework looks for SAE: bit 0x08
         * (capability 75) or Apple80211Associate2 says "SAE is not
         * supported" and never sends a WPA3 join, bit 0x10 (76) for picking
         * the SAE key management suite.
         */
        if (advertiseWPA3())
            static_cast<uint8_t *>(d->capabilities)[9] |= 0x08 | 0x10;
        /*
         * Byte 6, bit 0x01 (capability 48): protected management frames.
         * __getMFPCaps tests byte 6 & 0x11, and Apple80211Associate2 takes
         * the SAE suite only from a card that has it, so without it a WPA3
         * network (MFP required) is refused with -3900 before any request
         * leaves macOS (traced in IO80211.framework under lldb).
         */
        if (advertiseWPA3())
            d->capabilities[6] |= 0x01;
        /*
         * When enX attaches after airportd has already launched, airportd's
         * interfaceAdded() initializes node->isDriverAvailable = false, subscribes
         * to APPLE80211_M_DRIVER_AVAILABLE (0x37), links the node, and immediately
         * reads CARD_CAPABILITIES. Scheduling 0x37 asynchronously here guarantees
         * airportd receives availability even if our boot-time post fired before
         * interfaceAdded() subscribed, preventing persistent error 37
         * ("driver not available") on auto-join and wake.
         */
        if (_probed && !_asleep && !_halting) {
            uint64_t now = 0;
            absolutetime_to_nanoseconds(mach_absolute_time(), &now);
            if (rtw89ShouldAnnounceDriverAvailOnCaps(_ns->driverAvailCapsPosts,
                                                     _ns->lastDriverAvailPost, now)) {
                _ns->driverAvailCapsPosts++;
                _ns->lastDriverAvailPost = now;
                nativeNotifyDriverAvailable();
            }
        }
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_POWER: {
        struct apple80211_power_data *d = static_cast<struct apple80211_power_data *>(data);

        if (isSet) {
            int ret = 0;

            if (d->version != APPLE80211_VERSION || !d->num_radios ||
                d->num_radios > APPLE80211_MAX_RADIO)
                return kIOReturnBadArgument;
            if (d->power_state[0] != APPLE80211_POWER_ON && d->power_state[0] != APPLE80211_POWER_OFF)
                return kIOReturnUnsupported;
            IOLockLock(_commandLock);
            if (d->power_state[0] == APPLE80211_POWER_ON) {
                _wokeRadioOff = false;
                ret = radioUp();
            } else {
                rtw89_glue_down();
            }
            IOLockUnlock(_commandLock);
            LOG("Wi-Fi turned %s by macOS: %d", d->power_state[0] == APPLE80211_POWER_ON ? "on" : "off",
                ret);
            if (ret)
                return kIOReturnError;
            if (d->power_state[0] == APPLE80211_POWER_ON)
                nativeDriverAvailable(true);
            nativePost(APPLE80211_M_POWER_CHANGED, nullptr, 0);
            return kIOReturnSuccess;
        }
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->num_radios = 1;
        d->power_state[0] = rtw89_glue_is_up() ? APPLE80211_POWER_ON : APPLE80211_POWER_OFF;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_POWERSAVE: {
        struct apple80211_powersave_data *d = static_cast<struct apple80211_powersave_data *>(data);

        if (isSet) {
            _ns->powerSave = d->powersave_level;
            return kIOReturnSuccess;
        }
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->powersave_level = _ns->powerSave;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_COUNTRY_CODE: {
        struct apple80211_country_code_data *d =
            static_cast<struct apple80211_country_code_data *>(data);

        if (isSet) {
            if (d->cc[0] != 'x' && d->cc[0] != 'X') {
                memcpy(_ns->countryCode, d->cc, sizeof(_ns->countryCode));
                _ns->countryCode[APPLE80211_MAX_CC_LEN - 1] = 0;
                /* the regulatory domain while not connected: 6 GHz needs one */
                IOLockLock(_commandLock);
                rtw89_glue_set_country(reinterpret_cast<const char *>(_ns->countryCode));
                IOLockUnlock(_commandLock);
                LOG("country set by macOS: %.2s", _ns->countryCode);
                nativePost(APPLE80211_M_COUNTRY_CODE_CHANGED, nullptr, 0);
            }
            return kIOReturnSuccess;
        }
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        memcpy(d->cc, _ns->countryCode, sizeof(d->cc));
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_LOCALE: {
        struct apple80211_locale_data *d = static_cast<struct apple80211_locale_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->locale = APPLE80211_LOCALE_ROW;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_SUPPORTED_CHANNELS:
    case APPLE80211_IOC_HW_SUPPORTED_CHANNELS: {
        struct apple80211_sup_channel_data *d =
            static_cast<struct apple80211_sup_channel_data *>(data);
        Scratch channelBuf(sizeof(struct rtw89_glue_channel) * APPLE80211_MAX_CHANNELS);
        struct rtw89_glue_channel *channels = static_cast<struct rtw89_glue_channel *>(channelBuf.p);
        unsigned int n;

        if (isSet)
            return kIOReturnUnsupported;
        n = rtw89_glue_channels(channels, APPLE80211_MAX_CHANNELS);
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->num_channels = n;
        for (unsigned int i = 0; i < n; i++) {
            d->supported_channels[i].version = APPLE80211_VERSION;
            d->supported_channels[i].channel = channels[i].channel;
            d->supported_channels[i].flags = channelFlags(channels[i].freq, 20);
        }
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_CHANNELS_INFO: {
        struct apple80211_channels_info *d = static_cast<struct apple80211_channels_info *>(data);
        Scratch channelBuf(sizeof(struct rtw89_glue_channel) * APPLE80211_MAX_CHANNELS);
        struct rtw89_glue_channel *channels = static_cast<struct rtw89_glue_channel *>(channelBuf.p);
        unsigned int n;

        if (isSet)
            return kIOReturnUnsupported;
        n = rtw89_glue_channels(channels, APPLE80211_MAX_CHANNELS);
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        for (unsigned int i = 0; i < n; i++) {
            d->chan_num[i] = channels[i].channel;
            d->passive[i] = channels[i].passive;
            d->radar_dfs[i] = channels[i].radar;
            d->support_40Mhz[i] = channels[i].channel != 14;
            d->support_80Mhz[i] = channels[i].freq > 5000;
            d->chan_spec[i] = channels[i].channel;
        }
        d->num_chan_specs = (uint16_t)n;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_DRIVER_VERSION:
    case APPLE80211_IOC_HARDWARE_VERSION: {
        struct apple80211_version_data *d = static_cast<struct apple80211_version_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        if (number == APPLE80211_IOC_DRIVER_VERSION)
            snprintf(d->string, sizeof(d->string), "%s (AirPort_RTW89 " RTW89_VERSION_STRING ")",
                     rtw89_chip_name(_deviceID));
        else
            strlcpy(d->string, rtw89_chip_name(_deviceID), sizeof(d->string));
        d->string_len = (uint16_t)strlen(d->string);
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_RADIO_INFO: {
        struct apple80211_radio_info_data *d =
            static_cast<struct apple80211_radio_info_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->count = 1;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_TX_ANTENNA:
    case APPLE80211_IOC_ANTENNA_DIVERSITY: {
        struct apple80211_antenna_data *d = static_cast<struct apple80211_antenna_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->num_radios = 1;
        d->antenna_index[0] = 1;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_INT_MIT: {
        struct apple80211_intmit_data *d = static_cast<struct apple80211_intmit_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->int_mit = APPLE80211_INT_MIT_AUTO;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_PROTMODE: {
        struct apple80211_protmode_data *d = static_cast<struct apple80211_protmode_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->protmode = APPLE80211_PROTMODE_OFF;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_TXPOWER: {
        struct apple80211_txpower_data *d = static_cast<struct apple80211_txpower_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return ENXIO;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->txpower_unit = APPLE80211_UNIT_PERCENT;
        d->txpower = 100;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_ROAM_THRESH: {
        struct apple80211_roam_threshold_data *d =
            static_cast<struct apple80211_roam_threshold_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->threshold = 100;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_ROAM_PROFILE:
        if (isSet) {
            memcpy(_ns->roamProfile, data, sizeof(_ns->roamProfile));
            _ns->roamProfileValid = true;
            return kIOReturnSuccess;
        }
        if (!_ns->roamProfileValid)
            return kIOReturnError;
        memcpy(data, _ns->roamProfile, sizeof(_ns->roamProfile));
        return kIOReturnSuccess;

    case APPLE80211_IOC_LINK_CHANGED_EVENT_DATA: {
        struct apple80211_link_changed_event_data *d =
            static_cast<struct apple80211_link_changed_event_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->isLinkDown = !isConnected(link);
        if (d->isLinkDown) {
            d->reason = APPLE80211_LINK_DOWN_REASON_DEAUTH;
        } else {
            d->rssi = (uint32_t)link.signal;
            d->nf = (uint16_t)(int16_t)-95;
            d->snr = (uint16_t)(link.signal > -95 ? link.signal + 95 : 0);
        }
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_DEAUTH: {
        struct apple80211_deauth_data *d = static_cast<struct apple80211_deauth_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->deauth_reason = _ns->deauthReason;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_ASSOCIATION_STATUS: {
        struct apple80211_assoc_status_data *d =
            static_cast<struct apple80211_assoc_status_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        bzero(d, sizeof(*d));
        d->version = APPLE80211_VERSION;
        d->status = isConnected(link) ? APPLE80211_STATUS_SUCCESS : APPLE80211_STATUS_UNAVAILABLE;
        return kIOReturnSuccess;
    }
    case APPLE80211_IOC_ASSOCIATE_RESULT: {
        struct apple80211_assoc_result_data *d =
            static_cast<struct apple80211_assoc_result_data *>(data);

        if (isSet)
            return kIOReturnUnsupported;
        if (!isConnected(link))
            return kIOReturnNotReady;
        d->version = APPLE80211_VERSION;
        d->result = APPLE80211_RESULT_SUCCESS;
        return kIOReturnSuccess;
    }

    case APPLE80211_IOC_ROAM:
    case APPLE80211_IOC_WOW_PARAMETERS:
    case APPLE80211_IOC_IE:
        return kIOReturnError;

    default:
        if (firstSighting(_ns->seenUnhandled, number))
            LOG("request %d (%s) is not answered here", number, isSet ? "set" : "get");
        return kIOReturnUnsupported;
    }
}


/* Only invoked for this controller's acknowledged role-6 cookie. The family
 * owns the kernel buffers. No userspace pointer is dereferenced on this path. */
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
/* The software AWDL state as ioreg properties. Published after every GET117,
 * SET117 and SET151, so ioreg is not left showing the state from before
 * macOS enabled sync (#22: all "No" while sync requests were being logged). */
static void owlyPublishAWDLSync(IORegistryEntry *e)
{
    struct rtw89_glue_awdl_sync_status st={};
    if (rtw89_glue_awdl_sync_status(&st)) return;
    e->setProperty("OwlySoftwareAWDLEnabled",st.enabled);
    e->setProperty("OwlySoftwareAWDLScanPaused",st.scan_paused);
    e->setProperty("OwlySoftwareAWDLActive",st.active);
    e->setProperty("OwlySoftwareAWDLTemplate",st.has_template);
    e->setProperty("OwlySoftwareAWDLRequested",st.requested);
    e->setProperty("OwlySoftwareAWDLHandoffs",st.handed_off,64);
    e->setProperty("OwlySoftwareAWDLFailures",st.failed,64);
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
    e->setProperty("OwlyNativeMIHandoffs",st.native_mi_handed_off,64);
#endif
    e->setProperty("OwlyNativeConfigMask",st.config_mask,32);
    e->setProperty("OwlyNativeConfigMasterChannel",st.master_channel,32);
    e->setProperty("OwlyNativeConfigSyncRole",st.sync_role,32);
    e->setProperty("OwlyNativeConfigPSFPeriodMS",st.psf_period_ms,32);
    e->setProperty("OwlyNativeConfigRSSIDrops",st.rejected_rssi,64);
}
#endif

int AirPort_RTW89::nativeAwdlSyncRequest(bool isSet,int number,void *data)
{
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
    if (!data) return kIOReturnBadArgument;
    /* GET buffers are output: unlike SET, their prior bytes/version are not
     * an input contract. The 0.1.6 frontend initialized GET117 itself. */
    if (isSet) {
        if (current_task()!=kernel_task) {
            OwlyEntitlement::Result auth;
            if (!OwlyEntitlement::authorize(current_task(),auth)) return kIOReturnNotPrivileged;
        }
        uint32_t version=0;
        memcpy(&version,data,sizeof(version));
        if (version>APPLE80211_VERSION) return kIOReturnBadArgument;
    }
#if defined(OWLY_NATIVE_PEER_DATA) && OWLY_NATIVE_PEER_DATA
    if (isSet && (number==APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST ||
                  number==APPLE80211_IOC_AWDL_OOB_REQUEST)) {
        // Legacy4C dispatches this buffer only from the internal peer
        // manager. Both request numbers have empty BSD SET/GET entries.
        struct MasterIndicationRequest {
            uint32_t version;
            uint8_t destination[6], reserved[10];
            uint16_t subtype;
            uint8_t options[18];
            uint16_t length;
            uint8_t padding[6];
            const uint8_t *payload;
        };
        static_assert(sizeof(MasterIndicationRequest)==56 &&
                      offsetof(MasterIndicationRequest,subtype)==20 &&
                      offsetof(MasterIndicationRequest,length)==40 &&
                      offsetof(MasterIndicationRequest,payload)==48,
                      "Legacy AWDL MI callback layout");
        MasterIndicationRequest request;
        memcpy(&request,data,sizeof(request));
        const bool automatic=number==APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST;
        if (request.subtype!=6 || request.length>OWLY_MI_TEMPLATE_MAX)
            return kIOReturnBadArgument;
        int rc;
        if (automatic && !request.length && !request.payload) {
            rc=-rtw89_glue_awdl_mi(true,request.destination,nullptr,0);
        } else {
            if (!request.length ||
                reinterpret_cast<uintptr_t>(request.payload)<0xffffff8000000000ULL)
                return kIOReturnBadArgument;
            Scratch snapshot(request.length);
            if (!snapshot.p) return kIOReturnNoMemory;
            memcpy(snapshot.p,request.payload,request.length);
            rc=-rtw89_glue_awdl_mi(automatic,request.destination,
                                  snapshot.bytes(),request.length);
        }
        setProperty(automatic ? "OwlyNativeMI225Result" : "OwlyNativeMI149Result",
                    static_cast<unsigned long long>(rc),32);
        if (!rc && automatic) setProperty("OwlyNativeMI225Bytes",request.length,32);
        return rc;
    }
#endif
    if (owly_cfg_known(static_cast<unsigned>(number)) &&
        (number!=APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE || isSet)) {
        const int rc=-rtw89_glue_awdl_config(isSet,static_cast<unsigned>(number),data);
        setProperty("OwlyNativeConfigLastRequest",static_cast<unsigned long long>(number),32);
        setProperty("OwlyNativeConfigLastType",isSet ? 1ULL : 0ULL,32);
        setProperty("OwlyNativeConfigLastResult",static_cast<unsigned long long>(static_cast<uint32_t>(rc)),32);
        if (isSet) {
            const char *key=number==116 ? "OwlyNativeConfigSET116Result" :
                number==122 ? "OwlyNativeConfigSET122Result" :
                number==125 ? "OwlyNativeConfigSET125Result" :
                number==129 ? "OwlyNativeConfigSET129Result" :
                number==132 ? "OwlyNativeConfigSET132Result" :
                number==134 ? "OwlyNativeConfigSET134Result" :
                number==135 ? "OwlyNativeConfigSET135Result" : "OwlyNativeConfigSET213Result";
            setProperty(key,static_cast<unsigned long long>(static_cast<uint32_t>(rc)),32);
            if (number==132) {
                const auto *channel=static_cast<const owly_cfg_u32 *>(data);
                setProperty("OwlyNativeConfigRequestedMasterChannel",channel->value,32);
            }
        }
        return rc;
    }
    if (number==APPLE80211_IOC_AWDL_SYNC_ENABLED) {
        static_assert(sizeof(apple80211_awdl_sync_enabled)==12,"GET117 ABI");
        auto *d=static_cast<apple80211_awdl_sync_enabled *>(data);
        if (isSet) {
            if (d->enabled>1) return kIOReturnBadArgument;
            const int erc=rtw89_glue_awdl_sync_enable(d->enabled!=0);
            owlyPublishAWDLSync(this);
            return -erc;
        }
        struct rtw89_glue_awdl_sync_status st={};
        int rc=rtw89_glue_awdl_sync_status(&st);
        if (rc) return -rc;
        bzero(d,sizeof(*d)); d->version=APPLE80211_VERSION;
        /* Keep the configured session enabled across a connected scan. */
        d->enabled=st.enabled ? 1u : 0u;
        owlyPublishAWDLSync(this);
        return kIOReturnSuccess;
    }
    if (number==APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE) {
        static_assert(sizeof(apple80211_awdl_sync_frame_template)==16,"SET151 ABI");
        if (!isSet) return kIOReturnUnsupported;
        auto *d=static_cast<apple80211_awdl_sync_frame_template *>(data);
        if (!d->payload_len && !d->payload) {
            const int trc=rtw89_glue_awdl_sync_template(nullptr,0);
            owlyPublishAWDLSync(this);
            return -trc;
        }
        if (!d->payload || !d->payload_len || d->payload_len>1826)
            return kIOReturnBadArgument;
        /* Same trusted in-kernel pointer contract as the Apple family/upstream
         * template callback. A range check is only an added rejection rule,
         * never a claim that an arbitrary pointer becomes safe by alignment. */
        if (reinterpret_cast<uintptr_t>(d->payload)<0xffffff8000000000ULL)
            return kIOReturnBadArgument;
        Scratch snapshot(d->payload_len);
        if (!snapshot.p) return kIOReturnNoMemory;
        memcpy(snapshot.p,d->payload,d->payload_len);
        const int trc=rtw89_glue_awdl_sync_template(snapshot.bytes(),d->payload_len);
        owlyPublishAWDLSync(this);
        return -trc;
    }
    if (number==APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE) {
        static_assert(sizeof(owly_cfg_sequence)==400,"GET129 Legacy ABI");
        struct rtw89_glue_awdl_sync_status st={};
        int rc=rtw89_glue_awdl_sync_status(&st);
        if (rc) return -rc;
        auto *d=static_cast<owly_cfg_sequence *>(data);
        bzero(d,sizeof(*d)); d->version=APPLE80211_VERSION;
        /* GET129 reads configuration during startup, before SET117/151.
         * Match the reference driver's absent-sequence response: versioned,
         * zeroed output, with no invented slots or implication of RF activity.
         * GET117 continues to report the actual engine state independently. */
        if (!st.enabled) return kIOReturnSuccess;
        owly_config_sequence(d,st.channel);
        return kIOReturnSuccess;
    }
#else
    (void)isSet; (void)number; (void)data;
#endif
    return kIOReturnUnsupported;
}

/* Bounded BSD output bridge for the two fixed-size GETs. No user input or
 * embedded pointer is trusted as a kernel pointer. SET/151/service commands
 * stay with the family's existing control path. No radio state changes. */
bool AirPort_RTW89::nativeAwdlGetEnvelope(void *interface,void *vif,
                                        unsigned long cmd,void *data,int *result)
{
#if defined(OWLY_AWDL_SOFTWARE_SYNC) && OWLY_AWDL_SOFTWARE_SYNC
    if (!result || version_major<23 || cmd!=SIOCGA80211 || !data || !_ns ||
        !_ns->airlink.cookie || _ns->airlink.role!=RTW89_FRONT_ROLE_AIRLINK_OBSERVED)
        return false;
    const bool ours=vif ? vif==_ns->airlink.cookie : interface==_ns->airlink.cookie;
    if (!ours) return false;
    auto *req=static_cast<apple80211req *>(data);
    const uint32_t number=static_cast<uint32_t>(req->req_type);
    const size_t size=number==APPLE80211_IOC_AWDL_SYNC_ENABLED ? 12u :
        (number==APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE ? 400u : 0u);
    if (!size) return false;
    setProperty("OwlySoftwareAWDLBSDGet",number,32);
    if (_nativeClosing || _halting || _asleep) { *result=ENXIO; return true; }
    if (req->req_len!=size) { *result=EINVAL; return true; }
    const user_addr_t destination=reinterpret_cast<user_addr_t>(req->req_data);
    if (!destination) { *result=EFAULT; return true; }
    Scratch output(size);
    if (!output.p) { *result=ENOMEM; return true; }
    int rc=errnoOf(nativeAwdlSyncRequest(false,static_cast<int>(number),output.p));
    if (!rc) rc=copyout(output.p,destination,size);
    *result=rc;
    setProperty("OwlySoftwareAWDLBSDResult",static_cast<unsigned long long>(static_cast<uint32_t>(rc)),32);
    return true;
#else
    (void)interface; (void)vif; (void)cmd; (void)data; (void)result;
    return false;
#endif
}
