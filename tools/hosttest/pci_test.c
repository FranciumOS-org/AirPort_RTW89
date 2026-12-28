// SPDX-License-Identifier: GPL-2.0
/*
 * The receive side of the vendored pci.c with values a healthy chip never
 * reports. Includes the file, because the functions are static; linked with
 * every other driver object, never into the kext.
 */
#include "pci.c"

extern int rtw88_compat_init(void);
extern void rtw88_compat_exit(void);
extern uintptr_t rtw88_kfree_min_addr;

static int failures;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            failures++;                                                     \
            IOLog("== PCI TEST FAIL line %d: %s\n", __LINE__, #cond);       \
        }                                                                   \
    } while (0)

static void test_ring_index(struct rtw89_dev *rtwdev)
{
    static const u32 bad[] = {0xffffffff, 4095u << 16, 512u << 16, 256u << 16};
    struct rtw89_pci_dma_ring ring = {.len = 256, .rp = 10, .wp = 10};

    /* TX: what the chip has read since rp, also past the end */
    CHECK(rtw89_pci_dma_recalc(rtwdev, &ring, 14u << 16, true) == 4);
    CHECK(ring.rp == 14);
    CHECK(rtw89_pci_dma_recalc(rtwdev, &ring, 2u << 16, true) == 244);
    CHECK(ring.rp == 2);
    CHECK(rtw89_pci_dma_recalc(rtwdev, &ring, 255u << 16, true) == 253);

    for (unsigned int i = 0; i < ARRAY_SIZE(bad); i++) {
        ring.rp = ring.wp = 10;
        CHECK(rtw89_pci_dma_recalc(rtwdev, &ring, bad[i], true) == 0);
        CHECK(rtw89_pci_dma_recalc(rtwdev, &ring, bad[i], false) == 0);
        CHECK(ring.rp == 10);
    }
}

static int validate(struct rtw89_dev *rtwdev, struct sk_buff *skb, u32 len)
{
    static struct rtw89_pci_rx_ring ring;

    *(__le32 *)skb->data = cpu_to_le32(RTW89_PCI_RXBD_FS | RTW89_PCI_RXBD_LS |
                                       u32_encode_bits(len, RTW89_PCI_RXBD_WRITE_SIZE));
    return rtw89_pci_sync_skb_for_device_and_validate_rx_info(rtwdev, &ring, skb);
}

static void test_rx_length(struct rtw89_dev *rtwdev)
{
    struct sk_buff *skb = dev_alloc_skb(RTW89_PCI_RX_BUF_SIZE);
    struct sk_buff *new = dev_alloc_skb(RTW89_PCI_RX_BUF_SIZE);
    struct rtw89_rx_desc_info desc = {};
    struct rtw89_pci_rx_info info = {};

    CHECK(skb && new);
    if (!skb || !new)
        return;
    memset(skb->data, 0, RTW89_PCI_RX_BUF_SIZE);

    CHECK(validate(rtwdev, skb, 1500) == 0);
    CHECK(validate(rtwdev, skb, RTW89_PCI_RX_BUF_SIZE) == 0);
    CHECK(validate(rtwdev, skb, RTW89_PCI_RX_BUF_SIZE + 1) == -EINVAL);
    CHECK(validate(rtwdev, skb, 0x3fff) == -EINVAL);

    /* the usual case, and a write size that is too small but a good pkt_size */
    info.len = 132;
    desc.pkt_size = 100;
    CHECK(rtw89_skb_put_rx_data(rtwdev, true, true, new, skb, 32, &info, &desc));
    CHECK(new->len == 100);
    info.len = 8;
    skb_trim(new, 0);
    CHECK(rtw89_skb_put_rx_data(rtwdev, true, true, new, skb, 32, &info, &desc));
    CHECK(new->len == 100);

    /* the packet would reach past the buffer: 32 + pkt_size > the buffer */
    skb_trim(new, 0);
    desc.pkt_size = RTW89_PCI_RX_BUF_SIZE - 31;
    CHECK(!rtw89_skb_put_rx_data(rtwdev, true, true, new, skb, 32, &info, &desc));
    CHECK(new->len == 0);

    dev_kfree_skb_any(skb);
    dev_kfree_skb_any(new);
}

int main(void)
{
    static const struct rtw89_pci_info pci_info;
    struct rtw89_dev *rtwdev;

    rtw88_kfree_min_addr = 0;   /* userspace pointers are low */
    if (rtw88_compat_init())
        return 1;
    rtwdev = kzalloc(sizeof(*rtwdev), GFP_KERNEL);
    rtwdev->pci_info = &pci_info;

    test_ring_index(rtwdev);
    test_rx_length(rtwdev);

    kfree(rtwdev);
    rtw88_compat_exit();
    IOLog("== PCI receive checks: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
