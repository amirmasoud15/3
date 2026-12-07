/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Stock numeric clock tables, typed for the reference ABI. NOT full HDMI/board parity. */
_Static_assert(sizeof(struct hw_enc_clk_val_group) == 68, "Clock row ABI changed");
_Static_assert(HDMI_VIC_END == 796, "Reference sentinel changed");
_Static_assert(HDMI_720x480p60_16x9 == 3, "VIC semantic ABI changed");
_Static_assert(HDMI_1280x720p60_16x9 == 4, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080i60_16x9 == 5, "VIC semantic ABI changed");
_Static_assert(HDMI_720x480i60_16x9 == 7, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080p60_16x9 == 16, "VIC semantic ABI changed");
_Static_assert(HDMI_720x576p50_16x9 == 18, "VIC semantic ABI changed");
_Static_assert(HDMI_1280x720p50_16x9 == 19, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080i50_16x9 == 20, "VIC semantic ABI changed");
_Static_assert(HDMI_720x576i50_16x9 == 22, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080p50_16x9 == 31, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080p24_16x9 == 32, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080p25_16x9 == 33, "VIC semantic ABI changed");
_Static_assert(HDMI_1920x1080p30_16x9 == 34, "VIC semantic ABI changed");
_Static_assert(HDMI_2560x1080p50_64x27 == 89, "VIC semantic ABI changed");
_Static_assert(HDMI_2560x1080p60_64x27 == 90, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p24_16x9 == 93, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p25_16x9 == 94, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p30_16x9 == 95, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p50_16x9 == 96, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p60_16x9 == 97, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p24_256x135 == 98, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p25_256x135 == 99, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p30_256x135 == 100, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p50_256x135 == 101, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p60_256x135 == 102, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p50_16x9_Y420 == 352, "VIC semantic ABI changed");
_Static_assert(HDMI_3840x2160p60_16x9_Y420 == 353, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p50_256x135_Y420 == 357, "VIC semantic ABI changed");
_Static_assert(HDMI_4096x2160p60_256x135_Y420 == 358, "VIC semantic ABI changed");
_Static_assert(HDMI_VIC_FAKE == 512, "VIC semantic ABI changed");
_Static_assert(HDMIV_640x480p60hz == 768, "VIC semantic ABI changed");
_Static_assert(HDMIV_800x480p60hz == 769, "VIC semantic ABI changed");
_Static_assert(HDMIV_800x600p60hz == 770, "VIC semantic ABI changed");
_Static_assert(HDMIV_852x480p60hz == 771, "VIC semantic ABI changed");
_Static_assert(HDMIV_854x480p60hz == 772, "VIC semantic ABI changed");
_Static_assert(HDMIV_1024x600p60hz == 773, "VIC semantic ABI changed");
_Static_assert(HDMIV_1024x768p60hz == 774, "VIC semantic ABI changed");
_Static_assert(HDMIV_1152x864p75hz == 775, "VIC semantic ABI changed");
_Static_assert(HDMIV_1280x768p60hz == 777, "VIC semantic ABI changed");
_Static_assert(HDMIV_1280x800p60hz == 778, "VIC semantic ABI changed");
_Static_assert(HDMIV_1280x960p60hz == 779, "VIC semantic ABI changed");
_Static_assert(HDMIV_1280x1024p60hz == 780, "VIC semantic ABI changed");
_Static_assert(HDMIV_1360x768p60hz == 781, "VIC semantic ABI changed");
_Static_assert(HDMIV_1366x768p60hz == 782, "VIC semantic ABI changed");
_Static_assert(HDMIV_1400x1050p60hz == 783, "VIC semantic ABI changed");
_Static_assert(HDMIV_1440x900p60hz == 784, "VIC semantic ABI changed");
_Static_assert(HDMIV_1440x2560p60hz == 785, "VIC semantic ABI changed");
_Static_assert(HDMIV_1600x900p60hz == 786, "VIC semantic ABI changed");
_Static_assert(HDMIV_1600x1200p60hz == 787, "VIC semantic ABI changed");
_Static_assert(HDMIV_1680x1050p60hz == 788, "VIC semantic ABI changed");
_Static_assert(HDMIV_1920x1200p60hz == 789, "VIC semantic ABI changed");
_Static_assert(HDMIV_2160x1200p90hz == 790, "VIC semantic ABI changed");
_Static_assert(HDMIV_2560x1600p60hz == 793, "VIC semantic ABI changed");
static struct hw_enc_clk_val_group gxlx2_setting_enc_clk_val_24[] = {
	{ .group = { HDMI_720x480i60_16x9, HDMI_720x576i50_16x9, HDMI_VIC_END }, .hpll_clk_out = 4324320U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 0xffffffffU, .enci_div = 2U },
	{ .group = { HDMI_720x576p50_16x9, HDMI_720x480p60_16x9, HDMI_VIC_END }, .hpll_clk_out = 4324320U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1280x720p50_16x9, HDMI_1280x720p60_16x9, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 4U, .od2 = 2U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080i60_16x9, HDMI_1920x1080i50_16x9, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 4U, .od2 = 2U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080p60_16x9, HDMI_1920x1080p50_16x9, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 4U, .od2 = 1U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080p30_16x9, HDMI_1920x1080p24_16x9, HDMI_1920x1080p25_16x9, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 4U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_2560x1080p50_64x27, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_2560x1080p60_64x27, HDMI_VIC_END }, .hpll_clk_out = 3960000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_3840x2160p30_16x9, HDMI_3840x2160p25_16x9, HDMI_3840x2160p24_16x9, HDMI_4096x2160p24_256x135, HDMI_4096x2160p25_256x135, HDMI_4096x2160p30_256x135, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 2U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_3840x2160p60_16x9, HDMI_3840x2160p50_16x9, HDMI_4096x2160p60_256x135, HDMI_4096x2160p50_256x135, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 1U, .od2 = 1U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_4096x2160p60_256x135_Y420, HDMI_4096x2160p50_256x135_Y420, HDMI_3840x2160p60_16x9_Y420, HDMI_3840x2160p50_16x9_Y420, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 2U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_VIC_FAKE, HDMI_VIC_END }, .hpll_clk_out = 3450000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_640x480p60hz, HDMI_VIC_END }, .hpll_clk_out = 4028000U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_800x480p60hz, HDMI_VIC_END }, .hpll_clk_out = 4761600U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_800x600p60hz, HDMI_VIC_END }, .hpll_clk_out = 3200000U, .od1 = 4U, .od2 = 2U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_852x480p60hz, HDMIV_854x480p60hz, HDMI_VIC_END }, .hpll_clk_out = 4838400U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1024x600p60hz, HDMI_VIC_END }, .hpll_clk_out = 4115866U, .od1 = 4U, .od2 = 2U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1024x768p60hz, HDMI_VIC_END }, .hpll_clk_out = 5200000U, .od1 = 4U, .od2 = 2U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1280x768p60hz, HDMI_VIC_END }, .hpll_clk_out = 3180000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1280x800p60hz, HDMI_VIC_END }, .hpll_clk_out = 5680000U, .od1 = 4U, .od2 = 2U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1152x864p75hz, HDMIV_1280x960p60hz, HDMIV_1280x1024p60hz, HDMIV_1600x900p60hz, HDMI_VIC_END }, .hpll_clk_out = 4320000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1600x1200p60hz, HDMI_VIC_END }, .hpll_clk_out = 3240000U, .od1 = 2U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1360x768p60hz, HDMIV_1366x768p60hz, HDMI_VIC_END }, .hpll_clk_out = 3420000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1400x1050p60hz, HDMI_VIC_END }, .hpll_clk_out = 4870000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1440x900p60hz, HDMI_VIC_END }, .hpll_clk_out = 4260000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1440x2560p60hz, HDMI_VIC_END }, .hpll_clk_out = 4897000U, .od1 = 2U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1680x1050p60hz, HDMI_VIC_END }, .hpll_clk_out = 5850000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_1920x1200p60hz, HDMI_VIC_END }, .hpll_clk_out = 3865000U, .od1 = 2U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_2160x1200p90hz, HDMI_VIC_END }, .hpll_clk_out = 5371100U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMIV_2560x1600p60hz, HDMI_VIC_END }, .hpll_clk_out = 3485000U, .od1 = 1U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 6U, .vid_clk_div = 2U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
};
static struct hw_enc_clk_val_group gxlx2_setting_enc_clk_val_30[] = {
	{ .group = { HDMI_720x480i60_16x9, HDMI_720x576i50_16x9, HDMI_VIC_END }, .hpll_clk_out = 5405400U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 0xffffffffU, .enci_div = 2U },
	{ .group = { HDMI_720x576p50_16x9, HDMI_720x480p60_16x9, HDMI_VIC_END }, .hpll_clk_out = 5405400U, .od1 = 4U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1280x720p50_16x9, HDMI_1280x720p60_16x9, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080i60_16x9, HDMI_1920x1080i50_16x9, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080p60_16x9, HDMI_1920x1080p50_16x9, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080p30_16x9, HDMI_1920x1080p24_16x9, HDMI_1920x1080p25_16x9, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 2U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_2560x1080p50_64x27, HDMI_VIC_END }, .hpll_clk_out = 4640625U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_2560x1080p60_64x27, HDMI_VIC_END }, .hpll_clk_out = 4950000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_4096x2160p60_256x135_Y420, HDMI_4096x2160p50_256x135_Y420, HDMI_3840x2160p60_16x9_Y420, HDMI_3840x2160p50_16x9_Y420, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 1U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_3840x2160p24_16x9, HDMI_3840x2160p25_16x9, HDMI_3840x2160p30_16x9, HDMI_4096x2160p24_256x135, HDMI_4096x2160p25_256x135, HDMI_4096x2160p30_256x135, HDMI_VIC_END }, .hpll_clk_out = 3712500U, .od1 = 1U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 8U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_VIC_FAKE, HDMI_VIC_END }, .hpll_clk_out = 3450000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
};
static struct hw_enc_clk_val_group gxlx2_setting_enc_clk_val_36[] = {
	{ .group = { HDMI_720x480i60_16x9, HDMI_720x576i50_16x9, HDMI_VIC_END }, .hpll_clk_out = 3243240U, .od1 = 2U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 0xffffffffU, .enci_div = 2U },
	{ .group = { HDMI_720x576p50_16x9, HDMI_720x480p60_16x9, HDMI_VIC_END }, .hpll_clk_out = 3243240U, .od1 = 2U, .od2 = 4U, .od3 = 1U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1280x720p50_16x9, HDMI_1280x720p60_16x9, HDMI_VIC_END }, .hpll_clk_out = 4455000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080i60_16x9, HDMI_1920x1080i50_16x9, HDMI_VIC_END }, .hpll_clk_out = 4455000U, .od1 = 4U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080p60_16x9, HDMI_1920x1080p50_16x9, HDMI_VIC_END }, .hpll_clk_out = 4455000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_2560x1080p50_64x27, HDMI_VIC_END }, .hpll_clk_out = 5568750U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_2560x1080p60_64x27, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1920x1080p30_16x9, HDMI_1920x1080p24_16x9, HDMI_1920x1080p25_16x9, HDMI_VIC_END }, .hpll_clk_out = 4455000U, .od1 = 2U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_4096x2160p60_256x135_Y420, HDMI_4096x2160p50_256x135_Y420, HDMI_3840x2160p60_16x9_Y420, HDMI_3840x2160p50_16x9_Y420, HDMI_VIC_END }, .hpll_clk_out = 4455000U, .od1 = 1U, .od2 = 1U, .od3 = 2U, .vid_pll_div = 15U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_3840x2160p24_16x9, HDMI_3840x2160p25_16x9, HDMI_3840x2160p30_16x9, HDMI_4096x2160p24_256x135, HDMI_4096x2160p25_256x135, HDMI_4096x2160p30_256x135, HDMI_VIC_END }, .hpll_clk_out = 4455000U, .od1 = 1U, .od2 = 1U, .od3 = 1U, .vid_pll_div = 10U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 2U, .encp_div = 2U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_VIC_FAKE, HDMI_VIC_END }, .hpll_clk_out = 3450000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
};
static struct hw_enc_clk_val_group gxlx2_setting_3dfp_enc_clk_val[] = {
	{ .group = { HDMI_1920x1080p60_16x9, HDMI_1920x1080p50_16x9, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 2U, .od2 = 1U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_1280x720p50_16x9, HDMI_1280x720p60_16x9, HDMI_1920x1080p30_16x9, HDMI_1920x1080p24_16x9, HDMI_1920x1080p25_16x9, HDMI_VIC_END }, .hpll_clk_out = 5940000U, .od1 = 2U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
	{ .group = { HDMI_VIC_FAKE, HDMI_VIC_END }, .hpll_clk_out = 3450000U, .od1 = 1U, .od2 = 2U, .od3 = 2U, .vid_pll_div = 6U, .vid_clk_div = 1U, .hdmi_tx_pixel_div = 1U, .encp_div = 1U, .enci_div = 0xffffffffU },
};
