/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Numeric table recovered from exact stock firmware; NOT a complete HDMI port. */
/* Requires reference struct reg_map and mach_reg.h slot definitions. */
/* Do not enable until ic_type=16 branch semantics are ported and verified. */
static struct reg_map reg_maps_gxlx2[] = {
	[CBUS_REG_IDX] = { .phy_addr = 0xc1109800, .size = 0xa00000 },
	[PERIPHS_REG_IDX] = { .phy_addr = 0xc8834400, .size = 0x100 },
	[VCBUS_REG_IDX] = { .phy_addr = 0xd0100000, .size = 0x40000 },
	[AOBUS_REG_IDX] = { .phy_addr = 0xc8100000, .size = 0x100000 },
	[HHI_REG_IDX] = { .phy_addr = 0xc883c000, .size = 0x2000 },
	[RESET_CBUS_REG_IDX] = { .phy_addr = 0xc1104400, .size = 0x100 },
	[HDMITX_REG_IDX] = { .phy_addr = 0xda808000, .size = 0x4000 },
	[HDMITX_SEC_REG_IDX] = { .phy_addr = 0xda800000, .size = 0x8000 },
	[ELP_ESM_REG_IDX] = { .phy_addr = 0xd0044000, .size = 0x100 },
	/* New reference-only SC2 slots stay zero; preserve its end sentinel. */
	[REG_IDX_END] = { .phy_addr = REG_ADDR_END },
};
