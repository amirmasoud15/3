// SPDX-License-Identifier: GPL-2.0
/*
 * Dynamic HDR10 Tone Mapping Algorithm (p291 gxlx2 compatible)
 *
 * Implements adaptive PQ-domain histogram analysis, piecewise highlight/midtone
 * Bezier/knee tone-curve mapping, temporal blending via alpha, and registers
 * the pre_hdr10_tmo_alg callback with am_hdr10_tmo_fw's tmo_fw_param_get().
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/math64.h>
#include <linux/amlogic/media/amvecm/hdr10_tmo_alg.h>

#define HDR10_TMO_HIST_BINS	128
#define HDR10_TMO_GAIN_SIZE	149
#define HDR10_TMO_POINTS	13
#define HDR10_TMO_MAX_LINEAR	268435456LL /* 1 << 28 */

static unsigned int hdr10_tmo_debug;
module_param(hdr10_tmo_debug, uint, 0664);
MODULE_PARM_DESC(hdr10_tmo_debug, "\n hdr10_tmo_debug\n");

static unsigned int alpha = 250;
module_param(alpha, uint, 0664);
MODULE_PARM_DESC(alpha, "\n temporal blend alpha (0..256)\n");

static int init_flag = 1;
static int pre_tmo_en = 1;
static struct aml_vm_reg pre_vm_reg;

static const s64 tmo_base_points[HDR10_TMO_POINTS] = {
	0, 128, 256, 384, 512, 576, 640, 704, 768, 832, 896, 960, 1024
};

/*
 * Convert 12-bit PQ code value (0..4096) to 28-bit linear light using the
 * firmware-supplied 143-entry eo_lut (16-bin fine steps for 0..64, then
 * 64-bin steps for 64..4096).
 */
static u64 pqeotf(u64 e, const unsigned int *eo_lut)
{
	u64 v0, v1, idx, frac;

	if (!eo_lut)
		return e << 16;
	if (e >= 4096)
		return eo_lut[142];
	if (e <= 64) {
		idx = e >> 2;
		frac = e & 3;
		v0 = eo_lut[idx];
		v1 = eo_lut[idx + 1];
		return v0 + ((frac * (v1 - v0) + 2) >> 2);
	}
	idx = (e >> 6) + 14;
	if (idx >= 142)
		return eo_lut[142];
	frac = e & 63;
	v0 = eo_lut[idx];
	v1 = eo_lut[idx + 1];
	return v0 + ((frac * (v1 - v0) + 32) >> 6);
}

/* Invert 28-bit linear light back to 12-bit PQ code value via eo_lut search. */
static u64 pqoetf(u64 lin, const unsigned int *eo_lut)
{
	int lo = 0, hi = 142, mid;
	u64 v0, v1;

	if (!eo_lut)
		return min_t(u64, lin >> 16, 4096);
	if (lin == 0)
		return 0;
	if (lin >= eo_lut[142])
		return 4096;

	while (lo + 1 < hi) {
		mid = (lo + hi) >> 1;
		if (eo_lut[mid] <= lin)
			lo = mid;
		else
			hi = mid;
	}

	v0 = eo_lut[lo];
	v1 = eo_lut[hi];
	if (v1 <= v0)
		return (lo <= 16) ? (lo << 2) : ((lo - 14) << 6);

	if (lo < 16)
		return (lo << 2) + div64_u64((lin - v0) * 4ULL + ((v1 - v0) >> 1), v1 - v0);

	return ((lo - 14) << 6) + div64_u64((lin - v0) * 64ULL + ((v1 - v0) >> 1), v1 - v0);
}

static s64 clamp_s64(s64 val, s64 lo, s64 hi)
{
	if (val < lo)
		return lo;
	if (val > hi)
		return hi;
	return val;
}

static u64 ox_for_bin(int i)
{
	if (i <= 0)
		return 8ULL;
	if (i <= 7)
		return 1ULL << (i + 3);
	if (i <= 43) {
		int exp = (i >> 2) + 9;
		return (1ULL << exp) + ((u64)(i & 3) << (exp - 2));
	}
	if (i <= 147) {
		int k = i - 4;
		int exp = (k >> 3) + 14;
		return (1ULL << exp) + ((u64)(k & 7) << (exp - 3));
	}
	return (u64)HDR10_TMO_MAX_LINEAR;
}

void dynamic_tmo(struct aml_vm_reg *reg_vm_st, struct aml_tmo_reg_sw *reg_tmo,
		 int w, int h, int *hist)
{
	s64 point_x[HDR10_TMO_POINTS];
	s64 point_y[HDR10_TMO_POINTS];
	s64 lin_x[HDR10_TMO_POINTS];
	s64 lin_y[HDR10_TMO_POINTS];
	s64 total_pix, sumlight = 0, high_light_num = 0, pix_thresh;
	int max_lum = 1023;
	int avg_lum = 0;
	int middle_a, display_e;
	int i, j;

	memcpy(point_x, tmo_base_points, sizeof(point_x));
	memset(point_y, 0, sizeof(point_y));

	if (w <= 0)
		w = 1920;
	if (h <= 0)
		h = 1080;
	total_pix = (s64)w * (s64)h;

	if (reg_tmo->tmo_en == 1 && hist) {
		s64 tail_sum = 0;
		bool max_found = false;

		pix_thresh = div64_s64(total_pix * (s64)clamp_s64(reg_tmo->reg_highlight, 1, 1024), 1024);

		for (i = HDR10_TMO_HIST_BINS - 1; i >= 0; i--) {
			s64 cnt = max(0, hist[i]);
			int bin_lum = (i << 3) + 4;

			sumlight += cnt * bin_lum;
			if (cnt > reg_tmo->reg_hist_th && i >= reg_tmo->reg_light_th) {
				high_light_num += cnt;
				if (!max_found) {
					max_lum = bin_lum;
					max_found = true;
				}
			}
			tail_sum += cnt;
			if (!max_found && tail_sum >= pix_thresh) {
				max_lum = bin_lum;
				max_found = true;
			}
		}

		avg_lum = (int)div64_s64(sumlight, total_pix);
		display_e = clamp_s64(reg_tmo->reg_display_e, 128, 1024);

		middle_a = reg_tmo->reg_middle_a;
		if (avg_lum > reg_tmo->reg_avg_th && reg_tmo->reg_avg_adj > 0)
			middle_a += (int)div64_s64((s64)(avg_lum - reg_tmo->reg_avg_th) * reg_tmo->reg_avg_adj, 1024);
		if (high_light_num > reg_tmo->reg_pnum_th && reg_tmo->reg_middle_a_adj > 0)
			middle_a = clamp_s64(middle_a, reg_tmo->reg_middle_b, reg_tmo->reg_middle_a_adj);

		if (hdr10_tmo_debug > 1)
			pr_info("max_lum = %d, high_light_num = %lld, sumlight = %lld, avg_lum = %d, reg_middle_a = %d, reg_middle_a_adj = %d, reg_display_e = %d\n",
				max_lum, high_light_num, sumlight, avg_lum,
				middle_a, reg_tmo->reg_middle_a_adj, display_e);

		/* Build monotonic 13-point PQ tone curve compressed towards display_e. */
		point_y[0] = 0;
		for (i = 1; i <= 4; i++) {
			s64 low_scale = clamp_s64(100 - reg_tmo->reg_low_adj + ((reg_tmo->reg_middle_s * i) >> 2), 40, 110);
			point_y[i] = clamp_s64(div64_s64(point_x[i] * low_scale, 100), point_y[i - 1], display_e);
		}
		for (i = 5; i < HDR10_TMO_POINTS; i++) {
			s64 span_in = max_t(s64, max_lum - 512, 128);
			s64 span_out = max_t(s64, display_e - point_y[4], 64);
			s64 pos = clamp_s64(point_x[i] - 512, 0, span_in);
			s64 knee = point_y[4] + div64_s64(pos * span_out, span_in);

			if (i <= 8)
				knee = div64_s64(knee * (100 + clamp_s64(reg_tmo->reg_middle_s - 64, -30, 30)), 100);
			else if (reg_tmo->reg_high_en)
				knee = min_t(s64, display_e,
					     knee + div64_s64((display_e - knee) * reg_tmo->reg_high_adj1, 256));

			point_y[i] = clamp_s64(knee, point_y[i - 1], display_e);
		}
		point_y[HDR10_TMO_POINTS - 1] = display_e;
	} else if (reg_tmo->tmo_en == 2) {
		display_e = clamp_s64(reg_tmo->reg_display_e, 128, 1024);
		for (i = 0; i < HDR10_TMO_POINTS; i++) {
			s64 prev = (i > 0) ? point_y[i - 1] : 0;
			s64 v = div64_s64(point_x[i] * display_e, 1024);
			point_y[i] = clamp_s64(v, prev, display_e);
		}
	} else {
		for (i = 0; i < HDR10_TMO_POINTS; i++)
			point_y[i] = point_x[i];
	}

	for (i = 0; i < HDR10_TMO_POINTS; i++) {
		lin_x[i] = (s64)pqeotf((u64)point_x[i] << 2, reg_tmo->eo_lut);
		lin_y[i] = (s64)pqeotf((u64)point_y[i] << 2, reg_tmo->eo_lut);
		if (hdr10_tmo_debug > 2)
			pr_info("point_x[%d] = %lld, point_y[%d] = %lld\n",
				i, point_x[i], i, point_y[i]);
	}

	for (i = 1; i < HDR10_TMO_GAIN_SIZE; i++) {
		u64 ox = ox_for_bin(i);
		s64 oy = (s64)ox;

		for (j = 0; j < HDR10_TMO_POINTS - 1; j++) {
			if ((s64)ox >= lin_x[j] && (s64)ox <= lin_x[j + 1]) {
				s64 dx = lin_x[j + 1] - lin_x[j];
				s64 dy = lin_y[j + 1] - lin_y[j];
				if (dx > 0)
					oy = lin_y[j] + div64_s64(((s64)ox - lin_x[j]) * dy, dx);
				else
					oy = lin_y[j];
				break;
			}
		}
		if ((s64)ox > lin_x[HDR10_TMO_POINTS - 1])
			oy = lin_y[HDR10_TMO_POINTS - 1];

		/* Convert linear mapping ratio to Q10 oo_gain LUT value (1024 == 1.0x). */
		if (ox > 0) {
			u64 gain = div64_u64((u64)max_t(s64, oy, 0) << 10, ox);
			reg_vm_st->ogain_lut[i] = (u32)clamp_t(u64, gain, 1, 65535);
		} else {
			reg_vm_st->ogain_lut[i] = 1024;
		}
	}
	reg_vm_st->ogain_lut[0] = reg_vm_st->ogain_lut[1];
	(void)pqoetf;
}
EXPORT_SYMBOL(dynamic_tmo);

void hdr10_tmo_gen(struct aml_tmo_reg_sw *reg_tmo, u32 *gain, int *hist)
{
	struct aml_vm_reg reg_vm_st;
	unsigned int blend;
	int i;

	if (!reg_tmo || !gain)
		return;

	dynamic_tmo(&reg_vm_st, reg_tmo, reg_tmo->w, reg_tmo->h, hist);

	if (init_flag) {
		memcpy(&pre_vm_reg, &reg_vm_st, sizeof(reg_vm_st));
		init_flag = 0;
	}

	if (reg_tmo->tmo_en == pre_tmo_en) {
		blend = min_t(unsigned int, alpha, 256U);
		for (i = 0; i < HDR10_TMO_GAIN_SIZE; i++) {
			pre_vm_reg.ogain_lut[i] =
				(blend * pre_vm_reg.ogain_lut[i] +
				 (256U - blend) * reg_vm_st.ogain_lut[i]) >> 8;
		}
		memcpy(gain, &pre_vm_reg, sizeof(pre_vm_reg));
	} else {
		memcpy(&pre_vm_reg, &reg_vm_st, sizeof(reg_vm_st));
		memcpy(gain, &pre_vm_reg, sizeof(pre_vm_reg));
		pre_tmo_en = reg_tmo->tmo_en;
		if (pre_tmo_en == 2)
			alpha = 0;
		else if (pre_tmo_en == 1)
			alpha = 250;
		if (hdr10_tmo_debug)
			pr_info("%s tmo_en_chg = %d\n", __func__, pre_tmo_en);
	}
}
EXPORT_SYMBOL(hdr10_tmo_gen);

void hdr10_tmo_alg(struct aml_tmo_reg_sw *reg_tmo, u32 *gain, int *hist)
{
	if (!reg_tmo || !reg_tmo->tmo_en) {
		if (hdr10_tmo_debug)
			pr_info("hdr10_tmo tmo_en is 0\n");
		return;
	}
	hdr10_tmo_gen(reg_tmo, gain, hist);
}
EXPORT_SYMBOL(hdr10_tmo_alg);

static int __init hdr10_tmo_alg_driver_init(void)
{
	struct aml_tmo_reg_sw *reg_tmo = tmo_fw_param_get();

	if (!reg_tmo) {
		pr_info("hdr10_tmo_alg: init failed\n");
		return -ENODEV;
	}
	init_flag = 1;
	pre_tmo_en = reg_tmo->tmo_en;
	reg_tmo->pre_hdr10_tmo_alg = hdr10_tmo_alg;
	pr_info("hdr10_tmo_alg: %s insmod ok. v1.0_2020-12-24\n", __func__);
	return 0;
}

static void __exit hdr10_tmo_alg_driver_exit(void)
{
	struct aml_tmo_reg_sw *reg_tmo = tmo_fw_param_get();

	if (reg_tmo)
		reg_tmo->pre_hdr10_tmo_alg = NULL;
	pr_info("hdr10_tmo_alg: %s ok\n", __func__);
}

module_init(hdr10_tmo_alg_driver_init);
module_exit(hdr10_tmo_alg_driver_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Amlogic dynamic HDR10 TMO algorithm module");
MODULE_AUTHOR("Arena.ai ARM32 gxlx2 parity port");
