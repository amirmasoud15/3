// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal no-op compatibility stub for hdr10_tmo_alg.ko.
 *
 * Allows init scripts that run `insmod /vendor/lib/modules/hdr10_tmo_alg.ko`
 * (and optional module parameters `alpha` / `hdr10_tmo_debug`) to succeed
 * cleanly without touching hardware registers, registering TMO callbacks, or
 * altering HDR10 output. Not a replacement for Amlogic's closed-source module.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

static unsigned int alpha;
module_param(alpha, uint, 0644);
MODULE_PARM_DESC(alpha, "\n blend alpha (no-op compatibility stub)\n");

static unsigned int hdr10_tmo_debug;
module_param(hdr10_tmo_debug, uint, 0644);
MODULE_PARM_DESC(hdr10_tmo_debug, "\n debug_game_mode_1 (no-op compatibility stub)\n");

static int __init hdr10_tmo_alg_noop_init(void)
{
	pr_info("hdr10_tmo_alg: compatibility no-op stub loaded (HDR10 TMO ignored)\n");
	return 0;
}

static void __exit hdr10_tmo_alg_noop_exit(void)
{
	pr_info("hdr10_tmo_alg: compatibility no-op stub unloaded\n");
}

module_init(hdr10_tmo_alg_noop_init);
module_exit(hdr10_tmo_alg_noop_exit);

MODULE_DESCRIPTION("AML hdr10_tmo compatibility no-op stub (ignores requests, no HDR changes)");
MODULE_AUTHOR("Compatibility stub for 4.9.113-pie");
MODULE_LICENSE("GPL");
MODULE_VERSION("1.0-noop-compat");
