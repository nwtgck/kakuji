/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Use Linux's integer syndrome and recovery routines for the same reason
 * as the XOR implementation. Userspace retains arm64 SIMD support.
 */
static __always_inline void __init arch_raid6_init(void)
{
	raid6_algo_add_default();
}
