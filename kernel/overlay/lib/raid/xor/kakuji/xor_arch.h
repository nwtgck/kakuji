/* SPDX-License-Identifier: GPL-2.0-only */

/* Use Linux's integer implementation. Kernel translation targets general
 * registers only, and calibrating the other templates delays every boot.
 */
static __always_inline void __init arch_xor_init(void)
{
	xor_force(&xor_block_8regs);
}
