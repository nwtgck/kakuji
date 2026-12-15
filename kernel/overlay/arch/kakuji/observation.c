// SPDX-License-Identifier: GPL-2.0-only
// Compile against the configured kernel headers, without linking into Linux.
#include <linux/sched.h>
#include <asm/ptrace.h>

const unsigned int kakuji_layout[] __used __section(".kakuji.layout") = {
	offsetof(struct task_struct, pid),
	offsetof(struct task_struct, tgid),
	sizeof(struct pt_regs),
	offsetof(struct pt_regs, syscallno),
	offsetof(struct pt_regs, orig_x0),
};
