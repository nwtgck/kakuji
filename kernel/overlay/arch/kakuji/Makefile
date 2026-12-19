# SPDX-License-Identifier: GPL-2.0-only
# Import arm64 build conventions during the single-vCPU port. Userspace
# binaries, including the dynamic linker, still target Linux AArch64.
include $(srctree)/arch/arm64/Makefile
UTS_MACHINE := aarch64
HEADER_ARCH := arm64

# Keep the final linker decisions for the translator, including references
# from data to functions and the signed offsets in the initcall tables.
LDFLAGS_vmlinux += --emit-relocs

# arm64 builds the vDSO in its own output directory. Its wrapper depends
# on a path relative to $(obj) but embeds the file from arch/arm64.
ifeq ($(KBUILD_EXTMOD),)
PHONY += kakuji_vdso
prepare: kakuji_vdso
kakuji_vdso: vdso_prepare
	$(Q)mkdir -p arch/kakuji/kernel
	$(Q)test -e arch/kakuji/kernel/vdso || ln -s ../../arm64/kernel/vdso arch/kakuji/kernel/vdso
	$(Q)test arch/kakuji/kernel/vdso -ef arch/arm64/kernel/vdso
endif
