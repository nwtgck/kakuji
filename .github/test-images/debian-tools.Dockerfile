FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    acl btrfs-progs busybox-static coreutils diffutils dmsetup e2fsprogs exfatprogs \
    hostapd iproute2 iputils-ping iw kmod lvm2 mawk mount nftables runc systemd \
    util-linux wireguard-tools wpasupplicant \
    && rm -rf /var/lib/apt/lists/*
# Format an ordinary file. Only the guest will mount it or load the driver.
RUN --network=none truncate -s 32M /exfat.img && mkfs.exfat /exfat.img
