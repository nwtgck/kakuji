use super::{images, runner};

fn guest(script: &str) -> anyhow::Result<()> {
    let output = runner()
        .arg(images::custom::debian_tools()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
fn virtual_interfaces_exchange_packets_across_guest_namespaces() -> anyhow::Result<()> {
    guest(
        r#"
ip netns add peer
ip link add base type veth peer name far netns peer
ip link set base up
ip -n peer link set far up
for kind in vlan macvlan ipvlan; do
    if [ "$kind" = vlan ]; then
        ip link add link base name left type vlan id 7
        ip -n peer link add link far name right type vlan id 7
    else
        mode=bridge
        if [ "$kind" = ipvlan ]; then mode=l2; fi
        ip link add link base name left type "$kind" mode "$mode"
        ip link add link base name right type "$kind" mode "$mode"
        ip link set right netns peer
    fi
    ip addr add 192.0.2.1/24 dev left
    ip link set left up
    ip -n peer addr add 192.0.2.2/24 dev right
    ip -n peer link set right up
    tc qdisc add dev left root tbf rate 1mbit burst 4096 latency 1s
    ping -n -c 1 -W 5 192.0.2.2
    tc qdisc del dev left root
    ip link del left
    ip -n peer link del right
done
ip link del base
ip netns del peer
"#,
    )
}

#[test]
fn wireguard_connects_two_guest_network_namespaces() -> anyhow::Result<()> {
    guest(
        r#"
# Both UDP sockets stay in the original namespace and use guest loopback.
ip netns add peer
for dev in wg0 wg1; do
    ip link add "$dev" type wireguard
    wg genkey | wg set "$dev" private-key /dev/stdin
done
wg set wg1 listen-port 51820 peer "$(wg show wg0 public-key)" allowed-ips 192.0.2.1/32
wg set wg0 peer "$(wg show wg1 public-key)" allowed-ips 192.0.2.2/32 endpoint 127.0.0.1:51820
ip link set wg1 netns peer
ip addr add 192.0.2.1/24 dev wg0
ip -n peer addr add 192.0.2.2/24 dev wg1
ip link set wg0 up
ip -n peer link set wg1 up
ping -n -c 1 -W 5 192.0.2.2
ip netns exec peer ping -n -c 1 -W 5 192.0.2.1
set -- $(wg show wg0 latest-handshakes)
test "$2" -gt 0
ip link del wg0
ip -n peer link del wg1
ip netns del peer
interfaces=$(wg show interfaces)
test -z "$interfaces"
"#,
    )
}

#[test]
fn netem_can_interrupt_and_restore_traffic_over_a_guest_bridge() -> anyhow::Result<()> {
    guest(
        r#"
ip netns add peer
ip link add br0 type bridge
ip link add veth0 type veth peer name veth1 netns peer
ip link set veth0 master br0
ip link set veth0 up
ip addr add 192.0.2.1/24 dev br0
ip link set br0 up
ip -n peer addr add 192.0.2.2/24 dev veth1
ip -n peer link set veth1 up
ping -n -c 1 -W 5 192.0.2.2
tc qdisc add dev veth0 root netem loss 100%
if ping -n -c 1 -W 1 192.0.2.2; then
    echo "Traffic crossed veth0 despite 100% packet loss" >&2
    exit 1
fi
tc qdisc del dev veth0 root
ping -n -c 1 -W 5 192.0.2.2
ip link del veth0
test ! -e /sys/class/net/veth0
ip link del br0
ip netns del peer
"#,
    )
}

#[test]
fn inet_nftables_counts_guest_loopback_packets() -> anyhow::Result<()> {
    guest(
        r#"
nft add table inet demo
nft 'add chain inet demo outbound { type filter hook output priority 0; }'
nft add rule inet demo outbound ip daddr 127.0.0.1 icmp type echo-request counter
ping -n -c 1 -W 5 127.0.0.1
nft list chain inet demo outbound | grep -q 'counter packets 1 '
nft delete table inet demo
"#,
    )
}

#[test]
fn simulated_wifi_connects_a_station_to_a_guest_access_point() -> anyhow::Result<()> {
    guest(
        r#"
# Separate the radios so Linux cannot deliver a ping via the local routing table.
ip netns add client
iw phy phy1 set netns name client
dir=$(mktemp -d)
cat > "$dir/ap.conf" <<EOF
interface=wlan0
ssid=Kakuji
hw_mode=g
channel=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=guest-test
EOF
cat > "$dir/client.conf" <<EOF
ctrl_interface=$dir/client
network={
    ssid="Kakuji"
    psk="guest-test"
    scan_freq=2412
}
EOF
hostapd -B -P "$dir/ap.pid" "$dir/ap.conf"
ip addr add 192.0.2.1/24 dev wlan0
ip netns exec client wpa_supplicant -B -i wlan1 -c "$dir/client.conf"
ip -n client addr add 192.0.2.2/24 dev wlan1
timeout 10 sh -ec '
    until wpa_cli -p "$1/client" -i wlan1 status | grep -q "^wpa_state=COMPLETED"; do
        sleep 0.1
    done
' wait "$dir"
ip netns exec client ping -n -c 1 -W 5 192.0.2.1
ping -n -c 1 -W 5 192.0.2.2
wpa_cli -p "$dir/client" -i wlan1 terminate
kill "$(cat "$dir/ap.pid")"
timeout 5 sh -ec 'while test -S "$1/client/wlan1" || test -e "$1/ap.pid"; do sleep 0.1; done' wait "$dir"
ip netns del client
rm "$dir/ap.conf" "$dir/client.conf"
rmdir "$dir"
"#,
    )
}
