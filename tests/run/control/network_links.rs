//! Exercise actual guest links without any outbound network grants.
use super::{Client, images, runner};
use anyhow::{Context as _, ensure};
use serde_json::{Value, json};
use std::net::TcpListener;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::time::{Duration, Instant};

fn loopback() -> anyhow::Result<String> {
    Ok(TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .to_string())
}

fn link(client: &mut Client, name: &str, carrier: bool) -> anyhow::Result<Value> {
    wait_for_flag(client, name, "carrier", carrier)
}

fn wait_for_flag(
    client: &mut Client,
    name: &str,
    flag: &str,
    enabled: bool,
) -> anyhow::Result<Value> {
    // Both virtio configuration interrupts and the guest's uplink watcher are asynchronous.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let reply = client.result("net.interface.list", json!({}))?;
        let device = reply["interfaces"]
            .as_array()
            .context("Missing network interfaces")?
            .iter()
            .find(|i| i["name"] == name)
            .with_context(|| format!("Missing {name} in {reply}"))?;
        if device[flag] == enabled {
            assert_eq!(device["up"], true, "{device}");
            return Ok(device.clone());
        }
        ensure!(
            Instant::now() < deadline,
            "Expected {flag}={enabled} on {device}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn idle_guests_use_separate_interfaces_and_survive_provider_shutdown() -> anyhow::Result<()> {
    let address = loopback()?;
    let mut provider =
        Client::start(runner().args(["--control", "stdio:", "--idle", "--provide-net", &address]))?;
    let lan = link(&mut provider, "lan0", false)?;
    assert_eq!(lan["ipv4_forwarding"], false);
    assert!(
        lan["addresses"]
            .as_array()
            .unwrap()
            .contains(&json!("10.203.1.1/30"))
    );

    // The second guest explicitly enables forwarding on its own second hop.
    let mut peer = Client::start(runner().args([
        "--control",
        "stdio:",
        "--idle",
        "--net-from",
        &address,
        "--provide-net",
        &loopback()?,
        "--provide-net-uplink",
        "wan0",
        "--provide-net-forward-with-nat",
    ]))?;
    let wan = link(&mut peer, "wan0", true)?;
    assert!(
        wan["addresses"]
            .as_array()
            .unwrap()
            .contains(&json!("10.203.1.2/30"))
    );
    assert_eq!(wan["ipv4_forwarding"], true);
    let second = link(&mut peer, "lan0", false)?;
    assert_eq!(second["ipv4_forwarding"], true);
    assert!(
        second["addresses"]
            .as_array()
            .unwrap()
            .contains(&json!("10.203.2.1/30"))
    );
    assert_eq!(link(&mut provider, "lan0", true)?["ipv4_forwarding"], false);
    assert_eq!(
        link(&mut provider, "lan1", false)?["ipv4_forwarding"],
        false
    );

    let uplink = peer.result("net.route.get", json!({"destination":"192.0.2.1"}))?;
    assert_eq!(uplink["route"]["oif_name"], "wan0");
    assert_eq!(uplink["route"]["gateway"], "10.203.1.1");
    let downlink = provider.result("net.route.get", json!({"destination":"10.203.1.2"}))?;
    assert_eq!(downlink["route"]["oif_name"], "lan0");

    provider.shutdown()?;
    link(&mut peer, "wan0", false)?;
    let local = peer.result("net.route.get", json!({"destination":"127.0.0.1"}))?;
    assert_eq!(local["route"]["oif_name"], "lo");
    peer.shutdown()
}

#[test]
fn removing_the_uplink_blocks_fallback_on_a_working_route() -> anyhow::Result<()> {
    use nix::sys::stat::Mode;
    let image = images::custom::debian_tools()?;
    let dir = tempfile::tempdir()?;
    let fifo = |name: &str| -> anyhow::Result<_> {
        let path = dir.path().join(name);
        nix::unistd::mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR)?;
        let inode = path.symlink_metadata()?.ino();
        Ok((path, inode))
    };
    let (to_provider, provider_inode) = fifo("to-provider")?;
    let (to_peer, peer_inode) = fifo("to-peer")?;
    // Each launcher opens READ_FROM before waiting for the other reader.
    // Start both before issuing either guest's first Control request.
    let mut provider = Client::start(
        runner()
            .args(["--control", "stdio:", "--idle", "--provide-net-rwpair"])
            .args([&to_provider, &to_peer])
            .args([
                "--provide-net-uplink",
                "exit0",
                "--provide-net-forward-with-nat",
            ])
            .arg(&image),
    )?;
    let mut peer = Client::start(
        runner()
            .args(["--control", "stdio:", "--idle", "--net-from-rwpair"])
            .args([&to_peer, &to_provider])
            .arg(image),
    )?;
    link(&mut peer, "wan0", true)?;
    link(&mut provider, "lan0", true)?;
    let shell = |guest: &mut Client, script: &str| {
        guest.stream("exec", json!({"argv":["sh", "-euc", script]}))
    };
    // Only this namespace in the provider can reply. It has no route back to
    // the downstream subnet, so the first round trip also requires NAT.
    let connect = |dev: &str| {
        format!(
            "
        ip link add {dev} type veth peer name target netns end
        ip addr add 192.0.2.1/30 dev {dev}
        ip link set {dev} up
        ip -n end addr add 192.0.2.2/30 dev target
        ip -n end link set target up
    "
        )
    };
    shell(&mut provider, "ip netns add end")?;
    shell(&mut provider, &connect("exit0"))?;
    wait_for_flag(&mut provider, "lan0", "ipv4_forwarding", true)?;
    shell(&mut peer, "ping -n -c 1 -W 5 192.0.2.2")?;

    // Count arrivals at the destination. A missing reply alone would not
    // prove that the request stayed off the alternate route.
    shell(&mut provider, "ip link del exit0")?;
    shell(&mut provider, &connect("spare0"))?;
    shell(
        &mut provider,
        "
        ip -n end route add default via 192.0.2.1
        echo 1 > /proc/sys/net/ipv4/conf/spare0/forwarding
        ip netns exec end nft add table ip check
        ip netns exec end nft 'add chain ip check observe { type filter hook input priority 0; }'
        ip netns exec end nft add rule ip check observe icmp type echo-request counter
        ping -n -c 1 -W 5 192.0.2.2
    ",
    )?;
    shell(
        &mut peer,
        "if ping -n -c 1 -W 1 192.0.2.2; then exit 1; else test $? = 1; fi",
    )?;
    shell(
        &mut provider,
        "ip netns exec end nft list chain ip check observe | grep -q 'counter packets 1 '",
    )?;
    peer.shutdown()?;
    link(&mut provider, "lan0", false)?;
    provider.shutdown()?;
    for (path, inode) in [(to_provider, provider_inode), (to_peer, peer_inode)] {
        let after = path.symlink_metadata()?;
        assert!(after.file_type().is_fifo());
        assert_eq!(after.ino(), inode);
    }
    Ok(())
}
