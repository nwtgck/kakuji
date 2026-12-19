use serde_json::{Deserializer, Value};

use super::{image, runner};

#[test]
#[ignore = "requires a linux/arm64 image with runc, a static busybox and coreutils"]
fn runc_creates_and_removes_an_isolated_container_inside_the_guest() -> anyhow::Result<()> {
    let script = r#"
# Both the runtime and the entire OCI bundle live inside the guest.
cd "$(mktemp -d)"
mkdir -p rootfs/bin
cp "$(command -v busybox)" rootfs/bin/busybox
cat > config.json <<'JSON'
{
    "ociVersion": "1.1.0",
    "process": {
        "user": {"uid": 0, "gid": 0},
        "args": ["/bin/busybox", "sleep", "120"],
        "cwd": "/",
        "noNewPrivileges": true
    },
    "root": {"path": "rootfs", "readonly": true},
    "hostname": "inner",
    "mounts": [
        {"destination": "/proc", "type": "proc", "source": "proc"},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"}
    ],
    "linux": {
        "namespaces": [
            {"type": "mount"}, {"type": "pid"}, {"type": "network"},
            {"type": "uts"}, {"type": "ipc"}, {"type": "cgroup"}
        ],
        "cgroupsPath": "/inner",
        "resources": {"devices": [{"allow": false, "access": "rwm"}]}
    }
}
JSON

runc create --pid-file "$PWD/pid" inner
runc state inner
pid=$(cat pid)
test "$(cat /proc/$pid/cgroup)" = "0::/inner"
for ns in mnt pid net uts ipc cgroup; do
    inner=$(readlink "/proc/$pid/ns/$ns")
    outer=$(readlink "/proc/self/ns/$ns")
    test "$inner" != "$outer"
done

runc start inner
runc state inner
runc exec inner /bin/busybox sh -ec '
    test "$(/bin/busybox hostname)" = inner
    test "$(/bin/busybox cat /proc/1/cgroup)" = "0::/"
    test -e /proc/1/exe
    test ! -e /usr/bin/runc
    test -c /dev/null
'

runc kill inner KILL
tries=30
while kill -0 "$pid" 2>/dev/null; do
    test "$tries" -gt 0
    tries=$((tries - 1))
    sleep 0.1
done
runc state inner
runc delete inner
test ! -d /sys/fs/cgroup/inner
if runc state inner >/dev/null 2>&1; then exit 1; fi
"#;
    let output = runner()
        .arg(image()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");

    let states = Deserializer::from_slice(&output.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(states.len(), 3, "{states:?}");
    for (state, status) in states.iter().zip(["created", "running", "stopped"]) {
        assert_eq!(state["id"], "inner");
        assert_eq!(state["status"], status);
    }
    assert_eq!(states[0]["pid"], states[1]["pid"]);
    assert_eq!(states[2]["pid"], 0);
    Ok(())
}
