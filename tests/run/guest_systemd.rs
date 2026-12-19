use super::{image, runner};

#[test]
#[ignore = "requires a linux/arm64 image with systemd, systemctl, util-linux and coreutils"]
fn systemd_manages_a_service_as_pid_one_in_a_guest_namespace() -> anyhow::Result<()> {
    let script = r#"
# Keep the guest supervisor in the outer namespace. Only the service
# manager and its children enter the new cgroup and PID namespaces.
before=$(cat /proc/1/comm)
group=/sys/fs/cgroup/kakuji-test
mkdir "$group"
cat >/tmp/manager.sh <<'SETUP'
set -eu
umount /sys/fs/cgroup
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t tmpfs tmpfs /run
mkdir -p /run/systemd/system
cat >/run/systemd/system/sample.service <<'UNIT'
[Unit]
DefaultDependencies=no

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo start >>/tmp/steps'
ExecStop=/bin/sh -c 'echo stop >>/tmp/steps'
StandardOutput=null
UNIT
cat >/run/systemd/system/check.service <<'UNIT'
[Unit]
DefaultDependencies=no
SuccessAction=exit
FailureAction=exit

[Service]
Type=oneshot
ExecStart=/bin/sh -eu /tmp/check.sh
StandardOutput=file:/tmp/result
UNIT
exec env container=kakuji /lib/systemd/systemd --unit=check.service
SETUP
cat >/tmp/check.sh <<'CHECK'
test "$(cat /proc/1/comm)" = systemd
test "$PPID" = 1
grep -Fxq '0::/system.slice/check.service' /proc/self/cgroup
systemctl start sample.service
systemctl is-active --quiet sample.service
systemctl restart sample.service
systemctl is-active --quiet sample.service
systemctl stop sample.service
test "$(systemctl show -p ActiveState --value sample.service)" = inactive
echo done
CHECK
timeout -k 1 30 unshare --pid --fork --kill-child --mount-proc --uts --ipc sh -ec '
    echo 0 >/sys/fs/cgroup/kakuji-test/cgroup.procs
    exec unshare --cgroup sh /tmp/manager.sh'
test "$(cat /proc/1/comm)" = "$before"
test "$(cat /tmp/result)" = done
test "$(cat /tmp/steps)" = "$(printf 'start\nstop\nstart\nstop\n')"
grep -Fxq 'populated 0' "$group/cgroup.events"
if test -d "$group/init.scope"; then rmdir "$group/init.scope"; fi
rmdir "$group"
"#;
    let output = runner()
        .arg(image()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}
