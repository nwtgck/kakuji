use super::{images, runner};

// Build the guest kernel with tools/kernel-build --tracing for these tests.
fn guest(script: &str) -> anyhow::Result<()> {
    let output = runner()
        .arg(images::custom::tracing()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 image with BusyBox"]
fn tracefs_records_guest_file_opens_only_while_enabled() -> anyhow::Result<()> {
    guest(
        r#"
dir=/sys/kernel/tracing
mount -t tracefs tracefs "$dir"
cd "$dir"
event=events/syscalls/sys_enter_openat
test "$(cat "$event/enable")" = 0
echo 0 > tracing_on
echo > trace
echo "common_pid == $$" > "$event/filter"
echo 1 > "$event/enable"
echo 1 > tracing_on
echo marker > /tmp/traced-open
echo 0 > "$event/enable"
echo marker > /tmp/untraced-open
echo 0 > tracing_on
grep -F /tmp/traced-open trace
if grep -F /tmp/untraced-open trace; then exit 1; fi
echo 0 > "$event/filter"
cd /
umount "$dir"
test ! -d "$dir/events"
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 image with bpftrace, Linux UAPI headers and /bin/true"]
fn bpftrace_counts_guest_process_launches() -> anyhow::Result<()> {
    guest(
        r#"
mount -t tracefs tracefs /sys/kernel/tracing
bpftrace -q -c /bin/true -e '
    BEGIN { printf("ready\n"); }
    tracepoint:sched:sched_process_exec /pid == cpid/ { @execs = count(); }
' > /tmp/count
cat /tmp/count
grep -Fx 'ready' /tmp/count
grep -Fx '@execs: 1' /tmp/count
umount /sys/kernel/tracing
"#,
    )
}
