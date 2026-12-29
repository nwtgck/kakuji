use super::{
    DescribeHostPolicy, HostOperation, HostPolicyReport, commands::RunHostPolicy, runtime, storage,
};
use serde_json::json;
use std::io::{self, Write};

impl DescribeHostPolicy for RunHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self {
            environment,
            memory,
            disk,
            disk_fs,
            event_log,
            profile,
            source,
        } = self;
        storage::local_image(report, source.path())?;
        environment.describe(report)?;
        if let Some(file) = event_log {
            storage::event_file(report, file.path())?;
        }
        if let Some(file) = profile {
            storage::profile_file(report, file.path())?;
        }
        report.add(
            HostOperation::STDIO.at(
                json!({"stdin":true, "stdout":"host_stdout", "stderr":"host_stderr", "terminal":"separate"}),
                "Windows streams",
                "run",
            ),
            format_args!("Attach stdin, stdout and stderr as separate streams."),
        )?;
        storage::temporary(report, *disk, *disk_fs)?;
        runtime::describe(report, *memory)
    }
}
