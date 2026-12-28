use super::operations::{AccessEntry, AccessSubject};
use super::{DescribeHostPolicy, HostPolicyFormat};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Write};

impl AccessSubject {
    fn title(self) -> &'static str {
        match self {
            Self::Kakuji => "Kakuji",
            Self::Guest => "Host access from the guest",
            #[cfg(unix)]
            Self::Client => "Host endpoints for guest access",
            Self::Runtime => "Runtime",
        }
    }
}

// Group the text by actor without a second traversal of the policy. JSON
// streams one entry at a time. Neither representation exists in normal runs.
enum ReportBody {
    Text(BTreeMap<AccessSubject, Vec<u8>>),
    Json { first: bool },
}

pub(in crate::cli) struct HostPolicyReport<W> {
    out: W,
    body: ReportBody,
}

pub(super) fn write(
    mut out: impl Write,
    format: HostPolicyFormat,
    command: &'static str,
    host_policy: &impl DescribeHostPolicy,
) -> io::Result<()> {
    let platform = std::env::consts::OS;
    let body = match format {
        HostPolicyFormat::Text => ReportBody::Text(Default::default()),
        HostPolicyFormat::Json => {
            write!(
                out,
                "{{\"schema\":1,\"platform\":\"{platform}\",\"command\":"
            )?;
            serde_json::to_writer(&mut out, command)?;
            write!(out, ",\"entries\":[")?;
            ReportBody::Json { first: true }
        }
    };
    let mut report = HostPolicyReport { out, body };
    host_policy.describe_host_policy(&mut report)?;
    let HostPolicyReport { mut out, body } = report;
    match body {
        ReportBody::Text(groups) => {
            writeln!(out, "Host access for kakuji {command} ({platform})")?;
            for (subject, lines) in groups {
                writeln!(out, "\n{}", subject.title())?;
                out.write_all(&lines)?;
            }
        }
        ReportBody::Json { .. } => writeln!(out, "]}}")?,
    }
    out.flush()
}

impl<W: Write> HostPolicyReport<W> {
    pub(in crate::cli) fn add(
        &mut self,
        access: AccessEntry,
        description: fmt::Arguments<'_>,
    ) -> io::Result<()> {
        match &mut self.body {
            ReportBody::Text(groups) => {
                writeln!(groups.entry(access.subject).or_default(), "  {description}")
            }
            ReportBody::Json { first } => {
                if !*first {
                    self.out.write_all(b",")?;
                }
                *first = false;
                serde_json::to_writer(&mut self.out, &access)?;
                Ok(())
            }
        }
    }
}

// OsStr's quoted representation distinguishes control characters, invalid
// bytes and literal backslashes. JSON needs a lossless platform form too.
pub(in crate::cli) fn display(value: &(impl AsRef<OsStr> + ?Sized)) -> impl fmt::Display {
    struct QuotedOsStr<'a>(&'a OsStr);
    impl fmt::Display for QuotedOsStr<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Debug::fmt(self.0, f)
        }
    }
    QuotedOsStr(value.as_ref())
}

pub(in crate::cli) fn path(value: impl AsRef<OsStr>) -> Value {
    let value = value.as_ref();
    if let Some(text) = value.to_str() {
        return Value::String(text.to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        json!({"unix_bytes": value.as_bytes()})
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        json!({"windows_wide": value.encode_wide().collect::<Vec<_>>()})
    }
}
