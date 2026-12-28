use crate::cli::CliResult;
use crate::cli::policy::{DescribeHostPolicy, HostOperation, HostPolicyReport};
use crate::diagnostic::ensure;
use crate::host::policy::{StdioHostPolicy, TerminalHostPolicy};
use crate::host::process;
use serde_json::json;
use std::io::{self, IsTerminal as _, Write};

// The caller must not probe or change a terminal while explaining a command.
pub(in crate::cli) fn tty(host_policy: &StdioHostPolicy) -> CliResult<bool> {
    match host_policy.terminal {
        TerminalHostPolicy::DetectShared => Ok(process::stdio_shares_terminal()),
        TerminalHostPolicy::Separate => Ok(false),
        TerminalHostPolicy::Pty { require_tty_input } => {
            ensure!(
                !require_tty_input || io::stdin().is_terminal(),
                "The input device is not a TTY"
            );
            Ok(true)
        }
    }
}

impl StdioHostPolicy {
    pub(in crate::cli) fn auto(tty: bool, no_tty: bool) -> Self {
        Self {
            terminal: if tty {
                TerminalHostPolicy::Pty {
                    require_tty_input: false,
                }
            } else if no_tty {
                TerminalHostPolicy::Separate
            } else {
                TerminalHostPolicy::DetectShared
            },
            stdin: true,
        }
    }

    pub(in crate::cli) fn container(tty: bool, interactive: bool) -> Self {
        Self {
            terminal: if tty {
                TerminalHostPolicy::Pty {
                    require_tty_input: interactive,
                }
            } else {
                TerminalHostPolicy::Separate
            },
            stdin: interactive,
        }
    }

    pub(in crate::cli) fn stdin(&self) -> bool {
        self.stdin
    }

    pub(in crate::cli) fn use_null_stdin(&self) -> bool {
        !self.stdin && matches!(self.terminal, TerminalHostPolicy::Separate)
    }

    // Only a launcher allocates a host PTY. An exec client forwards
    // terminal requests over an existing control connection.
    pub(in crate::cli) fn describe_launch(
        &self,
        report: &mut HostPolicyReport<impl Write>,
    ) -> io::Result<()> {
        self.describe_host_policy(report)?;
        let (reason, condition, text) = match self.terminal {
            TerminalHostPolicy::DetectShared => (
                "automatic terminal detection",
                "shared_terminal",
                "Allocate a host PTY if stdin, stdout and stderr share a terminal.",
            ),
            TerminalHostPolicy::Pty { .. } => (
                "--tty",
                "always",
                "Allocate a host PTY for the guest terminal.",
            ),
            TerminalHostPolicy::Separate => return Ok(()),
        };
        report.add(
            HostOperation::PTY
                .at(json!({"allocation": "private"}), reason, "run")
                .when(condition),
            format_args!("{text}"),
        )
    }
}

impl DescribeHostPolicy for StdioHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self { terminal, stdin } = self;
        let (reason, mode, require_tty_input) = match terminal {
            TerminalHostPolicy::DetectShared => ("automatic terminal detection", "auto", false),
            TerminalHostPolicy::Pty { require_tty_input } => ("--tty", "tty", *require_tty_input),
            TerminalHostPolicy::Separate => ("separate streams", "separate", false),
        };
        // A PTY merges the guest streams on both launch and exec.
        let (stderr, output) = match terminal {
            TerminalHostPolicy::Pty { .. } => (
                "host_stdout",
                "send both guest output streams to host stdout",
            ),
            TerminalHostPolicy::DetectShared => (
                "host_stdout_if_pty_else_host_stderr",
                "forward guest stdout to host stdout. Guest stderr joins it on a PTY and goes to host stderr otherwise",
            ),
            TerminalHostPolicy::Separate => (
                "host_stderr",
                "send output to host stdout and stderr separately",
            ),
        };
        let mut streams =
            json!({"stdin": stdin, "stdout": "host_stdout", "stderr": stderr, "terminal": mode});
        let input = if require_tty_input {
            streams["require_tty_input"] = json!(true);
            "Host stdin must be a terminal. Read it"
        } else if *stdin {
            "Read host stdin"
        } else {
            "Leave host stdin detached"
        };
        report.add(
            HostOperation::STDIO.at(streams, reason, "command"),
            format_args!("{input} and {output}."),
        )?;
        if *stdin && !matches!(terminal, TerminalHostPolicy::Separate) {
            report.add(
                HostOperation::TERMINAL
                    .at(
                        json!({"stream": "stdin", "restore": true}),
                        reason,
                        "command",
                    )
                    .when("terminal_attached"),
                format_args!("Temporarily change input settings when using a terminal."),
            )?;
        }
        Ok(())
    }
}

impl<W: Write> HostPolicyReport<W> {
    // See cli::output::reserve_stdout. Preview must not inspect the descriptors.
    pub(in crate::cli) fn exclusive_stdout(
        &mut self,
        reason: &'static str,
        lifetime: &'static str,
    ) -> io::Result<()> {
        self.add(
            HostOperation::STDERR_REDIRECT
                .at(json!({"path": "/dev/null", "access": "write"}), reason, lifetime)
                .when("stderr_shares_stdout_destination"),
            format_args!(
                "If stderr and stdout share a destination, discard stderr (including events sent there) via /dev/null to protect stdout."
            ),
        )
    }
}
