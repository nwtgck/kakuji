#[cfg(unix)]
use super::ErrorStdout;
use super::{CliCommand, HostPolicyFormat, report};
use crate::cli::{Cli, CliError, CliResult, dispatch};
#[cfg(unix)]
use crate::cli::{WorkerCommand, output, prepare, run};
use clap::error::{ContextKind, ContextValue};
use clap::{CommandFactory as _, Parser as _};
use std::io::{self, Write as _};
use std::process::ExitCode;

// The dispatcher cannot return a result directly or mint an execution
// permit. Every public command must first build its policy and input.
pub(in crate::cli) struct CommandLauncher(Option<HostPolicyFormat>);
pub(crate) struct ExecutionPermit(());
pub(in crate::cli) struct CommandOutcome(CliResult<ExitCode>);

impl CommandLauncher {
    pub(in crate::cli) fn dispatch<C: CliCommand>(self, command: C) -> CommandOutcome {
        CommandOutcome(self.launch_command(command))
    }

    fn launch_command<C: CliCommand>(self, command: C) -> CliResult<ExitCode> {
        #[cfg(unix)]
        let stdout_on_error = command.stdout_on_error();
        let request = match command.build_host_policy_and_input() {
            Ok(request) => request,
            #[cfg(unix)]
            Err(CliError::InvalidContainerImage(error)) => return self.parse_error(error),
            Err(error) => {
                // Keep even a merged stderr out of a reserved protocol stream.
                // A preview always reports failures on ordinary stderr.
                #[cfg(unix)]
                if self.0.is_none() {
                    protect_stdout(stdout_on_error)?;
                }
                return Err(error);
            }
        };
        let Some(format) = self.0 else {
            return C::execute(ExecutionPermit(()), request.host_policy, request.input);
        };
        let out = io::BufWriter::new(io::stdout().lock());
        report::write(out, format, C::NAME, &request.host_policy)
            .map_err(CliError::PolicyOutput)?;
        Ok(ExitCode::SUCCESS)
    }

    #[cfg(unix)]
    pub(in crate::cli) fn worker(self, command: WorkerCommand) -> CommandOutcome {
        if self.0.is_some() {
            return CommandOutcome(argument_error("Use --show-policy with a public command"));
        }
        let status = match command {
            WorkerCommand::RunWorker(args) => run::worker(args),
            WorkerCommand::PrepareWorker(args) => prepare::worker(args),
            #[cfg(host_kvm)]
            WorkerCommand::KvmCpu { guest_memory_bytes } => {
                crate::host::process::kvm::run(guest_memory_bytes)
                    .map(|()| ExitCode::SUCCESS)
                    .map_err(CliError::Host)
            }
        };
        CommandOutcome(status)
    }

    #[cfg(unix)]
    fn parse_error(self, error: clap::Error) -> CliResult<ExitCode> {
        if self.0.is_some() {
            return argument_error("Expected a valid container image name in <IMAGE>");
        }
        error.print()?;
        Ok(ExitCode::from(u8::try_from(error.exit_code())?))
    }
}

#[cfg(unix)]
fn protect_stdout(stdout: ErrorStdout) -> CliResult<()> {
    match stdout {
        ErrorStdout::Ordinary => return Ok(()),
        ErrorStdout::PreparedImage => crate::cli::prepare::check_stdout()?,
        ErrorStdout::Protocol => (),
    }
    drop(output::reserve_stdout()?);
    Ok(())
}

// Failed parsing can embed the complete input, a URL, an environment value
// or a build argument in its diagnostic. Only print a known *declaration*.
fn declared_argument(command: &clap::Command, invalid: &str) -> Option<String> {
    command
        .get_arguments()
        .map(ToString::to_string)
        .find(|name| name == invalid)
        .or_else(|| {
            command
                .get_subcommands()
                .filter(|sub| !sub.is_hide_set())
                .find_map(|sub| declared_argument(sub, invalid))
        })
}

fn argument_error(message: &str) -> CliResult<ExitCode> {
    writeln!(
        io::stderr().lock(),
        "kakuji: {message}. See --help for usage."
    )?;
    Ok(ExitCode::from(2))
}

fn preview_error(error: &clap::Error) -> CliResult<ExitCode> {
    // clap populates each argument's arity during build, before Display.
    let mut command = Cli::command();
    command.build();
    if let Some(ContextValue::String(arg)) = error.get(ContextKind::InvalidArg)
        && let Some(name) = declared_argument(&command, arg)
    {
        return argument_error(&format!("Check the argument {name}"));
    }
    argument_error("Expected --show-policy[=json] followed by a valid command")
}

pub(in crate::cli) fn launch() -> CliResult<ExitCode> {
    // The option is top-level only. Guest arguments, including a literal
    // --show-policy, must never change either execution or error reporting.
    let mut preview = false;
    let args = crate::host::environment::arguments()
        .enumerate()
        .map(|(index, arg)| {
            if index == 1 {
                preview =
                    arg == "--show-policy" || arg.as_encoded_bytes().starts_with(b"--show-policy=");
            }
            arg
        });
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) if preview && error.use_stderr() => return preview_error(&error),
        Err(error) => error.exit(),
    };
    let format = cli.global_args.host_policy_format;
    let CommandOutcome(result) = dispatch(cli.command, CommandLauncher(format));
    match result {
        Err(error @ CliError::PolicyOutput(_)) => Err(error),
        // Selection errors can contain values too. Resource errors are
        // reported normally during execution, after the mode decision.
        Err(_) if format.is_some() => argument_error("Invalid selection for --show-policy"),
        result => result,
    }
}
