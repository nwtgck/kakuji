use crate::cli::policy::{CommandLauncher, CommandOutcome};
mod build;
mod cp;
mod exec;
mod images;
mod load;
mod ps;
mod pull;
mod rmi;
mod run;
mod save;
mod stop;

use clap::{Args, Subcommand};

#[derive(Args)]
pub(super) struct ContainerArgs {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build and tag a local image from a Dockerfile.
    #[command(name = "build")]
    Build(build::BuildArgs),
    /// Download a public image from a registry.
    #[command(name = "pull")]
    Pull(pull::PullArgs),
    /// Run a command from a named image.
    #[command(name = "run")]
    Run(run::RunArgs),
    /// List running containers.
    #[command(name = "ps")]
    Ps(ps::PsArgs),
    /// Run a command in a running container.
    #[command(name = "exec")]
    Exec(exec::ExecArgs),
    /// Copy files or directories between a container and the host.
    #[command(name = "cp")]
    Cp(cp::CpArgs),
    /// Stop one or more running containers.
    #[command(name = "stop")]
    Stop(stop::StopArgs),
    /// Save one or more local images to a Docker tar archive.
    #[command(name = "save")]
    Save(save::SaveArgs),
    /// Load images and tags from a Docker tar archive.
    #[command(name = "load")]
    Load(load::LoadArgs),
    /// List local images.
    #[command(name = "images")]
    Images(images::ImagesArgs),
    /// Remove local image references.
    #[command(name = "rmi")]
    Rmi(rmi::RmiArgs),
}

pub(super) fn dispatch(args: ContainerArgs, launcher: CommandLauncher) -> CommandOutcome {
    match args.command {
        Command::Build(args) => launcher.dispatch(args),
        Command::Pull(args) => launcher.dispatch(args),
        Command::Run(args) => launcher.dispatch(args),
        Command::Ps(args) => launcher.dispatch(args),
        Command::Exec(args) => launcher.dispatch(args),
        Command::Cp(args) => launcher.dispatch(&args),
        Command::Stop(args) => launcher.dispatch(args),
        Command::Save(args) => launcher.dispatch(args),
        Command::Load(args) => launcher.dispatch(args),
        Command::Images(args) => launcher.dispatch(args),
        Command::Rmi(args) => launcher.dispatch(args),
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Platform {
    #[value(name = "linux/arm64")]
    LinuxArm64,
}

#[cfg(test)]
mod test;
