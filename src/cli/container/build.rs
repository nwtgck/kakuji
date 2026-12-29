//! A single-stage build consumes immutable base layers and writes new
//! Docker layers. No host shell, daemon, or writable context is involved.
use std::process::ExitCode;
mod context;
mod dockerfile;
mod ignore;
mod layer;
#[cfg(test)]
mod test;

use std::ffi::OsString;
use std::io::{self, Seek};
use std::path::{Component, Path, PathBuf};

use clap::Args;
use serde_json::{Value, json};

use super::Platform;
use crate::cli::policy::{
    CliCommand, CommandRequest, ExecutionPermit, commands::ImageBuildHostPolicy,
};
use crate::cli::{CliError, CliResult};
use crate::diagnostic::{bail, ensure};
use crate::guest::layer as wire;
use crate::host::policy::images::BuildStepHostPolicy;
use crate::host::process;
use crate::image::{
    BuildImage, ImageError,
    registry::{self, ImageReference},
};
use context::Context;
use dockerfile::{Instruction, Sources, Vars};
use layer::Layer;

#[derive(Args)]
pub(super) struct BuildArgs {
    /// Tag the resulting image. Repeat for additional tags.
    #[arg(short = 't', long = "tag", required = true, value_name = "NAME[:TAG]")]
    image_tags: Vec<ImageReference>,
    /// Read the Dockerfile from FILE or - for standard input.
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    dockerfile_path: Option<PathBuf>,
    /// Set a build argument. Repeat for additional arguments.
    #[arg(long = "build-arg", value_name = "NAME=VALUE")]
    build_arg_specs: Vec<String>,
    /// Always pull the base image.
    #[arg(long = "pull")]
    always_pull_base: bool,
    /// Select the image platform.
    #[arg(
        long = "platform",
        value_name = "PLATFORM",
        value_enum,
        default_value = "linux/arm64"
    )]
    platform: Platform,
    /// Context directory, or - for a Dockerfile on stdin without a context.
    #[arg(value_name = "CONTEXT")]
    context_path: PathBuf,
}

impl CliCommand for BuildArgs {
    const NAME: &'static str = "container build";
    type HostPolicy = ImageBuildHostPolicy;
    type Input = Vars;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            image_tags,
            build_arg_specs,
            dockerfile_path,
            context_path,
            always_pull_base,
            platform: Platform::LinuxArm64,
        } = self;
        let host_policy =
            ImageBuildHostPolicy::new(context_path, dockerfile_path, always_pull_base, image_tags)?;
        let mut overrides = Vars::new();
        for argument in &build_arg_specs {
            let (key, value) = assignment(argument)?;
            overrides.insert(key.to_owned(), value.to_owned());
        }
        Ok(CommandRequest {
            host_policy,
            input: overrides,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        overrides: Self::Input,
    ) -> CliResult<ExitCode> {
        let ImageBuildHostPolicy {
            context: context_host_policy,
            base: base_host_policy,
            step: step_host_policy,
            publication: publication_host_policy,
        } = host_policy;
        let (source, context) = context::read(context_host_policy)?;
        let mut base_host_policy = Some(base_host_policy);
        let steps = dockerfile::parse(&source)?;
        let executable = process::current_executable()?;
        let mut globals = Vars::new();
        let mut stage = None;
        for step in steps {
            let line = step.line;
            let result = (|| -> CliResult<()> {
                match step.instruction {
                    Instruction::Arg(word) if stage.is_none() => {
                        let declaration = word.expand(&globals)?;
                        declare(&mut globals, &declaration, &overrides, &Vars::new())?;
                    }
                    Instruction::From(word) => {
                        let Some(fetch_host_policy) = base_host_policy.take() else {
                            bail!("Build supports a single FROM")
                        };
                        let name = word.expand(&globals)?;
                        let image = if name == "scratch" {
                            BuildImage::scratch()
                        } else {
                            let base = name.parse::<ImageReference>()?;
                            let image_host_policy = fetch_host_policy.for_image(base);
                            registry::base(image_host_policy, &executable)?
                        };
                        stage = Some(Stage::new(image)?);
                    }
                    step => {
                        let Some(stage) = &mut stage else {
                            bail!("Missing FROM")
                        };
                        stage.step(
                            step,
                            context.as_ref(),
                            &overrides,
                            &globals,
                            &executable,
                            step_host_policy,
                        )?;
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                return Err(CliError::Anyhow(
                    anyhow::Error::new(error).context(format!("Dockerfile:{line}")),
                ));
            }
        }
        let Some(mut stage) = stage else {
            bail!("Missing FROM")
        };
        let mut tar = tempfile::tempfile()?;
        let config = stage.image.config.clone();
        stage
            .image
            .write(&mut tar, &config, &publication_host_policy.tags)?;
        tar.rewind()?;
        let saved =
            registry::publish(publication_host_policy, &executable, tar, &mut io::stderr())?;
        for name in saved {
            eprintln!("Successfully tagged {name}");
        }
        Ok(ExitCode::SUCCESS)
    }
}

fn assignment(text: &str) -> CliResult<(&str, &str)> {
    let Some((key, value)) = text.split_once('=') else {
        bail!("Expected NAME=VALUE")
    };
    ensure!(!key.is_empty(), "Expected a variable name");
    Ok((key, value))
}

fn declare(vars: &mut Vars, declaration: &str, overrides: &Vars, globals: &Vars) -> CliResult<()> {
    let (name, default) = match declaration.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (declaration, None),
    };
    ensure!(
        !name.is_empty() && !name.chars().any(char::is_whitespace),
        "Invalid ARG name"
    );
    let value = overrides
        .get(name)
        .map(String::as_str)
        .or(default)
        .or_else(|| globals.get(name).map(String::as_str));
    if let Some(value) = value {
        vars.insert(name.to_owned(), value.to_owned());
    }
    Ok(())
}

fn strings(config: &serde_json::Map<String, Value>, key: &str) -> CliResult<Vec<String>> {
    match config.get(key) {
        Some(value) if !value.is_null() => {
            Ok(serde_json::from_value(value.clone()).map_err(ImageError::Json)?)
        }
        _ => Ok(vec![]),
    }
}

fn environment(vars: &Vars) -> Value {
    Value::Array(
        vars.iter()
            .map(|(k, v)| Value::String(format!("{k}={v}")))
            .collect(),
    )
}

struct Stage {
    image: BuildImage,
    shell: Vec<String>,
    workdir: PathBuf,
    args: Vars,
    env: Vars,
    cmd_set: bool,
}

impl Stage {
    fn new(image: BuildImage) -> CliResult<Self> {
        let mut shell = strings(&image.config, "Shell")?;
        if shell.is_empty() {
            shell = vec!["/bin/sh".to_owned(), "-c".to_owned()];
        }
        let mut env = Vars::new();
        for value in strings(&image.config, "Env")? {
            let (name, v) = assignment(&value)?;
            env.insert(name.to_owned(), v.to_owned());
        }
        env.entry("PATH".to_owned()).or_insert_with(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned()
        });
        let workdir = image
            .config
            .get("WorkingDir")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .into();
        Ok(Self {
            image,
            shell,
            workdir,
            args: Vars::new(),
            env,
            cmd_set: false,
        })
    }

    // All paths generated here remain guest paths and are written only
    // as relative archive names. A leading slash resets the working dir.
    fn destination(&self, name: &str) -> CliResult<PathBuf> {
        ensure!(!name.is_empty(), "Empty destination");
        let mut dest = PathBuf::new();
        for part in self.workdir.join(name).components() {
            match part {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => dest.push(part),
                Component::ParentDir => {
                    dest.pop();
                }
                Component::Prefix(_) => bail!("Invalid guest path"),
            }
        }
        Ok(dest)
    }

    fn step(
        &mut self,
        step: Instruction,
        context: Option<&Context>,
        overrides: &Vars,
        globals: &Vars,
        executable: &Path,
        step_host_policy: BuildStepHostPolicy,
    ) -> CliResult<()> {
        let mut vars = self.args.clone();
        vars.extend(self.env.clone());
        match step {
            Instruction::From(_) => bail!("Unexpected FROM"),
            Instruction::Arg(word) => {
                declare(&mut self.args, &word.expand(&vars)?, overrides, globals)?
            }
            Instruction::Env(words) => {
                for word in words {
                    let entry = word.expand(&vars)?;
                    let (name, value) = assignment(&entry)?;
                    self.env.insert(name.to_owned(), value.to_owned());
                }
                self.image
                    .config
                    .insert("Env".into(), environment(&self.env));
            }
            Instruction::Workdir(word) => {
                let dest = self.destination(&word.expand(&vars)?)?;
                let mut layer = Layer::new(&mut self.image)?;
                layer.workdir(&dest)?;
                if let Some(data) = layer.finish()? {
                    self.image.push(data)?;
                }
                self.workdir = Path::new("/").join(dest);
                self.image
                    .config
                    .insert("WorkingDir".into(), json!(self.workdir));
            }
            Instruction::User(word) => {
                self.image
                    .config
                    .insert("User".into(), Value::String(word.expand(&vars)?));
            }
            Instruction::Shell(shell) => {
                self.image.config.insert("Shell".into(), json!(shell));
                self.shell = shell;
            }
            Instruction::Cmd(cmd) => {
                self.image
                    .config
                    .insert("Cmd".into(), json!(cmd.resolve(&self.shell)));
                self.cmd_set = true;
            }
            Instruction::Entrypoint(cmd) => {
                self.image
                    .config
                    .insert("Entrypoint".into(), json!(cmd.resolve(&self.shell)));
                if !self.cmd_set {
                    self.image.config.remove("Cmd");
                }
            }
            Instruction::Run(cmd) => {
                let argv: Vec<OsString> = cmd
                    .resolve(&self.shell)
                    .into_iter()
                    .map(Into::into)
                    .collect();
                let mut config = self.image.config.clone();
                config.remove("Entrypoint");
                config.insert("Env".into(), environment(&vars));
                let mut input = tempfile::tempfile()?;
                self.image.write(&mut input, &config, &[])?;
                input.rewind()?;
                let changes = tempfile::tempfile()?;
                let status = process::build_layer(
                    step_host_policy,
                    executable,
                    input,
                    &argv,
                    changes.try_clone()?,
                )?;
                ensure!(status == 0, "RUN exited with status {status}");
                let mut layer = Layer::new(&mut self.image)?;
                layer.changes(changes)?;
                if let Some(data) = layer.finish()? {
                    self.image.push(data)?;
                }
            }
            Instruction::Copy {
                sources,
                destination,
                mode,
            } => {
                let name = destination.expand(&vars)?;
                let target = self.destination(&name)?;
                let into_dir = name.ends_with('/');
                let mut layer = Layer::new(&mut self.image)?;
                match sources {
                    Sources::Here { name, contents } => {
                        let target = layer.copy_target(&target, Some(name.as_ref()), into_dir)?;
                        let value = contents.expand(&vars)?;
                        layer.copy_file(
                            &target,
                            wire::FILE,
                            layer::header(mode.unwrap_or(0o644), value.len() as u64),
                            value.as_bytes(),
                        )?;
                    }
                    Sources::Context(sources) => {
                        let Some(context) = context else {
                            bail!("COPY needs a build context or heredoc")
                        };
                        ensure!(
                            sources.len() == 1 || into_dir,
                            "COPY with multiple sources needs a destination ending in /"
                        );
                        for source in sources {
                            context.copy(
                                &mut layer,
                                &source.expand(&vars)?,
                                &target,
                                into_dir,
                                mode,
                            )?;
                        }
                    }
                }
                if let Some(data) = layer.finish()? {
                    self.image.push(data)?;
                }
            }
        }
        Ok(())
    }
}
