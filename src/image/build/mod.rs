//! A single-stage build consumes immutable base layers and writes new
//! Docker layers. No host shell, daemon, or writable context is involved.
mod context;
mod dockerfile;
mod ignore;
mod layer;
#[cfg(test)]
mod test;

use std::ffi::OsString;
use std::io::{Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use crate::diagnostic::{bail, ensure};
use crate::guest::layer as wire;
use crate::host::policy::images::{
    BuildContextReadHostPolicy, BuildStepHostPolicy, ImageTagPublishHostPolicy,
    RegistryFetchHostPolicy,
};
use crate::host::process;
use crate::image::{
    BuildImage, ImageError, ImageResult,
    registry::{self, ImageReference},
};
use context::Context;
use dockerfile::{Instruction, Sources, Vars};
use layer::Layer;

pub(crate) struct BuildArguments(Vars);

impl BuildArguments {
    pub(crate) fn parse(specs: &[String]) -> ImageResult<Self> {
        let mut overrides = Vars::new();
        for argument in specs {
            let (key, value) = assignment(argument)?;
            overrides.insert(key.to_owned(), value.to_owned());
        }
        Ok(Self(overrides))
    }
}

pub(crate) fn build_image<R: Read>(
    context_host_policy: BuildContextReadHostPolicy,
    base_host_policy: RegistryFetchHostPolicy,
    step_host_policy: BuildStepHostPolicy,
    publication_host_policy: ImageTagPublishHostPolicy,
    BuildArguments(overrides): BuildArguments,
    stdin: impl FnOnce() -> R,
    progress: &mut dyn Write,
) -> ImageResult<Vec<String>> {
    let (source, context) = context::read(context_host_policy, stdin)?;
    let mut base_host_policy = Some(base_host_policy);
    let steps = dockerfile::parse(&source)?;
    let executable = process::current_executable().map_err(ImageError::Host)?;
    let mut globals = Vars::new();
    let mut stage = None;
    for step in steps {
        let line = step.line;
        let result = (|| -> ImageResult<()> {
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
                        registry::base(image_host_policy, &executable, progress)?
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
            return Err(ImageError::Anyhow(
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
    registry::publish(publication_host_policy, &executable, tar, progress)
}

fn assignment(text: &str) -> ImageResult<(&str, &str)> {
    let Some((key, value)) = text.split_once('=') else {
        bail!("Expected NAME=VALUE")
    };
    ensure!(!key.is_empty(), "Expected a variable name");
    Ok((key, value))
}

fn declare(
    vars: &mut Vars,
    declaration: &str,
    overrides: &Vars,
    globals: &Vars,
) -> ImageResult<()> {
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

fn strings(config: &serde_json::Map<String, Value>, key: &str) -> ImageResult<Vec<String>> {
    match config.get(key) {
        Some(value) if !value.is_null() => Ok(serde_json::from_value(value.clone())?),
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
    fn new(image: BuildImage) -> ImageResult<Self> {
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
    fn destination(&self, name: &str) -> ImageResult<PathBuf> {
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
    ) -> ImageResult<()> {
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
                )
                .map_err(ImageError::Host)?;
                ensure!(status.is_success(), "RUN exited with status {status}");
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
