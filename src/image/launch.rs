use crate::diagnostic::ensure;
use crate::image::{ImageError, ImageResult};
use std::ffi::OsString;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct ImageConfig {
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    env: Option<Vec<String>>,
    user: Option<String>,
    working_dir: Option<String>,
}

pub(crate) struct Launch {
    pub(crate) argv: Vec<OsString>,
    pub(crate) env: Vec<String>,
    pub(crate) working_dir: String,
    pub(crate) user: String,
}

impl ImageConfig {
    pub(crate) fn launch(self, command: Option<Vec<OsString>>, idle: bool) -> ImageResult<Launch> {
        let user = self.user.unwrap_or_default();
        ensure!(
            !user.as_bytes().contains(&0),
            "Invalid user in the image configuration"
        );
        let working_dir = self
            .working_dir
            .filter(|path| !path.is_empty())
            .unwrap_or_else(|| "/".to_owned());
        ensure!(
            working_dir.starts_with('/') && !working_dir.as_bytes().contains(&0),
            "Invalid working directory in the image configuration"
        );
        let argv = if idle {
            Vec::new()
        } else {
            let mut argv = self
                .entrypoint
                .unwrap_or_default()
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>();
            argv.extend(command.unwrap_or_else(|| {
                self.cmd
                    .unwrap_or_default()
                    .into_iter()
                    .map(OsString::from)
                    .collect()
            }));
            let executable = argv
                .first()
                .context("The image has no command")
                .map_err(ImageError::Anyhow)?;
            ensure!(!executable.is_empty(), "The image command is empty");
            argv
        };
        let env = self.env.unwrap_or_default();
        ensure!(
            argv.iter().all(|arg| !arg.as_encoded_bytes().contains(&0))
                && env.iter().all(|entry| {
                    !entry.as_bytes().contains(&0)
                        && entry
                            .split_once('=')
                            .is_some_and(|(name, _)| !name.is_empty())
                }),
            "Invalid argument or environment in the image configuration"
        );
        Ok(Launch {
            argv,
            env,
            working_dir,
            user,
        })
    }
}
