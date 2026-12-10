use std::ffi::OsString;

use anyhow::{Context as _, ensure};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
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
}

impl ImageConfig {
    pub(crate) fn launch(self, command: Option<Vec<OsString>>) -> anyhow::Result<Launch> {
        ensure!(
            matches!(self.user.as_deref(), None | Some("" | "0" | "0:0")),
            "This Kakuji build supports the guest root user"
        );
        ensure!(
            matches!(self.working_dir.as_deref(), None | Some("" | "/")),
            "This Kakuji build supports the guest root working directory"
        );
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
        let executable = argv.first().context("The image has no command")?;
        ensure!(!executable.is_empty(), "The image command is empty");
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
        let mut init_argv = vec![OsString::from("/init")];
        init_argv.extend(argv);
        Ok(Launch {
            argv: init_argv,
            env,
        })
    }
}
