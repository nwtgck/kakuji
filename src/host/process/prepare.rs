//! Operations performed by the image preparation worker.
use super::{PrepareRole, receive_prepare_files};
use crate::host::{HostError, HostResult};
use anyhow::Context as _;

pub(crate) fn execute(role: PrepareRole) -> HostResult<()> {
    match role {
        PrepareRole::Unpack => {
            let [image, output] = receive_prepare_files(role)?;
            crate::image::compression::unpack(image, output)
                .context("Reading Docker archive")
                .map_err(HostError::Anyhow)?;
        }
        PrepareRole::Inflate => {
            let [image, scratch, reply] = receive_prepare_files(role)?;
            crate::image::inflate(image, scratch, reply)
                .context("Inflating the next layer")
                .map_err(HostError::Anyhow)?;
        }
        PrepareRole::Ahead => {
            let [image, spool, channel, scratch, ask] = receive_prepare_files(role)?;
            crate::image::stream_with_ahead(image, spool, channel, Some([scratch, ask]))
                .context("Streaming image metadata")
                .map_err(HostError::Anyhow)?;
        }
        PrepareRole::Stream => {
            let [image, spool, channel] = receive_prepare_files(role)?;
            crate::image::stream_image(image, spool, channel)
                .context("Streaming image metadata")
                .map_err(HostError::Anyhow)?;
        }
        PrepareRole::Stored => {
            let [image, output] = receive_prepare_files(role)?;
            crate::image::copy_prepared(image, output)
                .context("Writing the stored Kakuji image")
                .map_err(HostError::Anyhow)?;
        }
        PrepareRole::Tar => {
            let [image, spool, output] = receive_prepare_files(role)?;
            crate::image::prepare(image, spool, output)
                .context("Preparing the local Docker image")
                .map_err(HostError::Anyhow)?;
        }
    }
    Ok(())
}
