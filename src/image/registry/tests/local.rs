//! Serve a single saved Alpine image over loopback for the duration of the test.
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::Context as _;
use serde_json::{Value, json};

use super::client::Registry;
use crate::host::http::Connection;
use crate::image::{archive::Manifest, sha256::Sha256};

pub(super) fn with_registry(
    image: &Path,
    check: impl FnOnce(Registry) -> anyhow::Result<()> + Send,
) -> anyhow::Result<()> {
    // Docker save can store plain or compressed layers. Publish the original
    // bytes so the client must verify and unpack the real blobs.
    let mut files = HashMap::new();
    for entry in tar::Archive::new(File::open(image)?).entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_file() {
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            files.insert(entry.path()?.into_owned(), data);
        }
    }
    let [image]: [Manifest; 1] = serde_json::from_slice(
        files
            .get(Path::new("manifest.json"))
            .context("Expected a Docker save archive")?,
    )?;
    let mut blobs = HashMap::new();
    let mut describe = |name: &str, media: &str| -> anyhow::Result<Value> {
        let data = files
            .get(Path::new(name))
            .with_context(|| format!("Missing {name}"))?;
        let digest = format!("sha256:{}", Sha256::hex(data));
        let suffix = if data.starts_with(&[0x1f, 0x8b]) {
            "+gzip"
        } else {
            ""
        };
        blobs.insert(format!("/v2/library/alpine/blobs/{digest}"), data);
        Ok(json!({"mediaType": format!("{media}{suffix}"), "digest": digest, "size": data.len()}))
    };
    let config = describe(&image.config, "application/vnd.oci.image.config.v1+json")?;
    let layers = image
        .layers
        .iter()
        .map(|name| describe(name, "application/vnd.oci.image.layer.v1.tar"))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let media = "application/vnd.oci.image.manifest.v1+json";
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2, "mediaType": media, "config": config, "layers": layers
    }))?;
    let pinned = format!(
        "/v2/library/alpine/manifests/sha256:{}",
        Sha256::hex(&manifest)
    );

    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let registry = Registry::local_test(&format!("http://{}", listener.local_addr()?));
    thread::scope(|scope| {
        let client = scope.spawn(move || check(registry));
        while !client.is_finished() {
            let socket = match listener.accept() {
                Ok((socket, _)) => socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let mut conn = Connection::new(OwnedFd::from(socket).into(), Arc::default())?;
            let request = conn.request()?;
            assert_eq!(request.method, "GET");
            if request.path == "/v2/library/alpine/manifests/3" || request.path == pinned {
                conn.respond(200, media, &manifest)?;
            } else if let Some(data) = blobs.get(&request.path) {
                conn.respond(200, "application/octet-stream", data)?;
            } else {
                conn.respond(404, "text/plain", b"")?;
            }
        }
        client.join().expect("Registry test panicked")
    })
}
