use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};

use super::environment;

// Write the URL and headers to stdin. Bearer tokens and signed redirect URLs
// must not appear in the command line or in curl diagnostics.
fn request(url: &str, accept: Option<&str>, authorization: Option<&str>) -> io::Result<String> {
    let mut config = String::new();
    for (prefix, value) in [
        ("url = \"", Some(url)),
        ("header = \"Accept: ", accept),
        ("header = \"Authorization: ", authorization),
    ] {
        if let Some(value) = value {
            // No control characters, quoted-string escapes or extra directives.
            if !value
                .bytes()
                .all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b'"' | b'\\'))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid registry request",
                ));
            }
            config.push_str(prefix);
            config.push_str(value);
            config.push_str("\"\n");
        }
    }
    Ok(config)
}

pub(crate) fn get(
    url: &str,
    accept: Option<&str>,
    authorization: Option<&str>,
    timeout: u64,
) -> io::Result<Transfer> {
    let config = request(url, accept, authorization)?;
    let mut command = Command::new("curl");
    environment::for_curl(&mut command);
    let child = command
        .args([
            // Must be first so that curl ignores its default config file.
            "--disable",
            "--silent",
            "--globoff",
            "--proto",
            "=https",
            "--disallow-username-in-url",
            "--connect-timeout",
            "20",
            "--max-time",
            &timeout.to_string(),
            "--http1.1",
            "--suppress-connect-headers",
            "--include",
            // Never follow redirects here. The registry drops authorization first.
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("Starting host curl: {e}")))?;
    let mut transfer = Transfer(child);
    transfer
        .0
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("Missing host curl stdin"))?
        .write_all(config.as_bytes())?;
    Ok(transfer)
}

pub(crate) struct Transfer(Child);

impl Read for Transfer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(stdout) = &mut self.0.stdout else {
            return Ok(0);
        };
        let n = stdout.read(buf)?;
        if n == 0 {
            let status = self.0.wait()?;
            self.0.stdout.take();
            if !status.success() {
                return Err(io::Error::other(format!("Host curl failed with {status}")));
            }
        }
        Ok(n)
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        // A redirect, a size limit or an early error can leave unread data.
        if self.0.stdout.is_some() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_has_exactly_one_directive_per_value() -> io::Result<()> {
        let url = "https://registry.example/image";
        assert_eq!(
            request(url, Some("type"), Some("Bearer token"))?,
            "url = \"https://registry.example/image\"\nheader = \"Accept: type\"\nheader = \"Authorization: Bearer token\"\n"
        );
        for invalid in [
            "embedded\nline",
            "return\r",
            "quote\"",
            "escape\\",
            "null\0",
        ] {
            assert!(request(url, None, Some(invalid)).is_err());
            assert!(request(invalid, None, None).is_err());
        }
        Ok(())
    }
}
