//! Registry GETs only. The ureq middleware receives a validated request,
//! including encoded token query parameters, and returns a streaming body.
use std::io::{self, BufRead, BufReader, Read};
use std::time::Instant;

use ureq::http::header::{ACCEPT, AUTHORIZATION, LOCATION};
use ureq::http::{HeaderValue, Method, Request, Response, Uri};
use ureq::middleware::MiddlewareNext;
use ureq::{Body, Error, ResponseExt, SendBody};

const MAX_HEADER_BYTES: u64 = 64 * 1024;
const MAX_DISCARDED_BYTES: u64 = 64 * 1024;
const MAX_REDIRECTS: usize = 10;

// Synthetic responses lack ureq's private URI extension. Record whether
// the request reached a redirect before inspecting any Bearer challenge.
#[derive(Clone)]
struct Direct(bool);

pub(super) fn can_challenge(response: &Response<Body>, url: &str) -> bool {
    match response.extensions().get::<Direct>() {
        Some(direct) => direct.0,
        None => response.get_uri() == url,
    }
}

pub(super) fn get(request: Request<SendBody>, _: MiddlewareNext) -> Result<Response<Body>, Error> {
    if request.method() != Method::GET {
        return Err(invalid().into());
    }
    let header = |name| {
        request
            .headers()
            .get(name)
            .map(HeaderValue::to_str)
            .transpose()
            .map_err(|_| invalid())
    };
    fetch(
        request.uri().clone(),
        header(ACCEPT)?,
        header(AUTHORIZATION)?,
        crate::host::curl::get,
    )
}

fn fetch<R: Read + Send + Sync + 'static>(
    mut uri: Uri,
    accept: Option<&str>,
    mut authorization: Option<&str>,
    mut send: impl FnMut(&str, Option<&str>, Option<&str>, u64) -> io::Result<R>,
) -> Result<Response<Body>, Error> {
    let start = Instant::now();
    for hop in 0..=MAX_REDIRECTS {
        if uri.scheme_str() != Some("https")
            || uri.authority().is_none_or(|a| a.as_str().contains('@'))
        {
            return Err(Error::TlsRequired);
        }
        let remaining = 600u64.saturating_sub(start.elapsed().as_secs());
        if remaining == 0 {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        let stream = send(&uri.to_string(), accept, authorization, remaining)?;
        let mut response = response(stream)?;
        let redirected = matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308);
        if redirected || response.status() == 401 {
            // These replies can trigger another request based on headers alone.
            // Check curl's exit status at EOF before trusting those headers.
            let mut body = response
                .body_mut()
                .as_reader()
                .take(MAX_DISCARDED_BYTES + 1);
            if io::copy(&mut body, &mut io::sink())? > MAX_DISCARDED_BYTES {
                return Err(invalid().into());
            }
        }
        if !redirected {
            response.extensions_mut().insert(Direct(hop == 0));
            return Ok(response);
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(Error::RedirectFailed)?;
        uri = redirect(&uri, location)?;
        // Match RedirectAuthHeaders::Never, even for the same origin.
        authorization = None;
    }
    Err(Error::RedirectFailed)
}

fn redirect(base: &Uri, location: &str) -> Result<Uri, Error> {
    let location = location.split('#').next().unwrap_or_default();
    let host = base.authority().ok_or(Error::RedirectFailed)?;
    let url = if location.starts_with("//") {
        format!("https:{location}")
    } else if location.starts_with('/') {
        format!("https://{host}{location}")
    } else if location.starts_with('?') {
        format!("https://{host}{}{location}", base.path())
    } else if location
        .split(['/', '?'])
        .next()
        .is_some_and(|s| s.contains(':'))
    {
        location.to_owned()
    } else {
        // curl normalizes dot segments in the resulting path.
        let (dir, _) = base.path().rsplit_once('/').ok_or(Error::RedirectFailed)?;
        format!("https://{host}{dir}/{location}")
    };
    url.parse().map_err(|_| Error::RedirectFailed)
}

// curl emits HTTP/1.x headers followed by the decoded body. Bound the
// combined size of all interim (e.g. 103) and final headers before parsing.
fn response(stream: impl Read + Send + Sync + 'static) -> Result<Response<Body>, Error> {
    let mut reader = BufReader::new(stream).take(MAX_HEADER_BYTES);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        while !buf.ends_with(b"\r\n\r\n") {
            if reader.read_until(b'\n', &mut buf)? == 0 {
                return Err(invalid().into());
            }
        }
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Response::new(&mut fields);
        let httparse::Status::Complete(_) = parsed.parse(&buf).map_err(|_| invalid())? else {
            return Err(invalid().into());
        };
        let status = parsed.code.ok_or_else(invalid)?;
        if (100..200).contains(&status) {
            continue;
        }
        let mut response = Response::builder().status(status);
        for field in parsed.headers {
            response = response.header(field.name, field.value);
        }
        return Ok(response.body(Body::builder().reader(reader.into_inner()))?);
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid HTTP exchange with host curl",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::header::WWW_AUTHENTICATE;

    const START: &str = "https://registry.example/v2/app/blobs/layer";

    #[test]
    fn drops_authorization_on_every_redirect() -> anyhow::Result<()> {
        let mut calls = Vec::new();
        let response =
            fetch(
                START.parse()?,
                Some("test"),
                Some("Bearer anonymous"),
                |url, accept, auth, timeout| {
                    assert_eq!(accept, Some("test"));
                    assert!((1..=600).contains(&timeout));
                    calls.push((url.to_owned(), auth.map(str::to_owned)));
                    Ok(match calls.len() {
                1 => &b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /storage\r\n\r\nignore"[..],
                2 => b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example/layer?sig=x\r\n\r\n",
                3 => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nlayer",
                _ => panic!("Unexpected redirect"),
            })
                },
            )?;
        assert_eq!(response.into_body().read_to_string()?, "layer");
        assert_eq!(
            calls,
            [
                (START.to_owned(), Some("Bearer anonymous".to_owned())),
                ("https://registry.example/storage".to_owned(), None),
                ("https://cdn.example/layer?sig=x".to_owned(), None),
            ]
        );
        Ok(())
    }

    #[test]
    fn ignores_redirected_challenges_and_interim_headers() -> anyhow::Result<()> {
        for direct in [false, true] {
            let response = fetch(START.parse()?, None, None, |url, _, _, _| {
                if url == START && !direct {
                    return Ok(&b"HTTP/1.1 301 Moved\r\nLocation: //cdn.example/layer\r\n\r\n"[..]);
                }
                Ok(&b"HTTP/1.1 103 Early Hints\r\nWWW-Authenticate: Early\r\n\r\nHTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\n\r\n"[..])
            })?;
            assert_eq!(response.status(), 401);
            assert_eq!(response.headers()[WWW_AUTHENTICATE], "Bearer");
            assert_eq!(can_challenge(&response, START), direct);
        }
        Ok(())
    }

    #[test]
    fn checks_the_initial_url_and_every_redirect_before_running_curl() -> anyhow::Result<()> {
        for url in [
            "http://example.com/",
            "file://localhost/tmp/x",
            "https://guest@example.com/",
        ] {
            let mut calls = 0;
            for start in [url, START] {
                let result = fetch(start.parse()?, None, None, |_, _, _, _| {
                    calls += 1;
                    let redirect = format!("HTTP/1.1 307 Redirect\r\nLocation: {url}\r\n\r\n");
                    Ok(io::Cursor::new(redirect))
                });
                assert!(result.is_err());
            }
            assert_eq!(calls, 1);
        }
        Ok(())
    }

    #[test]
    fn rejects_truncated_or_oversized_headers() {
        assert!(response(&b"HTTP/1.1 200 OK\r\n"[..]).is_err());
        assert!(response(io::repeat(b'x')).is_err());
    }

    #[test]
    fn checks_transfer_success_before_trusting_challenges_or_redirects() -> anyhow::Result<()> {
        struct Failed;
        impl Read for Failed {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("curl failed"))
            }
        }
        for status in [401, 307] {
            let mut requests = 0;
            let result = fetch(START.parse()?, None, None, |_, _, _, _| {
                requests += 1;
                let headers = format!("HTTP/1.1 {status} Error\r\nLocation: /storage\r\n\r\n");
                Ok(io::Cursor::new(headers).chain(Failed))
            });
            assert!(matches!(result, Err(Error::Io(_))));
            assert_eq!(requests, 1);
        }
        Ok(())
    }
}
