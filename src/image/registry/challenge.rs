use crate::diagnostic::bail;
use crate::image::ImageResult;
use ureq::http::{HeaderMap, Uri, header::WWW_AUTHENTICATE};

pub(super) struct Bearer {
    pub(super) realm: Uri,
    pub(super) service: Option<String>,
}

impl Bearer {
    pub(super) fn from_headers(headers: &HeaderMap) -> ImageResult<Self> {
        for header in headers.get_all(WWW_AUTHENTICATE) {
            if let Ok(line) = header.to_str()
                && let Some(challenge) = Self::parse(line)
            {
                return Ok(challenge);
            }
        }
        bail!("Registry denied anonymous access (HTTP 401, no usable Bearer challenge)");
    }

    fn parse(line: &str) -> Option<Self> {
        let mut bearer = false;
        let mut realm = None;
        let mut service = None;
        for field in fields(line) {
            let mut field = field.trim();
            if let Some((scheme, parameters)) = field.split_once([' ', '\t'])
                && !scheme.contains('=')
                && !parameters.trim_start().starts_with('=')
            {
                if bearer {
                    break;
                }
                bearer = scheme.eq_ignore_ascii_case("Bearer");
                field = parameters.trim_start();
            }
            if !bearer || field.is_empty() {
                continue;
            }
            let (name, value) = field.split_once('=')?;
            let name = name.trim_end();
            if name.eq_ignore_ascii_case("realm") {
                if realm.is_some() {
                    return None;
                }
                let url = parameter(value)?;
                let uri = url.parse::<Uri>().ok()?;
                // The registry's HTTPS-only agent also checks the token request
                // and any redirect. Never accept credentials in a challenge URL.
                if !matches!(uri.scheme_str(), Some("https" | "http"))
                    || uri.authority()?.as_str().contains('@')
                    || url.contains('#')
                {
                    return None;
                }
                realm = Some(uri);
            } else if name.eq_ignore_ascii_case("service") {
                if service.is_some() {
                    return None;
                }
                service = Some(parameter(value)?);
            }
        }
        Some(Self {
            realm: realm?,
            service,
        })
    }
}

// A comma separates parameters or challenges only outside a quoted string.
fn fields(line: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    line.split(move |c| {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && c == ',' {
            return true;
        }
        false
    })
}

fn parameter(value: &str) -> Option<String> {
    let value = value.trim_start();
    let Some(quoted) = value.strip_prefix('"') else {
        return (!value.is_empty() && !value.contains([' ', '\t', '"'])).then(|| value.to_owned());
    };
    let mut chars = quoted.strip_suffix('"')?.chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        result.push(match c {
            '\\' => chars.next()?,
            '"' => return None,
            c => c,
        });
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_bearer_and_keeps_quoted_commas() -> anyhow::Result<()> {
        let mut headers = HeaderMap::new();
        headers.append(WWW_AUTHENTICATE, r#"Basic realm="other""#.parse()?);
        headers.append(WWW_AUTHENTICATE, r#"Basic realm="other", bEaReR scope="repository:a/b:pull,push", Service = "a,\"b", realm="https://auth.example:5000/token?x=1", Basic realm="after""#.parse()?);
        let challenge = Bearer::from_headers(&headers)?;
        assert_eq!(challenge.realm, "https://auth.example:5000/token?x=1");
        assert_eq!(challenge.service.as_deref(), Some("a,\"b"));
        Ok(())
    }

    #[test]
    fn service_is_optional() {
        let challenge = Bearer::parse(r#"Bearer realm="https://registry.example/token""#).unwrap();
        assert_eq!(challenge.service, None);
    }

    #[test]
    fn rejects_unusable_or_ambiguous_challenges() {
        for line in [
            r#"Basic realm="https://registry.example/""#,
            r#"Bearer service="registry.example""#,
            r#"Bearer realm="/relative""#,
            r#"Bearer realm="https://name@registry.example/token""#,
            r#"Bearer realm="https://registry.example/token"#,
            r#"Bearer realm="https://a.example",realm="https://b.example""#,
            r#"Bearer realm="https://a.example",service=a,service=b"#,
        ] {
            assert!(Bearer::parse(line).is_none(), "{line}");
        }
    }
}
