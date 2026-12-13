use crate::error::{BuildError, BuildResult, ensure};
use anyhow::Context as _;

/// The opening parenthesis was consumed with the function name. Attributes
/// and metadata can follow the closing parenthesis on the same line.
pub(super) fn arguments(input: &str) -> BuildResult<Vec<&str>> {
    Ok(list(input, b')')?.0)
}

pub(super) fn structure_fields(definition: &str) -> BuildResult<Vec<String>> {
    let input = definition
        .strip_prefix('{')
        .context("Expected a regular structure type")
        .map_err(BuildError::Anyhow)?;
    let (fields, rest) = list(input, b'}')?;
    ensure!(rest.trim().is_empty(), "Trailing text after structure type");
    Ok(fields.into_iter().map(str::to_owned).collect())
}

// Only a comma at the outer level separates fields. LLVM permits nested
// types, constant expressions, attributes and quoted identifiers here.
fn list(input: &str, end: u8) -> BuildResult<(Vec<&str>, &str)> {
    let mut items = Vec::new();
    let mut nested = Vec::new();
    let mut quoted = false;
    let mut start = 0;
    for (offset, byte) in input.bytes().enumerate() {
        if byte == b'"' {
            // An embedded quote in an LLVM identifier is hex-escaped.
            quoted = !quoted;
            continue;
        }
        if quoted {
            continue;
        }
        if nested.is_empty() && (byte == b',' || byte == end) {
            let item = input[start..offset].trim();
            if !item.is_empty() {
                items.push(item);
            } else {
                ensure!(byte == end && start == 0, "Missing LLVM list member");
            }
            start = offset + 1;
            if byte == end {
                return Ok((items, &input[start..]));
            }
            continue;
        }
        match byte {
            b'(' => nested.push(b')'),
            b'[' => nested.push(b']'),
            b'{' => nested.push(b'}'),
            b'<' => nested.push(b'>'),
            b')' | b']' | b'}' | b'>' => {
                ensure!(
                    nested.pop() == Some(byte),
                    "Mismatched LLVM delimiter at byte {offset}"
                );
            }
            _ => {}
        }
    }
    crate::error::bail!("Missing LLVM list terminator '{}'", end as char)
}

#[cfg(test)]
mod test;
