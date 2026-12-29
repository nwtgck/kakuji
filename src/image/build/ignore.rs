//! Root-relative .dockerignore rules. Match path components in order, with
//! ** matching zero or more directories. The last matching rule wins.
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::diagnostic::ensure;
use crate::image::ImageResult;

#[derive(Default)]
pub(super) struct Ignore(Vec<Rule>);
struct Rule {
    include: bool,
    components: Vec<String>,
}

impl Ignore {
    pub(super) fn parse(text: &str) -> ImageResult<Self> {
        let mut rules = Vec::new();
        for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            if line.starts_with('#') {
                continue;
            }
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let include = line.starts_with('!');
            let line = line.strip_prefix('!').unwrap_or(line).trim();
            ensure!(
                !line.is_empty() && !line.contains(['[', '\\', '\0']),
                ".dockerignore:{}: Invalid or unsupported pattern",
                i + 1
            );
            let mut components = Vec::new();
            for part in line.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        components.pop();
                    }
                    part => {
                        ensure!(
                            part == "**" || !part.contains("**"),
                            ".dockerignore:{}: Use ** as a separate directory component",
                            i + 1
                        );
                        components.push(part.to_owned());
                    }
                }
            }
            if !components.is_empty() {
                rules.push(Rule {
                    include,
                    components,
                });
            }
        }
        Ok(Self(rules))
    }

    pub(super) fn include(&self, path: &Path) -> bool {
        self.0
            .iter()
            .rev()
            .find(|rule| rule.matches(path))
            .is_none_or(|rule| rule.include)
    }

    pub(super) fn has_exceptions(&self) -> bool {
        self.0.iter().any(|r| r.include)
    }
}

impl Rule {
    fn matches(&self, path: &Path) -> bool {
        let mut positions = vec![false; self.components.len() + 1];
        positions[0] = true;
        for name in path.iter() {
            // Skip ** without consuming a name. Then advance all active
            // positions by one name. A match on a parent covers its tree.
            for (i, pattern) in self.components.iter().enumerate() {
                if positions[i] && pattern == "**" {
                    positions[i + 1] = true;
                }
            }
            for (i, pattern) in self.components.iter().enumerate().rev() {
                let matches = positions[i]
                    && (pattern == "**" || wildcard(pattern.as_bytes(), name.as_bytes()));
                positions[i + 1] |= matches;
                positions[i] &= pattern == "**";
            }
            if positions[self.components.len()] {
                return true;
            }
        }
        false
    }
}

fn wildcard(pattern: &[u8], name: &[u8]) -> bool {
    // Like Go filepath.Match, '?' consumes a full UTF-8 character.
    // A non-UTF-8 path may still contain single invalid bytes.
    let width = |offset: usize| {
        name[offset..]
            .utf8_chunks()
            .next()
            .and_then(|chunk| chunk.valid().chars().next())
            .map_or(1, char::len_utf8)
    };
    let (mut n, mut p) = (0, 0);
    let mut restart = None;
    while n < name.len() {
        if pattern.get(p) == Some(&b'*') {
            p += 1;
            restart = Some((p, n));
        } else if pattern.get(p) == Some(&b'?') {
            p += 1;
            n += width(n);
        } else if pattern.get(p) == Some(&name[n]) {
            p += 1;
            n += 1;
        } else if let Some((next, at)) = restart {
            n = at + width(at);
            p = next;
            restart = Some((p, n));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}
