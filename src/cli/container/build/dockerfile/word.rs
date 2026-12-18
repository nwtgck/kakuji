//! Dockerfile variable expansion is separate from shell execution. Preserve
//! quotes and escapes as we tokenize, then resolve variables at each step.
use super::Result;
use crate::diagnostic::{bail, ensure};
use std::collections::BTreeMap;

#[derive(Debug)]
enum Part {
    Text(String),
    Variable(String),
}

#[derive(Debug, Default)]
pub(in crate::cli::container::build) struct Word(Vec<Part>);

impl Word {
    pub(super) fn has_assignment(&self) -> bool {
        matches!(self.0.first(), Some(Part::Text(text)) if text.split_once('=').is_some_and(|(key,_)| !key.is_empty()))
    }

    pub(super) fn literal(value: String) -> Self {
        Self(vec![Part::Text(value)])
    }

    pub(in crate::cli::container::build) fn expand(
        &self,
        vars: &BTreeMap<String, String>,
    ) -> Result<String> {
        let mut output = String::new();
        for part in &self.0 {
            match part {
                Part::Text(text) => output.push_str(text),
                Part::Variable(name) => {
                    if let Some(value) = vars.get(name) {
                        ensure!(
                            output.len() + value.len() <= super::LIMIT,
                            "Expansion is too large"
                        );
                        output.push_str(value);
                    }
                }
            }
        }
        Ok(output)
    }
}

pub(super) fn split(text: &str) -> Result<Vec<Word>> {
    lex(text, false)
}

// An unquoted COPY heredoc expands variables, but keeps quotes, spaces
// and newlines. A quoted delimiter suppresses expansion entirely.
pub(super) fn document(text: &str) -> Result<Word> {
    Ok(lex(text, true)?.pop().unwrap_or_default())
}

fn lex(text: &str, document: bool) -> Result<Vec<Word>> {
    let mut input = text.chars().peekable();
    let mut quote = None;
    let mut result = Vec::new();
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut started = false;
    while let Some(ch) = input.next() {
        if !document && quote.is_none() && ch.is_ascii_whitespace() {
            if started {
                parts.push(Part::Text(std::mem::take(&mut literal)));
                result.push(Word(std::mem::take(&mut parts)));
                started = false;
            }
            continue;
        }
        started = true;
        match ch {
            '\'' | '"' if !document && quote.is_none() => quote = Some(ch),
            _ if quote == Some(ch) => quote = None,
            _ if quote == Some('\'') => literal.push(ch),
            '\\' => {
                let Some(next) = input.next() else {
                    bail!("Trailing escape");
                };
                if (document || quote.is_some())
                    && !matches!(next, '$' | '\\')
                    && (document || next != '"')
                {
                    literal.push(ch);
                }
                literal.push(next);
            }
            '$' if input
                .peek()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '{' | '_')) =>
            {
                let braced = input.next_if_eq(&'{').is_some();
                let name: String = std::iter::from_fn(|| {
                    input.next_if(|c| c.is_ascii_alphanumeric() || *c == '_')
                })
                .collect();
                ensure!(
                    !braced || (!name.is_empty() && input.next() == Some('}')),
                    "Expected a simple variable name inside braces"
                );
                if !literal.is_empty() {
                    parts.push(Part::Text(std::mem::take(&mut literal)));
                }
                parts.push(Part::Variable(name));
            }
            _ => literal.push(ch),
        }
    }
    ensure!(quote.is_none(), "Unclosed quote");
    if started {
        parts.push(Part::Text(literal));
        result.push(Word(parts));
    }
    Ok(result)
}
