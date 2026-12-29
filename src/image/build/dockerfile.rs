//! Parse the full Dockerfile before resolving FROM or executing a command.
//! Instruction boundaries are physical lines, continuations or heredocs.
//! Only the image's shell interprets shell-form commands.
mod word;

use std::collections::BTreeMap;
use std::iter::Enumerate;
use std::str::Lines;

use crate::diagnostic::{DiagnosticError, bail, ensure};
use word::Word;

type Result<T> = std::result::Result<T, DiagnosticError>;
type LinesWithNumbers<'a> = Enumerate<Lines<'a>>;
pub(super) const LIMIT: usize = 2 * 1024 * 1024;
pub(super) type Vars = BTreeMap<String, String>;

pub(super) struct Step {
    pub line: usize,
    pub instruction: Instruction,
}

#[derive(Debug)]
pub(super) enum Instruction {
    From(Word),
    Arg(Word),
    Env(Vec<Word>),
    Workdir(Word),
    User(Word),
    Shell(Vec<String>),
    Cmd(Command),
    Entrypoint(Command),
    Run(Command),
    Copy {
        sources: Sources,
        destination: Word,
        mode: Option<u32>,
    },
}

#[derive(Debug)]
pub(super) enum Sources {
    Context(Vec<Word>),
    Here { name: String, contents: Word },
}

#[derive(Debug)]
pub(super) enum Command {
    Exec(Vec<String>),
    Shell(String),
}

impl Command {
    pub(super) fn resolve(self, shell: &[String]) -> Vec<String> {
        match self {
            Self::Exec(argv) => argv,
            Self::Shell(script) => {
                let mut cmd = shell.to_owned();
                cmd.push(script);
                cmd
            }
        }
    }
}

pub(super) fn parse(source: &str) -> Result<Vec<Step>> {
    ensure!(!source.contains('\0'), "NUL in Dockerfile");
    let mut lines = source.trim_start_matches('\u{feff}').lines().enumerate();
    let mut steps = Vec::new();
    let mut stage = false;
    let mut directives = true;
    while let Some((i, line)) = lines.next() {
        let line = line.trim_start();
        if directives
            && let Some((key, value)) = line.strip_prefix('#').and_then(|s| s.split_once('='))
        {
            match key.trim().to_ascii_lowercase().as_str() {
                "syntax" => {
                    ensure!(
                        value.trim() == "docker/dockerfile:1",
                        "Dockerfile:{}: Unsupported frontend",
                        i + 1
                    );
                    continue;
                }
                "escape" => {
                    ensure!(
                        value.trim() == "\\",
                        "Dockerfile:{}: Unsupported escape character",
                        i + 1
                    );
                    continue;
                }
                "check" => bail!("Dockerfile:{}: Unsupported check directive", i + 1),
                _ => {}
            }
        }
        directives = false;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_number = i + 1;
        let instruction = parse_line(line, &mut lines)
            .map_err(|e| DiagnosticError::new(format!("Dockerfile:{line_number}: {e}")))?;
        match instruction {
            Instruction::From(_) => {
                ensure!(
                    !stage,
                    "Dockerfile:{line_number}: Multiple stages are not supported"
                );
                stage = true;
            }
            Instruction::Arg(_) => {}
            _ => ensure!(stage, "Dockerfile:{line_number}: Expected FROM"),
        }
        steps.push(Step {
            line: line_number,
            instruction,
        });
    }
    ensure!(stage, "Dockerfile has no FROM instruction");
    Ok(steps)
}

fn parse_line<'a>(mut line: &'a str, lines: &mut LinesWithNumbers<'a>) -> Result<Instruction> {
    let mut joined = String::new();
    loop {
        let trimmed = line.trim_end();
        let escapes = trimmed.bytes().rev().take_while(|&c| c == b'\\').count();
        if escapes % 2 == 0 {
            joined.push_str(line);
            break;
        }
        joined.push_str(&trimmed[..trimmed.len() - 1]);
        let Some((_, next)) =
            lines.find(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        else {
            bail!("Unfinished line continuation");
        };
        line = next;
    }
    let Some((keyword, tail)) = joined.split_once(char::is_whitespace) else {
        bail!("Expected arguments after {joined}");
    };
    let tail = tail.trim();
    ensure!(!tail.is_empty(), "Expected arguments after {keyword}");
    use Instruction::*;
    Ok(match keyword.to_ascii_uppercase().as_str() {
        "FROM" => {
            let tail = tail.strip_prefix("--platform=linux/arm64 ").unwrap_or(tail);
            let base = one(tail)?;
            From(base)
        }
        "ARG" => Arg(one(tail)?),
        "ENV" => {
            let words = word::split(tail)?;
            ensure!(
                words.iter().all(Word::has_assignment),
                "Expected ENV NAME=VALUE"
            );
            Env(words)
        }
        "WORKDIR" => Workdir(one(tail)?),
        "USER" => User(one(tail)?),
        "SHELL" => Shell(nonempty_command(tail)?),
        "CMD" => Cmd(command(tail)?),
        "ENTRYPOINT" => Entrypoint(command(tail)?),
        "RUN" => {
            ensure!(!tail.starts_with("--"), "Unsupported RUN flag");
            Run(if let Some(argv) = exec_form(tail)? {
                ensure!(
                    argv.first().is_some_and(|name| !name.is_empty()),
                    "Expected a command"
                );
                Command::Exec(argv)
            } else if let Some(doc) = document(tail, lines)? {
                if doc.end == tail.len() && tail.starts_with("<<") {
                    ensure!(
                        !doc.body.starts_with("#!"),
                        "RUN heredocs with a shebang are not supported"
                    );
                    Command::Shell(doc.body)
                } else {
                    Command::Shell(format!("{tail}\n{}{}\n", doc.body, doc.name))
                }
            } else {
                Command::Shell(tail.to_owned())
            })
        }
        "COPY" => return copy(tail, lines),
        _ => bail!("Unsupported Dockerfile instruction {keyword}"),
    })
}

fn one(text: &str) -> Result<Word> {
    let Ok([word]) = <[_; 1]>::try_from(word::split(text)?) else {
        bail!("Expected one argument");
    };
    Ok(word)
}

fn json(text: &str) -> Result<Vec<String>> {
    let args: Vec<String> = serde_json::from_str(text)
        .map_err(|e| DiagnosticError::new(format!("Expected a JSON array of strings: {e}")))?;
    ensure!(
        args.iter().all(|s| !s.contains('\0')),
        "NUL in JSON argument"
    );
    Ok(args)
}

fn nonempty_command(text: &str) -> Result<Vec<String>> {
    let argv = json(text)?;
    ensure!(
        argv.first().is_some_and(|name| !name.is_empty()),
        "Expected a command"
    );
    Ok(argv)
}

// As in Docker, an initial '[' may introduce a shell test. Only a
// complete JSON array selects exec form. Mixed element types are errors.
fn exec_form(text: &str) -> Result<Option<Vec<String>>> {
    if !text.starts_with('[') {
        return Ok(None);
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(value) => {
            let args: Vec<String> = serde_json::from_value(value).map_err(|e| {
                DiagnosticError::new(format!("Expected a JSON array of strings: {e}"))
            })?;
            ensure!(
                args.iter().all(|s| !s.contains('\0')),
                "NUL in JSON argument"
            );
            Ok(Some(args))
        }
        Err(_) => Ok(None),
    }
}

fn command(text: &str) -> Result<Command> {
    Ok(match exec_form(text)? {
        Some(argv) => Command::Exec(argv),
        None => Command::Shell(text.to_owned()),
    })
}

struct Here {
    name: String,
    end: usize,
    body: String,
    quoted: bool,
}

// Find unquoted redirections without tokenizing or expanding the shell
// program. Other occurrences, such as printf '%s' '<<x', are literal.
fn document(text: &str, lines: &mut LinesWithNumbers<'_>) -> Result<Option<Here>> {
    let mut chars = text.char_indices().peekable();
    let mut quote = None;
    let mut marker = None;
    let mut arithmetic_depth = 0;
    while let Some((i, ch)) = chars.next() {
        match ch {
            '\\' if quote != Some('\'') => {
                chars.next();
            }
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            _ if quote == Some(ch) => quote = None,
            // A shift inside shell arithmetic is not a redirection. Track
            // nested parentheses without interpreting the expression.
            '(' if quote.is_none() && (arithmetic_depth != 0 || text[i..].starts_with("((")) => {
                arithmetic_depth += 1;
            }
            ')' if quote.is_none() && arithmetic_depth != 0 => arithmetic_depth -= 1,
            '#' if quote.is_none()
                && arithmetic_depth == 0
                && (i == 0 || text[..i].ends_with(char::is_whitespace)) =>
            {
                break;
            }
            '<' if quote.is_none() && arithmetic_depth == 0 && text[i..].starts_with("<<") => {
                ensure!(marker.is_none(), "Multiple heredocs are not supported");
                chars.next();
                let strip_tabs = chars.next_if(|(_, c)| *c == '-').is_some();
                let delimiter = chars
                    .next_if(|(_, c)| matches!(c, '\'' | '"'))
                    .map(|(_, c)| c);
                let mut name = String::new();
                while let Some((_, ch)) = chars
                    .next_if(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                {
                    name.push(ch);
                }
                ensure!(!name.is_empty(), "Expected a heredoc delimiter");
                if let Some(end) = delimiter {
                    ensure!(
                        chars.next().is_some_and(|(_, c)| c == end),
                        "Unclosed heredoc delimiter"
                    );
                }
                let end = chars.peek().map_or(text.len(), |(i, _)| *i);
                ensure!(
                    end == text.len() || text[end..].starts_with(char::is_whitespace),
                    "Unsupported heredoc delimiter"
                );
                marker = Some((name, end, strip_tabs, delimiter.is_some()));
            }
            _ => {}
        }
    }
    let Some((name, end, strip_tabs, quoted)) = marker else {
        return Ok(None);
    };
    let mut body = String::new();
    for (_, line) in lines {
        let line = if strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        if line == name {
            return Ok(Some(Here {
                name,
                end,
                body,
                quoted,
            }));
        }
        body.push_str(line);
        body.push('\n');
    }
    bail!("Unterminated heredoc {name}")
}

fn copy(mut tail: &str, lines: &mut LinesWithNumbers<'_>) -> Result<Instruction> {
    let mode = if let Some(flag) = tail.strip_prefix("--chmod=") {
        let Some((mode, rest)) = flag.split_once(char::is_whitespace) else {
            bail!("Expected COPY sources and destination");
        };
        tail = rest.trim_start();
        let Ok(mode @ 0..=0o7777) = u32::from_str_radix(mode, 8) else {
            bail!("Expected octal COPY --chmod mode");
        };
        Some(mode)
    } else {
        None
    };
    ensure!(!tail.starts_with("--"), "Unsupported COPY flag");
    if tail.starts_with("<<")
        && let Some(doc) = document(tail, lines)?
    {
        let destination = one(&tail[doc.end..])?;
        let contents = if doc.quoted {
            Word::literal(doc.body)
        } else {
            word::document(&doc.body)?
        };
        return Ok(Instruction::Copy {
            sources: Sources::Here {
                name: doc.name,
                contents,
            },
            destination,
            mode,
        });
    }
    let mut words = if tail.starts_with('[') {
        json(tail)?
            .into_iter()
            .map(|value| word::document(&value))
            .collect::<Result<_>>()?
    } else {
        word::split(tail)?
    };
    ensure!(words.len() >= 2, "Expected COPY sources and destination");
    let Some(destination) = words.pop() else {
        bail!("Missing COPY destination")
    };
    Ok(Instruction::Copy {
        sources: Sources::Context(words),
        destination,
        mode,
    })
}
