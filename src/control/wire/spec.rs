use crate::control::{ControlError, ControlResult};
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use super::super::bridge::{CHUNK, MAX_ARG_BYTES, MAX_ARGS, MAX_CHILDREN, ProcessInfo, Snapshot};
use super::schema::{Fault, Field, Method, Operation};
use super::{EVENT_NAMES, Fd, Format, MAX_ACTIVE, MAX_FRAME, MAX_ID, Message, Size, encode};

fn runtime() -> String {
    format!(
        "This runtime supports up to {MAX_CHILDREN} simultaneous additional commands per guest over direct sockets, HTTP or stdio. Available resources may allow fewer commands. Inspect reads guest Linux state on demand. Event subscriptions report unsupported Linux system calls, outbound network policy denials and selected guest CPU exceptions."
    )
}

const START: &str = "Start a guest with kakuji run --control ENDPOINT IMAGE COMMAND. Use kakuji exec ENDPOINT -- COMMAND to start another process in that guest. The CLI requests a terminal when all three standard streams share one. Use --tty to force a terminal or --no-tty for separate pipes.";
const ENDPOINTS: &str = "For direct control use a Unix socket path, unix:PATH, a loopback IP and port, or tcp:IP:PORT. A port alone selects 127.0.0.1. Anyone able to connect can run guest commands and access shared files.";
const STDIO: &str = "With run --control stdio: the controller uses stdin and stdout. Stream 0 carries the main command without a terminal. Send a JSON request or notification first to enable output. Closing the input pipe ends input on all streams. Keep reading until exit. Socket endpoints keep the main command on its original streams.";
const FRAMING: &str = "Start with one UTF-8 JSON-RPC 2.0 object per LF-terminated line. Batch arrays are unsupported.";
const HELLO: &str = "The optional hello must be first. Wait for its JSON reply before switching both directions. Without hello, keep using ndjson. With cbor-seq, send a sequence of individual CBOR maps with the same keys, including jsonrpc, without line delimiters.";
const IDS: &str = "Requests carry a nonnegative integer id. Keep it unique until the result or error arrives. Notifications omit id and expect no reply. Stream numbers belong to one connection. Multiple executions can overlap.";
const ARGUMENTS: &str = "The command starts with the initial guest user, working directory and environment. Default TERM=xterm applies only to terminal commands. Explicit settings take precedence. Arguments use text strings. For non-UTF-8 arguments use a JSON object with a single base64 key or a CBOR byte string. Arguments must contain no NUL bytes. The program name must be nonempty.";
const INPUT: &str = "Wait for the exec result before sending input. Use data and eof for stdin. Send base64 with the standard alphabet and padding. The server can send output before stdin closes. On a terminal, eof sends the configured EOF character in canonical mode. It sends no bytes in raw mode.";
const OUTPUT: &str = "Read stdout and stderr concurrently. Each preserves its own byte order. A terminal merges both into stdout. After both output EOFs expect exit. A failed notification ends the execution abnormally. A disconnect before completion leaves the result unknown.";
const EMPTY_PARAMS: &str = "Omit params or send an empty object for inspect, events.subscribe (all events) and events.unsubscribe.";
const EVENTS: &str = "Event subscriptions observe the whole guest, including additional commands, independently of --event-log. A successful subscribe or unsubscribe reply confirms that the guest has applied the change. Wait for the reply before triggering the action you want to observe. There is no replay. A slow subscriber can lose observations without affecting guest execution. cpu.exception reports entry into Linux from user space for undefined_instruction, breakpoint, pc_alignment or data_alignment. The record includes pid, tid, kind, pc and instruction (null if unavailable). For alignment faults it also gives address and access (execute, read or write). Linux decides how to handle the exception. A record does not imply an unhandled signal. With outbound TCP enabled, network.denied reports a DNS question or TCP destination rejected by policy. The record includes protocol, host, reason (policy) and the TCP port when applicable. Guest pid and tid are null because the relay cannot identify the task. Connection failures after authorization and guest routing errors are excluded.";
const CLOSE: &str = "Closing a connection cancels its additional executions. The guest ends when its main command exits. The protocol and the prepared image format may change independently.";
const HTTP: &[&str] = &[
    "Start with run --control http://127.0.0.1:8080 or http+unix:./dev.sock. A bare port uses direct TCP. The exec CLI uses direct endpoints. HTTP is local, unencrypted and unauthenticated. Anyone who can connect can run guest commands and access shared files.",
    "Send one HTTP/1.1 POST per connection. Use the listener address in Host or localhost for a Unix socket. No protocol upgrade or hello is needed. Use Content-Type application/json or application/cbor for a single parameter object without a JSON-RPC wrapper.",
    "POST /exec takes the parameters of exec plus an optional boolean stdin (default false). The response starts with result.stream and continues with output, EOFs and exit or failed. Read the response while uploading input.",
    r#"  curl -N -H 'Content-Type: application/json' -d '{"argv":["echo","hello"]}' http://127.0.0.1:8080/exec"#,
    "POST /exec/{stream}/stdin sends one application/octet-stream body when stdin was requested. Content-Length and chunked transfer are supported. A successful upload ends input. POST /exec/{stream}/cancel takes an empty body. Both return 204 on acceptance. Read completion on the original response.",
    "POST /inspect takes {} and returns one snapshot. POST /events/subscribe takes {} or a list of event names in the events field and streams the subscription result and event notifications.",
    "After sending the complete request, you may close the write side and keep reading the response. Closing the connection ends the subscription or execution once detected. An idle TCP connection can take time to detect. Use POST /exec/{stream}/cancel for prompt cancellation.",
    "Responses use the direct protocol messages with request ID 1. Use Accept application/x-ndjson (default) or application/cbor-seq for streams, application/json (default) or application/cbor for inspect. A rejected command returns 422 with one error. Excess HTTP streams receive 429. Unsupported request and response formats return 415 and 406 before execution.",
];
const RULES: &[&str] = &[
    START,
    ENDPOINTS,
    STDIO,
    FRAMING,
    HELLO,
    IDS,
    ARGUMENTS,
    INPUT,
    OUTPUT,
    EMPTY_PARAMS,
    EVENTS,
    CLOSE,
];

#[derive(Serialize)]
struct Limits {
    frame_bytes: usize,
    data_bytes: usize,
    arguments: usize,
    argument_bytes: usize,
    max_id: u64,
    active: usize,
}

const LIMITS: Limits = Limits {
    frame_bytes: MAX_FRAME,
    data_bytes: CHUNK,
    arguments: MAX_ARGS,
    argument_bytes: MAX_ARG_BYTES,
    max_id: MAX_ID,
    active: MAX_ACTIVE,
};

#[derive(Serialize)]
struct Entry {
    #[serde(flatten)]
    operation: Operation,
    examples: Vec<Value>,
}

#[derive(Serialize)]
struct Spec {
    runtime: String,
    rules: &'static [&'static str],
    #[serde(skip_serializing_if = "empty")]
    http: &'static [&'static str],
    limits: Limits,
    #[serde(skip_serializing_if = "empty")]
    events: &'static [&'static str],
    error: &'static [Field],
    error_example: Value,
    methods: Vec<Entry>,
}

fn empty(items: &&[&str]) -> bool {
    items.is_empty()
}

fn example(message: Message) -> ControlResult<Value> {
    Ok(serde_json::from_slice(&encode(Format::Json, message)?)?)
}

impl Method {
    fn entry(self) -> ControlResult<Entry> {
        let id = 1;
        let stream = 7;
        let examples = match self {
            Self::Inspect => vec![
                Message::Inspect { id },
                Message::Snapshot {
                    id,
                    snapshot: Snapshot {
                        memory_limit: Some(1073741824),
                        memory_used: Some(2097152),
                        processes: vec![
                            ProcessInfo {
                                pid: 1,
                                name: "init".into(),
                                state: "S".into(),
                            },
                            ProcessInfo {
                                pid: 2,
                                name: "bash".into(),
                                state: "S".into(),
                            },
                        ],
                    },
                },
            ],
            Self::Subscribe => vec![
                Message::Subscribe {
                    id,
                    events: vec!["syscall.unsupported".into()],
                },
                Message::Subscription {
                    id,
                    subscribed: true,
                },
            ],
            Self::Unsubscribe => vec![
                Message::Unsubscribe { id },
                Message::Subscription {
                    id,
                    subscribed: false,
                },
            ],
            Self::Event => vec![Message::Event {
                record: serde_json::json!({
                    "elapsed_us": 1234, "pid": 2, "tid": 2, "event": "syscall.unsupported",
                    "number": 999, "name": null, "errno": "ENOSYS",
                }),
            }],
            Self::Dropped => vec![Message::Dropped { count: 3 }],
            Self::Hello => vec![
                Message::Hello {
                    id,
                    accept: vec!["cbor-seq".into(), "ndjson".into()],
                },
                Message::Selected {
                    id,
                    format: Format::Cbor,
                },
            ],
            Self::Exec => vec![
                Message::Exec {
                    id,
                    argv: vec![b"cat".to_vec()],
                    tty: None,
                },
                Message::Started { id, stream },
                Message::Data {
                    stream,
                    fd: Fd::Stdin,
                    bytes: b"hello\n".to_vec(),
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stdin,
                },
                Message::Data {
                    stream,
                    fd: Fd::Stdout,
                    bytes: b"hello\n".to_vec(),
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stdout,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stderr,
                },
                Message::Exit {
                    stream,
                    code: 0,
                    signal: None,
                },
            ],
            Self::Data => vec![
                Message::Data {
                    stream,
                    fd: Fd::Stdin,
                    bytes: b"hello\n".to_vec(),
                },
                Message::Data {
                    stream,
                    fd: Fd::Stdout,
                    bytes: vec![0, 255],
                },
            ],
            Self::Eof => vec![
                Message::Eof {
                    stream,
                    fd: Fd::Stdin,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stdout,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stderr,
                },
            ],
            Self::Resize => vec![Message::Resize {
                stream,
                size: Size { rows: 24, cols: 80 },
            }],
            Self::Cancel => vec![Message::Cancel { stream }],
            Self::Exit => vec![
                Message::Exit {
                    stream,
                    code: 0,
                    signal: None,
                },
                Message::Exit {
                    stream,
                    code: 130,
                    signal: Some(2),
                },
            ],
            Self::Failed => vec![Message::Failed {
                stream,
                message: "Guest exited".into(),
            }],
        };
        Ok(Entry {
            operation: self.spec(),
            examples: examples
                .into_iter()
                .map(example)
                .collect::<ControlResult<Vec<_>>>()?,
        })
    }
}

#[derive(Serialize)]
struct Listing {
    method: &'static str,
    description: &'static str,
    command: String,
}

fn overview(events: bool, json: bool) -> ControlResult<String> {
    let mut methods = Vec::new();
    for method in Method::ALL {
        let op = method.spec();
        if !events || op.method.starts_with("events.") {
            methods.push(Listing {
                method: op.method,
                description: op.description,
                command: format!("kakuji control spec {}", op.method.replace('.', " ")),
            });
        }
    }
    let summary = if events {
        EVENTS
    } else {
        "Control a running guest over a Unix socket, loopback TCP or dedicated stdin and stdout pipes. Send one JSON-RPC 2.0 object per line. Use hello to select CBOR. HTTP requires an explicit HTTP endpoint."
    };
    let next = if events {
        "kakuji control spec events subscribe"
    } else {
        "kakuji control spec exec"
    };
    let details = "kakuji control spec --all";
    if json {
        let mut body = serde_json::json!({
            "summary": summary, "runtime": runtime(), "methods": methods, "details": details,
        });
        if events {
            body["events"] = serde_json::json!(EVENT_NAMES);
        } else {
            body["topics"] = serde_json::json!({"events":"kakuji control spec events", "http":"kakuji control spec http"});
        }
        return Ok(serde_json::to_string_pretty(&body)? + "\n");
    }
    let mut text = String::from(if events {
        "Kakuji control events\n"
    } else {
        "Kakuji control\n"
    });
    writeln!(text, "\n{}\n\n{summary}\n", runtime())?;
    if events {
        writeln!(text, "Event names")?;
        for name in EVENT_NAMES {
            writeln!(text, "  {name}")?;
        }
        writeln!(text)?;
    }
    writeln!(text, "Methods")?;
    for op in methods {
        writeln!(text, "  {:<19} {}", op.method, op.description)?;
    }
    writeln!(text, "\nExplore\n  {next}")?;
    if !events {
        writeln!(text, "  kakuji control spec events")?;
        writeln!(text, "  kakuji control spec http")?;
    }
    writeln!(
        text,
        "  {details}\n\nAdd --json for machine-readable output."
    )?;
    Ok(text)
}

impl Method {
    fn rules(self) -> &'static [&'static str] {
        match self {
            Self::Hello => &[FRAMING, HELLO, IDS],
            Self::Inspect => &[FRAMING, EMPTY_PARAMS],
            Self::Subscribe | Self::Unsubscribe => &[FRAMING, EMPTY_PARAMS, EVENTS],
            Self::Event | Self::Dropped => &[EVENTS],
            Self::Exec => &[ARGUMENTS, INPUT, OUTPUT, CLOSE],
            Self::Data | Self::Eof => &[INPUT, OUTPUT],
            Self::Resize | Self::Exit | Self::Failed | Self::Cancel => &[OUTPUT, CLOSE],
        }
    }
}

pub(crate) fn spec(path: &[String], all: bool, json: bool) -> ControlResult<String> {
    crate::diagnostic::ensure!(
        !all || path.is_empty(),
        "Use --all without an operation name"
    );
    if !all && path.is_empty() {
        return overview(false, json);
    }
    if path == ["http"] {
        return if json {
            Ok(serde_json::to_string_pretty(
                &serde_json::json!({"http":HTTP, "runtime":runtime()}),
            )? + "\n")
        } else {
            Ok(format!(
                "HTTP control\n\n{}\n\n{}\n",
                runtime(),
                HTTP.join("\n\n")
            ))
        };
    }
    if path == ["events"] {
        return overview(true, json);
    }
    let name = path.join(".");
    let operation = if all {
        None
    } else {
        Some(Method::parse(&name).ok_or_else(|| ControlError::UnknownMethod(name.clone()))?)
    };
    let methods = if let Some(op) = operation {
        vec![op.entry()?]
    } else {
        Method::ALL
            .iter()
            .copied()
            .map(Method::entry)
            .collect::<ControlResult<_>>()?
    };
    let spec = Spec {
        runtime: runtime(),
        rules: operation.map_or(RULES, Method::rules),
        limits: LIMITS,
        http: if all { HTTP } else { &[] },
        events: if all || name.starts_with("events.") {
            EVENT_NAMES
        } else {
            &[]
        },
        error: Fault::FIELDS,
        error_example: example(Message::Error {
            id: Some(1),
            code: -32602,
            message: "Invalid arguments".into(),
        })?,
        methods,
    };
    if json {
        return Ok(serde_json::to_string_pretty(&spec)? + "\n");
    }
    let mut text = String::new();
    if all {
        writeln!(text, "Kakuji control")?;
    }
    if !all {
        entry_text(&mut text, &spec.methods[0])?;
    }
    writeln!(text, "\n{}", spec.runtime)?;
    for rule in spec.rules {
        writeln!(text, "\n{rule}")?;
    }
    if all {
        writeln!(text, "\nHTTP control\n\n{}", spec.http.join("\n\n"))?;
    }
    let limits = spec.limits;
    writeln!(text, "\nLimits")?;
    writeln!(
        text,
        "  {} bytes per message including any LF",
        limits.frame_bytes
    )?;
    writeln!(
        text,
        "  {} decoded bytes per data notification",
        limits.data_bytes
    )?;
    writeln!(
        text,
        "  {} arguments, {} bytes total counting 4 extra bytes per argument",
        limits.arguments, limits.argument_bytes
    )?;
    writeln!(text, "  {} maximum ID or stream number", limits.max_id)?;
    writeln!(
        text,
        "  {} active executions and pending inspections per connection",
        limits.active
    )?;
    if !spec.events.is_empty() {
        writeln!(text, "\nEvent names")?;
        for name in spec.events {
            writeln!(text, "  {name}")?;
        }
    }
    if operation.is_none_or(|op| op.spec().result.is_some()) {
        writeln!(text, "\nErrors")?;
        fields(&mut text, "error", spec.error)?;
        writeln!(text, "  {}", spec.error_example)?;
    }
    if all {
        for entry in &spec.methods {
            writeln!(text)?;
            entry_text(&mut text, entry)?;
        }
    }
    Ok(text)
}

fn entry_text(text: &mut String, entry: &Entry) -> std::fmt::Result {
    let op = &entry.operation;
    let kind = if op.result.is_some() {
        "request"
    } else {
        "notification"
    };
    writeln!(
        text,
        "{} ({} {kind})\n  {}",
        op.method,
        if op.direction == "both" {
            "client or server"
        } else {
            op.direction
        },
        op.description
    )?;
    fields(text, "params", op.params)?;
    if let Some(reply) = op.result {
        fields(text, "result", reply)?;
    }
    let mut sender = "";
    for example in &entry.examples {
        let from = match op.direction {
            "client" if op.result.is_none() => "Client",
            "server" => "Server",
            _ if example.get("id").is_some() && example.get("method").is_some()
                || example["params"]["fd"] == "stdin" =>
            {
                "Client"
            }
            _ => "Server",
        };
        if from != sender {
            writeln!(text, "  {from}")?;
            sender = from;
        }
        writeln!(text, "    {example}")?;
    }
    Ok(())
}

fn fields(text: &mut String, group: &str, fields: &[Field]) -> std::fmt::Result {
    for field in fields {
        let optional = if field.required { "" } else { " (optional)" };
        writeln!(
            text,
            "  {group}.{}{optional}  {}",
            field.name, field.description
        )?;
    }
    Ok(())
}
