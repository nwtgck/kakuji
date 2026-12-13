use super::super::bridge::Snapshot;
use super::{Fd, Format};
use ciborium::Value;
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Serialize)]
pub(super) struct Field {
    pub name: &'static str,
    pub required: bool,
    pub description: &'static str,
}

// Missing optional fields use their defaults. An explicit null must still
// deserialize as the declared type (except the ID of an error response).
pub(super) fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

// Generate both the Serde payload and the fields printed by control spec.
macro_rules! record {
    ($name:ident { $( $field:ident: $ty:ty => $desc:expr, )* }
        $( optional { $( $optional:ident: $opt_ty:ty => $opt_desc:expr, )* } )?
    ) => {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct $name {
            $(pub $field: $ty,)*
            $($(
                #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
                pub $optional: Option<$opt_ty>,
            )*)?
        }

        impl $name {
            pub const FIELDS: &'static [Field] = &[
                $(Field { name: stringify!($field), required: true, description: $desc },)*
                $($(Field { name: stringify!($optional), required: false, description: $opt_desc },)*)?
            ];
        }
    };
}

const STREAM: &str = "Stream number on this connection.";
const FD: &str = "stdin from the client, stdout or stderr from the server.";
const ROWS: &str = "Terminal height in rows, 1 to 65535.";
const COLS: &str = "Terminal width in columns, 1 to 65535.";

record!(Hello {
    accept: Vec<String> => "Ordered array of format names. Choose from ndjson and cbor-seq.",
});
record!(Selected {
    format: Format => "The selected format, ndjson or cbor-seq.",
});
record!(Exec {
    argv: Vec<Value> => "Array of arguments. The first identifies the program. No shell expansion.",
} optional {
    tty: bool => "Allocate a terminal. Defaults to false.",
    rows: u16 => "Initial terminal height in rows, 1 to 65535. Defaults to 24.",
    cols: u16 => "Initial terminal width in columns, 1 to 65535. Defaults to 80.",
});
record!(Started {
    stream: u64 => "Positive stream number assigned to this execution.",
});
record!(Fault {
    code: i32 => "Signed integer error code.",
    message: String => "Description of the error.",
});
record!(Data {
    stream: u64 => STREAM,
    fd: Fd => FD,
    data: Value => "JSON string or CBOR byte string. Each chunk is independently decodable.",
} optional {
    encoding: String => "JSON only. Use base64 for binary data. Omit for UTF-8 text.",
});
record!(Eof {
    stream: u64 => STREAM,
    fd: Fd => FD,
});
record!(Resize {
    stream: u64 => STREAM,
    rows: u16 => ROWS,
    cols: u16 => COLS,
});
record!(Cancel {
    stream: u64 => STREAM,
});
record!(Exit {
    stream: u64 => STREAM,
} optional {
    code: u8 => "Exit status from 0 to 255. Supply exactly one of code and signal.",
    signal: u8 => "Linux signal number from 1 to 64.",
});
record!(Failed {
    stream: u64 => STREAM,
    message: String => "Reason the server could not complete the execution.",
});

record!(Inspect {});

// The snapshot is also used on the internal bridge. Its example builds a
// concrete Snapshot and ProcessInfo, so new fields require updating the spec.
impl super::super::bridge::Snapshot {
    pub(in crate::control::wire) const FIELDS: &'static [Field] = &[
        Field {
            name: "memory_limit",
            required: true,
            description: "Guest Linux MemTotal in bytes.",
        },
        Field {
            name: "memory_used",
            required: true,
            description: "Guest Linux MemTotal minus MemAvailable in bytes.",
        },
        Field {
            name: "processes",
            required: true,
            description: "Up to 512 guest processes. Each has pid (guest integer PID), name (comm, up to 64 bytes before UTF-8 conversion) and state (one character).",
        },
    ];
}
record!(Subscribe {} optional {
    events: Vec<String> => "Array of event names. An omitted or empty array selects every event.",
});
record!(Unsubscribe {});
record!(Subscription {
    subscribed: bool => "Whether this connection has an active subscription.",
});
record!(Event {
    record: serde_json::Value => "One --event-log object, including event, elapsed_us, pid and tid.",
});
record!(Dropped {
    count: u64 => "Number of diagnostic records omitted because of backpressure.",
});

#[derive(Serialize)]
pub(super) struct Operation {
    pub method: &'static str,
    pub direction: &'static str,
    pub description: &'static str,
    pub params: &'static [Field],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<&'static [Field]>,
}

// Every method has a single name for dispatch, encoding and discovery.
// Adding a variant also requires updating the exhaustive matches in the
// decoder and the examples.
macro_rules! methods {
    ($($name:ident, $method:literal, $direction:literal, $desc:literal $(, $result:ident)?;)*) => {
        // Serialize the typed parameters directly, keeping payload bytes out
        // of intermediate map objects. The payload determines the method.
        #[derive(Serialize)]
        #[serde(untagged)]
        pub(super) enum Params { $($name($name),)* }
        impl Params {
            pub fn name(&self) -> &'static str {
                match self { $(Self::$name(_) => $method,)* }
            }
        }
        $(impl From<$name> for Params {
            fn from(value: $name) -> Self { Self::$name(value) }
        })*

        #[derive(Clone, Copy)]
        pub(super) enum Method { $($name,)* }
        impl Method {
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];
            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    $($method => Some(Self::$name),)*
                    _ => None,
                }
            }
            pub fn spec(self) -> Operation {
                match self {
                    $(Self::$name => Operation {
                        method: $method, direction: $direction, description: $desc,
                        params: $name::FIELDS, result: methods!(@reply $($result)?),
                    },)*
                }
            }
        }
    };
    (@reply $result:ident) => { Some($result::FIELDS) };
    (@reply) => { None };
}

methods! {
    Hello, "hello", "client", "Select a format in the first JSON request.", Selected;
    Exec, "exec", "client", "Start a command in the running guest.", Started;
    Data, "data", "both", "Send a chunk of input or output.";
    Eof, "eof", "both", "End one input or output stream.";
    Resize, "resize", "client", "Change the dimensions of one terminal.";
    Cancel, "cancel", "client", "Stop an additional execution and its descendants.";
    Exit, "exit", "server", "Report completion once both output streams have ended.";
    Failed, "failed", "server", "Report a failure after an execution was accepted.";
    Inspect, "inspect", "client", "Read memory usage and processes from guest procfs. An oversized snapshot or a two-second timeout returns an error.", Snapshot;
    Subscribe, "events.subscribe", "client", "Create or replace this connection's subscription.", Subscription;
    Unsubscribe, "events.unsubscribe", "client", "Stop the subscription on this connection.", Subscription;
    Event, "events.record", "server", "Deliver one matching guest event.";
    Dropped, "events.dropped", "server", "Report missing events for a slow reader.";
}
