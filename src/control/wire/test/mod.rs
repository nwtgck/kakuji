use super::*;

fn one(format: Format, frame: &[u8]) -> crate::control::ControlResult<Message> {
    let (message, used) = decode(format, frame)?.expect("Complete message");
    assert_eq!(used, frame.len());
    Ok(message)
}

#[test]
fn messages_round_trip() -> anyhow::Result<()> {
    let messages = [
        Message::File {
            id: ControlRequestId::from_raw(1),
            path: b"/tmp/\xff".to_vec(),
            action: FileAction::Write,
        },
        Message::FileDone {
            stream: ClientStreamId::from_raw(1),
            errno: 13,
        },
        Message::Shutdown {
            id: ControlRequestId::from_raw(2),
        },
        Message::ShuttingDown {
            id: ControlRequestId::from_raw(2),
        },
        Message::Subscribe {
            id: ControlRequestId::from_raw(1),
            events: vec![],
        },
        Message::Subscribe {
            id: ControlRequestId::from_raw(2),
            events: vec!["syscall.unsupported".into()],
        },
        Message::Unsubscribe {
            id: ControlRequestId::from_raw(3),
        },
        Message::Subscription {
            id: ControlRequestId::from_raw(3),
            subscribed: false,
        },
        Message::Event {
            record: serde_json::json!({"event":"syscall.unsupported","name":null,"pid":42}),
        },
        Message::Dropped { count: 5 },
        Message::Hello {
            id: ControlRequestId::from_raw(1),
            accept: vec!["cbor-seq".into()],
        },
        Message::Selected {
            id: ControlRequestId::from_raw(1),
            format: Format::Cbor,
        },
        Message::Exec {
            options: Default::default(),
            id: ControlRequestId::from_raw(2),
            argv: vec![b"cat".to_vec(), vec![0xff]],
            tty: Some(Size { rows: 42, cols: 95 }),
        },
        Message::Started {
            id: ControlRequestId::from_raw(2),
            stream: ClientStreamId::from_raw(14),
        },
        Message::Error {
            id: None,
            code: -32700,
            message: "Invalid request".into(),
        },
        Message::Error {
            id: Some(ControlRequestId::from_raw(0)),
            code: -32601,
            message: "Unknown control method".into(),
        },
        Message::Data {
            stream: ClientStreamId::from_raw(14),
            fd: Fd::Stdin,
            bytes: vec![0, 255, 10],
        },
        Message::Data {
            stream: ClientStreamId::from_raw(14),
            fd: Fd::Stdout,
            bytes: b"hi\n".to_vec(),
        },
        Message::Eof {
            stream: ClientStreamId::from_raw(0),
            fd: Fd::Stderr,
        },
        Message::Exit {
            stream: ClientStreamId::from_raw(0),
            code: 47,
            signal: None,
        },
        Message::Exit {
            stream: ClientStreamId::from_raw(14),
            code: 130,
            signal: Some(2),
        },
        Message::Cancel {
            stream: ClientStreamId::from_raw(14),
        },
        Message::Resize {
            stream: ClientStreamId::from_raw(14),
            size: Size { rows: 30, cols: 80 },
        },
        Message::Failed {
            stream: ClientStreamId::from_raw(1),
            message: "Guest closed".into(),
        },
    ];
    for format in [Format::Json, Format::Cbor] {
        for message in &messages {
            let encoded = encode(format, message.clone())?;
            for split in 0..encoded.len() {
                assert_eq!(
                    decode(format, &encoded[..split])?,
                    None,
                    "{format:?}, {message:?} at {split}"
                );
            }
            assert_eq!(&one(format, &encoded)?, message);
            let double = [encoded.as_slice(), encoded.as_slice()].concat();
            let (first, used) = decode(format, &double)?.expect("Two messages");
            assert_eq!(used, encoded.len());
            assert_eq!(&first, message);
        }
    }
    Ok(())
}

fn json(frame: &str) -> crate::control::ControlResult<Message> {
    one(Format::Json, format!("{frame}\n").as_bytes())
}

#[test]
fn spec_examples_use_real_messages() -> anyhow::Result<()> {
    let doc: serde_json::Value = serde_json::from_str(&spec(&[], true, true)?)?;
    let methods = doc["methods"].as_array().expect("methods");
    assert_eq!(methods.len(), schema::Method::ALL.len());
    for method in methods {
        let name = method["method"].as_str().expect("method name");
        let section: serde_json::Value = serde_json::from_str(&spec(&[name.into()], false, true)?)?;
        assert_eq!(section["methods"], serde_json::json!([method]));
        let examples = method["examples"].as_array().expect("examples");
        assert_eq!(examples[0]["method"], name);
        for example in examples {
            let message = json(&example.to_string())?;
            for format in [Format::Json, Format::Cbor] {
                assert_eq!(one(format, &encode(format, message.clone())?)?, message);
            }
        }
        for field in method["params"].as_array().expect("input fields") {
            if field["required"] == true {
                let key = field["name"].as_str().expect("field name");
                let mut incomplete = examples[0].clone();
                assert!(
                    incomplete["params"]
                        .as_object_mut()
                        .unwrap()
                        .remove(key)
                        .is_some()
                );
                assert!(json(&incomplete.to_string()).is_err(), "{name}.{key}");
            }
        }
    }
    assert!(matches!(
        json(&doc["error_example"].to_string())?,
        Message::Error { .. }
    ));
    assert!(spec(&["ex".into()], false, false).is_err());
    Ok(())
}

#[test]
fn optional_parameters_and_terminal_defaults() -> anyhow::Result<()> {
    assert_eq!(
        json(r#"{"jsonrpc":"2.0","id":0,"method":"exec","params":{"argv":["cat"]}}"#)?,
        Message::Exec {
            options: Default::default(),
            id: ControlRequestId::from_raw(0),
            argv: vec![b"cat".to_vec()],
            tty: None
        }
    );
    assert_eq!(
        json(
            r#"{"jsonrpc":"2.0","id":99,"method":"exec","params":{"argv":["x",{"base64":"/w=="}],"tty":true}}"#
        )?,
        Message::Exec {
            options: Default::default(),
            id: ControlRequestId::from_raw(99),
            argv: vec![b"x".to_vec(), vec![255]],
            tty: Some(Size { rows: 24, cols: 80 })
        }
    );
    assert_eq!(
        json(r#"{"jsonrpc":"2.0","id":1,"method":"events.subscribe"}"#)?,
        Message::Subscribe {
            id: ControlRequestId::from_raw(1),
            events: vec![]
        }
    );
    assert_eq!(
        json(r#"{"jsonrpc":"2.0","id":2,"method":"events.unsubscribe"}"#)?,
        Message::Unsubscribe {
            id: ControlRequestId::from_raw(2)
        }
    );
    assert_eq!(
        json(r#"{"jsonrpc":"2.0","id":3,"method":"inspect"}"#)?,
        Message::Inspect {
            id: ControlRequestId::from_raw(3)
        }
    );
    assert_eq!(
        json(
            r#"{"jsonrpc":"2.0","id":4,"result":{"memory_limit":null,"memory_used":null,"processes":[]}}"#
        )?,
        Message::Snapshot {
            id: ControlRequestId::from_raw(4),
            snapshot: super::super::bridge::Snapshot {
                memory_limit: None,
                memory_used: None,
                processes: Vec::new()
            }
        }
    );
    Ok(())
}

#[test]
fn json_errors_keep_the_request_id() -> anyhow::Result<()> {
    for (frame, id, code) in [
        ("{", None, -32700),
        (r#"{"id":4,"method":"exec"}"#, None, -32600),
        (
            r#"{"jsonrpc":"2.0","id":5,"method":"unknown"}"#,
            Some(5),
            -32601,
        ),
        (
            r#"{"jsonrpc":"2.0","id":6,"method":"exec","params":{"argv":[]}}"#,
            Some(6),
            -32602,
        ),
        (
            r#"{"jsonrpc":"2.0","id":7,"method":"inspect","params":{"shell":true}}"#,
            Some(7),
            -32602,
        ),
        (
            r#"{"jsonrpc":"2.0","id":8,"method":"events.subscribe","params":{"events":null}}"#,
            Some(8),
            -32602,
        ),
        (
            r#"{"jsonrpc":"2.0","id":9,"method":"exec","params":{"argv":[{"base64":"!"}]}}"#,
            Some(9),
            -32602,
        ),
    ] {
        let Err(crate::control::ControlError::Request(error)) = json(frame) else {
            panic!("Expected a request error for {frame}");
        };
        assert_eq!(
            (error.id.map(ControlRequestId::as_raw), error.code),
            (id, code),
            "{frame}"
        );
    }
    Ok(())
}

#[test]
fn rejects_invalid_fields_and_ids() {
    for frame in [
        r#"{"jsonrpc":"2.0","id":0,"method":"hello","params":{},"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"inspect"}"#,
        r#"{"jsonrpc":"2.0","id":-1,"method":"inspect"}"#,
        r#"{"jsonrpc":"2.0","id":9007199254740992,"method":"inspect"}"#,
        r#"{"jsonrpc":"2.0","id":null,"method":"inspect"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"cancel","params":{"stream":1}}"#,
        r#"{"jsonrpc":"2.0","method":"exec","params":{"argv":["id"]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"fs.read","params":{"path":""}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"fs.write","params":{"path":"a\u0000b"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"fs.chmod","params":{"path":"a","mode":4096}}"#,
        r#"{"jsonrpc":"2.0","method":"fs.done","params":{"stream":0,"errno":0}}"#,
        r#"{"jsonrpc":"2.0","method":"machine.shutdown"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"exec","params":{"argv":[""]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"exec","params":{"argv":["a\u0000b"]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"exec","params":{"argv":["who"],"rows":1}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"exec","params":{"argv":["who"],"cols":0,"tty":true}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"exec","params":{"argv":["who"],"tty":null}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"exec","params":{"argv":["who"],"extra":1}}"#,
        r#"{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stderr","encoding":"base64","data":"!"}}"#,
        r#"{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","encoding":"hex","data":"01"}}"#,
        r#"{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":[1,2]}}"#,
        r#"{"jsonrpc":"2.0","method":"eof","params":{"stream":1,"fd":"other"}}"#,
        r#"{"jsonrpc":"2.0","method":"exit","params":{"stream":1,"code":0,"signal":9}}"#,
        r#"{"jsonrpc":"2.0","method":"exit","params":{"stream":1,"signal":0}}"#,
        r#"{"jsonrpc":"2.0","method":"events.record","params":{"record":[]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"stream":0}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"stream":1,"subscribed":true}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"stream":1,"processes":[]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"processes":[]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"memory_used":0,"processes":[]}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":[1]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"inspect","params":[]}"#,
    ] {
        assert!(json(frame).is_err(), "{frame}");
    }
}

#[test]
fn frame_and_payload_limits() -> anyhow::Result<()> {
    use super::super::bridge::{CHUNK, MAX_ARG_BYTES, MAX_ARGS};
    let frame = encode(
        Format::Json,
        Message::Inspect {
            id: ControlRequestId::from_raw(MAX_ID),
        },
    )?;
    let mut padded = vec![b' '; MAX_FRAME - frame.len()];
    padded.extend(&frame);
    padded.extend(&frame);
    assert_eq!(
        decode(Format::Json, &padded)?,
        Some((
            Message::Inspect {
                id: ControlRequestId::from_raw(MAX_ID)
            },
            MAX_FRAME
        ))
    );
    assert!(decode(Format::Json, &vec![b' '; MAX_FRAME]).is_err());
    let argv = |arg: Vec<u8>| Message::Exec {
        options: Default::default(),
        id: ControlRequestId::from_raw(9),
        argv: vec![arg],
        tty: None,
    };
    for format in [Format::Json, Format::Cbor] {
        let max = argv(vec![1; MAX_ARG_BYTES - 4]);
        assert_eq!(one(format, &encode(format, max.clone())?)?, max);
        assert!(encode(format, argv(vec![1; MAX_ARG_BYTES - 3])).is_err());
        assert!(
            encode(
                format,
                Message::Exec {
                    options: Default::default(),
                    id: ControlRequestId::from_raw(1),
                    argv: vec![vec![42]; MAX_ARGS + 1],
                    tty: None
                }
            )
            .is_err()
        );
        let max = Message::Data {
            stream: ClientStreamId::from_raw(1),
            fd: Fd::Stdout,
            bytes: vec![255; CHUNK],
        };
        assert_eq!(one(format, &encode(format, max.clone())?)?, max);
        assert!(
            encode(
                format,
                Message::Data {
                    stream: ClientStreamId::from_raw(1),
                    fd: Fd::Stdout,
                    bytes: vec![255; CHUNK + 1]
                }
            )
            .is_err()
        );
    }
    let oversize = serde_json::json!({"jsonrpc":"2.0","method":"data","params":{"fd":"stdin","stream":0,"data":"x".repeat(CHUNK+1)}});
    assert!(json(&oversize.to_string()).is_err());
    Ok(())
}

#[test]
fn cbor_payload_is_a_byte_string_and_can_follow_json() -> anyhow::Result<()> {
    let hello = Message::Hello {
        id: ControlRequestId::from_raw(1),
        accept: vec!["cbor-seq".to_owned()],
    };
    let message = Message::Data {
        stream: ClientStreamId::from_raw(42),
        fd: Fd::Stdin,
        bytes: vec![0, 255],
    };
    let mut input = encode(Format::Json, hello.clone())?;
    let cbor = encode(Format::Cbor, message.clone())?;
    assert!(cbor.windows(3).any(|w| w == [0x42, 0x00, 0xff]));
    input.extend(&cbor);
    let (first, consumed) = decode(Format::Json, &input)?.expect("hello");
    assert_eq!(first, hello);
    assert_eq!(one(Format::Cbor, &input[consumed..])?, message);
    Ok(())
}

#[test]
fn cbor_limits_recursion_and_declared_lengths() -> anyhow::Result<()> {
    assert!(decode(Format::Cbor, &[0x81; 512]).is_err());
    let mut item = vec![0x5b];
    item.extend(u64::MAX.to_be_bytes());
    assert_eq!(decode(Format::Cbor, &item)?, None);
    item.resize(MAX_FRAME, 0);
    assert!(decode(Format::Cbor, &item).is_err());
    Ok(())
}

#[test]
fn control_overview() -> anyhow::Result<()> {
    let overview: serde_json::Value = serde_json::from_str(&spec(&[], false, true)?)?;
    assert_eq!(
        overview["methods"].as_array().unwrap().len(),
        schema::Method::ALL.len()
    );
    for op in overview["methods"].as_array().unwrap() {
        let path: Vec<String> = op["command"]
            .as_str()
            .unwrap()
            .strip_prefix("kakuji control spec ")
            .unwrap()
            .split_whitespace()
            .map(String::from)
            .collect();
        let detail: serde_json::Value = serde_json::from_str(&spec(&path, false, true)?)?;
        assert_eq!(detail["methods"][0]["method"], op["method"]);
    }
    Ok(())
}

#[test]
fn event_topic_and_hierarchical_lookup() -> anyhow::Result<()> {
    let events: serde_json::Value = serde_json::from_str(&spec(&["events".into()], false, true)?)?;
    assert_eq!(events["events"], serde_json::json!(EVENT_NAMES));
    assert!(
        events["methods"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["method"].as_str().unwrap().starts_with("events."))
    );
    for name in ["subscribe", "unsubscribe", "record", "dropped"] {
        assert_eq!(
            spec(&["events".into(), name.into()], false, false)?,
            spec(&[format!("events.{name}")], false, false)?
        );
    }
    assert!(spec(&["events".into(), "sub".into()], false, false).is_err());
    assert!(spec(&["events".into()], true, false).is_err());
    Ok(())
}

#[test]
fn invalid_message_does_not_consume_the_next_one() -> anyhow::Result<()> {
    for (raw, reply) in [
        (
            r#"{"jsonrpc":"2.0","id":7,"method":"unknown","params":{}}"#,
            true,
        ),
        (r#"{"jsonrpc":"2.0","method":"unknown","params":{}}"#, false),
        (r#"{"jsonrpc":"2.0","method":"eof","params":{}}"#, false),
    ] {
        for format in [Format::Json, Format::Cbor] {
            let mut frame = Vec::new();
            if format == Format::Json {
                frame.extend(raw.as_bytes());
                frame.push(b'\n');
            } else {
                let value: serde_json::Value = serde_json::from_str(raw)?;
                cbor::write(&mut frame, &value)?;
            }
            let len = frame.len();
            let next = Message::Inspect {
                id: ControlRequestId::from_raw(1),
            };
            frame.extend(encode(format, next.clone())?);
            let Err(crate::control::ControlError::Request(error)) = decode(format, &frame) else {
                panic!("Expected a request error");
            };
            assert_eq!(error.reply, reply);
            assert_eq!(error.consumed, Some(len));
            assert_eq!(one(format, &frame[len..])?, next);
        }
    }
    let Err(crate::control::ControlError::Request(error)) = decode(Format::Cbor, &[0xff]) else {
        panic!("Expected a request error");
    };
    assert_eq!(error.consumed, None);
    Ok(())
}

#[test]
fn malformed_cbor_map_waits_for_its_boundary() -> anyhow::Result<()> {
    let mut input = Vec::new();
    // The first key is already unknown. The decoder must still wait for
    // the end of this map to avoid consuming part of the next message.
    let bad = serde_json::json!({"extra":0,"method":"inspect","params":{}});
    cbor::write(&mut input, &bad)?;
    for n in 0..input.len() {
        assert!(decode(Format::Cbor, &input[..n])?.is_none());
    }
    let used = input.len();
    let next = Message::Inspect {
        id: ControlRequestId::from_raw(41),
    };
    input.extend(encode(Format::Cbor, next.clone())?);
    let Err(crate::control::ControlError::Request(err)) = decode(Format::Cbor, &input) else {
        panic!("Expected a request error");
    };
    assert_eq!(err.consumed, Some(used));
    assert_eq!(one(Format::Cbor, &input[used..])?, next);
    Ok(())
}

#[test]
fn file_handles_preserve_binary_data_in_both_formats() -> anyhow::Result<()> {
    let data = vec![0, 255, 0];
    for message in [
        Message::Resource {
            id: ControlRequestId::from_raw(1),
            op: Resource::Handle {
                handle: ControlFileHandle::from_wire(2).expect("valid file handle"),
                op: HandleOp::Write(data.clone()),
            },
        },
        Message::Outcome {
            id: ControlRequestId::from_raw(1),
            value: Outcome::Read(data),
        },
    ] {
        for format in [Format::Json, Format::Cbor] {
            let frame = encode(format, message.clone())?;
            assert_eq!(one(format, &frame)?, message);
            if format == Format::Cbor {
                assert!(frame.windows(4).any(|part| part == [0x43, 0, 255, 0]));
            }
        }
    }
    Ok(())
}

#[test]
fn file_handle_range_is_the_same_in_requests_and_replies() -> anyhow::Result<()> {
    use serde_json::json;
    for (handle, valid) in [(0, false), (1, true), (MAX_ID, true), (MAX_ID + 1, false)] {
        let request =
            json!({"jsonrpc":"2.0","id":7,"method":"fs.close","params":{"handle":handle}});
        let reply = json!({"jsonrpc":"2.0","id":7,"result":{"errno":0,"handle":handle}});
        for (frame, code) in [(request, -32602), (reply, -32600)] {
            let mut cbor = Vec::new();
            cbor::write(&mut cbor, &frame)?;
            let json = format!("{frame}\n").into_bytes();
            for (format, bytes) in [(Format::Json, json), (Format::Cbor, cbor)] {
                if valid {
                    let message = one(format, &bytes)?;
                    let encoded = encode(format, message.clone())?;
                    assert_eq!(one(format, &encoded)?, message);
                } else {
                    let error = Decoder::default().decode_frame(format, &bytes).unwrap_err();
                    assert_eq!(error.code, code);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn process_requests_round_trip_the_guest_pid_limits() -> anyhow::Result<()> {
    for raw in [1, i32::MAX as u32] {
        let pid = resources::GuestPid::new(raw).expect("valid guest PID");
        assert_eq!(pid.as_raw(), raw);
        for op in [
            Resource::ProcessInspect(pid),
            Resource::Signal { pid, signal: 31 },
        ] {
            let request = Message::Resource {
                id: ControlRequestId::from_raw(7),
                op,
            };
            for format in [Format::Json, Format::Cbor] {
                let frame = encode(format, request.clone())?;
                assert_eq!(one(format, &frame)?, request);
            }
        }
    }
    Ok(())
}

#[test]
fn process_requests_reject_out_of_range_guest_pids() -> anyhow::Result<()> {
    use serde_json::json;
    for pid in [0, i32::MAX as u32 + 1] {
        for (method, params, message) in [
            ("process.inspect", json!({"pid":pid}), "Invalid pid"),
            (
                "process.signal",
                json!({"pid":pid,"signal":15}),
                "Invalid pid or signal",
            ),
        ] {
            let request = json!({"jsonrpc":"2.0","id":7,"method":method,"params":params});
            let mut cbor = Vec::new();
            cbor::write(&mut cbor, &request)?;
            let json = format!("{request}\n").into_bytes();
            for (format, frame) in [(Format::Json, json), (Format::Cbor, cbor)] {
                let error = Decoder::default().decode_frame(format, &frame).unwrap_err();
                assert_eq!(error.id, Some(ControlRequestId::from_raw(7)));
                assert_eq!(error.code, -32602);
                assert_eq!(error.message, message);
            }
        }
    }
    Ok(())
}

#[test]
fn resource_calls_reject_ambiguous_or_unbounded_parameters() {
    use serde_json::json;
    for (method, params) in [
        ("fs.read", json!({"path":"/tmp/a","handle":1})),
        ("fs.read", json!({"handle":1,"count":16385})),
        ("fs.write", json!({"handle":1})),
        ("fs.write", json!({"handle":1,"data":"a".repeat(16385)})),
        ("fs.open", json!({"path":"a","flags":["read","truncate"]})),
        ("fs.open", json!({"path":"a","flags":["unsupported"]})),
        ("fs.seek", json!({"handle":1,"offset":-1})),
        ("fs.unlink", json!({"path":"a\0b"})),
        ("fs.chown", json!({"path":"a"})),
        ("process.signal", json!({"pid":1,"signal":0})),
        ("exec", json!({"argv":["pwd"],"cwd":""})),
        ("exec", json!({"argv":["pwd"],"env":{"A=B":"C"}})),
        ("exec", json!({"argv":["pwd"],"env":{"A":"B\0C"}})),
    ] {
        let message = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        assert!(json(&message.to_string()).is_err(), "{method}");
    }
}

#[test]
fn fragmented_indefinite_cbor_sequence() -> anyhow::Result<()> {
    let first = b"\xd9\xd9\xf7\xbf\x67jsonrpc\x632.0\x62id\x02\x66method\x7f\x63exe\x61c\xff\x66params\xa1\x64argv\x9f\x63cat\x5f\x41a\x41\xff\xff\xff\xff";
    let second = b"\xa3\x67jsonrpc\x632.0\x62id\x07\x66method\x67inspect";
    let mut decoder = Decoder::default();
    for n in 0..first.len() {
        assert_eq!(decoder.decode(Format::Cbor, &first[..n])?, None);
    }
    let both = [first.as_slice(), second].concat();
    let (msg, used) = decoder.decode(Format::Cbor, &both)?.expect("exec");
    assert_eq!(used, first.len());
    assert_eq!(
        msg,
        Message::Exec {
            id: ControlRequestId::from_raw(2),
            argv: vec![b"cat".to_vec(), vec![b'a', 255]],
            tty: None,
            options: Default::default(),
        }
    );
    assert_eq!(
        decoder.decode(Format::Cbor, &both[used..])?,
        Some((
            Message::Inspect {
                id: ControlRequestId::from_raw(7)
            },
            second.len()
        ))
    );
    Ok(())
}

#[test]
fn duplicate_and_non_text_fields_do_not_consume_the_next_item() -> anyhow::Result<()> {
    let valid = b"\xa3\x67jsonrpc\x632.0\x62id\x02\x66method\x67inspect";
    let mut decoder = Decoder::default();
    let exec = b"\xa4\x67jsonrpc\x632.0\x62id\x02\x66method\x64exec\x66params";
    let duplicate_argv = b"\xa2\x64argv\x81\x61a\x64argv\x81\x61b";
    let bytes_key = b"\xa1\x44argv\x81\x61a";
    for (invalid, code) in [
        (
            b"\xa4\x67jsonrpc\x632.0\x62id\x02\x66method\x67inspect\x62id\x07".to_vec(),
            -32600,
        ),
        (
            b"\xa3\x67jsonrpc\x632.0\x42id\x02\x66method\x67inspect".to_vec(),
            -32600,
        ),
        ([exec.as_slice(), duplicate_argv].concat(), -32602),
        ([exec.as_slice(), bytes_key].concat(), -32602),
    ] {
        let both = [invalid.as_slice(), valid].concat();
        let err = decoder
            .decode_frame(Format::Cbor, &both)
            .expect_err("Invalid field");
        assert_eq!(err.code, code);
        assert_eq!(err.consumed, Some(invalid.len()));
        assert_eq!(
            decoder.decode(Format::Cbor, &both[invalid.len()..])?,
            Some((
                Message::Inspect {
                    id: ControlRequestId::from_raw(2)
                },
                valid.len()
            ))
        );
    }
    Ok(())
}

#[test]
fn routing_queries_use_numeric_addresses_and_guest_interface_names() -> anyhow::Result<()> {
    let request = |params: serde_json::Value| {
        json(
            &serde_json::json!({
                "jsonrpc":"2.0", "id":4, "method":"net.route.get", "params":params
            })
            .to_string(),
        )
    };
    for params in [
        serde_json::json!({"destination":"localhost"}),
        serde_json::json!({"destination":"127.0.0.1:8080"}),
        serde_json::json!({"destination":"::1","source":"127.0.0.1"}),
        serde_json::json!({"destination":"::1","iif":"0123456789abcdef"}),
        serde_json::json!({"destination":"::1","iif":""}),
        serde_json::json!({"destination":"::1","iif":{"base64":"AA=="}}),
        serde_json::json!({"destination":"::1","ipproto":0}),
        serde_json::json!({"destination":"::1","ipproto":256}),
        serde_json::json!({"destination":"::1","host":true}),
    ] {
        assert!(request(params).is_err());
    }
    let input = request(serde_json::json!({"destination":"::1","iif":{"base64":"/w=="}}))?;
    let output = json(
        r#"{"jsonrpc":"2.0","id":4,"result":{"errno":0,"interfaces":[{"name":{"base64":"/w=="},"ifindex":1,"up":true,"carrier":false,"mtu":1500,"addresses":[]}]}}"#,
    )?;
    for msg in [input, output] {
        for format in [Format::Json, Format::Cbor] {
            let encoded = encode(format, msg.clone())?;
            if format == Format::Cbor {
                assert!(encoded.windows(2).any(|w| w == [0x41, 0xff]));
            }
            assert_eq!(one(format, &encoded)?, msg);
        }
    }
    Ok(())
}
