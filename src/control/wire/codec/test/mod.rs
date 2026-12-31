use super::*;
use crate::control::wire::Fd;

#[test]
fn an_id_lost_after_validation_is_a_decoder_failure() {
    assert!(matches!(
        decode_call(Format::Json, Method::Inspect, None, Value::Map(Vec::new())),
        Err(CallError::MissingId)
    ));
    assert!(matches!(
        http_call("/unregistered", Format::Json, b"{}"),
        Err(HttpCallError::Schema)
    ));
}

#[test]
fn outgoing_data_reuses_the_payload_allocation() -> anyhow::Result<()> {
    for (format, byte) in [(Format::Cbor, 0xff), (Format::Json, b'x')] {
        let bytes = vec![byte; CHUNK];
        let original = bytes.as_ptr();
        let frame = Frame::from_message(
            format,
            Message::Data {
                stream: ClientStreamId::from_raw(42),
                fd: Fd::Stdout,
                bytes,
            },
        )?;
        let Some(Params::Data(data)) = frame.params else {
            panic!("Expected data parameters");
        };
        let payload = match &data.data {
            Value::Bytes(bytes) => bytes.as_slice(),
            Value::Text(text) => text.as_bytes(),
            _ => panic!("Expected bytes or text"),
        };
        assert_eq!(payload.as_ptr(), original);
        assert_eq!(payload.len(), CHUNK);
    }
    Ok(())
}

#[test]
fn incoming_cbor_moves_payload_through_the_schema() -> anyhow::Result<()> {
    fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
        let Value::Map(fields) = value else {
            panic!("Expected an object");
        };
        &fields
            .iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .expect("Missing field")
            .1
    }

    let input = encode(
        Format::Cbor,
        Message::Data {
            stream: ClientStreamId::from_raw(7),
            fd: Fd::Stdin,
            bytes: vec![0xff; CHUNK],
        },
    )?;
    let mut decoder = Decoder::default();
    for n in 1..input.len() {
        assert_eq!(decoder.next(&input[..n])?, None);
    }
    let (value, used) = decoder.next(&input)?.expect("Complete frame");
    let Value::Bytes(blob) = field(field(&value, "params"), "data") else {
        panic!("Expected a byte string");
    };
    let original = blob.as_ptr();
    let Message::Data { bytes, .. } = Frame::deserialize(value)?.message(Format::Cbor, used)?
    else {
        panic!("Expected a data notification");
    };
    assert_eq!(bytes.as_ptr(), original);
    assert_eq!(bytes.len(), CHUNK);
    Ok(())
}

#[test]
fn http_accepts_one_complete_parameter_map() -> anyhow::Result<()> {
    assert_eq!(
        http_call("/inspect", Format::Cbor, b"\xd9\xd9\xf7\xbf\xff")?,
        (
            Message::Inspect {
                id: ControlRequestId::from_raw(1)
            },
            false
        ),
    );
    for input in [b"".as_slice(), b"\xbf", b"\xa0\xa0", b"\x80", b"\xff"] {
        assert!(matches!(
            http_call("/inspect", Format::Cbor, input),
            Err(HttpCallError::Invalid)
        ));
    }
    Ok(())
}
