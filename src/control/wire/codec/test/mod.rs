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
                stream: 42,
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
