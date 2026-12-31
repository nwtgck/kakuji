//! Synthetic client PDUs. No real cookies, login strings or recorded network data.
use super::{Event, GLOBAL, MAX_PAYLOAD, Phase, Protocol, SHARE, connection_frames};

fn data_tpdu(body: &[u8]) -> Vec<u8> {
    let mut tpkt = vec![3, 0];
    tpkt.extend(((body.len() + 7) as u16).to_be_bytes());
    tpkt.extend([2, 0xf0, 0x80]);
    tpkt.extend(body);
    tpkt
}

fn ber_block(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x82];
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

fn connect(channels: u16) -> Vec<u8> {
    let mut blocks = vec![1, 0xc0, 216, 0, 4, 0, 8, 0];
    blocks.extend([0, 5, 0, 4, 1, 0xca, 3, 0xaa]);
    blocks.resize(140, 0);
    blocks.extend([24, 0, 15, 0]);
    blocks.resize(212, 0);
    blocks.extend([1, 0, 0, 0]); // serverSelectedProtocol
    blocks.extend([2, 0xc0, 12, 0]);
    blocks.extend([0; 8]);
    if channels != 0 {
        blocks.extend([3, 0xc0]);
        blocks.extend((8 + channels * 12).to_le_bytes());
        blocks.extend(u32::from(channels).to_le_bytes());
        for n in 0..channels {
            blocks.extend([b'a', b'A' + n as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]);
        }
    }
    let mut gcc = vec![0, 5, 0, 20, 124, 0, 1];
    gcc.extend((0x8000 | (blocks.len() as u16 + 14)).to_be_bytes());
    gcc.extend([0, 8, 0, 16, 0, 1, 0xc0, 0]);
    gcc.extend(b"Duca");
    gcc.extend((0x8000 | blocks.len() as u16).to_be_bytes());
    gcc.extend(blocks);
    let mut mcs = vec![4, 1, 1, 4, 1, 1, 1, 1, 0xff];
    for _ in 0..3 {
        mcs.extend([
            0x30, 25, 2, 1, 34, 2, 1, 3, 2, 1, 0, 2, 1, 1, 2, 1, 0, 2, 1, 1, 2, 2, 0xff, 0xf8, 2,
            1, 2,
        ]);
    }
    mcs.extend(ber_block(4, &gcc));
    let mut pkt = vec![0x7f];
    pkt.extend(ber_block(0x65, &mcs));
    data_tpdu(&pkt)
}

fn request(user: u16, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x64];
    packet.extend((user - 1001).to_be_bytes());
    packet.extend(GLOBAL.to_be_bytes());
    packet.push(0x70);
    if body.len() < 128 {
        packet.push(body.len() as u8);
    } else {
        packet.extend((0x8000 | body.len() as u16).to_be_bytes());
    }
    packet.extend(body);
    data_tpdu(&packet)
}

pub(super) fn share(user: u16, kind: u8, body: &[u8]) -> Vec<u8> {
    let len = (18 + body.len()) as u16;
    let mut data = Vec::from(len.to_le_bytes());
    data.extend([0x17, 0]);
    data.extend(user.to_le_bytes());
    data.extend(SHARE.to_le_bytes());
    data.extend([0, 1]);
    data.extend(len.to_le_bytes());
    data.extend([kind, 0, 0, 0]);
    data.extend(body);
    request(user, &data)
}

pub(super) fn frames(channels: u16) -> Vec<Vec<u8>> {
    let user = 1004 + channels;
    let mut packets = vec![
        vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0],
        connect(channels),
        data_tpdu(&[4, 1, 0, 1, 0]),
        data_tpdu(&[0x28]),
    ];
    for id in (GLOBAL..=user).rev() {
        let mut req = vec![0x38];
        req.extend((user - 1001).to_be_bytes());
        req.extend(id.to_be_bytes());
        packets.push(data_tpdu(&req));
    }
    let mut info = vec![0x40, 0, 0, 0, 0, 0, 0, 0, 0x10];
    info.resize(32, 0);
    packets.push(request(user, &info));
    let mut caps = vec![2, 0, 0, 0, 1, 0, 24, 0];
    caps.extend([0; 20]);
    caps.extend([2, 0, 28, 0, 24, 0]);
    caps.extend([0; 22]);
    let mut confirm = vec![16 + caps.len() as u8, 0, 0x13, 0];
    confirm.extend(user.to_le_bytes());
    confirm.extend(SHARE.to_le_bytes());
    confirm.extend([0xea, 3, 0, 0, caps.len() as u8, 0]);
    confirm.extend(caps);
    packets.push(request(user, &confirm));
    packets.push(share(user, 31, &[1, 0, 0xea, 3]));
    packets.push(share(user, 20, &[4, 0, 0, 0, 0, 0, 0, 0]));
    packets.push(share(user, 20, &[1, 0, 0, 0, 0, 0, 0, 0]));
    packets.push(share(user, 39, &[0, 0, 0, 0, 3, 0, 50, 0]));
    packets
}

fn step<'a>(proto: &mut Protocol, packet: &'a [u8]) -> Event<'a> {
    let (used, event) = proto.receive(packet, &mut vec![]).unwrap().unwrap();
    assert_eq!(used, packet.len());
    event
}

fn ready(channels: u16) -> Protocol {
    let mut proto = Protocol::new(1280, 720);
    for packet in frames(channels) {
        step(&mut proto, &packet);
    }
    assert!(proto.phase == Phase::Active);
    proto
}

#[test]
fn only_tls_and_no_cookie_echo() {
    let mut negotiation = connection_frames().remove(0);
    let mut out = Vec::new();
    negotiation[15] = 0; // Standard RDP security.
    let mut proto = Protocol::new(1280, 720);
    assert!(matches!(
        proto.receive(&negotiation, &mut out).unwrap(),
        Some((19, Event::Closed))
    ));
    assert_eq!(out[11..], [3, 0, 8, 0, 1, 0, 0, 0]); // SSL_REQUIRED_BY_SERVER
    assert!(proto.receive(&negotiation, &mut out).is_err());

    out.clear();
    let mut proto = Protocol::new(1280, 720);
    negotiation[12] = 8; // correlation info
    negotiation[15] = 11; // TLS, CredSSP and HYBRID_EX
    negotiation.splice(11..11, b"Cookie: mstshash=placeholder\r\n".iter().copied());
    negotiation.extend([6, 0, 36, 0]);
    negotiation.extend([0; 32]);
    negotiation[3] = negotiation.len() as u8;
    negotiation[4] = negotiation[3] - 5;
    // The first bytes of the TLS record can arrive with the request.
    let used = negotiation.len();
    negotiation.extend([22, 3, 3]);
    assert!(
        matches!(proto.receive(&negotiation,&mut out).unwrap(),Some((n,Event::Tls)) if n==used)
    );
    assert_eq!(out.len(), 19);
    assert_eq!(out[11..], [2, 0, 8, 0, 1, 0, 0, 0]);
}

// Verify sizes independently, including both PER length forms.
fn first_reply(out: &[u8]) -> (&[u8], &[u8]) {
    let n = usize::from(u16::from_be_bytes([out[2], out[3]]));
    let (packet, rest) = out.split_at(n);
    assert_eq!(&packet[..2], &[3, 0]);
    assert_eq!(&packet[4..13], &[2, 0xf0, 0x80, 0x68, 0, 1, 3, 0xeb, 0x70]);
    let payload = match packet[13] {
        len @ 0..=127 => {
            assert_eq!(14 + len as usize, n);
            &packet[14..]
        }
        first => {
            assert_eq!(15 + ((first & 63) as usize) * 256 + packet[14] as usize, n);
            &packet[15..]
        }
    };
    (payload, rest)
}

#[test]
fn fragmented_and_coalesced_through_activation() {
    let mut proto = Protocol::new(3840, 2160);
    let packets = connection_frames();
    let mut out = Vec::new();
    for (index, packet) in packets.iter().enumerate() {
        out.clear();
        for end in 0..packet.len() {
            assert!(proto.receive(&packet[..end], &mut out).unwrap().is_none());
            assert!(out.is_empty());
        }
        let before = proto.phase;
        let mut combined = packet.clone();
        if let Some(next) = packets.get(index + 1) {
            combined.extend(next);
        }
        let (used, event) = proto.receive(&combined, &mut out).unwrap().unwrap();
        assert_eq!(used, packet.len());
        assert!(out.len() < 4096);
        match before {
            Phase::Negotiation => assert!(matches!(event, Event::Tls)),
            Phase::Info => {
                let (license, rest) = first_reply(&out);
                assert_eq!(&license[..8], &[128, 0, 0, 0, 255, 3, 16, 0]);
                let (active, rest) = first_reply(rest);
                assert!(rest.is_empty());
                assert_eq!(
                    u16::from_le_bytes([active[0], active[1]]) as usize,
                    active.len()
                );
                assert_eq!(active[2], 0x11);
                let mut caps = &active[22..active.len() - 4];
                let mut bitmap = false;
                for _ in 0..active[18] {
                    let size = u16::from_le_bytes([caps[2], caps[3]]) as usize;
                    if caps[0] == 2 {
                        assert_eq!(&caps[12..16], &[0, 15, 112, 8]); // 3840x2160
                        assert_eq!(caps[18..20], [1, 0]); // desktopResizeFlag
                        bitmap = true;
                    }
                    caps = &caps[size..];
                }
                assert!(bitmap && caps.is_empty());
            }
            Phase::Fonts => assert!(matches!(event, Event::Ready)),
            _ => assert!(matches!(event, Event::Continue)),
        }
    }
    assert!(proto.phase == Phase::Active);
    assert_eq!(proto.depth(), 24);
}

#[test]
fn rejects_mismatched_tls_info_and_capability_lengths() {
    let mut packets = connection_frames();
    let core = packets[1]
        .windows(4)
        .position(|p| p == [1, 0xc0, 216, 0])
        .unwrap();
    // (index of PDU, index of field, invalid value).
    for (which, index, bad) in [
        (0, 4, 0),
        (1, core + 212, 0),
        (1, core + 2, 3),
        (4, 11, 0),
        (6, 14, 0),
        (6, 26, 1),
        (7, 14 + 14, 1),
        (7, 14 + 16 + 6, 3),
    ] {
        let mut proto = Protocol::new(800, 600);
        for packet in &packets[..which] {
            step(&mut proto, packet);
        }
        let mut invalid = packets[which].clone();
        invalid[index] = bad;
        let mut out = vec![];
        assert!(
            proto.receive(&invalid, &mut out).is_err(),
            "pdu {which} byte {index}"
        );
        assert!(out.is_empty());
    }
    packets[1][core + 140] = 16;
    let mut proto = Protocol::new(800, 600);
    for packet in packets {
        step(&mut proto, &packet);
    }
    assert_eq!(proto.depth(), 16);
}

#[test]
fn static_channels_are_bounded_joined_once_and_inert() {
    let packets = frames(31);
    let mut proto = Protocol::new(800, 600);
    for packet in &packets[..5] {
        step(&mut proto, packet);
    }
    assert!(proto.receive(&packets[4], &mut vec![]).is_err());
    let mut proto = Protocol::new(800, 600);
    step(&mut proto, &packets[0]);
    assert!(proto.receive(&connect(32), &mut vec![]).is_err());
    let mut proto = ready(31);
    let mut data = request(1035, &[255; 8]);
    data[10..12].copy_from_slice(&1004u16.to_be_bytes());
    let mut out = Vec::new();
    assert!(matches!(
        proto.receive(&data, &mut out).unwrap(),
        Some((_, Event::Continue))
    ));
    assert!(out.is_empty());
    data[10..12].copy_from_slice(&1036u16.to_be_bytes());
    assert!(proto.receive(&data, &mut out).is_err());
}

#[test]
fn slow_and_fast_input_only_when_active() {
    let mut proto = Protocol::new(800, 600);
    assert!(proto.receive(&[4, 3, 96], &mut vec![]).is_err());
    assert!(proto.send_data(2, &[], &mut vec![]).is_err());
    let mut proto = ready(0);
    for fast in [&[4, 3, 96][..], &[0, 0x80, 5, 1, 96]] {
        for n in 0..fast.len() {
            assert!(proto.receive(&fast[..n], &mut vec![]).unwrap().is_none());
        }
        assert!(matches!(
            step(&mut proto, fast),
            Event::Input {
                fast: true,
                count: 1,
                events: [96]
            }
        ));
    }
    assert!(matches!(
        proto.receive(&[4, 3, 96, 4, 3, 96], &mut vec![]).unwrap(),
        Some((3, Event::Input { .. }))
    ));
    let mut events = [0; 16];
    events[0] = 1;
    assert!(
        matches!(step(&mut proto,&share(1004,28,&events)),Event::Input{fast:false,count:1,events} if events.len()==12)
    );
    events[0] = 2;
    assert!(
        proto
            .receive(&share(1004, 28, &events), &mut vec![])
            .is_err()
    );
    for malformed in [
        &[0, 2][..],
        &[4, 0x80, 3],
        &[0, 3, 0],
        &[8, 3, 96],
        &[0x84, 3, 96],
        &[3, 0, 0, 6],
    ] {
        assert!(proto.receive(malformed, &mut vec![]).is_err());
    }
}

#[test]
fn presentation_requests_and_disconnect() {
    let mut proto = ready(0);
    let rect = [1, 0, 0, 0, 2, 0, 2, 0, 10, 0, 10, 0];
    assert!(matches!(
        step(&mut proto, &share(1004, 33, &rect)),
        Event::Refresh(_)
    ));
    assert!(matches!(
        step(&mut proto, &share(1004, 35, &[0; 4])),
        Event::Suppress(true)
    ));
    assert!(matches!(
        step(&mut proto, &share(1004, 35, &rect)),
        Event::Suppress(false)
    ));
    assert!(
        proto
            .receive(&share(1004, 33, &rect[..11]), &mut vec![])
            .is_err()
    );
    assert!(matches!(
        step(&mut proto, &data_tpdu(&[0x21, 0x80])),
        Event::Closed
    ));
}

#[test]
fn shutdown_request_closes_the_connection_without_a_denial() {
    let mut proto = ready(0);
    let mut out = Vec::new();
    let request = share(1004, 36, &[]);
    assert!(proto.receive(&share(1004, 36, &[0]), &mut out).is_err());
    assert!(matches!(
        proto.receive(&request, &mut out).unwrap(),
        Some((n, Event::Closed)) if n == request.len()
    ));
    assert!(out.is_empty());
    assert!(proto.receive(&request, &mut out).is_err());
}

#[test]
fn update_size_and_per_length_boundary() {
    let proto = ready(0);
    let mut out = vec![];
    for n in [0, 109, 110, MAX_PAYLOAD] {
        out.clear();
        proto.send_data(2, &vec![123; n], &mut out).unwrap();
        let (data, rest) = first_reply(&out);
        assert!(rest.is_empty());
        assert_eq!(data.len(), n + 18);
        assert_eq!(u16::from_le_bytes([data[0], data[1]]) as usize, data.len());
        assert_eq!(data[14..18], [2, 0, 0, 0]);
        assert!(data[18..].iter().all(|&v| v == 123));
    }
    out.clear();
    assert!(
        proto
            .send_data(2, &vec![0; MAX_PAYLOAD + 1], &mut out)
            .is_err()
    );
    assert!(out.is_empty());
}

#[test]
fn input_after_confirm_cannot_advance_the_candidate() {
    let mut proto = Protocol::new(1280, 720);
    let packets = connection_frames();
    for packet in &packets[..7] {
        step(&mut proto, packet);
    }
    let mut sync = [0; 16];
    sync[0] = 1;
    sync[12] = 4;
    let slow = share(1004, 28, &sync);
    let fast = [4, 3, 0x64];
    for input in [&slow[..], &fast] {
        assert!(proto.receive(input, &mut vec![]).is_err());
    }
    step(&mut proto, &packets[7]); // Confirm Active
    for packet in &packets[8..] {
        let phase = proto.phase;
        assert!(matches!(
            step(&mut proto, &fast),
            Event::Input { fast: true, .. }
        ));
        assert!(matches!(
            step(&mut proto, &slow),
            Event::Input { fast: false, .. }
        ));
        assert!(proto.phase == phase && phase != Phase::Active);
        step(&mut proto, packet);
    }
    assert!(proto.phase == Phase::Active);
}

#[test]
fn client_info_is_consumed_without_echoing_or_retaining_it() {
    let packets = connection_frames();
    let mut responses = vec![];
    for with_extended_info in [false, true] {
        let mut proto = Protocol::new(1280, 720);
        for packet in &packets[..6] {
            step(&mut proto, packet);
        }
        let mut info = packets[6][14..].to_vec();
        if with_extended_info {
            info[0] |= 0x08; // SEC_ENCRYPT is immaterial when TLS is in use.
            info[14] = 4; // client-provided, opaque UTF-16 field
            info.splice(24..24, [65, 0, 66, 0]);
            info.extend([2, 0, 2, 0, 0, 0, 2, 0, 0, 0]); // empty address and working path
            info.extend([0; 180]); // time zone, session id, performance flags
            info.extend([28, 0]);
            info.extend([0; 28]); // reconnect field
            info.extend([0; 6]); // reserved words and empty dynamic time zone key
        }
        let mut response = vec![];
        proto
            .receive(&request(1004, &info), &mut response)
            .unwrap()
            .unwrap();
        assert!(proto.phase == Phase::Confirm);
        responses.push(response);
    }
    assert!(responses[0] == responses[1]);
}

#[test]
fn mcs_limit_includes_headers() {
    let mut proto = ready(1);
    for len in [16_383, 16_384] {
        let mut packet = request(1005, &vec![0; len - 8]);
        packet[10..12].copy_from_slice(&1004u16.to_be_bytes());
        assert_eq!(packet.len(), len + 7);
        assert_eq!(proto.receive(&packet, &mut vec![]).is_ok(), len == 16_383);
    }
}
