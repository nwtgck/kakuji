//! Validate the private guest frame before constructing a public reply.
use super::protocol::{MAX_COMM, MAX_PROCESSES};
use super::{ProcessInfo, Snapshot};

pub(super) fn decode(mut bytes: &[u8]) -> Option<Snapshot> {
    let total = u64::from_le_bytes(bytes.split_off(..8)?.try_into().ok()?);
    let used = u64::from_le_bytes(bytes.split_off(..8)?.try_into().ok()?);
    if total == 0 || total > (64 << 30) || used > total {
        return None;
    }
    let mut processes = Vec::new();
    while !bytes.is_empty() {
        if processes.len() >= MAX_PROCESSES {
            return None;
        }
        let pid = u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?);
        let state = *bytes.split_off_first()?;
        let len = *bytes.split_off_first()? as usize;
        if !(1..=i32::MAX as u32).contains(&pid)
            || !b"RSDZTtXxKWPI".contains(&state)
            || len > MAX_COMM
        {
            return None;
        }
        let comm = bytes.split_off(..len)?;
        processes.push(ProcessInfo {
            pid: pid.into(),
            name: String::from_utf8_lossy(comm).into_owned(),
            state: char::from(state).to_string(),
        });
    }
    processes.sort_unstable_by_key(|p| p.pid);
    if processes.is_empty() || processes.windows(2).any(|pair| pair[0].pid == pair[1].pid) {
        return None;
    }
    Some(Snapshot {
        memory_limit: Some(total),
        memory_used: Some(used),
        processes,
    })
}

#[cfg(test)]
mod test {
    use super::*;

    fn frame(count: u32) -> Vec<u8> {
        let mut v = vec![];
        v.extend_from_slice(&4096u64.to_le_bytes());
        v.extend_from_slice(&2048u64.to_le_bytes());
        for pid in (1..=count).rev() {
            v.extend_from_slice(&pid.to_le_bytes());
            v.extend_from_slice(b"S\x03a)b");
        }
        v
    }

    #[test]
    fn a_snapshot_is_bounded_and_complete() {
        assert!(decode(&frame(0)).is_none());
        let mut data = frame(1);
        for end in 0..data.len() {
            assert!(decode(&data[..end]).is_none());
        }
        data[21] = 65;
        assert!(decode(&data).is_none());
        data[21] = 3;
        data[20] = 0;
        assert!(decode(&data).is_none());
        data[20] = b'R';
        data[9] = 0xff;
        assert!(decode(&data).is_none());
        let mut duplicate = frame(2);
        duplicate[16] = 1;
        assert!(decode(&duplicate).is_none());
        let full = frame(MAX_PROCESSES as u32);
        let snapshot = decode(&full).expect("maximum process count");
        assert_eq!(
            (
                snapshot.processes[0].pid,
                snapshot.processes[0].name.as_str()
            ),
            (1, "a)b")
        );
        assert!(decode(&frame(MAX_PROCESSES as u32 + 1)).is_none());
    }
}
