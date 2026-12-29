use super::*;

#[test]
fn a_regular_file_or_another_character_device_cannot_select_kvm() -> anyhow::Result<()> {
    assert!(Device::check(tempfile::tempfile()?).is_err());
    let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let null = fs::open("/dev/null", flags, Mode::empty())?;
    assert!(Device::check(null.into()).is_err());
    Ok(())
}

#[test]
fn kvm_requires_room_for_ram_and_two_channels() -> anyhow::Result<()> {
    let (sender, receiver) = UnixStream::pair()?;
    let ram = tempfile::tempfile()?;
    let (mmio, irq) = UnixStream::pair()?;
    let send = |mut socket: &UnixStream, irq: std::os::fd::BorrowedFd<'_>| -> HostResult<()> {
        socket.write_all(b"0")?;
        send_files(socket, 3, &[ram.as_fd(), mmio.as_fd(), irq])
    };
    send(&sender, irq.as_fd())?;
    assert!(Devices::receive(&receiver, 4096).is_err());
    ram.set_len(4096)?;
    send(&sender, ram.as_fd())?;
    assert!(Devices::receive(&receiver, 4096).is_err());
    send(&sender, irq.as_fd())?;
    let devices = Devices::receive(&receiver, 4096)?;
    assert!(devices.v3);
    devices.pass(&sender)?;
    assert!(Devices::receive(&receiver, 4096)?.v3);
    Ok(())
}
