use rustix::io::{Errno, Result};
use rustix::termios::{ControlModes, InputModes, LocalModes, OutputModes, Termios};

// The left columns are the Linux AArch64 kernel's termios values.
const INPUT: &[(u32, InputModes)] = &[
    (0x0001, InputModes::IGNBRK),
    (0x0002, InputModes::BRKINT),
    (0x0004, InputModes::IGNPAR),
    (0x0008, InputModes::PARMRK),
    (0x0010, InputModes::INPCK),
    (0x0020, InputModes::ISTRIP),
    (0x0040, InputModes::INLCR),
    (0x0080, InputModes::IGNCR),
    (0x0100, InputModes::ICRNL),
    (0x0400, InputModes::IXON),
    (0x0800, InputModes::IXANY),
    (0x1000, InputModes::IXOFF),
    (0x2000, InputModes::IMAXBEL),
    (0x4000, InputModes::IUTF8),
];
const OUTPUT: &[(u32, OutputModes)] = &[
    (0x01, OutputModes::OPOST),
    (0x04, OutputModes::ONLCR),
    (0x08, OutputModes::OCRNL),
    (0x10, OutputModes::ONOCR),
    (0x20, OutputModes::ONLRET),
    (0x40, OutputModes::OFILL),
    (0x80, OutputModes::OFDEL),
];
const CONTROL: &[(u32, ControlModes)] = &[
    (0x0040, ControlModes::CSTOPB),
    (0x0080, ControlModes::CREAD),
    (0x0100, ControlModes::PARENB),
    (0x0200, ControlModes::PARODD),
    (0x0400, ControlModes::HUPCL),
    (0x0800, ControlModes::CLOCAL),
    (0x8000_0000, ControlModes::CRTSCTS),
];
const CHARACTER_SIZES: [ControlModes; 4] = [
    ControlModes::CS5,
    ControlModes::CS6,
    ControlModes::CS7,
    ControlModes::CS8,
];
const LOCAL: &[(u32, LocalModes)] = &[
    (0x00001, LocalModes::ISIG),
    (0x00002, LocalModes::ICANON),
    (0x00008, LocalModes::ECHO),
    (0x00010, LocalModes::ECHOE),
    (0x00020, LocalModes::ECHOK),
    (0x00040, LocalModes::ECHONL),
    (0x00080, LocalModes::NOFLSH),
    (0x00100, LocalModes::TOSTOP),
    (0x00200, LocalModes::ECHOCTL),
    (0x00400, LocalModes::ECHOPRT),
    (0x00800, LocalModes::ECHOKE),
    (0x01000, LocalModes::FLUSHO),
    (0x04000, LocalModes::PENDIN),
    (0x08000, LocalModes::IEXTEN),
    (0x10000, LocalModes::EXTPROC),
];
const SPEED_MASK: u32 = 0x100f;
const SPEEDS: [u32; 31] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
    115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000,
    3000000, 3500000, 4000000,
];

fn encode<T: Copy>(map: &[(u32, T)], contains: impl Fn(T) -> bool) -> u32 {
    map.iter()
        .filter_map(|&(guest, host)| contains(host).then_some(guest))
        .fold(0, |bits, flag| bits | flag)
}

fn apply<T: Copy>(bits: u32, map: &[(u32, T)], mut set: impl FnMut(T, bool)) {
    for &(guest, host) in map {
        set(host, bits & guest != 0);
    }
}

fn speed_code(speed: u32) -> u32 {
    let index = SPEEDS.iter().position(|&rate| rate == speed).unwrap_or(15) as u32;
    if index < 16 {
        index
    } else {
        0x1000 | (index - 15)
    }
}

fn speed_rate(code: u32) -> Result<u32> {
    let index = match code {
        0..=15 => code,
        0x1001..=0x100f => 15 + (code & 0xf),
        _ => return Err(Errno::INVAL),
    };
    Ok(SPEEDS[index as usize])
}

pub(super) fn linux_flags(terminal: &Termios) -> [u32; 4] {
    let control = terminal.control_modes;
    let size = CHARACTER_SIZES
        .iter()
        .position(|&bits| control.intersection(ControlModes::CSIZE) == bits)
        .unwrap_or(3) as u32;
    let output_speed = terminal.output_speed();
    let input_speed = terminal.input_speed();
    let input_code = if input_speed == output_speed {
        0
    } else {
        speed_code(input_speed)
    };
    [
        encode(INPUT, |flag| terminal.input_modes.contains(flag)),
        encode(OUTPUT, |flag| terminal.output_modes.contains(flag)),
        encode(CONTROL, |flag| control.contains(flag))
            | (size << 4)
            | speed_code(output_speed)
            | (input_code << 16),
        encode(LOCAL, |flag| terminal.local_modes.contains(flag)),
    ]
}

pub(super) fn apply_linux_flags(
    terminal: &mut Termios,
    [input, output, control, local]: [u32; 4],
) -> Result<()> {
    apply(input, INPUT, |flag, enabled| {
        terminal.input_modes.set(flag, enabled)
    });
    apply(output, OUTPUT, |flag, enabled| {
        terminal.output_modes.set(flag, enabled)
    });
    apply(control, CONTROL, |flag, enabled| {
        terminal.control_modes.set(flag, enabled)
    });
    terminal.control_modes.remove(ControlModes::CSIZE);
    terminal
        .control_modes
        .insert(CHARACTER_SIZES[((control >> 4) & 3) as usize]);
    apply(local, LOCAL, |flag, enabled| {
        terminal.local_modes.set(flag, enabled)
    });
    let output_speed = speed_rate(control & SPEED_MASK)?;
    let input_code = (control >> 16) & SPEED_MASK;
    terminal.set_output_speed(output_speed)?;
    terminal.set_input_speed(if input_code == 0 {
        output_speed
    } else {
        speed_rate(input_code)?
    })?;
    Ok(())
}

#[test]
fn known_linux_terminal_modes_round_trip() -> anyhow::Result<()> {
    let pty = portable_pty::native_pty_system().openpty(Default::default())?;
    let path = pty.master.tty_name().expect("Unix PTY path");
    let slave = std::fs::File::open(path)?;
    let mut terminal = rustix::termios::tcgetattr(&slave)?;
    let flags = [0x4500, 0x05, 0x00bf, 0x820b];
    apply_linux_flags(&mut terminal, flags)?;
    assert_eq!(linux_flags(&terminal), flags);
    Ok(())
}
