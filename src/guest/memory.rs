#![forbid(unsafe_code)]

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("Guest address {0:#x} is out of bounds")]
pub struct KernelMemoryError(pub u64);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EarlyKernelError {
    #[error(transparent)]
    Memory(#[from] KernelMemoryError),
    #[error("Linux reached a BUG instruction during early boot")]
    Bug,
    #[error("The early memblock region table ran out of space before resizing was enabled")]
    MemblockResizeBeforeEnabled,
}

fn read_bytes<const N: usize>(memory: &[u8], address: u64) -> Result<[u8; N], KernelMemoryError> {
    let offset = usize::try_from(address).map_err(|_| KernelMemoryError(address))?;
    memory
        .get(offset..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or(KernelMemoryError(address))
}

#[inline]
pub fn read_byte(memory: &[u8], address: u64) -> Result<u64, KernelMemoryError> {
    Ok(u64::from(u8::from_le_bytes(read_bytes(memory, address)?)))
}

#[inline]
pub fn read_u16(memory: &[u8], address: u64) -> Result<u64, KernelMemoryError> {
    Ok(u64::from(u16::from_le_bytes(read_bytes(memory, address)?)))
}

#[inline]
pub fn read_u32(memory: &[u8], address: u64) -> Result<u64, KernelMemoryError> {
    Ok(u64::from(u32::from_le_bytes(read_bytes(memory, address)?)))
}

#[inline]
pub fn read_u64(memory: &[u8], address: u64) -> Result<u64, KernelMemoryError> {
    Ok(u64::from_le_bytes(read_bytes(memory, address)?))
}

fn write_bytes<const N: usize>(
    memory: &mut [u8],
    address: u64,
    value: [u8; N],
) -> Result<(), KernelMemoryError> {
    let offset = usize::try_from(address).map_err(|_| KernelMemoryError(address))?;
    let bytes = memory
        .get_mut(offset..)
        .and_then(|tail| tail.first_chunk_mut())
        .ok_or(KernelMemoryError(address))?;
    *bytes = value;
    Ok(())
}

#[inline]
pub fn write_u64(memory: &mut [u8], address: u64, value: u64) -> Result<(), KernelMemoryError> {
    write_bytes(memory, address, value.to_le_bytes())
}

#[inline]
pub fn write_u32(memory: &mut [u8], address: u64, value: u32) -> Result<(), KernelMemoryError> {
    write_bytes(memory, address, value.to_le_bytes())
}

#[inline]
pub fn write_u16(memory: &mut [u8], address: u64, value: u16) -> Result<(), KernelMemoryError> {
    write_bytes(memory, address, value.to_le_bytes())
}

#[inline]
pub fn write_byte(memory: &mut [u8], address: u64, value: u8) -> Result<(), KernelMemoryError> {
    write_bytes(memory, address, [value])
}

pub fn move_bytes(
    memory: &mut [u8],
    destination: u64,
    source: u64,
    size: u64,
) -> Result<(), KernelMemoryError> {
    let size = usize::try_from(size).map_err(|_| KernelMemoryError(source))?;
    let from = usize::try_from(source).map_err(|_| KernelMemoryError(source))?;
    let to = usize::try_from(destination).map_err(|_| KernelMemoryError(destination))?;
    let end = from
        .checked_add(size)
        .filter(|&end| end <= memory.len())
        .ok_or(KernelMemoryError(source))?;
    to.checked_add(size)
        .filter(|&end| end <= memory.len())
        .ok_or(KernelMemoryError(destination))?;
    memory.copy_within(from..end, to);
    Ok(())
}

pub fn check_guest_frame(
    memory: &[u8],
    address: u64,
    size: usize,
) -> Result<(), KernelMemoryError> {
    let offset = usize::try_from(address).map_err(|_| KernelMemoryError(address))?;
    memory
        .get(offset..)
        .and_then(|tail| tail.get(..size))
        .ok_or(KernelMemoryError(address))?;
    Ok(())
}

pub fn read_c_string(memory: &[u8], address: u64) -> Result<&[u8], KernelMemoryError> {
    let offset = usize::try_from(address).map_err(|_| KernelMemoryError(address))?;
    let tail = memory.get(offset..).ok_or(KernelMemoryError(address))?;
    let end = tail
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(KernelMemoryError(address))?;
    Ok(&tail[..end])
}

pub fn compare_guest_bytes(
    memory: &[u8],
    left: u64,
    right: u64,
    size: u64,
) -> Result<u64, KernelMemoryError> {
    let range = |address| {
        let offset = usize::try_from(address).map_err(|_| KernelMemoryError(address))?;
        let length = usize::try_from(size).map_err(|_| KernelMemoryError(address))?;
        memory
            .get(offset..)
            .and_then(|tail| tail.get(..length))
            .ok_or(KernelMemoryError(address))
    };
    Ok(u64::from(range(left)? != range(right)?))
}

pub fn fill_guest_bytes(
    memory: &mut [u8],
    address: u64,
    bytes: u64,
    value: u8,
) -> Result<(), KernelMemoryError> {
    let offset = usize::try_from(address).map_err(|_| KernelMemoryError(address))?;
    let len = usize::try_from(bytes).map_err(|_| KernelMemoryError(address))?;
    let target = memory
        .get_mut(offset..)
        .and_then(|tail| tail.get_mut(..len))
        .ok_or(KernelMemoryError(address))?;
    target.fill(value);
    Ok(())
}
