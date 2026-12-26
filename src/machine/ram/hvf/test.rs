use super::*;

const PAGE: usize = 16 * 1024;

// Exercise the production sparse memory logic on hosts without HVF.
// Check Applevisor's absolute-address convention at each copy.
struct Region {
    address: u64,
    data: Vec<u8>,
    refuse_unmap: bool,
}

impl Mapping for Region {
    type Vm = bool;

    fn create(refuse_map: &bool, address: u64, size: usize) -> Result<Self, Stop> {
        assert!(address.is_multiple_of(REGION as u64));
        assert!(size.is_multiple_of(PAGE));
        if *refuse_map {
            return Err(Stop::Mapping(std::io::Error::other("map")));
        }
        Ok(Self {
            address,
            data: vec![0; size],
            refuse_unmap: false,
        })
    }

    fn read(&self, address: u64, data: &mut [u8]) -> Result<(), Stop> {
        let offset = (address - self.address) as usize;
        data.copy_from_slice(&self.data[offset..offset + data.len()]);
        Ok(())
    }

    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Stop> {
        let offset = (address - self.address) as usize;
        self.data[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn unmap(&mut self) -> Result<(), Stop> {
        if self.refuse_unmap {
            return Err(Stop::Mapping(std::io::Error::other("unmap")));
        }
        Ok(())
    }
}

#[test]
fn cpu_only_retries_new_ram_faults_and_dma_reads_do_not_populate_holes() {
    let len = 4 * REGION + PAGE;
    let mut ram = Sparse::<Region>::new(false, len);
    for address in [0, RAM - 1, RAM + len as u64, u64::MAX] {
        assert!(!ram.fault(address).unwrap());
    }
    let mut data = [0xff; 4];
    ram.read(REGION - 2, &mut data).unwrap();
    assert_eq!(data, [0; 4]);
    assert!(ram.slots.iter().all(Option::is_none));
    assert!(ram.fault(RAM + len as u64 - 1).unwrap());
    assert!(!ram.fault(RAM + (4 * REGION) as u64).unwrap());
    assert_eq!(ram.slots[4].as_ref().unwrap().data.len(), PAGE);
    assert_eq!(ram.slots.iter().flatten().count(), 1);
    ram.write(len - 2, &[8, 9]).unwrap();
    assert!(ram.write(len - 2, &[1, 2, 3]).is_err());
    assert!(ram.write(usize::MAX, &[1]).is_err());
    assert!(ram.read(len, &mut data).is_err());
    ram.read(len - 4, &mut data).unwrap();
    assert_eq!(data, [0, 0, 8, 9]);
}

#[test]
fn boot_writes_and_dma_span_regions_and_balloon_only_drops_whole_mappings() {
    let len = 3 * REGION + PAGE;
    let mut ram = Sparse::<Region>::new(false, len);
    let payload: Vec<_> = (0..len).map(|n| (n % 253 + 1) as u8).collect();
    ram.write(0, &payload).unwrap();
    assert!(!ram.fault(RAM).unwrap());
    assert_eq!(ram.slots.iter().flatten().count(), 4);
    let mut copy = vec![0xff; len];
    ram.read(0, &mut copy).unwrap();
    assert_eq!(copy, payload);
    ram.release(PAGE..3 * REGION - PAGE).unwrap();
    assert!(ram.slots[1].is_none());
    assert_eq!(ram.slots.iter().flatten().count(), 3);
    ram.read(0, &mut copy).unwrap();
    assert_eq!(copy[..REGION], payload[..REGION]);
    assert_eq!(copy[2 * REGION..], payload[2 * REGION..]);
    assert!(copy[REGION..2 * REGION].iter().all(|&b| b == 0));
    assert!(ram.fault(RAM + REGION as u64).unwrap());
    let mut reused = [0xff; 4];
    ram.read(REGION, &mut reused).unwrap();
    assert_eq!(reused, [0; 4]);
    ram.release(0..len).unwrap();
    assert!(ram.slots.iter().all(Option::is_none));
}

#[test]
fn mapping_failures_cannot_install_or_drop_a_region() {
    let mut ram = Sparse::<Region>::new(true, REGION);
    assert!(matches!(ram.fault(RAM), Err(Stop::Mapping(_))));
    assert!(ram.slots[0].is_none());
    ram.vm = false;
    ram.write(0, &[7]).unwrap();
    ram.slots[0].as_mut().unwrap().refuse_unmap = true;
    assert!(matches!(ram.release(0..REGION), Err(Stop::Mapping(_))));
    assert!(ram.slots[0].is_some());
}
