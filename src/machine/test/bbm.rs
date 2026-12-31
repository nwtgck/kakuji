use super::*;

const PAGE: u64 = 4096;
const BASE: u64 = RAM + (2 << 20);
const BLOCK: u64 = BASE | PTE_AF | (1 << 6) | 1;
const TABLE: u64 = RAM + 0x3000 + 3;
const READ_ONLY: u64 = 1 << 7;
const UXN: u64 = 1 << 54;

// Publish complete descriptors from the guest's page tables. Neither a
// descriptor write nor installing a new table implies an intermediate TLBI.
fn descriptor(c: &mut Interpreter, offset: usize, entry: u64) {
    c.bytes.write(offset, &entry.to_le_bytes()).unwrap();
}

fn block() -> Interpreter {
    let mut c = mapped_cpu();
    descriptor(&mut c, 0x2000, BLOCK);
    for i in 0..512 {
        descriptor(&mut c, 0x3000 + 8 * i, BLOCK + i as u64 * PAGE + 2);
    }
    c
}

#[test]
fn splitting_and_merging_keep_whole_translations_until_tlbi() {
    let mut c = block();
    c.store(0, &[1]).unwrap();
    c.store(511 * PAGE, &[9]).unwrap();
    descriptor(&mut c, 0x2000, TABLE);
    assert_eq!(c.load_bytes::<1>(511 * PAGE).unwrap(), [9]);
    let other = 2 << 20;
    descriptor(&mut c, 0x3000, BLOCK + other + 2 | READ_ONLY);
    // An old writable entry must never combine with the new frame.
    assert!(matches!(
        c.store(0, &[2]),
        Ok(()) | Err(Stop::Fault(0, Access::Write, 15))
    ));
    c.privileged(0xd5088320, 0).unwrap(); // TLBI VAE1IS, x0
    assert_eq!(c.load_bytes::<1>(0).unwrap(), [0]);
    assert!(matches!(
        c.store(0, &[3]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    descriptor(&mut c, 0x3000, BLOCK + 2);
    descriptor(&mut c, 0x2000, BLOCK);
    c.privileged(0xd508871f, 0).unwrap(); // TLBI VMALLE1
    assert!(matches!(c.load_bytes::<1>(0).unwrap(), [1] | [2]));
    c.store(0, &[4]).unwrap();
    assert_eq!(c.load_bytes::<1>(0).unwrap(), [4]);
    assert_eq!(c.load_bytes::<1>(511 * PAGE).unwrap(), [9]);
}

#[cfg(not(kakuji_probe))]
#[test]
fn split_aliases_observe_patches_and_revoke_cached_execution() {
    let mut c = block();
    let mut code = batch::Code::new();
    let mut run = |c: &mut Interpreter| {
        c.regs.pc = 0;
        assert_eq!(c.advance(&mut code, 1).unwrap(), 1);
        c.regs.x[0]
    };
    install(&mut c, 0, 0xd2800020); // mov x0, #1
    assert_eq!(run(&mut c), 1);
    descriptor(&mut c, 0x2000, TABLE);
    descriptor(&mut c, 0x3000, BLOCK + 2 | READ_ONLY);
    descriptor(&mut c, 0x3008, BLOCK + 2 | UXN);
    c.privileged(0xd508871f, 0).unwrap();
    assert!(matches!(
        c.store(0, &[0]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    assert!(matches!(
        c.fetch(PAGE),
        Err(Stop::Fault(PAGE, Access::Execute, 15))
    ));
    install(&mut c, PAGE, 0xd2800040); // mov x0, #2 via the writable alias
    assert_eq!(run(&mut c), 2);
    descriptor(&mut c, 0x3000, BLOCK + 2 | READ_ONLY | UXN);
    c.privileged(0xd508871f, 0).unwrap();
    assert!(matches!(
        c.fetch(0),
        Err(Stop::Fault(0, Access::Execute, 15))
    ));
}

#[test]
fn split_respects_inherited_permissions() {
    let mut c = block();
    c.store(0, &[1]).unwrap();
    c.fetch(0).unwrap();
    descriptor(&mut c, 0x2000, TABLE | (1 << 59) | (1 << 60));
    descriptor(&mut c, 0x1000, RAM + 0x2000 + 3 | (1 << 62));
    c.privileged(0xd508871f, 0).unwrap();
    for user in [true, false] {
        c.sys.user = user;
        assert_eq!(c.load_bytes::<1>(0).unwrap(), [1]);
        assert!(matches!(
            c.store(0, &[2]),
            Err(Stop::Fault(0, Access::Write, 15))
        ));
        assert!(matches!(
            c.fetch(0),
            Err(Stop::Fault(0, Access::Execute, 15))
        ));
    }
    descriptor(&mut c, 0x2000, TABLE | (1 << 61));
    descriptor(&mut c, 0x3000, BLOCK + 2 | READ_ONLY);
    c.privileged(0xd508871f, 0).unwrap();
    c.fetch(0).unwrap();
    c.sys.user = true;
    c.fetch(0).unwrap();
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Read),
        Err(Stop::Fault(0, Access::Read, 15))
    ));
}

#[test]
fn execute_only_leaf_does_not_grant_data_access() {
    let mut c = mapped_cpu();
    // Linux PAGE_EXECONLY has PXN and AP[2:1] = 10, with UXN clear.
    set_leaf(&mut c, PTE_AF | READ_ONLY | (1 << 53));
    c.fetch(0).unwrap();
    assert!(matches!(
        c.load_bytes::<1>(0),
        Err(Stop::Fault(0, Access::Read, 15))
    ));
    assert!(matches!(
        c.store(0, &[1]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    c.sys.user = false;
    assert!(matches!(
        c.fetch(0),
        Err(Stop::Fault(0, Access::Execute, 15))
    ));
    c.load_bytes::<1>(0).unwrap();
}

#[test]
fn each_table_execute_restriction_targets_one_level() {
    let mut c = block();
    descriptor(&mut c, 0x3000, BLOCK + 2 | READ_ONLY);
    for (bit, denied_user) in [(59, false), (60, true)] {
        descriptor(&mut c, 0x2000, TABLE | (1 << bit));
        c.privileged(0xd508871f, 0).unwrap();
        c.sys.user = !denied_user;
        c.fetch(0).unwrap();
        c.sys.user = denied_user;
        c.load_bytes::<1>(0).unwrap();
        assert!(matches!(
            c.fetch(0),
            Err(Stop::Fault(0, Access::Execute, 15))
        ));
    }
}

#[test]
fn wxn_uses_effective_write_access_but_implicit_pxn_uses_the_leaf() {
    let mut c = block();
    c.fetch(0).unwrap();
    c.sys.user = false;
    assert!(matches!(
        c.fetch(0),
        Err(Stop::Fault(0, Access::Execute, 14))
    ));
    c.regs.x[0] = c.sys.sctlr | (1 << 19);
    c.privileged(0xd5181000, 0).unwrap(); // MSR SCTLR_EL1, x0
    c.sys.user = true;
    assert!(matches!(
        c.fetch(0),
        Err(Stop::Fault(0, Access::Execute, 14))
    ));
    descriptor(&mut c, 0x2000, TABLE | (1 << 62));
    c.privileged(0xd508871f, 0).unwrap();
    c.fetch(0).unwrap();
    c.sys.user = false;
    assert!(matches!(
        c.fetch(0),
        Err(Stop::Fault(0, Access::Execute, 15))
    ));
}

#[test]
fn folding_and_unfolding_do_not_leak_permissions_across_the_group() {
    let mut c = block();
    descriptor(&mut c, 0x2000, TABLE);
    c.store(PAGE - 1, &[1, 2]).unwrap();
    for i in 0..16 {
        let leaf = BLOCK + i as u64 * PAGE + 2;
        descriptor(&mut c, 0x3000 + i * 8, leaf | (1 << 52) | READ_ONLY);
    }
    c.privileged(0xd508871f, 0).unwrap();
    assert!(matches!(
        c.store(0, &[3]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    for i in 0..16 {
        let leaf = BLOCK + i as u64 * PAGE + 2;
        let mask = if i == 1 { READ_ONLY } else { 0 };
        descriptor(&mut c, 0x3000 + i * 8, leaf | mask);
    }
    c.privileged(0xd508871f, 0).unwrap();
    assert!(matches!(
        c.store(PAGE - 1, &[3, 4]),
        Err(Stop::Fault(PAGE, Access::Write, 15))
    ));
    assert_eq!(c.load_bytes::<2>(PAGE - 1).unwrap(), [1, 2]);
    c.store(0, &[5]).unwrap();
    assert_eq!(c.load_bytes::<1>(0).unwrap(), [5]);
}
