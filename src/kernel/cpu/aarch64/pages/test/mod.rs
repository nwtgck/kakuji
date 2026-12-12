use super::super::{Engine, Interpreter, READ, Registers};
use super::{PAGE, WRITE, cache_slot};
use crate::guest::memory_budget::MemoryBudget;

#[test]
fn collisions_preserve_protection_and_release_reused_pages() -> anyhow::Result<()> {
    let size = PAGE as u64;
    let first = size;
    let second = 512 * size;
    let third = 1027 * size;
    assert_eq!(cache_slot(first), cache_slot(second));
    assert_eq!(cache_slot(first), cache_slot(third));
    let budget = MemoryBudget::new(2 * size);
    let mut cpu = Interpreter::new();
    cpu.map_managed(first, READ | WRITE, budget.allocate(&[1; PAGE])?)?;
    cpu.map_managed(second, READ | WRITE, budget.allocate(&[2; PAGE])?)?;
    cpu.write_page(first, 0, &[7])?;
    cpu.write_page(second, 0, &[8])?;
    cpu.protect(first..second + size, READ)?;
    assert!(cpu.write_page(second, 0, &[9]).is_err());
    assert!(cpu.write_page(first, 0, &[9]).is_err());
    assert_eq!(cpu.read_page(first)?[0], 7);

    // Reuse the evicted page's index before evicting the first page again.
    cpu.unmap(second..second + size)?;
    assert_eq!(budget.used(), size);
    cpu.map_managed(third, READ | WRITE, budget.allocate(&[3; PAGE])?)?;
    assert_eq!(cpu.read_page(third)?[0], 3);
    assert!(cpu.read_page(second).is_err());
    assert_eq!(cpu.read_page(first)?[0], 7);
    cpu.unmap(first..first + size)?;
    assert_eq!(budget.used(), size);
    assert!(cpu.read_page(first).is_err());
    assert_eq!(cpu.read_page(third)?[0], 3);
    cpu.reset(&Registers::new(0, 0))?;
    assert_eq!(budget.used(), 0);
    assert!(cpu.read_page(third).is_err());
    Ok(())
}

#[test]
fn evicted_shared_page_retries_copy_on_write_after_budget_is_freed() -> anyhow::Result<()> {
    let size = PAGE as u64;
    let first = size;
    let second = 512 * size;
    assert_eq!(cache_slot(first), cache_slot(second));
    let budget = MemoryBudget::new(2 * size);
    let mut cpu = Interpreter::new();
    cpu.map_managed(first, READ | WRITE, budget.allocate(&[1; PAGE])?)?;
    cpu.map_managed(second, READ | WRITE, budget.allocate(&[2; PAGE])?)?;
    let snapshot = cpu.managed_page(first).expect("mapped page");
    assert_eq!(cpu.read_page(second)?[0], 2);
    assert!(cpu.write_page(first, 0, &[3]).is_err());
    assert_eq!(cpu.read_page(first)?[0], 1);
    assert_eq!(budget.used(), 2 * size);
    cpu.unmap(second..second + size)?;
    cpu.write_page(first, 0, &[3])?;
    assert_eq!(cpu.read_page(first)?[0], 3);
    assert_eq!(snapshot.bytes()[0], 1);
    assert_eq!(budget.used(), 2 * size);
    drop(snapshot);
    assert_eq!(budget.used(), size);
    Ok(())
}
