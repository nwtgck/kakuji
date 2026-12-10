#include "kw_emu.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Native transport for kwemu ABI 6. All protocol words are little-endian. */
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "Expected a little-endian host");
_Static_assert(KW_ABI_VERSION == 6, "Expected kwemu ABI 6");
_Static_assert(sizeof(struct kw_regs) == 800, "Unexpected kwemu register snapshot size");

enum {
    PAGE_SIZE = 4096,
    TABLE_ENTRIES = 512,
    PHYSICAL_SIZE = 64 * 1024 * 1024,
    MAX_BUDGET = 250000,
    PTE_VALID = 1 << 0,
    PTE_READ = 1 << 1,
    PTE_WRITE = 1 << 2,
    PTE_EXECUTE = 1 << 3,
    PTE_USER = 1 << 4,
    PTE_ACCESSED = 1 << 6,
    PTE_DIRTY = 1 << 7,
};

static const uint64_t physical_base = UINT64_C(0x80000000);
static const uint64_t user_end = UINT64_C(1) << 48;

struct Machine {
    unsigned char *physical;
    uint64_t next_frame;
    uint64_t free_frame;
    struct kw_cpu *cpu;
    struct kw_regs regs;
    bool initialized;
    bool awaiting_result;
};

int kakuji_sandbox_cpu(void);

static void fail(const char *message)
{
    fprintf(stderr, "Kakuji CPU helper: %s\n", message);
    exit(EXIT_FAILURE);
}

static void read_exact(void *to, size_t count)
{
    if (fread(to, 1, count, stdin) != count)
        fail("Incomplete request");
}

static void write_exact(const void *from, size_t count)
{
    if (fwrite(from, 1, count, stdout) != count)
        fail("Could not write response");
}

static uint64_t take_word(void)
{
    uint64_t value;
    read_exact(&value, sizeof(value));
    return value;
}

static unsigned char *frame(struct Machine *machine, uint64_t address)
{
    if (address < physical_base || address - physical_base >= machine->next_frame ||
        (address & (PAGE_SIZE - 1)) != 0)
        fail("Invalid physical page");
    return machine->physical + (size_t)(address - physical_base);
}

static uint64_t allocate_frame(struct Machine *machine)
{
    uint64_t address = machine->free_frame;
    if (address != 0) {
        memcpy(&machine->free_frame, frame(machine, address), sizeof(address));
    } else {
        if (machine->next_frame == PHYSICAL_SIZE)
            fail("Test physical memory exhausted");
        address = physical_base + machine->next_frame;
        machine->next_frame += PAGE_SIZE;
    }
    memset(frame(machine, address), 0, PAGE_SIZE);
    return address;
}

static uint64_t *leaf(struct Machine *machine, uint64_t address, bool create)
{
    if (address >= user_end || (address & (PAGE_SIZE - 1)) != 0)
        fail("Invalid guest page address");
    uint64_t pa = machine->cpu->pgd;
    for (int level = 3; level > 0; --level) {
        unsigned int index = (address >> (12 + 9 * level)) & (TABLE_ENTRIES - 1);
        uint64_t *table = (uint64_t *)frame(machine, pa);
        if (!(table[index] & PTE_VALID)) {
            if (!create)
                return NULL;
            table[index] = ((allocate_frame(machine) >> 12) << 10) | PTE_VALID;
        }
        pa = (table[index] >> 10) << 12;
    }
    uint64_t *table = (uint64_t *)frame(machine, pa);
    return &table[(address >> 12) & (TABLE_ENTRIES - 1)];
}

static uint64_t pte_permissions(uint64_t permissions)
{
    uint64_t flags = PTE_VALID | PTE_USER | PTE_ACCESSED;
    if (permissions & 1)
        flags |= PTE_READ;
    if (permissions & 2)
        flags |= PTE_WRITE | PTE_READ | PTE_DIRTY;
    if (permissions & 4)
        flags |= PTE_EXECUTE;
    return flags;
}

static void map_page(struct Machine *machine)
{
    uint64_t address = take_word();
    uint64_t permissions = take_word();
    if (permissions == 0 || permissions > 7)
        fail("Invalid guest page permissions");
    uint64_t *pte = leaf(machine, address, true);
    if (*pte & PTE_VALID)
        fail("Guest page already mapped");
    uint64_t physical = allocate_frame(machine);
    read_exact(frame(machine, physical), PAGE_SIZE);
    *pte = ((physical >> 12) << 10) | pte_permissions(permissions);
    kw_flush_tlb_range(machine->cpu, address, address + PAGE_SIZE);
    kw_clear_reservation(machine->cpu);
}

static void change_pages(struct Machine *machine, bool remove)
{
    uint64_t start = take_word();
    uint64_t end = take_word();
    uint64_t permissions = remove ? 0 : take_word();
    if (start >= end || end > user_end || ((start | end) & (PAGE_SIZE - 1)) != 0 ||
        permissions > 7)
        fail("Invalid guest page range");
    for (uint64_t address = start; address < end; address += PAGE_SIZE) {
        uint64_t *pte = leaf(machine, address, false);
        if (!pte || !(*pte & PTE_VALID))
            continue;
        if (remove) {
            uint64_t physical = (*pte >> 10) << 12;
            memcpy(frame(machine, physical), &machine->free_frame, sizeof(physical));
            machine->free_frame = physical;
            *pte = 0;
        } else {
            *pte = ((*pte >> 10) << 10) | pte_permissions(permissions);
        }
    }
    kw_flush_tlb_range(machine->cpu, start, end);
    kw_clear_reservation(machine->cpu);
}

static void read_page(struct Machine *machine)
{
    uint64_t *pte = leaf(machine, take_word(), false);
    uint64_t present = pte && (*pte & PTE_VALID);
    write_exact(&present, sizeof(present));
    if (present)
        write_exact(frame(machine, (*pte >> 10) << 12), PAGE_SIZE);
}

static void write_page(struct Machine *machine)
{
    uint64_t address = take_word();
    uint64_t offset = take_word();
    uint64_t count = take_word();
    uint64_t *pte = leaf(machine, address, false);
    if (!pte || !(*pte & PTE_VALID) || !(*pte & PTE_WRITE) || offset >= PAGE_SIZE ||
        count > PAGE_SIZE - offset)
        fail("Invalid write to a resident guest page");
    read_exact(frame(machine, (*pte >> 10) << 12) + offset, (size_t)count);
    kw_flush_tlb_range(machine->cpu, address, address + PAGE_SIZE);
    kw_clear_reservation(machine->cpu);
}

static void run(struct Machine *machine)
{
    uint64_t budget = take_word();
    if (!machine->initialized || machine->awaiting_result || budget == 0 || budget > MAX_BUDGET)
        fail("Invalid CPU resume request");
    machine->cpu->budget = budget;
    uint32_t kind = kw_run(machine->cpu, &machine->regs);
    machine->awaiting_result = kind == KW_EV_SYSCALL;
    const struct kw_event event = machine->cpu->ev;
    const struct kw_regs *regs = &machine->regs;
    uint64_t response[] = {
        kind, event.access, event.addr, event.insn, machine->cpu->icount,
        regs->pc, regs->sp,
    };
    write_exact(response, sizeof(response));
    write_exact(regs->x, sizeof(regs->x));
}

static void reset_machine(struct Machine *machine)
{
    machine->next_frame = 0;
    machine->free_frame = 0;
    machine->regs = (struct kw_regs){0};
    machine->initialized = false;
    machine->awaiting_result = false;
    kw_cpu_init(machine->cpu);
    machine->cpu->phys_base = (uintptr_t)machine->physical - physical_base;
    kw_set_pgd(machine->cpu, allocate_frame(machine));
    /* The guest Linux AT_HWCAP exposes AArch64 FP and Advanced SIMD. */
    kw_set_isa(machine->cpu, 0);
}

int main(void)
{
    struct Machine machine = {0};
    machine.physical = aligned_alloc(PAGE_SIZE, PHYSICAL_SIZE);
    machine.cpu = malloc(KW_CPU_SIZE);
    if (!machine.physical || !machine.cpu)
        fail("Could not allocate CPU state");
    if (kw_abi_version() != KW_ABI_VERSION)
        fail("Mismatched kwemu ABI");
    reset_machine(&machine);

    char input_buffer[8192], output_buffer[8192];
    if (setvbuf(stdin, input_buffer, _IOFBF, sizeof(input_buffer)) != 0 ||
        setvbuf(stdout, output_buffer, _IOFBF, sizeof(output_buffer)) != 0)
        fail("Could not set up CPU protocol buffers");
    if (kakuji_sandbox_cpu() != 0) {
        perror("Applying Kakuji CPU isolation");
        return EXIT_FAILURE;
    }
    if (putchar('K') == EOF || fflush(stdout) != 0)
        fail("Could not announce CPU readiness");

    int command;
    while ((command = getchar()) != 'Q' && command != EOF) {
        switch (command) {
        case 'I':
            if (machine.initialized)
                reset_machine(&machine);
            machine.regs.pc = take_word();
            machine.regs.sp = take_word();
            machine.initialized = true;
            break;
        case 'G':
            if (!machine.awaiting_result)
                fail("Register snapshot requires a syscall stop");
            write_exact(&machine.regs, sizeof(machine.regs));
            break;
        case 'F': {
            if (machine.initialized)
                fail("Cannot restore a fork snapshot into an initialized CPU");
            uint64_t child_sp = take_word();
            read_exact(&machine.regs, sizeof(machine.regs));
            if (child_sp != 0)
                machine.regs.sp = child_sp;
            machine.regs.x[0] = 0;
            machine.initialized = true;
            break;
        }
        case 'M':
            map_page(&machine);
            break;
        case 'P':
            read_page(&machine);
            break;
        case 'W':
            write_page(&machine);
            break;
        case 'U':
            change_pages(&machine, true);
            break;
        case 'T':
            change_pages(&machine, false);
            break;
        case 'R':
            run(&machine);
            break;
        case 'S':
            if (!machine.awaiting_result)
                fail("No guest syscall to resume");
            machine.regs.x[0] = take_word();
            kw_clear_reservation(machine.cpu);
            machine.awaiting_result = false;
            break;
        default:
            fail("Unknown CPU probe request");
        }
        if (fflush(stdout) != 0)
            fail("Could not flush response");
    }
    if (ferror(stdin))
        fail("Could not read request");
    free(machine.cpu);
    free(machine.physical);
    return EXIT_SUCCESS;
}
