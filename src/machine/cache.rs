//! Private, bounded CPU caches. Never cache a host pointer or bypass
//! translation on an instruction fetch, even for a previously decoded word.
use super::*;

const PAGES: usize = 1024;
const WORDS: usize = 4096;
// A virtual page number leaves twelve offset bits free. Use one to
// distinguish EL0 from EL1 and the rest for a nonzero generation.
const USER_BIT: u64 = (PAGE_MASK + 1) / 2;
const _: () = assert!(PAGES.is_power_of_two());

#[derive(Clone, Copy)]
struct Page {
    tag: u64,
    frame: GuestPhysicalAddress,
}

impl Page {
    // A zero tag never matches, even when the translated frame is address zero.
    const INVALID: Self = Self {
        tag: 0,
        frame: GuestPhysicalAddress::from_raw(0),
    };

    #[inline(always)]
    fn physical_address(self, va: GuestVirtualAddress) -> GuestPhysicalAddress {
        GuestPhysicalAddress::from_raw(self.frame.as_raw() | (va.as_raw() & PAGE_MASK))
    }
}

pub(super) struct Cache {
    generation: u64,
    translations: Box<[[Page; PAGES]; 3]>,
    instructions: Box<[Option<(u32, Op)>]>,
}

impl Cache {
    pub fn new() -> Self {
        Self {
            generation: 1,
            translations: Box::new([[Page::INVALID; PAGES]; 3]),
            instructions: vec![None; if cfg!(no_decode_cache) { 0 } else { WORDS }]
                .into_boxed_slice(),
        }
    }

    pub fn clear_pages(&mut self) {
        self.generation += 1;
        if self.generation == USER_BIT {
            // Clear every access class before reusing a tag. Zero is invalid
            // even at EL1 with the MMU off and an address in page zero.
            self.translations.fill([Page::INVALID; PAGES]);
            self.generation = 1;
        }
    }

    pub fn user_op(&mut self, word: u32) -> Op {
        if cfg!(no_decode_cache) {
            return decode(word);
        }
        let index = word.wrapping_mul(0x9e37_79b9) >> (32 - WORDS.trailing_zeros());
        let slot = &mut self.instructions[index as usize];
        if let Some((previous, op)) = *slot
            && previous == word
        {
            return op;
        }
        let op = decode(word);
        *slot = Some((word, op));
        op
    }
}

impl Interpreter {
    #[inline(always)]
    fn page_key(&self, va: GuestVirtualAddress) -> (u64, usize) {
        let va = va.as_raw();
        let tag = (va & !PAGE_MASK) | self.cache.generation | (u64::from(self.sys.user) * USER_BIT);
        (tag, (va >> 12) as usize & (PAGES - 1))
    }

    // A speculative access must not walk the tables: doing so can update
    // an access flag before the corresponding guest instruction retires.
    #[cfg(not(kakuji_probe))]
    #[inline(always)]
    pub(super) fn cached_page_hit(
        &self,
        va: GuestVirtualAddress,
        access: Access,
    ) -> Option<GuestPhysicalAddress> {
        let (tag, index) = self.page_key(va);
        let page = self.cache.translations[access as usize][index];
        (page.tag == tag).then_some(page.physical_address(va))
    }

    #[inline(always)]
    pub(super) fn cached_page(
        &mut self,
        va: GuestVirtualAddress,
        access: Access,
    ) -> Result<GuestPhysicalAddress, Stop> {
        if cfg!(no_page_cache) {
            return self.walk(va, access);
        }
        // Reads, writes and instruction fetches have independent permissions
        // and working sets. None can grant or evict another class's entry.
        let (tag, index) = self.page_key(va);
        let page = self.cache.translations[access as usize][index];
        if page.tag == tag {
            return Ok(page.physical_address(va));
        }
        let pa = self.walk(va, access)?;
        self.cache.translations[access as usize][index] = Page {
            tag,
            frame: pa.frame(),
        };
        Ok(pa)
    }
}
