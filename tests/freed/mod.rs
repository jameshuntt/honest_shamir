//! An allocator for tests that looks at every block when it is given back, and counts the blocks
//! that still hold the marker. A secret that was zeroized before it was freed is not counted.
//!
//! Only what the watching thread frees is looked at: another test may free a buffer that is no
//! secret, with the marker in it, at the same time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// Eight bytes that do not occur by accident.
pub const MARK: [u8; 8] = [0xA7, 0x5C, 0xE3, 0x91, 0xD6, 0x3B, 0xF8, 0x4D];

struct Watching;
thread_local! {
    // Without a destructor and with a constant start, so using them allocates nothing.
    static ON: Cell<bool> = const { Cell::new(false) };
    static FOUND: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that every byte may be read when the block comes back, also one that the
        // program never wrote.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // A value with padding that was moved into a block leaves the padding uninitialized for the
        // language, though not for the machine. Miri tells the two apart, so there only blocks of bytes
        // are looked at, which is where a secret is.
        if ON.with(Cell::get) && (!cfg!(miri) || layout.align() == 1) {
            // SAFETY: the block is live until the call below, and it was allocated zeroed.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if bytes.windows(MARK.len()).any(|w| w == MARK) {
                FOUND.with(|n| n.set(n.get() + 1));
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
    // `realloc` is left to the default: a new block, a copy, and `dealloc` of the old one.
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// Runs `work` and returns how many blocks were freed with the marker in them.
pub fn freed_with_the_mark(work: impl FnOnce()) -> usize {
    FOUND.with(|n| n.set(0));
    ON.with(|on| on.set(true));
    work();
    ON.with(|on| on.set(false));
    FOUND.with(Cell::get)
}
