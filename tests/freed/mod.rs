//! An allocator for tests that looks at every block when it is given back, and counts the blocks
//! that still hold the marker. A secret that was zeroized before it was freed is not counted.
//!
//! Memory is only looked at while a test watches, and one test watches at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, PoisonError};

/// Eight bytes that do not occur by accident.
pub const MARK: [u8; 8] = [0xA7, 0x5C, 0xE3, 0x91, 0xD6, 0x3B, 0xF8, 0x4D];

struct Watching;
static ON: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that every byte may be read when the block comes back, also one that the
        // program never wrote.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ON.load(SeqCst) {
            // SAFETY: the block is live until the call below, and its bytes were initialized.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if bytes.windows(MARK.len()).any(|w| w == MARK) {
                FOUND.fetch_add(1, SeqCst);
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
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    FOUND.store(0, SeqCst);
    ON.store(true, SeqCst);
    work();
    ON.store(false, SeqCst);
    FOUND.load(SeqCst)
}
