//! The ephemeral key of a TLS key exchange must be wiped from its block when `complete` frees it.
//!
//! It lives in `interop/` because it needs a global allocator that reads freed blocks, which takes
//! `unsafe`, and the main workspace forbids that. Run it with
//! `--features rawayan-proto/graviola-aead` to cover the graviola backend.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::SeqCst};

use rustls::crypto::ActiveKeyExchange;

const MAX: usize = 256;
/// Address of the block to copy when it is freed; 0 when nothing is watched.
static WATCH: AtomicUsize = AtomicUsize::new(0);
static FREED: [AtomicU8; MAX] = [const { AtomicU8::new(0) }; MAX];

struct Spy;

// SAFETY: every call forwards to `System`; `dealloc` only reads the block it is about to free.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so the padding of a watched block reads the same before and after.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr as usize == WATCH.load(SeqCst) && layout.size() <= MAX {
            for (i, slot) in FREED.iter().enumerate().take(layout.size()) {
                slot.store(unsafe { ptr.add(i).read_volatile() }, SeqCst);
            }
            WATCH.store(0, SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Spy = Spy;

/// The longest run of bytes outside the public key that the exchange held before and still holds
/// after. Padding and a `Box<[u8]>` header make runs of a few bytes; a key is 32.
fn longest_leak(before: &[u8], after: &[u8], public: &[u8]) -> usize {
    let public = before
        .windows(public.len())
        .position(|w| w == public)
        .map_or(0..0, |p| p..p + public.len());
    let (mut run, mut longest) = (0, 0);
    for (i, (b, a)) in before.iter().zip(after).enumerate() {
        run = if !public.contains(&i) && *b != 0 && b == a {
            run + 1
        } else {
            0
        };
        longest = longest.max(run);
    }
    longest
}

#[test]
fn completed_key_exchange_leaves_no_key_in_its_block() {
    let provider = rawayan_proto::tls::provider();
    for group in &provider.kx_groups {
        for round in 0..16 {
            let kx = group.start().unwrap();
            let share = group.start().unwrap().pub_key().to_vec();
            let public = kx.pub_key().to_vec();
            let size = std::mem::size_of_val(&*kx);
            assert!(size <= MAX, "{:?}: exchange is {size} bytes", group.name());
            let addr = (&*kx as *const dyn ActiveKeyExchange).cast::<u8>();
            let before: Vec<u8> = (0..size)
                .map(|i| unsafe { addr.add(i).read_volatile() })
                .collect();

            WATCH.store(addr as usize, SeqCst);
            kx.complete(&share).unwrap();
            assert_eq!(WATCH.load(SeqCst), 0, "the exchange block was not freed");
            let after: Vec<u8> = FREED[..size].iter().map(|b| b.load(SeqCst)).collect();

            let leak = longest_leak(&before, &after, &public);
            assert!(
                leak < 16,
                "{:?} round {round}: {leak} bytes of the key survive in the freed block\nbefore {before:02x?}\nafter  {after:02x?}",
                group.name()
            );
        }
    }
}
