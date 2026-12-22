//! The memory a 40 MiB attachment costs while it is encrypted and decrypted
//! (ADR-2052), measured with a counting allocator. In the browser this is wasm
//! memory, which never shrinks again; the stored file itself is a `Blob`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};

use nostr_bbs_client_core::utils::sealed_attachment::{open, SealedLink, Sealer, CHUNK_BYTES};

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call goes to `System` unchanged; only sizes are counted.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        PEAK.fetch_max(NOW.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Reads the stored file from disk, as the browser reads a `Blob`.
struct Disk(std::fs::File);

impl futures::io::AsyncRead for Disk {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(std::io::Read::read(&mut self.0, buf))
    }
}

#[test]
fn a_40_mib_file_never_needs_more_than_a_few_mib() {
    use std::io::Write;
    const MIB: usize = 1024 * 1024;
    let pod = "https://pods.example.com";
    let object = format!(
        "{pod}/pods/{}/media/zones/z/1700000000000-00af-temp.age",
        "a".repeat(64)
    );
    let path = std::env::temp_dir().join(format!("sealed-attachment-{}", std::process::id()));
    let mut file = std::fs::File::create(&path).unwrap();
    let measure = |f: &mut dyn FnMut()| {
        let before = NOW.load(Relaxed);
        PEAK.store(before, Relaxed);
        f();
        PEAK.load(Relaxed) - before
    };

    let mut link: Option<SealedLink> = None;
    let sealing = measure(&mut || {
        let plain = vec![5u8; CHUNK_BYTES];
        let mut sealer = Sealer::new().unwrap();
        for _ in 0..40 * MIB / CHUNK_BYTES {
            file.write_all(&sealer.push(&plain).unwrap()).unwrap();
        }
        let (last, sealed) = sealer.finish().unwrap();
        file.write_all(&last).unwrap();
        link = sealed.link(&object, "clip.mp4", pod);
    });
    let link = link.unwrap();
    let mut total = 0;
    let opening = measure(&mut || {
        let stored = Disk(std::fs::File::open(&path).unwrap());
        futures::executor::block_on(open(stored, &link, |p| {
            total += p.len();
            Ok(())
        }))
        .unwrap();
    });
    std::fs::remove_file(&path).unwrap();
    assert_eq!(total, 40 * MIB);
    println!("peak: sealing {sealing} bytes, opening {opening} bytes");
    assert!(sealing < 8 * MIB, "sealing used {sealing}");
    assert!(opening < 8 * MIB, "opening used {opening}");
}
