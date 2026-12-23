//! Short, user-initiated speech on one attached origin. No automatic PTY dispatch.
#[cfg(target_arch = "wasm32")]
pub(crate) mod bbs;
#[cfg(target_arch = "wasm32")]
mod controls;
#[cfg(target_arch = "wasm32")]
pub use controls::Dock;

/// Pack 20 ms mono WebCodecs packets in Ogg pages. All granules use the
/// Opus 48 kHz time base. One fixed stream serial per independent clip.
fn clip(packets: &[Vec<u8>]) -> Option<Vec<u8>> {
    if !(2..=398).contains(&packets.len()) || packets.iter().any(|p| p.is_empty() || p.len() >= 255)
    {
        return None;
    }
    let mut bytes = Vec::new();
    let mut sequence = 0u32;
    let mut page = |flags: u8, end: u64, frames: &[Vec<u8>]| {
        let start = bytes.len();
        bytes.extend_from_slice(b"OggS");
        bytes.extend([0, flags]);
        bytes.extend(end.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend([0; 4]);
        bytes.push(frames.len() as u8);
        bytes.extend(frames.iter().map(|p| p.len() as u8));
        for frame in frames {
            bytes.extend(frame);
        }
        // Ogg's non-reflected CRC, zero seed, no final inversion.
        let mut crc = 0u32;
        for &b in &bytes[start..] {
            crc ^= u32::from(b) << 24;
            for _ in 0..8 {
                crc = (crc << 1) ^ if crc >> 31 == 1 { 0x04c11db7 } else { 0 };
            }
        }
        bytes[start + 22..start + 26].copy_from_slice(&crc.to_le_bytes());
        sequence += 1;
    };
    page(
        2,
        0,
        &[b"OpusHead\x01\x01\x38\x01\x80\xbb\0\0\0\0\0".to_vec()],
    );
    page(0, 0, &[b"OpusTags\0\0\0\0\0\0\0\0".to_vec()]);
    let mut count = 0;
    for chunk in packets.chunks(50) {
        count += chunk.len();
        page(
            if count == packets.len() { 4 } else { 0 },
            count as u64 * 960,
            chunk,
        );
    }
    (bytes.len() <= 12000).then_some(bytes)
}

fn wav(bytes: &[u8]) -> bool {
    if !(46..=384044).contains(&bytes.len()) || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let n = bytes.len() as u32;
    bytes.starts_with(b"RIFF")
        && bytes[4..8] == (n - 8).to_le_bytes()
        && &bytes[8..24] == b"WAVEfmt \x10\0\0\0\x01\0\x01\0"
        && bytes[24..28] == 24000u32.to_le_bytes()
        && bytes[28..32] == 48000u32.to_le_bytes()
        && &bytes[32..40] == b"\x02\0\x10\0data"
        && bytes[40..44] == (n - 44).to_le_bytes()
}

// Do not dispatch bytes other than the exact reviewed line. In particular,
// editing the field must not introduce Enter, escape controls or bidi overrides.
fn reviewed(line: &str) -> bool {
    !line.trim().is_empty()
        && line.chars().count() <= 2048
        && !line
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn selection(line: &str) -> bool {
    line.len() <= 160 && reviewed(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_mono_pages_and_end_marker() {
        assert!(clip(&[]).is_none());
        assert!(clip(&vec![vec![0; 100]; 150]).is_none());
        assert!(clip(&vec![vec![0; 4]; 399]).is_none());
        let data = clip(&vec![vec![0xf8, 0xff, 0xfe]; 51]).unwrap();
        assert_eq!(&data[28..38], b"OpusHead\x01\x01");
        let last = &data[data.len() - 31..];
        assert_eq!(&last[..6], b"OggS\0\x04");
        assert_eq!(last[6..14], (51 * 960u64).to_le_bytes());
    }
    #[test]
    fn only_exact_reviewed_input() {
        for bad in ["", "  ", "whoami\r", "one\ntwo", "\x1b[31m", "\u{202e}echo"] {
            assert!(!reviewed(bad));
        }
        assert!(reviewed("Review this, please"));
        assert!(selection(&"é".repeat(80)));
        assert!(!selection(&"é".repeat(81)));
        assert!(!reviewed(&"a".repeat(2049)));
    }
    #[test]
    fn playback_checks_format_and_bounds() {
        let mut sample=b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\xc0\x5d\0\0\x80\xbb\0\0\x02\0\x10\0data\x02\0\0\0\0\0".to_vec();
        assert!(wav(&sample));
        sample[22] = 2;
        assert!(!wav(&sample));
        assert!(!wav(&sample[..32]));
    }
}
