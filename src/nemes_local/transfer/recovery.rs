//! Ranges start at a checked boundary in the locked staging file. Large packages start
//! with a bounded GET. Small packages use a full GET until interrupted.
use std::time::Duration;

const SEGMENT_SIZE: u64 = 8 * 1024 * 1024;
const WINDOW_SIZE: u64 = 128 * 1024 * 1024;
const MAX_RECOVERIES: u32 = 4;

pub(super) fn timeout(size: u64) -> Duration {
    Duration::from_secs(if size >= WINDOW_SIZE {
        120 * 60
    } else {
        20 * 60
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Segment {
    start: u64,
    end: u64,
    total: u64,
}

impl Segment {
    pub(super) fn length(self) -> u64 {
        self.end - self.start + 1
    }

    pub(super) fn matches(self, content_range: &str) -> bool {
        content_range
            .eq_ignore_ascii_case(&format!("bytes {}-{}/{}", self.start, self.end, self.total))
    }
}

pub(super) fn headers(segment: Option<Segment>) -> Vec<u16> {
    let mut fields = String::from("Accept-Encoding: identity\r\n");
    if let Some(part) = segment {
        fields.push_str(&format!("Range: bytes={}-{}\r\n", part.start, part.end));
    }
    fields.encode_utf16().collect()
}

#[derive(Default)]
pub(super) struct Recovery {
    pub(super) attempts: u32,
    pub(super) ranges: u32,
    window: u64,
    recoveries: u32,
    stalled: bool,
}

impl Recovery {
    // The caller has already validated 0 <= offset < total <= MAX_SIZE.
    pub(super) fn request(&mut self, offset: u64, total: u64) -> Option<Segment> {
        self.attempts += 1;
        if offset == 0 && total < WINDOW_SIZE {
            return None;
        }
        self.ranges += 1;
        Some(Segment {
            start: offset,
            end: (offset + SEGMENT_SIZE).min(total) - 1,
            total,
        })
    }

    // A completed segment makes progress without spending a recovery.
    pub(super) fn completed(&mut self) {
        self.stalled = false;
    }

    // Charge recoveries to the 128 MiB window containing the next byte to
    // fetch. A stall cannot renew the budget. Successfully downloaded ranges
    // incur no charge, and unused retries never accumulate across windows.
    pub(super) fn retry(&mut self, offset: u64, saved: u64) -> bool {
        let advanced = saved > offset;
        let window = saved / WINDOW_SIZE;
        if window > self.window {
            self.window = window;
            self.recoveries = 0;
        }
        if self.recoveries >= MAX_RECOVERIES || (self.stalled && !advanced) {
            return false;
        }
        self.stalled = !advanced;
        self.recoveries += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_file_then_contiguous_exact_ranges_at_the_reported_offset() {
        let mut progress = Recovery::default();
        let size = 106_487_352;
        assert_eq!(progress.request(0, size), None);
        assert_eq!(
            String::from_utf16(&headers(None)).unwrap(),
            "Accept-Encoding: identity\r\n"
        );
        let mut offset = 31_911_097;
        assert!(progress.retry(0, offset));
        while offset < size {
            let part = progress.request(offset, size).unwrap();
            let end = (offset + 8_388_608).min(size) - 1;
            assert_eq!(
                String::from_utf16(&headers(Some(part))).unwrap(),
                format!("Accept-Encoding: identity\r\nRange: bytes={offset}-{end}\r\n")
            );
            assert!(part.matches(&format!("bytes {offset}-{end}/{size}")));
            assert_eq!(part.length(), end + 1 - offset);
            offset += part.length();
            progress.completed();
        }
        assert_eq!((offset, progress.attempts, progress.ranges), (size, 10, 9));
    }

    #[test]
    fn reject_misaligned_unknown_or_ambiguous_ranges() {
        let mut progress = Recovery::default();
        let part = progress.request(1, 9).unwrap();
        assert!(part.matches("Bytes 1-8/9"));
        for value in [
            "",
            "bytes */9",
            "bytes 1-8/*",
            "bytes 1-8/10",
            "bytes 0-8/9",
            "bytes 1-7/9",
            "bytes 1-9/9",
            "bytes 1-8/9, bytes 1-8/9",
            "bytes 1-8/9 extra",
            "items 1-8/9",
        ] {
            assert!(!part.matches(value), "{value}");
        }
        let last = progress.request(8_589_934_591, 8_589_934_592).unwrap();
        assert_eq!(last.length(), 1);
        assert!(last.matches("bytes 8589934591-8589934591/8589934592"));
    }

    #[test]
    fn large_downloads_start_at_zero_and_cover_every_byte_even_beyond_four_gib() {
        let mut progress = Recovery::default();
        assert_eq!(progress.request(0, WINDOW_SIZE - 1), None);
        assert_eq!(timeout(WINDOW_SIZE - 1).as_secs(), 1200);
        for size in [WINDOW_SIZE, 4_806_205_167, 8 << 30] {
            let mut progress = Recovery::default();
            assert_eq!(timeout(size).as_secs(), 7200);
            let mut offset = 0;
            while offset < size {
                let part = progress.request(offset, size).unwrap();
                let end = (offset + SEGMENT_SIZE).min(size) - 1;
                assert!(part.matches(&format!("bytes {offset}-{end}/{size}")));
                offset += part.length();
                progress.completed();
            }
            assert_eq!(offset, size);
            assert_eq!(u64::from(progress.ranges), size.div_ceil(SEGMENT_SIZE));
            assert_eq!(progress.attempts, progress.ranges);
        }
    }

    #[test]
    fn retry_budget_renews_only_with_bytes_saved_and_zero_progress_is_limited() {
        let mut stalled = Recovery::default();
        assert!(stalled.retry(0, 0));
        assert!(!stalled.retry(0, 0));
        let mut partial = Recovery::default();
        assert!(partial.retry(0, 0));
        assert!(partial.retry(0, 1));
        assert!(partial.retry(1, 1));
        partial.completed();
        assert!(partial.retry(2, 2));
        partial.completed();
        assert!(!partial.retry(WINDOW_SIZE - 2, WINDOW_SIZE - 1));
        // A new block allows four new attempts, even when prior blocks
        // already used their entire allowance.
        for index in [1, 2, 40] {
            let start = index * WINDOW_SIZE;
            for i in 0..4 {
                assert!(partial.retry(start + i - 1, start + i));
            }
            assert!(!partial.retry(start + 3, start + 4));
        }
    }
}
