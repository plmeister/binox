//! Byte-level binary comparison (BIN-012).
//!
//! Diffs two byte ranges and reports changed ranges as insert, delete or
//! replace hunks. Common prefixes/suffixes are trimmed before a bounded Myers
//! search runs on the differing middle, so identical files and large files
//! with localized edits are fast and memory use stays bounded. If the edit
//! distance exceeds the bound, the differing middle is reported as one
//! replacement hunk rather than failing or blocking.

/// Maximum edit distance explored by Myers before falling back to a single
/// replacement hunk for the differing middle.
pub const MAX_DIFF_EDIT_DISTANCE: usize = 512;

/// Kind of changed byte range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ByteChangeKind {
    /// Bytes present only in the second range.
    Insert,
    /// Bytes present only in the first range.
    Delete,
    /// Bytes replaced by different bytes in the second range.
    Replace,
}

impl ByteChangeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Delete => "delete",
            Self::Replace => "replace",
        }
    }
}

/// One changed range between the first and second compared byte ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteChange {
    /// Start offset in the first range (using its base offset).
    pub first_start: u64,
    /// Number of bytes from the first range in this hunk (zero for insert).
    pub first_len: u64,
    /// Start offset in the second range (using its base offset).
    pub second_start: u64,
    /// Number of bytes from the second range in this hunk (zero for delete).
    pub second_len: u64,
    pub kind: ByteChangeKind,
}

impl ByteChange {
    pub const fn first_end(&self) -> u64 {
        self.first_start.saturating_add(self.first_len)
    }

    pub const fn second_end(&self) -> u64 {
        self.second_start.saturating_add(self.second_len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Equal,
    Delete,
    Insert,
}

fn myers_ops(a: &[u8], b: &[u8], max_d: usize) -> Option<Vec<Step>> {
    let n = isize::try_from(a.len()).ok()?;
    let m = isize::try_from(b.len()).ok()?;
    let max = max_d.min(a.len().saturating_add(b.len())) as isize;
    if max == 0 {
        return (a == b).then(|| vec![Step::Equal; a.len()]);
    }
    let size = usize::try_from(2 * max + 1).ok()?;
    let offset = max as usize;
    let mut v = vec![0isize; size];
    let mut trace: Vec<Vec<isize>> = Vec::with_capacity(max as usize + 1);
    let mut found = None;

    for d in 0..=max {
        trace.push(v.clone());
        let mut k = -d;
        while k <= d {
            let idx = (k + offset as isize) as usize;
            let mut x = if k == -d || (k != d && v[idx - 1] < v[idx + 1]) {
                v[idx + 1]
            } else {
                v[idx - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a.get(x as usize) == b.get(y as usize) {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x >= n && y >= m {
                found = Some(d);
                break;
            }
            k += 2;
        }
        if found.is_some() {
            break;
        }
    }

    let d_final = found?;
    let mut x = n;
    let mut y = m;
    let mut reverse = Vec::new();
    for d in (1..=d_final).rev() {
        let previous = &trace[d as usize];
        let k = x - y;
        let idx = (k + offset as isize) as usize;
        let prev_k = if k == -d || (k != d && previous[idx - 1] < previous[idx + 1]) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = previous[(prev_k + offset as isize) as usize];
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            reverse.push(Step::Equal);
        }
        if x == prev_x {
            y -= 1;
            reverse.push(Step::Insert);
        } else {
            x -= 1;
            reverse.push(Step::Delete);
        }
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        reverse.push(Step::Equal);
    }
    reverse.reverse();
    Some(reverse)
}

fn trim_prefix(first: &[u8], second: &[u8]) -> usize {
    first
        .iter()
        .zip(second.iter())
        .take_while(|(left, right)| left == right)
        .count()
}

fn trim_suffix(first: &[u8], second: &[u8], prefix: usize) -> usize {
    first[prefix..]
        .iter()
        .rev()
        .zip(second[prefix..].iter().rev())
        .take_while(|(left, right)| left == right)
        .count()
}

/// Diff two byte ranges. `first_base`/`second_base` are added to hunk offsets
/// so callers can diff sections using absolute file offsets.
pub fn diff_bytes(
    first_base: u64,
    first: &[u8],
    second_base: u64,
    second: &[u8],
) -> Vec<ByteChange> {
    let prefix = trim_prefix(first, second);
    let suffix = trim_suffix(first, second, prefix);
    let first_middle = &first[prefix..first.len().saturating_sub(suffix)];
    let second_middle = &second[prefix..second.len().saturating_sub(suffix)];
    if first_middle.is_empty() && second_middle.is_empty() {
        return Vec::new();
    }

    let prefix_base = prefix as u64;
    let synthesized = |kind: ByteChangeKind, first_len: u64, second_len: u64| ByteChange {
        first_start: first_base.saturating_add(prefix_base),
        first_len,
        second_start: second_base.saturating_add(prefix_base),
        second_len,
        kind,
    };

    let Some(ops) = myers_ops(first_middle, second_middle, MAX_DIFF_EDIT_DISTANCE) else {
        let kind = match (first_middle.is_empty(), second_middle.is_empty()) {
            (true, false) => ByteChangeKind::Insert,
            (false, true) => ByteChangeKind::Delete,
            _ => ByteChangeKind::Replace,
        };
        return vec![synthesized(
            kind,
            first_middle.len() as u64,
            second_middle.len() as u64,
        )];
    };

    let mut changes = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    let mut index = 0usize;
    while index < ops.len() {
        if ops[index] == Step::Equal {
            i += 1;
            j += 1;
            index += 1;
            continue;
        }
        let start_i = i;
        let start_j = j;
        let mut deletes = 0u64;
        let mut inserts = 0u64;
        while index < ops.len() && ops[index] != Step::Equal {
            match ops[index] {
                Step::Delete => {
                    deletes += 1;
                    i += 1;
                }
                Step::Insert => {
                    inserts += 1;
                    j += 1;
                }
                Step::Equal => unreachable!(),
            }
            index += 1;
        }
        let kind = match (deletes == 0, inserts == 0) {
            (true, false) => ByteChangeKind::Insert,
            (false, true) => ByteChangeKind::Delete,
            _ => ByteChangeKind::Replace,
        };
        changes.push(ByteChange {
            first_start: first_base.saturating_add(prefix_base + start_i as u64),
            first_len: deletes,
            second_start: second_base.saturating_add(prefix_base + start_j as u64),
            second_len: inserts,
            kind,
        });
    }
    changes
}

/// Translate an offset in one side of a diff to the corresponding offset on
/// the other side. Offsets inside a changed hunk map to the start of the
/// matching hunk on the other side; equal regions map by their relative
/// position.
pub fn translate_offset(changes: &[ByteChange], offset: u64, from_first: bool) -> Option<u64> {
    if changes.is_empty() {
        return Some(offset);
    }
    let map_equal = |offset: u64, from_start: u64, to_start: u64| -> Option<u64> {
        let mapped = offset as i128 + to_start as i128 - from_start as i128;
        u64::try_from(mapped).ok()
    };

    if from_first {
        for change in changes {
            if offset < change.first_start {
                return map_equal(offset, change.first_start, change.second_start);
            }
            if change.first_len > 0 && offset < change.first_end() {
                return Some(change.second_start);
            }
            if change.first_len == 0 && offset == change.first_start {
                return Some(change.second_start);
            }
        }
        let last = changes.last()?;
        map_equal(offset, last.first_end(), last.second_end())
    } else {
        for change in changes {
            if offset < change.second_start {
                return map_equal(offset, change.second_start, change.first_start);
            }
            if change.second_len > 0 && offset < change.second_end() {
                return Some(change.first_start);
            }
            if change.second_len == 0 && offset == change.second_start {
                return Some(change.first_start);
            }
        }
        let last = changes.last()?;
        map_equal(offset, last.second_end(), last.first_end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_ranges_produce_no_changes() {
        let bytes = b"the quick brown fox";
        assert!(diff_bytes(0, bytes, 0, bytes).is_empty());
        assert_eq!(translate_offset(&[], 5, true), Some(5));
        assert_eq!(translate_offset(&[], 5, false), Some(5));
    }

    #[test]
    fn reports_insert_delete_and_replace_ranges() {
        let first = b"hello world";
        let second = b"hello brave new world";
        let changes = diff_bytes(0, first, 0, second);
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0],
            ByteChange {
                first_start: 6,
                first_len: 0,
                second_start: 6,
                second_len: 10,
                kind: ByteChangeKind::Insert,
            }
        );
        assert_eq!(translate_offset(&changes, 0, true), Some(0));
        assert_eq!(translate_offset(&changes, 6, true), Some(6));
        assert_eq!(translate_offset(&changes, 11, true), Some(21));
        assert_eq!(translate_offset(&changes, 8, false), Some(6));

        let deleted = diff_bytes(0, second, 0, first);
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].kind, ByteChangeKind::Delete);
        assert_eq!(deleted[0].first_start, 6);
        assert_eq!(deleted[0].first_len, 10);
        assert_eq!(deleted[0].second_start, 6);
        assert_eq!(deleted[0].second_len, 0);

        let replaced = diff_bytes(0x1000, b"ABCDEF", 0x2000, b"ABXYEF");
        assert_eq!(
            replaced,
            vec![ByteChange {
                first_start: 0x1002,
                first_len: 2,
                second_start: 0x2002,
                second_len: 2,
                kind: ByteChangeKind::Replace,
            }]
        );
    }

    #[test]
    fn handles_substantially_different_sizes_and_bounded_fallback() {
        let small = b"prefix-MATCH-suffix".to_vec();
        let mut large = b"prefix-".to_vec();
        large.extend(std::iter::repeat_n(b'Z', 200_000));
        large.extend_from_slice(b"-MATCH-suffix");
        // Huge differing middle exceeds the Myers bound, so it is reported as
        // one replacement hunk while equal prefix/suffix are trimmed.
        let changes = diff_bytes(0, &small, 0, &large);
        assert!(!changes.is_empty());
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].first_start, 7);
        assert!(changes[0].second_len > 200_000);
        // An appended tail is a pure insert.
        let mut appended = small.clone();
        appended.extend_from_slice(&[0u8; 50_000]);
        let changes = diff_bytes(0, &small, 0, &appended);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, ByteChangeKind::Insert);
        assert_eq!(changes[0].first_len, 0);
    }
    #[test]
    fn translation_handles_nonzero_bases_and_ends_of_hunks() {
        let changes = diff_bytes(0x1000, b"ABCDEF", 0x2000, b"ABXYEF");
        assert_eq!(changes.len(), 1);
        assert_eq!(translate_offset(&changes, 0x1000, true), Some(0x2000));
        assert_eq!(translate_offset(&changes, 0x1001, true), Some(0x2001));
        assert_eq!(translate_offset(&changes, 0x1002, true), Some(0x2002));
        assert_eq!(translate_offset(&changes, 0x1003, true), Some(0x2002));
        assert_eq!(translate_offset(&changes, 0x1004, true), Some(0x2004));
        assert_eq!(translate_offset(&changes, 0x2001, false), Some(0x1001));
        assert_eq!(translate_offset(&changes, 0x2003, false), Some(0x1002));
        assert_eq!(translate_offset(&changes, 0x2005, false), Some(0x1005));

        let inserted = diff_bytes(0x1000, b"ABCDEF", 0x3000, b"ABCQQDEF");
        assert_eq!(inserted.len(), 1);
        assert_eq!(translate_offset(&inserted, 0x1002, true), Some(0x3002));
        assert_eq!(translate_offset(&inserted, 0x1003, true), Some(0x3003));
        assert_eq!(translate_offset(&inserted, 0x3002, false), Some(0x1002));
        assert_eq!(translate_offset(&inserted, 0x3003, false), Some(0x1003));
        assert_eq!(translate_offset(&inserted, 0x3004, false), Some(0x1003));
        assert_eq!(translate_offset(&inserted, 0x3005, false), Some(0x1003));
        assert_eq!(translate_offset(&inserted, 0x3006, false), Some(0x1004));
        assert_eq!(translate_offset(&inserted, 0x1006, true), Some(0x3008));
    }

    #[test]
    fn random_small_diffs_reconstruct_the_second_range() {
        fn assert_reconstructs(first: &[u8], second: &[u8], changes: &[ByteChange]) {
            let mut first_cursor = 0usize;
            let mut second_cursor = 0usize;
            for change in changes {
                let first_start = change.first_start as usize;
                let second_start = change.second_start as usize;
                let first_end = change.first_end() as usize;
                let second_end = change.second_end() as usize;
                assert!(first_start >= first_cursor);
                assert!(second_start >= second_cursor);
                assert!(first_end <= first.len());
                assert!(second_end <= second.len());
                assert_eq!(
                    &first[first_cursor..first_start],
                    &second[second_cursor..second_start]
                );
                first_cursor = first_end;
                second_cursor = second_end;
            }
            assert_eq!(&first[first_cursor..], &second[second_cursor..]);
        }

        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..300 {
            let first_len = (next() % 48) as usize;
            let second_len = (next() % 48) as usize;
            let first: Vec<u8> = (0..first_len).map(|_| (next() % 5) as u8).collect();
            let second: Vec<u8> = (0..second_len).map(|_| (next() % 5) as u8).collect();
            let changes = diff_bytes(0, &first, 0, &second);
            assert_reconstructs(&first, &second, &changes);
        }
    }
}
