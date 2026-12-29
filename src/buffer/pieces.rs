//! Piece table and undo-record types for [`super::DocumentBuffer`].
//!
//! These are the storage model: an ordered list of memory-mapped source runs
//! and owned (edited) byte runs, plus inverse edit records used by undo/redo.

use memmap2::Mmap;

/// One contiguous run of bytes in the logical document.
#[derive(Clone, Debug)]
pub(super) enum Piece {
    /// A range of the original memory-mapped file.
    Source { start: u64, len: u64 },
    /// Bytes created or modified inside Binox.
    Owned(Vec<u8>),
}

impl Piece {
    pub(super) fn len(&self) -> u64 {
        match self {
            Piece::Source { len, .. } => *len,
            Piece::Owned(data) => data.len() as u64,
        }
    }
}

/// An ordered list of source and owned pieces with a cached prefix index.
#[derive(Debug, Default)]
pub(super) struct PieceTable {
    pub(super) pieces: Vec<Piece>,
    /// `starts[i]` is the logical offset at which `pieces[i]` begins.
    pub(super) starts: Vec<u64>,
    pub(super) len: u64,
}

impl PieceTable {
    pub(super) fn from_source(len: u64) -> Self {
        let pieces = if len == 0 {
            Vec::new()
        } else {
            vec![Piece::Source { start: 0, len }]
        };
        let starts = if len == 0 { Vec::new() } else { vec![0] };
        Self {
            pieces,
            starts,
            len,
        }
    }

    pub(super) fn rebuild_index(&mut self) {
        self.starts.clear();
        self.starts.reserve(self.pieces.len());
        let mut at = 0u64;
        for piece in &self.pieces {
            self.starts.push(at);
            at += piece.len();
        }
        self.len = at;
    }

    /// Split the piece containing `pos` so that `pos` is a piece boundary.
    /// Returns the index of the piece that starts at `pos`.
    pub(super) fn split_at(&mut self, pos: u64) -> usize {
        if pos == 0 {
            return 0;
        }
        if pos >= self.len {
            return self.pieces.len();
        }
        let idx = self.starts.partition_point(|&start| start <= pos) - 1;
        let into = pos - self.starts[idx];
        if into == 0 {
            return idx;
        }
        let piece_len = self.pieces[idx].len();
        debug_assert!(into < piece_len);
        match &mut self.pieces[idx] {
            Piece::Source { start, len } => {
                let tail_start = *start + into;
                let tail_len = *len - into;
                *len = into;
                self.pieces.insert(
                    idx + 1,
                    Piece::Source {
                        start: tail_start,
                        len: tail_len,
                    },
                );
            }
            Piece::Owned(data) => {
                let tail = data.split_off(into as usize);
                self.pieces.insert(idx + 1, Piece::Owned(tail));
            }
        }
        self.rebuild_index();
        idx + 1
    }

    /// Replace `remove_len` bytes at `start` with `insert`, then coalesce.
    pub(super) fn replace(&mut self, start: u64, remove_len: u64, insert: &[u8]) {
        debug_assert!(start.checked_add(remove_len).is_some_and(|end| end <= self.len));
        if remove_len == 0 && insert.is_empty() {
            return;
        }

        let start_ix = self.split_at(start);
        let end_ix = self.split_at(start + remove_len);

        let replacement: Vec<Piece> = if insert.is_empty() {
            Vec::new()
        } else {
            vec![Piece::Owned(insert.to_vec())]
        };
        self.pieces.splice(start_ix..end_ix, replacement);

        // Coalesce adjacent compatible pieces.
        let old = std::mem::take(&mut self.pieces);
        let mut merged: Vec<Piece> = Vec::with_capacity(old.len());
        for piece in old {
            match piece {
                Piece::Source { start, len } => {
                    if len == 0 {
                        continue;
                    }
                    if let Some(Piece::Source {
                        start: last_start,
                        len: last_len,
                    }) = merged.last_mut()
                    {
                        if *last_start + *last_len == start {
                            *last_len += len;
                            continue;
                        }
                    }
                    merged.push(Piece::Source { start, len });
                }
                Piece::Owned(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    if let Some(Piece::Owned(last)) = merged.last_mut() {
                        last.extend_from_slice(&data);
                        continue;
                    }
                    merged.push(Piece::Owned(data));
                }
            }
        }
        self.pieces = merged;
        self.rebuild_index();
    }

    /// Copy up to `out.len()` bytes starting at `offset`. Returns bytes copied.
    pub(super) fn copy_range(&self, mmap: Option<&Mmap>, offset: u64, out: &mut [u8]) -> usize {
        if out.is_empty() || offset >= self.len {
            return 0;
        }
        let mut idx = self.starts.partition_point(|&start| start <= offset) - 1;
        let mut into_piece = offset - self.starts[idx];
        let mut written = 0usize;

        while written < out.len() && idx < self.pieces.len() {
            let piece = &self.pieces[idx];
            let available = (piece.len() - into_piece) as usize;
            let take = available.min(out.len() - written);
            match piece {
                Piece::Source { start, .. } => {
                    // The backing file may have been truncated externally or
                    // detached; only copy bytes still present in the mapping
                    // and zero-fill the rest.
                    let from = (start + into_piece) as usize;
                    let copied = match mmap {
                        Some(mmap) if from < mmap.len() => {
                            let n = take.min(mmap.len() - from);
                            out[written..written + n].copy_from_slice(&mmap[from..from + n]);
                            n
                        }
                        _ => 0,
                    };
                    if copied < take {
                        out[written + copied..written + take].fill(0);
                    }
                }
                Piece::Owned(data) => {
                    let from = into_piece as usize;
                    out[written..written + take].copy_from_slice(&data[from..from + take]);
                }
            }
            written += take;
            idx += 1;
            into_piece = 0;
        }
        written
    }

    pub(super) fn owned_bytes(&self) -> u64 {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Source { .. } => 0,
                Piece::Owned(data) => data.len() as u64,
            })
            .sum()
    }
}

/// The kind of change an undo record reverses.
#[derive(Debug)]
pub(super) enum EditKind {
    /// Same-length replacement of existing bytes.
    Overwrite {
        offset: u64,
        before: Vec<u8>,
        after: Vec<u8>,
    },
    Insert {
        offset: u64,
        bytes: Vec<u8>,
    },
    Delete {
        offset: u64,
        bytes: Vec<u8>,
    },
}

#[derive(Debug)]
pub(super) struct UndoEntry {
    pub(super) kind: EditKind,
    pub(super) state_before: u64,
    pub(super) state_after: u64,
}

