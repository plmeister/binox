//! Storage engine for Binox.
//!
//! A [`DocumentBuffer`] never loads a whole file into memory. Unmodified data
//! stays in a read-only memory map of the source file (demand-paged by the OS),
//! while edits live in a small piece table layered on top:
//!
//! ```text
//!   [ mmap source ][ source ][ owned edit bytes ][ source ][ owned ] ...
//! ```
//!
//! Overwriting a byte splits the affected source piece around the edit and
//! stores the new byte in an owned piece. Adjacent pieces are coalesced, so
//! typing a long run of bytes costs one owned piece, not one piece per byte.
//! Random access is `O(log pieces)`, memory use is proportional to what was
//! actually edited, and saving streams the pieces to disk one at a time.
//!
//! Undo/redo is stored as inverse edit records rather than snapshots, so it is
//! also proportional to the edits, not the file size.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

mod pieces;

use pieces::{EditKind, Piece, PieceTable, UndoEntry};

use memmap2::{Mmap, MmapOptions};

const SCAN_CHUNK: usize = 64 * 1024;

/// Something that can go wrong while opening or modifying a buffer.
#[derive(Debug)]
pub enum BufferError {
    OutOfBounds { offset: u64, len: u64, file_len: u64 },
    Io(io::Error),
}

impl fmt::Display for BufferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BufferError::OutOfBounds {
                offset,
                len,
                file_len,
            } => write!(
                f,
                "range 0x{offset:X}..0x{:X} is outside the file (length 0x{file_len:X})",
                offset.saturating_add(*len)
            ),
            BufferError::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for BufferError {}

impl From<io::Error> for BufferError {
    fn from(err: io::Error) -> Self {
        BufferError::Io(err)
    }
}

/// External state of the file backing a mapped buffer.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum BackingStatus {
    /// Nothing changed since the buffer was opened or last saved.
    #[default]
    Current,
    /// The source file was modified in place (same identity).
    Modified { expected_len: u64, actual_len: u64 },
    /// The source file was truncated in place; missing source bytes read as 0.
    Truncated { expected_len: u64, actual_len: u64 },
    /// The path now refers to a different file (renamed or replaced).
    Replaced { expected_len: u64, actual_len: u64 },
    /// The source path no longer exists.
    Removed,
}

#[allow(dead_code)]
impl BackingStatus {
    pub fn is_stale(&self) -> bool {
        !matches!(self, BackingStatus::Current)
    }

    /// True when the mapped source bytes themselves changed and derived
    /// metadata must be refreshed.
    pub fn content_changed(&self) -> bool {
        matches!(
            self,
            BackingStatus::Modified { .. } | BackingStatus::Truncated { .. }
        )
    }

    pub fn message(&self) -> Option<String> {
        match self {
            BackingStatus::Current => None,
            BackingStatus::Modified {
                expected_len,
                actual_len,
            } => Some(format!(
                "Source file changed on disk ({expected_len} -> {actual_len} bytes); analysis refreshed"
            )),
            BackingStatus::Truncated {
                expected_len,
                actual_len,
            } => Some(format!(
                "Source file was truncated externally ({expected_len} -> {actual_len} bytes); missing bytes read as zero"
            )),
            BackingStatus::Replaced {
                expected_len,
                actual_len,
            } => Some(format!(
                "Source file was replaced on disk ({expected_len} -> {actual_len} bytes); showing original bytes"
            )),
            BackingStatus::Removed => {
                Some("Source file was removed or renamed externally; showing original bytes".into())
            }
        }
    }
}

#[derive(Clone, Debug)]
struct BackingFile {
    path: PathBuf,
    observed_len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl BackingFile {
    fn from_metadata(path: &Path, metadata: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                path: path.to_path_buf(),
                observed_len: metadata.len(),
                modified: metadata.modified().ok(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                path: path.to_path_buf(),
                observed_len: metadata.len(),
                modified: metadata.modified().ok(),
            }
        }
    }

    fn same_identity(&self, metadata: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.dev == metadata.dev() && self.ino == metadata.ino()
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            true
        }
    }

    fn matches(&self, metadata: &fs::Metadata) -> bool {
        if self.observed_len != metadata.len() || self.modified != metadata.modified().ok() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if self.ctime != metadata.ctime() || self.ctime_nsec != metadata.ctime_nsec() {
                return false;
            }
        }
        true
    }
}

/// A lazily memory-mapped file with an editable overlay and undo/redo.
pub struct DocumentBuffer {
    base: Option<Arc<Mmap>>,
    /// Original source length; the piece table always references this range.
    base_len: u64,
    /// Path and observed metadata of the original backing file.
    backing: Option<BackingFile>,
    backing_status: BackingStatus,
    /// False when the mapping no longer corresponds to the path (for example
    /// after saving over the source file); external changes are still
    /// reported but are not remapped into this buffer.
    mapping_matches_backing: bool,
    table: PieceTable,
    undo: Vec<UndoEntry>,
    redo: Vec<UndoEntry>,
    /// Monotonic content-state identifier. Each new edit gets a fresh id;
    /// undo/redo restore the id recorded with the edit, so undoing back to the
    /// saved state correctly reports the buffer as clean.
    state: u64,
    saved_state: u64,
    next_state: u64,
}

impl fmt::Debug for DocumentBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentBuffer")
            .field("base_len", &self.base_len)
            .field("len", &self.len())
            .field("pieces", &self.table.pieces.len())
            .field("dirty", &self.is_dirty())
            .field("undo", &self.undo.len())
            .field("redo", &self.redo.len())
            .finish()
    }
}

impl DocumentBuffer {
    /// An empty, in-memory-only buffer for a new untitled document.
    pub fn empty() -> Self {
        Self {
            base: None,
            base_len: 0,
            backing: None,
            backing_status: BackingStatus::Current,
            mapping_matches_backing: true,
            table: PieceTable::default(),
            undo: Vec::new(),
            redo: Vec::new(),
            state: 0,
            saved_state: 0,
            next_state: 1,
        }
    }

    /// Open a file lazily. The contents are mapped read-only; nothing is read
    /// until a range is requested. A zero-length file maps nothing.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let base_len = metadata.len();
        let backing = Some(BackingFile::from_metadata(path, &metadata));
        let base = if base_len == 0 {
            None
        } else {
            // SAFETY: the mapping is read-only and lives as long as `base`.
            // Binox never mutates the source file in place: saving writes a
            // temporary file and atomically renames it into place, so the
            // mapped bytes stay valid for the lifetime of the mapping.
            let mmap = unsafe { MmapOptions::new().map(&file)? };
            Some(Arc::new(mmap))
        };
        Ok(Self {
            base,
            base_len,
            backing,
            backing_status: BackingStatus::Current,
            mapping_matches_backing: true,
            table: PieceTable::from_source(base_len),
            undo: Vec::new(),
            redo: Vec::new(),
            state: 0,
            saved_state: 0,
            next_state: 1,
        })
    }

    /// Current external state of the backing file.
    pub fn backing_status(&self) -> &BackingStatus {
        &self.backing_status
    }

    /// Re-stat the backing file and detect external modification, truncation,
    /// replacement or removal. Returns true when the status or mapped content
    /// changed. On in-place modification/truncation the source is remapped
    /// safely (clamped to the new length), so accesses outside the new file
    /// never touch invalid mapped pages and read as zero instead. The content
    /// generation advances so metadata caches refresh.
    pub fn check_backing(&mut self) -> bool {
        let Some(backing) = self.backing.clone() else {
            return false;
        };
        let old_status = self.backing_status.clone();
        let metadata = match fs::metadata(&backing.path) {
            Ok(metadata) if metadata.is_file() => metadata,
            _ => {
                self.backing_status = BackingStatus::Removed;
                return self.backing_status != old_status;
            }
        };
        let actual_len = metadata.len();
        if !backing.same_identity(&metadata) {
            self.backing_status = BackingStatus::Replaced {
                expected_len: backing.observed_len,
                actual_len,
            };
            return self.backing_status != old_status;
        }
        if backing.matches(&metadata) {
            return false;
        }
        let expected_len = backing.observed_len;
        self.backing = Some(BackingFile::from_metadata(&backing.path, &metadata));
        if !self.mapping_matches_backing {
            self.backing_status = BackingStatus::Modified {
                expected_len,
                actual_len,
            };
            return self.backing_status != old_status;
        }
        // Safety: file length/identity changed under the old mapping. Drop it
        // first and map the current file, clamping all reads to its length.
        self.base = None;
        if actual_len > 0
            && let Ok(file) = File::open(&backing.path)
            && let Ok(mmap) = unsafe { MmapOptions::new().map(&file) }
        {
            self.base = Some(Arc::new(mmap));
        }
        self.backing_status = if actual_len < expected_len {
            BackingStatus::Truncated {
                expected_len,
                actual_len,
            }
        } else {
            BackingStatus::Modified {
                expected_len,
                actual_len,
            }
        };
        // Advance the content generation so metadata and panels refresh.
        let state_after = self.next_state;
        self.next_state += 1;
        self.state = state_after;
        true
    }

    /// Logical length in bytes (original length plus insertions/deletions).
    pub fn len(&self) -> u64 {
        self.table.len
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Length of the original file backing this buffer.

    /// Content generation identifier. Every edit gets a fresh id; undo/redo
    /// restore the id recorded with the target state, so analysis caches can
    /// be keyed by generation and naturally reused after undo.
    pub fn generation(&self) -> u64 {
        self.state
    }

    /// True when the content differs from the last saved/opened state.
    pub fn is_dirty(&self) -> bool {
        self.state != self.saved_state
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    pub fn undo_depth(&self) -> usize {
        self.undo.len()
    }


    /// Number of pieces in the overlay table (diagnostics / inspector).
    pub fn piece_count(&self) -> usize {
        self.table.pieces.len()
    }

    /// Bytes held in owned (edited/inserted) pieces.
    pub fn owned_bytes(&self) -> u64 {
        self.table.owned_bytes()
    }

    /// True when the file is served straight from an mmap with no overlay.
    #[allow(dead_code)]
    pub fn is_using_mmap(&self) -> bool {
        self.base.is_some()
    }

    /// Copy up to `out.len()` bytes starting at `offset`.
    /// Returns the number of bytes actually copied (0 at or past EOF).
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> usize {
        self.table.copy_range(self.base.as_deref(), offset, out)
    }

    /// Convenience wrapper: read up to `len` bytes from `offset`.
    pub fn slice(&self, offset: u64, len: usize) -> Vec<u8> {
        if offset >= self.len() {
            return Vec::new();
        }
        let want = len.min((self.len() - offset).min(usize::MAX as u64) as usize);
        let mut out = vec![0u8; want];
        let n = self.read_at(offset, &mut out);
        out.truncate(n);
        out
    }

    /// Read a single byte, or `None` at/past EOF.
    pub fn read_byte(&self, offset: u64) -> Option<u8> {
        let mut byte = [0u8; 1];
        (self.read_at(offset, &mut byte) == 1).then_some(byte[0])
    }

    /// Overwrite existing bytes without changing the length.
    /// Returns `Ok(true)` if the content changed.
    pub fn overwrite(&mut self, offset: u64, data: &[u8]) -> Result<bool, BufferError> {
        let end = offset.checked_add(data.len() as u64);
        if end.is_none_or(|end| end > self.len()) {
            return Err(BufferError::OutOfBounds {
                offset,
                len: data.len() as u64,
                file_len: self.len(),
            });
        }
        if data.is_empty() {
            return Ok(false);
        }
        let mut before = vec![0u8; data.len()];
        self.read_at(offset, &mut before);
        if before == data {
            return Ok(false);
        }
        self.table.replace(offset, data.len() as u64, data);
        self.record(EditKind::Overwrite {
            offset,
            before,
            after: data.to_vec(),
        });
        Ok(true)
    }

    /// Write one byte, extending the document by one byte if `offset == len`.
    /// Returns `Ok(true)` if the content changed.
    pub fn write_byte(&mut self, offset: u64, value: u8) -> Result<bool, BufferError> {
        if offset == self.len() {
            self.insert(offset, &[value])?;
            return Ok(true);
        }
        self.overwrite(offset, &[value])
    }

    /// Insert bytes at `offset` (`offset == len` appends).
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<(), BufferError> {
        if offset > self.len() {
            return Err(BufferError::OutOfBounds {
                offset,
                len: data.len() as u64,
                file_len: self.len(),
            });
        }
        if data.is_empty() {
            return Ok(());
        }
        self.table.replace(offset, 0, data);
        self.record(EditKind::Insert {
            offset,
            bytes: data.to_vec(),
        });
        Ok(())
    }

    /// Delete `len` bytes starting at `offset`.
    pub fn delete(&mut self, offset: u64, len: u64) -> Result<(), BufferError> {
        let end = offset.checked_add(len);
        if end.is_none_or(|end| end > self.len()) {
            return Err(BufferError::OutOfBounds {
                offset,
                len,
                file_len: self.len(),
            });
        }
        if len == 0 {
            return Ok(());
        }
        let bytes = self.slice(offset, len as usize);
        debug_assert_eq!(bytes.len() as u64, len);
        self.table.replace(offset, len, &[]);
        self.record(EditKind::Delete { offset, bytes });
        Ok(())
    }

    fn record(&mut self, kind: EditKind) {
        let state_before = self.state;
        let state_after = self.next_state;
        self.next_state += 1;
        self.state = state_after;
        self.undo.push(UndoEntry {
            kind,
            state_before,
            state_after,
        });
        self.redo.clear();
    }

    fn apply(&mut self, kind: &EditKind, forward: bool) {
        match kind {
            EditKind::Overwrite {
                offset,
                before,
                after,
            } => {
                let bytes = if forward { after } else { before };
                self.table.replace(*offset, bytes.len() as u64, bytes);
            }
            EditKind::Insert { offset, bytes } => {
                if forward {
                    self.table.replace(*offset, 0, bytes);
                } else {
                    self.table.replace(*offset, bytes.len() as u64, &[]);
                }
            }
            EditKind::Delete { offset, bytes } => {
                if forward {
                    self.table.replace(*offset, bytes.len() as u64, &[]);
                } else {
                    self.table.replace(*offset, 0, bytes);
                }
            }
        }
    }

    /// Revert the most recent edit. Returns `false` when there is nothing to undo.
    pub fn undo(&mut self) -> bool {
        let Some(entry) = self.undo.pop() else {
            return false;
        };
        self.apply(&entry.kind, false);
        self.state = entry.state_before;
        self.redo.push(entry);
        true
    }

    /// Reapply the most recently undone edit. Returns `false` if none.
    pub fn redo(&mut self) -> bool {
        let Some(entry) = self.redo.pop() else {
            return false;
        };
        self.apply(&entry.kind, true);
        self.state = entry.state_after;
        self.undo.push(entry);
        true
    }

    /// Search for `needle` at or after `from` using bounded-memory streaming.
    /// Returns the absolute offset of the first match.
    pub fn find(&self, needle: &[u8], from: u64) -> Option<u64> {
        let len = self.len();
        if needle.is_empty() || from >= len || needle.len() as u64 > len - from {
            return None;
        }
        let overlap = needle.len() - 1;
        let mut buf = vec![0u8; SCAN_CHUNK + overlap];
        let mut carry = 0usize;
        let mut pos = from;

        loop {
            let want = SCAN_CHUNK.min((len - pos).min(usize::MAX as u64) as usize);
            let mut got = 0usize;
            while got < want {
                let n = self.read_at(pos + got as u64, &mut buf[carry + got..carry + want]);
                if n == 0 {
                    break;
                }
                got += n;
            }
            if got == 0 {
                return None;
            }
            let total = carry + got;
            if let Some(ix) = buf[..total]
                .windows(needle.len())
                .position(|window| window == needle)
            {
                let start = pos - carry as u64 + ix as u64;
                if start >= from {
                    return Some(start);
                }
            }
            pos += got as u64;
            if pos >= len {
                return None;
            }
            if total > overlap {
                buf.copy_within(total - overlap..total, 0);
                carry = overlap;
            } else {
                carry = total;
            }
        }
    }

    /// Write the logical document to `path` by streaming pieces through a
    /// buffered writer. The data goes to a temporary file in the same
    /// directory and is renamed into place on success, so the destination is
    /// never observed half-written and the existing mmap stays valid.
    pub fn save(&mut self, path: impl AsRef<Path>) -> io::Result<u64> {
        let path = path.as_ref();
        if path.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is a directory", path.display()),
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
            .to_string_lossy()
            .into_owned();
        let tmp_path: PathBuf = parent.join(format!(
            ".{file_name}.binox-{}.tmp",
            std::process::id()
        ));

        let result = (|| -> io::Result<u64> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::with_capacity(256 * 1024, file);
            let mut written = 0u64;
            for piece in &self.table.pieces {
                match piece {
                    Piece::Source { start, len } => {
                        let from = *start as usize;
                        let want = *len as usize;
                        let copied = match self.base.as_deref() {
                            Some(mmap) if from < mmap.len() => {
                                let to = (from + want).min(mmap.len());
                                writer.write_all(&mmap[from..to])?;
                                to - from
                            }
                            _ => 0,
                        };
                        if copied < want {
                            writer.write_all(&vec![0u8; want - copied])?;
                        }
                        written += *len;
                    }
                    Piece::Owned(data) => {
                        writer.write_all(data)?;
                        written += data.len() as u64;
                    }
                }
            }
            writer.flush()?;
            let file = writer
                .into_inner()
                .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
            file.sync_all()?;

            // Keep the permissions of the file we are replacing (if any).
            if let Ok(metadata) = fs::metadata(path) {
                let _ = fs::set_permissions(&tmp_path, metadata.permissions());
            }
            drop(file);
            fs::rename(&tmp_path, path)?;
            Ok(written)
        })();

        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        } else {
            self.saved_state = self.state;
            if let Some(backing) = &self.backing
                && backing.path == path
            {
                if let Ok(metadata) = fs::metadata(path) {
                    self.backing = Some(BackingFile::from_metadata(path, &metadata));
                    self.backing_status = BackingStatus::Current;
                    // The old mapping remains valid for source pieces; the
                    // saved logical bytes live in the overlay. Future external
                    // changes are reported but not remapped into this buffer.
                    self.mapping_matches_backing = false;
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn temp_path(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "binox-test-{}-{}-{}.bin",
            std::process::id(),
            tag,
            n
        ))
    }

    fn buffer_with(data: &[u8]) -> (DocumentBuffer, PathBuf) {
        let path = temp_path("src");
        fs::write(&path, data).unwrap();
        (DocumentBuffer::open(&path).unwrap(), path)
    }

    fn contents(buffer: &DocumentBuffer) -> Vec<u8> {
        buffer.slice(0, buffer.len() as usize)
    }

    #[test]
    fn empty_buffer_append_and_overwrite() {
        let mut buf = DocumentBuffer::empty();
        assert_eq!(buf.len(), 0);
        assert!(!buf.is_dirty());

        buf.write_byte(0, b'A').unwrap();
        buf.write_byte(1, b'B').unwrap();
        assert_eq!(contents(&buf), b"AB");
        assert!(buf.is_dirty());

        buf.overwrite(1, b"Z").unwrap();
        assert_eq!(contents(&buf), b"AZ");
        assert_eq!(buf.read_byte(2), None);
        assert!(buf.overwrite(2, b"X").is_err());
    }

    #[test]
    fn open_read_slice_and_single_bytes() {
        let (buf, path) = buffer_with(b"hello world");
        assert_eq!(buf.len(), 11);
        assert_eq!(buf.slice(0, 5), b"hello");
        assert_eq!(buf.slice(6, 100), b"world");
        assert_eq!(buf.read_byte(11), None);
        assert_eq!(buf.read_byte(4), Some(b'o'));
        assert_eq!(buf.piece_count(), 1);
        assert!(!buf.is_dirty());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn overwrite_insert_delete_and_undo_redo() {
        let (mut buf, path) = buffer_with(b"0123456789");

        buf.overwrite(2, b"ab").unwrap();
        assert_eq!(contents(&buf), b"01ab456789");
        buf.insert(4, b"XYZ").unwrap();
        assert_eq!(contents(&buf), b"01abXYZ456789");
        buf.delete(1, 4).unwrap();
        assert_eq!(contents(&buf), b"0YZ456789");

        assert!(buf.undo());
        assert_eq!(contents(&buf), b"01abXYZ456789");
        assert!(buf.undo());
        assert_eq!(contents(&buf), b"01ab456789");
        assert!(buf.undo());
        assert_eq!(contents(&buf), b"0123456789");
        assert!(!buf.can_undo());
        assert!(!buf.is_dirty(), "undo back to the start is clean");

        assert!(buf.redo());
        assert_eq!(contents(&buf), b"01ab456789");
        assert!(buf.is_dirty());
        assert!(buf.redo());
        assert!(buf.redo());
        assert_eq!(contents(&buf), b"0YZ456789");
        assert!(!buf.redo());

        // A new edit after undo clears the redo stack.
        buf.undo();
        buf.insert(0, b">").unwrap();
        assert!(!buf.can_redo());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn edits_are_coalesced_not_fragmented() {
        let (mut buf, path) = buffer_with(&vec![0u8; 4096]);
        for i in 100u64..1100 {
            buf.write_byte(i, (i % 250 + 1) as u8).unwrap();
        }
        assert_eq!(buf.len(), 4096);
        assert_eq!(
            buf.piece_count(),
            3,
            "source prefix + one owned run + source suffix"
        );
        let expected: Vec<u8> = (0..4096u64)
            .map(|i| if (100..1100).contains(&i) { (i % 250 + 1) as u8 } else { 0 })
            .collect();
        assert_eq!(contents(&buf), expected);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn save_streams_pieces_and_marks_clean() {
        let (mut buf, src) = buffer_with(b"abcdefghij");
        buf.overwrite(3, b"XYZ").unwrap();
        buf.insert(10, b"!").unwrap();
        buf.delete(0, 1).unwrap();
        assert!(buf.is_dirty());

        let dst = temp_path("dst");
        let written = buf.save(&dst).unwrap();
        assert_eq!(written, 10);
        assert!(!buf.is_dirty());
        assert_eq!(fs::read(&dst).unwrap(), b"bcXYZghij!");

        // Editing after save marks dirty again; saving again uses the original
        // mmap plus the overlay, not the previously saved file.
        buf.write_byte(0, b'B').unwrap();
        assert!(buf.is_dirty());
        buf.save(&dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"BcXYZghij!");

        // Saving over the source file itself works through the atomic rename.
        buf.undo();
        buf.save(&src).unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"bcXYZghij!");
        assert_eq!(buf.read_byte(0), Some(b'b'));
        assert_eq!(buf.read_byte(9), Some(b'!'));
        assert_eq!(buf.read_byte(10), None);

        let _ = fs::remove_file(src);
        let _ = fs::remove_file(dst);
    }

    #[test]
    fn find_across_scan_chunks_and_wrap_caller() {
        let mut data = vec![0xAAu8; 70_000];
        let needle = [0xDE, 0xAD, 0xBE, 0xEF, 0x01];
        data[65_534..65_539].copy_from_slice(&needle);
        let (buf, path) = buffer_with(&data);
        assert_eq!(buf.find(&needle, 0), Some(65_534));
        assert_eq!(buf.find(&needle, 65_535), None);
        assert_eq!(buf.find(&needle, 65_534), Some(65_534));
        assert_eq!(buf.find(&[0x99, 0x99], 0), None);
        assert_eq!(buf.find(&[], 0), None);
        assert_eq!(buf.find(&[0xAA], 69_999), Some(69_999));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn huge_sparse_file_is_lazy_and_editable() {
        let path = temp_path("huge");
        let size: u64 = 16 * 1024 * 1024 * 1024 + 7; // 16 GiB sparse file
        {
            let file = File::create(&path).unwrap();
            file.set_len(size).unwrap();
        }
        let mut buf = DocumentBuffer::open(&path).unwrap();
        assert_eq!(buf.len(), size);
        assert!(buf.is_using_mmap());
        assert_eq!(buf.slice(0, 8), vec![0u8; 8]);
        assert_eq!(buf.slice(size - 7, 16), vec![0u8; 7]);

        let far = 12 * 1024 * 1024 * 1024 + 3; // 12 GiB in
        buf.overwrite(far, b"far away!").unwrap();
        assert_eq!(buf.slice(far, 9), b"far away!");
        assert_eq!(buf.slice(0, 1), [0]);
        assert!(buf.owned_bytes() >= 9);
        assert!(buf.is_dirty());
        buf.undo();
        assert_eq!(buf.slice(far, 9), vec![0u8; 9]);
        assert!(!buf.is_dirty());
        // The file was never written as a whole: still sparse on disk.
        let _ = fs::remove_file(path);
    }

    #[test]
    fn delete_then_undo_on_owned_and_source_span() {
        let (mut buf, path) = buffer_with(b"0123456789");
        buf.overwrite(4, b"__").unwrap(); // split source around owned piece
        buf.delete(2, 5).unwrap(); // spans source + owned + source
        assert_eq!(contents(&buf), b"01789");
        buf.undo();
        assert_eq!(contents(&buf), b"0123__6789");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn open_rejects_directory_and_zero_byte_file_works() {
        let dir = std::env::temp_dir();
        assert!(DocumentBuffer::open(&dir).is_err());

        let path = temp_path("zero");
        fs::write(&path, b"").unwrap();
        let mut buf = DocumentBuffer::open(&path).unwrap();
        assert_eq!(buf.len(), 0);
        buf.insert(0, b"hi").unwrap();
        let dst = temp_path("zero-dst");
        buf.save(&dst).unwrap();
        let mut out = Vec::new();
        File::open(&dst).unwrap().read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hi");
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(dst);
    }

    #[test]
    fn detects_external_modification_truncation_replacement_and_removal() {
        let (mut buf, path) = buffer_with(b"abcdefghij");
        assert!(!buf.check_backing());
        assert_eq!(buf.backing_status(), &BackingStatus::Current);

        // Truncate in place: detection succeeds and reads outside the new EOF
        // are zero-filled instead of touching invalid mapped pages.
        fs::write(&path, b"abcd").unwrap();
        assert!(buf.check_backing());
        assert_eq!(
            buf.backing_status(),
            &BackingStatus::Truncated {
                expected_len: 10,
                actual_len: 4
            }
        );
        assert_eq!(contents(&buf), b"abcd\0\0\0\0\0\0");
        assert!(!buf.check_backing(), "unchanged metadata is not re-reported");
        assert!(buf.backing_status().is_stale());
        let generation = buf.generation();

        // Grow the same file: in-place modification, remapped safely.
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(b"XYZ").unwrap();
        }
        assert!(buf.check_backing());
        assert!(matches!(buf.backing_status(), BackingStatus::Modified { .. }));
        assert_ne!(buf.generation(), generation);
        assert_eq!(contents(&buf), b"abcdXYZ\0\0\0");

        // Atomically replace the path with a different file.
        let replacement = temp_path("replacement");
        fs::write(&replacement, b"0123456789").unwrap();
        fs::rename(&replacement, &path).unwrap();
        assert!(buf.check_backing());
        assert!(matches!(buf.backing_status(), BackingStatus::Replaced { .. }));
        assert_eq!(&contents(&buf)[..7], b"abcdXYZ");

        // Remove the path entirely.
        fs::remove_file(&path).unwrap();
        assert!(buf.check_backing());
        assert_eq!(buf.backing_status(), &BackingStatus::Removed);
        assert!(buf.backing_status().message().is_some());
        assert!(!buf.check_backing());
    }

    #[test]
    fn saving_over_source_resets_backing_status() {
        let (mut buf, path) = buffer_with(b"abcdef");
        buf.overwrite(0, b"X").unwrap();
        let written = buf.save(&path).unwrap();
        assert_eq!(written, 6);
        assert_eq!(fs::read(&path).unwrap(), b"Xbcdef");
        assert_eq!(buf.backing_status(), &BackingStatus::Current);
        assert_eq!(buf.slice(0, 6), b"Xbcdef");
        let _ = fs::remove_file(path);
    }
}
