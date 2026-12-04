//! Windows USN journal, unprivileged.
//!
//! Phase 0 established the recipe and the reasoning; this is that, cleaned up
//! and put behind [`Watcher`].
//!
//! # No administrator rights
//!
//! A `\\.\D:` volume-device handle needs elevation and every journal FSCTL
//! fails without it. A handle to the **volume root directory** does not, and
//! serves the journal perfectly (§1):
//!
//! ```text
//! CreateFileW(r"D:\", FILE_READ_ATTRIBUTES, FILE_SHARE_READ|FILE_SHARE_WRITE,
//!             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL)
//! DeviceIoControl(h, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, ...)
//! ```
//!
//! Microsoft's own tool draws the same line: `fsutil usn queryjournal` works
//! unprivileged, `fsutil usn readjournal` returns *Access is denied*, because
//! fsutil uses the device handle.
//!
//! # The unprivileged journal has no filenames
//!
//! Records come back as `USN_RECORD_V2` with `FileNameLength = 0` — names are
//! withheld because they would leak the existence of files the caller cannot
//! read. Identity therefore arrives as a file reference number, and a name has
//! to be recovered separately with `OpenFileById`, which enforces the ACL.
//!
//! A **deleted** file cannot be resolved that way at all. That is why
//! [`Changes::ids`] exists and why the index carries a `byid` table: the only
//! record of what a deleted FRN used to be is the one we kept.

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, OpenFileById,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::{Changes, Collector, Error, Position, Result, Watcher};

const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const FSCTL_READ_UNPRIVILEGED_USN_JOURNAL: u32 = 0x0009_03AB;

const ERROR_JOURNAL_ENTRY_DELETED: u32 = 1181;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct JournalData {
    id: u64,
    first_usn: i64,
    next_usn: i64,
    lowest_valid_usn: i64,
    max_usn: i64,
    maximum_size: u64,
    allocation_delta: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ReadRequest {
    start_usn: i64,
    reason_mask: u32,
    return_only_on_close: u32,
    timeout: u64,
    bytes_to_wait_for: u64,
    journal_id: u64,
}

#[repr(C)]
struct FileIdDescriptor {
    size: u32,
    id_type: u32,
    low: u64,
    high: u64,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

struct Volume(HANDLE);

/// A Windows `HANDLE` is a kernel object reference, not a pointer into this
/// process's address space, and the kernel does not care which thread uses it.
/// It is only `!Send` because the type alias is `*mut c_void`.
///
/// Not `Sync`: the journal read advances a cursor this type owns, so two
/// threads sharing one would interleave their positions.
unsafe impl Send for Volume {}

impl Drop for Volume {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl Volume {
    /// Opens the volume root. `FILE_READ_ATTRIBUTES` rather than zero access
    /// because the same handle is the volume hint for `OpenFileById`, and the
    /// capability matrix in Phase 0 showed that mask costs nothing here.
    fn open(letter: char) -> Result<Self> {
        let root = format!(r"{}:\", letter.to_ascii_uppercase());
        let wide = to_wide(&root);
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(Error::Platform(format!(
                "cannot open {root}: Windows error {}",
                last_error()
            )));
        }
        Ok(Volume(h))
    }

    fn ioctl(
        &self,
        code: u32,
        input: *const c_void,
        input_len: u32,
        out: &mut [u8],
    ) -> std::result::Result<u32, u32> {
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                code,
                input,
                input_len,
                out.as_mut_ptr() as *mut c_void,
                out.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(returned)
        }
    }

    fn query(&self) -> Result<JournalData> {
        let mut buf = [0u8; size_of::<JournalData>()];
        match self.ioctl(FSCTL_QUERY_USN_JOURNAL, std::ptr::null(), 0, &mut buf) {
            Ok(n) if n as usize >= size_of::<JournalData>() => {
                Ok(unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const JournalData) })
            }
            Ok(n) => Err(Error::Platform(format!(
                "FSCTL_QUERY_USN_JOURNAL returned {n} bytes"
            ))),
            Err(e) => Err(Error::Platform(format!(
                "FSCTL_QUERY_USN_JOURNAL failed: Windows error {e}"
            ))),
        }
    }
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

struct Record {
    frn: u64,
    parent_frn: u64,
    is_dir: bool,
    reason: u32,
}

/// Parses one `USN_RECORD_V2` or `V3`, returning it and the record length.
///
/// V3 widened the reference numbers to `FILE_ID_128`; the low 64 bits are what
/// NTFS populates and what `OpenFileById` wants back.
fn parse(b: &[u8]) -> Option<(Record, usize)> {
    if b.len() < 8 {
        return None;
    }
    let len = rd_u32(b, 0) as usize;
    if len < 60 || len > b.len() {
        return None;
    }
    let (frn, parent_frn, reason, attrs) = match rd_u16(b, 4) {
        2 => (rd_u64(b, 8), rd_u64(b, 16), rd_u32(b, 40), rd_u32(b, 52)),
        3 if len >= 76 => (rd_u64(b, 8), rd_u64(b, 24), rd_u32(b, 56), rd_u32(b, 68)),
        _ => return None,
    };
    Some((
        Record {
            frn,
            parent_frn,
            is_dir: attrs & FILE_ATTRIBUTE_DIRECTORY != 0,
            reason,
        },
        len,
    ))
}

/// Everything one poll learned about one file reference number, across all
/// of its records.
#[derive(Default)]
struct Seen {
    is_dir: bool,
    /// Every directory the entry was in while these records were written.
    /// One, usually; two for a move, whose `RENAME_OLD_NAME` record carries
    /// the directory it left — the only trace of the old name the
    /// unprivileged journal keeps.
    parents: Vec<u64>,
    /// The reasons of all its records, together.
    reasons: u32,
}

impl Seen {
    fn add(&mut self, rec: &Record) {
        self.is_dir |= rec.is_dir;
        self.reasons |= rec.reason;
        if !self.parents.contains(&rec.parent_frn) {
            self.parents.push(rec.parent_frn);
        }
    }

    fn renamed(&self) -> bool {
        self.reasons & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME) != 0
    }
}

/// Turns a file reference number into a full path.
///
/// `OpenFileById` enforces the ACL, which is exactly why the unprivileged
/// journal can omit names and still be safe. Returns `None` for a file that no
/// longer exists — the normal outcome for a deletion, and the reason the index
/// has to remember ids.
fn resolve(hint: HANDLE, frn: u64) -> Option<PathBuf> {
    let desc = FileIdDescriptor {
        size: size_of::<FileIdDescriptor>() as u32,
        id_type: 0,
        low: frn,
        high: 0,
    };
    let h = unsafe {
        OpenFileById(
            hint,
            &desc as *const _ as *const _,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = [0u16; 4096];
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) };
    unsafe { CloseHandle(h) };
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
}

/// Strips the `\\?\` prefix `GetFinalPathNameByHandleW` returns, then makes the
/// path relative to the watched root.
fn relative_to(root: &Path, full: &Path) -> Option<String> {
    let s = full.to_string_lossy();
    let cleaned = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let p = Path::new(cleaned);
    let rel = p.strip_prefix(root).ok()?;
    let mut out = String::new();
    for (i, c) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&c.as_os_str().to_string_lossy());
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Same, but for a directory, where the watched root itself is a valid answer —
/// an empty string, meaning "files directly under the root".
fn relative_to_dir(root: &Path, full: &Path) -> Option<String> {
    let s = full.to_string_lossy();
    let cleaned = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let rel = Path::new(cleaned).strip_prefix(root).ok()?;
    let mut out = String::new();
    for (i, c) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&c.as_os_str().to_string_lossy());
    }
    Some(out)
}

pub struct UsnWatcher {
    volume: Volume,
    root: PathBuf,
    journal_id: u64,
    next_usn: i64,
}

impl UsnWatcher {
    /// Starts watching `root`, from now.
    pub fn new(root: &Path) -> Result<Self> {
        Self::resume(root, &[])
    }

    /// Starts watching from a saved position, falling back to "from now" plus a
    /// rescan request if that position is no longer usable.
    pub fn resume(root: &Path, saved: &[u8]) -> Result<Self> {
        let letter = root
            .components()
            .next()
            .and_then(|c| c.as_os_str().to_string_lossy().chars().next())
            .ok_or_else(|| Error::Platform(format!("no drive letter in {}", root.display())))?;

        let volume = Volume::open(letter)?;
        let j = volume.query()?;

        let (journal_id, next_usn) = match decode_position(saved) {
            Some((id, usn)) if id == j.id && usn >= j.lowest_valid_usn => (id, usn),
            // Either a fresh start, a recreated journal, or a position the
            // journal has already trimmed past. All three mean the same thing:
            // start from the head and tell the caller to rescan.
            _ => (j.id, j.next_usn),
        };

        Ok(Self {
            volume,
            root: root.to_path_buf(),
            journal_id,
            next_usn,
        })
    }

    /// Whether a saved position can still be honoured. A `false` here is what
    /// turns into [`Changes::needs_rescan`].
    pub fn position_is_usable(root: &Path, saved: &[u8]) -> Result<bool> {
        let letter = root
            .components()
            .next()
            .and_then(|c| c.as_os_str().to_string_lossy().chars().next())
            .ok_or_else(|| Error::Platform(format!("no drive letter in {}", root.display())))?;
        let volume = Volume::open(letter)?;
        let j = volume.query()?;
        Ok(match decode_position(saved) {
            Some((id, usn)) => id == j.id && usn >= j.lowest_valid_usn,
            None => false,
        })
    }
}

fn decode_position(b: &[u8]) -> Option<(u64, i64)> {
    if b.len() < 16 {
        return None;
    }
    Some((
        u64::from_le_bytes(b[0..8].try_into().ok()?),
        i64::from_le_bytes(b[8..16].try_into().ok()?),
    ))
}

impl Watcher for UsnWatcher {
    fn poll(&mut self) -> Result<Changes> {
        let j = self.volume.query()?;
        let mut col = Collector::new();

        // The journal was recreated, or has already discarded our position.
        // Nothing incremental is possible.
        if j.id != self.journal_id || self.next_usn < j.lowest_valid_usn {
            col.require_rescan();
            self.journal_id = j.id;
            self.next_usn = j.next_usn;
            return Ok(col.finish());
        }

        let mut req = ReadRequest {
            start_usn: self.next_usn,
            reason_mask: u32::MAX,
            journal_id: j.id,
            ..Default::default()
        };
        let mut buf = vec![0u8; 1 << 20];
        // One resolve costs ~109 µs, and Phase 0 measured ~3 records per change,
        // so collapsing by FRN first is most of the work saved.
        let mut seen: HashMap<u64, Seen> = HashMap::new();

        loop {
            let returned = match self.volume.ioctl(
                FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
                &req as *const _ as *const c_void,
                size_of::<ReadRequest>() as u32,
                &mut buf,
            ) {
                Ok(n) => n as usize,
                Err(ERROR_JOURNAL_ENTRY_DELETED) => {
                    col.require_rescan();
                    self.next_usn = j.next_usn;
                    return Ok(col.finish());
                }
                Err(e) => {
                    return Err(Error::Platform(format!(
                        "FSCTL_READ_UNPRIVILEGED_USN_JOURNAL failed: Windows error {e}"
                    )));
                }
            };
            if returned < 8 {
                break;
            }
            let next_start = rd_u64(&buf, 0) as i64;
            if returned == 8 {
                // Header only: the journal is drained.
                self.next_usn = next_start;
                break;
            }

            let mut off = 8usize;
            while off < returned {
                match parse(&buf[off..returned]) {
                    Some((rec, len)) => {
                        col.bump_records();
                        seen.entry(rec.frn).or_default().add(&rec);
                        off += len;
                    }
                    None => break,
                }
            }

            // Guard against a driver that stops advancing.
            if next_start <= req.start_usn {
                break;
            }
            req.start_usn = next_start;
            self.next_usn = next_start;
        }

        // Resolving a parent is worth caching: a batch of deletions from one
        // directory would otherwise pay ~109 µs each for the same answer.
        let mut parents: HashMap<u64, Option<String>> = HashMap::new();
        let root = &self.root;
        let hint = self.volume.0;
        // Every directory the entry was in, marked dirty: re-listing one
        // against the index is how something that left it is found, since the
        // journal will not name what left.
        let mut mark_parents = |col: &mut Collector, seen: &Seen| {
            for p in &seen.parents {
                let dir = parents.entry(*p).or_insert_with(|| {
                    resolve(hint, *p).and_then(|full| relative_to_dir(root, &full))
                });
                if let Some(d) = dir {
                    col.insert_dir(d.clone());
                }
            }
        };

        for (frn, s) in seen {
            let here = resolve(hint, frn);
            if s.is_dir {
                match here {
                    // Renamed or moved to where it is now. Nothing inside it
                    // produced a record — the files' own entries were never
                    // touched — so the whole tree goes to the consumer to
                    // walk, and the directory it left goes in dirty, which is
                    // how its old name is found gone. A directory moved out
                    // of the watched root resolves outside it: only the
                    // second half applies.
                    Some(full) if s.renamed() => {
                        if let Some(rel) = relative_to(root, &full) {
                            col.insert_tree(rel);
                        }
                        mark_parents(&mut col, &s);
                    }
                    // Any other record of a live directory is about the
                    // directory itself; files created inside it report
                    // themselves.
                    Some(_) => {}
                    // Deleted — and its files' records are unrecoverable here,
                    // because their parent (this directory) is gone too.
                    // Skipping it, which the first version did, made `rm -rf`
                    // on a tree produce *zero* changes. The one thing still
                    // resolvable is the directory's own parent: report it
                    // dirty, and the consumer compares the index's idea of its
                    // subdirectories against the disk.
                    None => mark_parents(&mut col, &s),
                }
                continue;
            }
            match here {
                Some(full) => {
                    // Outside the watched root is the common case, not an
                    // error: the journal covers the whole volume, so most
                    // records are for files nothing here cares about.
                    if let Some(rel) = relative_to(root, &full) {
                        col.insert_path(rel);
                    }
                    // A rename or a move leaves its old name behind in the
                    // index unless the directory it left is looked at. Missed
                    // before, so every renamed file stayed live under its old
                    // name until the hourly sweep found it gone.
                    if s.renamed() {
                        mark_parents(&mut col, &s);
                    }
                }
                // Gone, so it cannot be asked its name. The containing
                // directory usually still exists; re-listing it against the
                // index is what identifies what disappeared.
                None => mark_parents(&mut col, &s),
            }
        }

        Ok(col.finish())
    }

    fn position(&self) -> Position {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&self.journal_id.to_le_bytes());
        v.extend_from_slice(&self.next_usn.to_le_bytes());
        v
    }
}
