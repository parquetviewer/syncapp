//! macOS FSEvents, behind [`Watcher`].
//!
//! ## UNVERIFIED
//!
//! Written on a Windows host, where `cfg(target_os = "macos")` keeps it out of
//! the build entirely, so the first `cargo check` on a Mac is also its first
//! compile. The underlying calls were measured first — 56/56 paths
//! replayed after a full restart, and `MustScanSubDirs` provoked on demand — but
//! this is a rewrite of that code, not a copy of it. Expect to fix signatures
//! against the installed `fsevent-sys`.
//!
//! ## What Phase 0 established, and what it forces here
//!
//! **A replay is a dirty-path set, never a log.** Flags are a union over a
//! path's whole life: a file created before the mark still reports `Created`,
//! one that exists reports `Removed|Renamed`, and events arrive sorted by path
//! rather than by time. So this reports paths and lets the scanner decide what
//! happened by comparing against the index — which is the only approach that is
//! correct.
//!
//! **The callback does nothing but enqueue.** Every loss observed in Phase 0 was
//! `UserDropped` — the client falling behind — with `KernelDropped` at zero, and
//! that was with a callback doing far less than a naive one would.
//!
//! **A drop costs a rescan of the watch root, not a subtree.**
//! `MustScanSubDirs` arrived carrying the watch root even though all the
//! activity was one level below it. There is no cheaper recovery, which is why
//! the design keeps one stream per synced folder rather than one for everything.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString, c_void};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use core_foundation_sys::array::{CFArrayCreate, CFArrayRef, kCFTypeArrayCallBacks};
use core_foundation_sys::base::{CFRelease, kCFAllocatorDefault};
use core_foundation_sys::runloop::{
    CFRunLoopGetCurrent, CFRunLoopRef, CFRunLoopRun, CFRunLoopStop, kCFRunLoopDefaultMode,
};
use core_foundation_sys::string::{CFStringCreateWithCString, kCFStringEncodingUTF8};
use fsevent_sys as fse;

use super::{Changes, Error, Position, Result, Watcher};

const CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002;
const CREATE_FLAG_WATCH_ROOT: u32 = 0x0000_0004;
/// Without this, events are reported per *directory*, which is far too coarse.
const CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010;

const EV_MUST_SCAN_SUBDIRS: u32 = 0x0000_0001;
const EV_USER_DROPPED: u32 = 0x0000_0002;
const EV_KERNEL_DROPPED: u32 = 0x0000_0004;
const EV_EVENT_IDS_WRAPPED: u32 = 0x0000_0008;
const EV_HISTORY_DONE: u32 = 0x0000_0010;
const EV_ITEM_REMOVED: u32 = 0x0000_0200;
const EV_ITEM_RENAMED: u32 = 0x0000_0800;
const EV_ITEM_IS_DIR: u32 = 0x0002_0000;

/// Everything the callback touches. Kept as small as possible: the callback's
/// only job is to append and return.
#[derive(Default)]
struct Shared {
    paths: BTreeSet<String>,
    /// Directories renamed or removed, by either of their names. See
    /// [`Changes::trees`].
    trees: BTreeSet<String>,
    records: u64,
    must_rescan: bool,
    last_id: u64,
    root: PathBuf,
}

impl Shared {
    fn note(&mut self, path: &str, flags: u32, id: u64) {
        self.records += 1;
        self.last_id = self.last_id.max(id);

        if flags & EV_HISTORY_DONE != 0 {
            return; // a sentinel, not a change
        }
        if flags
            & (EV_MUST_SCAN_SUBDIRS | EV_USER_DROPPED | EV_KERNEL_DROPPED | EV_EVENT_IDS_WRAPPED)
            != 0
        {
            self.must_rescan = true;
            self.paths.clear();
            self.trees.clear();
            return;
        }
        if self.must_rescan {
            return;
        }
        if flags & EV_ITEM_IS_DIR != 0 {
            // A directory that was renamed or moved arrives as one event per
            // name and nothing for the files inside it, whose own entries were
            // never touched. Both names go to the consumer: the one that
            // exists is walked, the one that does not takes its subtree out of
            // the index. Any other directory event is about the directory, and
            // its contents report themselves.
            if flags & (EV_ITEM_RENAMED | EV_ITEM_REMOVED) != 0
                && let Some(rel) = relative(&self.root, Path::new(path))
            {
                self.trees.insert(rel);
            }
            return;
        }
        if let Some(rel) = relative(&self.root, Path::new(path)) {
            self.paths.insert(rel);
        }
    }
}

fn relative(root: &Path, full: &Path) -> Option<String> {
    let rel = full.strip_prefix(root).ok()?;
    let mut out = String::new();
    for (i, c) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&c.as_os_str().to_string_lossy());
    }
    if out.is_empty() { None } else { Some(out) }
}

extern "C" fn callback(
    _stream: fse::FSEventStreamRef,
    info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const u32,
    event_ids: *const u64,
) {
    if info.is_null() {
        return;
    }
    // The `Arc` is owned by the watcher and outlives the stream, which is
    // invalidated before it is dropped.
    let shared = unsafe { &*(info as *const Mutex<Shared>) };
    let paths = event_paths as *const *const std::os::raw::c_char;

    let mut guard = match shared.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    for i in 0..num_events {
        let flags = unsafe { *event_flags.add(i) };
        let id = unsafe { *event_ids.add(i) };
        let p = unsafe { *paths.add(i) };
        let path = if p.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        };
        guard.note(&path, flags, id);
    }
}

/// Handle to the run loop the stream lives on, so it can be stopped.
struct LoopHandle(Mutex<Option<CFRunLoopRef>>);

unsafe impl Send for LoopHandle {}
unsafe impl Sync for LoopHandle {}

pub struct FsEventsWatcher {
    shared: Arc<Mutex<Shared>>,
    run_loop: Arc<LoopHandle>,
    thread: Option<std::thread::JoinHandle<()>>,
    since: u64,
}

impl FsEventsWatcher {
    /// Watches `root` from now on.
    pub fn new(root: &Path) -> Result<Self> {
        let since = unsafe { fse::FSEventsGetCurrentEventId() };
        Self::resume(root, &since.to_le_bytes())
    }

    /// Watches `root`, replaying everything since a saved position.
    ///
    /// This is the warm start: a daemon that was stopped picks up exactly where
    /// it left off instead of walking the tree.
    pub fn resume(root: &Path, saved: &[u8]) -> Result<Self> {
        let since = match saved.len() {
            8 => u64::from_le_bytes(saved.try_into().unwrap()),
            _ => unsafe { fse::FSEventsGetCurrentEventId() },
        };

        let shared = Arc::new(Mutex::new(Shared {
            root: root.to_path_buf(),
            last_id: since,
            ..Default::default()
        }));
        let run_loop = Arc::new(LoopHandle(Mutex::new(None)));

        let c_path = CString::new(root.as_os_str().as_encoded_bytes())
            .map_err(|_| Error::Platform("path contains an interior NUL".into()))?;

        let thread_shared = Arc::clone(&shared);
        let thread_loop = Arc::clone(&run_loop);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<std::result::Result<(), String>>();

        let thread = std::thread::spawn(move || {
            unsafe {
                let cf_path = CFStringCreateWithCString(
                    kCFAllocatorDefault,
                    c_path.as_ptr(),
                    kCFStringEncodingUTF8,
                );
                if cf_path.is_null() {
                    let _ = ready_tx.send(Err("CFStringCreateWithCString failed".into()));
                    return;
                }
                let cf_array: CFArrayRef = CFArrayCreate(
                    kCFAllocatorDefault,
                    &cf_path as *const _ as *const *const c_void,
                    1,
                    &kCFTypeArrayCallBacks,
                );
                CFRelease(cf_path as *const c_void);
                if cf_array.is_null() {
                    let _ = ready_tx.send(Err("CFArrayCreate failed".into()));
                    return;
                }

                // The callback receives the inner Mutex by pointer; the Arc
                // held here keeps it alive for as long as the stream can fire.
                let info = Arc::as_ptr(&thread_shared) as *mut c_void;
                let mut context = fse::FSEventStreamContext {
                    version: 0,
                    info,
                    retain: None,
                    release: None,
                    copy_description: None,
                };

                let flags = CREATE_FLAG_FILE_EVENTS | CREATE_FLAG_NO_DEFER | CREATE_FLAG_WATCH_ROOT;
                let stream = fse::FSEventStreamCreate(
                    kCFAllocatorDefault as _,
                    callback,
                    &mut context,
                    cf_array as _,
                    since,
                    0.0,
                    flags,
                );
                CFRelease(cf_array as *const c_void);
                if stream.is_null() {
                    let _ = ready_tx.send(Err("FSEventStreamCreate failed".into()));
                    return;
                }

                let current = CFRunLoopGetCurrent();
                *thread_loop.0.lock().unwrap() = Some(current);
                // fsevent-sys types these as bare `*mut c_void` while
                // core-foundation-sys hands out `*mut __CFRunLoop` and
                // `*const __CFString`, so the casts are needed to bridge the
                // two crates' views of the same pointers.
                fse::FSEventStreamScheduleWithRunLoop(
                    stream,
                    current as *mut c_void,
                    kCFRunLoopDefaultMode as *mut c_void,
                );

                // Returns `Boolean` (u8) in some binding versions and `bool` in
                // others; comparing against Default::default() compiles against
                // either.
                let started = fse::FSEventStreamStart(stream);
                if started == Default::default() {
                    fse::FSEventStreamInvalidate(stream);
                    fse::FSEventStreamRelease(stream);
                    let _ = ready_tx.send(Err(
                        "FSEventStreamStart failed - is the path readable? Full Disk Access?"
                            .into(),
                    ));
                    return;
                }

                let _ = ready_tx.send(Ok(()));
                CFRunLoopRun();

                fse::FSEventStreamStop(stream);
                fse::FSEventStreamInvalidate(stream);
                fse::FSEventStreamRelease(stream);
            }
        });

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(Error::Platform(e)),
            Err(_) => return Err(Error::Platform("watcher thread died on start".into())),
        }

        Ok(Self {
            shared,
            run_loop,
            thread: Some(thread),
            since,
        })
    }
}

impl Drop for FsEventsWatcher {
    fn drop(&mut self) {
        if let Some(rl) = *self.run_loop.0.lock().unwrap() {
            unsafe { CFRunLoopStop(rl) };
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Watcher for FsEventsWatcher {
    fn poll(&mut self) -> Result<Changes> {
        let mut guard = match self.shared.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let changes = Changes {
            paths: std::mem::take(&mut guard.paths),
            ids: Default::default(),
            // Deletions come back as ordinary paths here; the scanner stats them,
            // finds nothing, and removes the entry. Only Windows has to go
            // through a directory, because only there is the name unrecoverable.
            dirs: Default::default(),
            trees: std::mem::take(&mut guard.trees),
            needs_rescan: std::mem::take(&mut guard.must_rescan),
            records: std::mem::take(&mut guard.records),
        };
        self.since = guard.last_id;
        Ok(changes)
    }

    fn position(&self) -> Position {
        self.since.to_le_bytes().to_vec()
    }
}
