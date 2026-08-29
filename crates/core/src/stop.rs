//! Being told to stop, and making one use of the notice.
//!
//! # Courtesy, never correctness
//!
//! Killing this process at any instant loses nothing. That is the property the
//! whole durability sequence exists to provide and the crash suite exists to
//! prove, and nothing in this module may become load-bearing for it. A shutdown
//! path that is *required* to run is a shutdown path whose absence is a
//! data-loss bug — which is exactly what having none was protecting against,
//! and why the daemon's module docs say so in as many words.
//!
//! So everything here is best effort, bounded, and safe to skip entirely. Pull
//! the plug and the next start is identical to a clean one. What the notice
//! buys is two things a hard kill cannot:
//!
//! - **The peer finds out now.** A daemon that vanishes leaves the other end
//!   waiting on a QUIC idle timeout: thirty seconds of a panel reporting "жду
//!   ответа" about a machine that is already off, and a stall detector that has
//!   to fire before the session is given up. One close frame and the other side
//!   knows immediately.
//! - **The log says which it was.** A final line answers "was it shut down or
//!   did it fall over" without anyone guessing from where the log stops.
//!
//! # Why a flag on one platform and the work itself on the other
//!
//! The two systems ask in opposite ways, and the difference is not cosmetic.
//!
//! On Unix a signal handler may call only async-signal-safe functions. Closing
//! a QUIC connection is emphatically not one — it takes locks and allocates. An
//! atomic store *is* safe, so the handler stores and a waiting thread does the
//! work.
//!
//! Windows is the reverse. For `CTRL_CLOSE_EVENT`, a logoff or a shutdown the
//! system terminates the process as soon as the handler returns, so a thread
//! handed the job never gets to run. There the handler does the work itself,
//! inside the few seconds Windows allows before it stops asking politely.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static STOPPING: AtomicBool = AtomicBool::new(false);
static ACTION: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// True once the system has asked this process to stop.
///
/// A long loop can check it to leave early; nothing has to.
pub fn stopping() -> bool {
    STOPPING.load(Ordering::Relaxed)
}

/// Registers what to do when the system asks this process to stop, and arms the
/// platform's notification.
///
/// The action runs at most once, on a thread that is not the main one, and must
/// finish quickly — the OS is already counting, and being late is worse than
/// being terse. The process exits when it returns.
///
/// Calling this twice does nothing the second time. On a platform with no
/// notification wired up it registers the action and never runs it, which is
/// the correct outcome rather than a missing feature: see the module docs.
pub fn on_shutdown<F>(action: F)
where
    F: Fn() + Send + Sync + 'static,
{
    if ACTION.set(Box::new(action)).is_err() {
        return;
    }
    arm();
}

/// Runs the registered action once, whichever path gets here first.
fn run_action() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(action) = ACTION.get() {
        action();
    }
}

#[cfg(unix)]
fn arm() {
    // SIGTERM is what launchd sends before it resorts to SIGKILL, and what a
    // service manager sends anywhere else. SIGINT is Ctrl+C. SIGHUP is the
    // terminal going away, which for a daemon started from a shell is the same
    // request in different clothes.
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe { libc::signal(sig, on_signal as libc::sighandler_t) };
    }

    // The handler cannot do the work, so someone has to wait for it. Fifty
    // milliseconds is imperceptible against the seconds the system allows and
    // costs nothing while the daemon is simply running.
    std::thread::spawn(|| {
        while !stopping() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        run_action();
        std::process::exit(0);
    });
}

/// The only thing that may happen inside a signal handler.
#[cfg(unix)]
extern "C" fn on_signal(_sig: i32) {
    STOPPING.store(true, Ordering::Relaxed);
}

#[cfg(windows)]
fn arm() {
    unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_console), 1) };
}

/// Runs on a thread of the system's making, for every flavour of "stop".
///
/// Returning 1 tells Windows the event was handled. For a close, logoff or
/// shutdown it then terminates the process — but for Ctrl+C "handled" means
/// *keep running*, and a daemon that ignores Ctrl+C is a daemon someone kills
/// with Task Manager. So this leaves under its own power instead, which is the
/// same outcome in every case and one fewer difference between them.
#[cfg(windows)]
unsafe extern "system" fn on_console(_event: u32) -> windows_sys::Win32::Foundation::BOOL {
    STOPPING.store(true, Ordering::Relaxed);
    run_action();
    std::process::exit(0);
}

#[cfg(not(any(unix, windows)))]
fn arm() {}
