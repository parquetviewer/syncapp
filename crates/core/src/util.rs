//! Small shared helpers.

/// Peak resident set size of this process, if the OS will say.
///
/// This is the number Phase 1 is held to: under 200 MiB at 2M files, which is
/// below what Phase 0 spent on the path list alone (§3). Worth measuring
/// wherever a large corpus is involved rather than assuming.
#[cfg(windows)]
pub fn peak_rss_bytes() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            Some(pmc.PeakWorkingSetSize as u64)
        } else {
            None
        }
    }
}

#[cfg(unix)]
pub fn peak_rss_bytes() -> Option<u64> {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) != 0 {
            return None;
        }
        // ru_maxrss is bytes on macOS, kilobytes on Linux.
        #[cfg(target_os = "macos")]
        {
            Some(ru.ru_maxrss as u64)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Some((ru.ru_maxrss as u64).saturating_mul(1024))
        }
    }
}

/// A folder-relative path as a single file name, for the engine's own
/// directory: separators become `_`.
///
/// Bounded, because a file system bounds names — 255 bytes on APFS, 255
/// UTF-16 units on NTFS — and a deep path of Cyrillic names flattened into one
/// passes that easily, at two bytes a letter. Past the bound the name keeps its
/// tail, which is the recognisable part, behind a short hash of the whole path
/// so two long paths with the same ending stay apart. Before, such a name
/// failed to create, and the trash refusing a file wedged every later deletion
/// behind it: the same error, every session, for good.
pub fn flat_name(rel: &str, max_bytes: usize) -> String {
    let flat = rel.replace(['/', '\\'], "_");
    if flat.len() <= max_bytes {
        return flat;
    }
    let hash = blake3::hash(rel.as_bytes()).to_hex();
    let keep = max_bytes.saturating_sub(9);
    let mut start = flat.len() - keep;
    while !flat.is_char_boundary(start) {
        start += 1;
    }
    format!("{}.{}", &hash[..8], &flat[start..])
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.2} {}", UNITS[i])
}

pub fn human_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// xorshift64*, for deterministic synthetic data. Not for anything else.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[inline]
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }
}

#[cfg(test)]
mod tests {
    use super::flat_name;

    #[test]
    fn a_short_path_flattens_unchanged() {
        assert_eq!(flat_name("a/b/c.txt", 200), "a_b_c.txt");
        assert_eq!(flat_name(r"a\b.txt", 200), "a_b.txt");
    }

    /// Cyrillic is two bytes a letter, so a path a person would call ordinary
    /// passes the 255 bytes a file name may hold on APFS.
    #[test]
    fn a_long_path_keeps_its_tail_within_the_bound() {
        let dir = "переписка_с_очень_длинным_названием_чата";
        let long = format!("{dir}/{dir}/{dir}/{dir}/фото_2024-01-20_12-34-56.jpg");
        assert!(long.len() > 255);
        let name = flat_name(&long, 200);
        assert!(name.len() <= 200, "{} bytes", name.len());
        assert!(name.ends_with("фото_2024-01-20_12-34-56.jpg"), "{name}");

        // Two long paths with the same ending stay apart.
        let other = format!("другая/{long}");
        assert_ne!(flat_name(&other, 200), name);
    }
}
