//! A held batch, presented: the report built off the daemon's loop, the full
//! list written where a person can open it, and the lines the console prints.
//!
//! The analysis is the core's ([`syncapp_core::held`]). This is the part that
//! knows about threads, files and the language on the panel.
//!
//! # Off the loop
//!
//! A report is a few lookups per path, and on a warm index eleven thousand
//! paths take a few hundredths of a second. The index on the Mac is four
//! gigabytes against a 64 MiB cache, though, and there the same lookups are
//! disk reads: seconds, or tens of seconds for a large batch. A daemon loop
//! that stops for that long stops answering its peer, and the peer's stall
//! detector starts abandoning sessions. So the report is built on a thread of
//! its own, reading its own snapshot of the index, and the panel shows the
//! batch at once and the report when it lands.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Sender;

use syncapp_core::held::{EXAMINE_MAX, HeldReport, Side, Standing};
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::util::{human_bytes, human_count};

/// Files a report keeps for the panel's list. Every one of them goes to the
/// file; the page gets the ones worth looking at first.
pub const FILES_SHOWN: usize = 500;

/// A report to build.
pub struct Job {
    pub index: Arc<Index>,
    pub folder: FolderId,
    pub peer: PeerId,
    /// The peer as a person knows it, for the file's header.
    pub peer_label: String,
    pub side: Side,
    pub id: u64,
    pub reason: String,
    /// The whole batch's size, which on the deleting side can exceed the
    /// paths the peer named.
    pub deletions: u64,
    pub paths: Vec<String>,
    pub list_path: PathBuf,
}

/// A report that has been built, or failed to be.
pub struct Done {
    pub peer: PeerId,
    pub side: Side,
    pub id: u64,
    pub report: Result<HeldReport, String>,
    /// Where the full list went, when writing it worked.
    pub list: Option<PathBuf>,
}

/// Builds the report on a thread of its own and sends it back. See the
/// module docs for why it may not run on the loop.
pub fn spawn(job: Job, tx: Sender<Done>) {
    std::thread::spawn(move || {
        let report = HeldReport::build(&job.index, job.folder, &job.paths, job.side)
            .map_err(|e| e.to_string());
        let list = match &report {
            Ok(r) => match write_list(&job, r) {
                Ok(()) => Some(job.list_path.clone()),
                Err(e) => {
                    println!(
                        "  held          could not write {}: {e}",
                        job.list_path.display()
                    );
                    None
                }
            },
            Err(_) => None,
        };
        let report = report.map(|mut r| {
            r.files.truncate(FILES_SHOWN);
            r
        });
        let _ = tx.send(Done {
            peer: job.peer,
            side: job.side,
            id: job.id,
            report,
            list,
        });
    });
}

/// The batch, every path, with what the report found about each — in a plain
/// text file beside the index, so it can be read on a machine with no
/// browser, and kept after the batch is approved.
fn write_list(job: &Job, r: &HeldReport) -> std::io::Result<()> {
    let mut out = String::new();
    let _ = writeln!(out, "# syncapp — удаления, которые придержал тормоз");
    let _ = writeln!(out, "#");
    match job.side {
        Side::Holding => {
            let _ = writeln!(
                out,
                "# Эти файлы удалены на машине «{}», и она просит удалить их здесь.",
                job.peer_label
            );
            let _ = writeln!(
                out,
                "# Здесь ничего не удалено: тормоз придержал пачку целиком."
            );
        }
        Side::Deleting => {
            let _ = writeln!(
                out,
                "# Эти файлы удалены здесь. Машина «{}» придержала их удаление у себя,",
                job.peer_label
            );
            let _ = writeln!(out, "# и у неё ничего не удалено.");
        }
    }
    let _ = writeln!(out, "# Причина: {}", job.reason);
    let _ = writeln!(out, "# Пачка: {:016x}", job.id);
    let _ = writeln!(out, "# Всего: {} файлов", job.deletions);
    if (job.paths.len() as u64) < job.deletions {
        let _ = writeln!(
            out,
            "# Вторая машина назвала {} из них — равномерную выборку.",
            job.paths.len()
        );
    }
    if r.examined < r.total {
        let _ = writeln!(
            out,
            "# Проверено по индексу: {} из {} (больше {EXAMINE_MAX} — проверяется выборка).",
            r.examined, r.total
        );
    }
    let _ = writeln!(out, "#");

    let section = |out: &mut String, title: &str, n: u64| {
        let _ = writeln!(out);
        let _ = writeln!(out, "## {title} — {n}");
    };
    let only_title = match job.side {
        Side::Holding => format!(
            "Единственные экземпляры: таких байтов больше нигде в папке нет ({})",
            human_bytes(r.only_bytes)
        ),
        Side::Deleting => {
            "Удалены по-настоящему: таких байтов здесь больше нигде нет, единственные копии — на второй машине"
                .to_string()
        }
    };
    let unknown_title = match job.side {
        Side::Holding => "Нечего сравнивать: файла здесь уже нет",
        Side::Deleting => {
            "Нечего сравнивать: надгробие не помнит, что удалило, или файл здесь снова есть"
        }
    };
    let copied_title = match job.side {
        Side::Holding => "Есть копия в папке — удаление ничего не потеряет",
        Side::Deleting => "Перенесены или скопированы: те же байты лежат здесь под другим путём",
    };

    let mut last: Option<u8> = None;
    for f in &r.files {
        let rank = match f.standing {
            Standing::Only => 0,
            Standing::Unknown => 1,
            Standing::CopyAt(_) => 2,
            Standing::Empty => 3,
        };
        if last != Some(rank) {
            last = Some(rank);
            match rank {
                0 => section(&mut out, &only_title, r.only),
                1 => section(&mut out, unknown_title, r.unknown),
                2 => section(&mut out, copied_title, r.copied),
                _ => section(&mut out, "Пустые файлы — терять нечего", r.empty),
            }
        }
        match &f.standing {
            Standing::CopyAt(q) => {
                let _ = writeln!(out, "{}\t→ {q}", f.path);
            }
            _ => {
                let _ = writeln!(out, "{}", f.path);
            }
        }
    }

    if r.examined < r.total {
        let seen: std::collections::HashSet<&str> =
            r.files.iter().map(|f| f.path.as_str()).collect();
        section(
            &mut out,
            "Не проверены: пачка больше, чем проверяется за раз",
            r.total - r.examined,
        );
        for p in job.paths.iter().filter(|p| !seen.contains(p.as_str())) {
            let _ = writeln!(out, "{p}");
        }
    }

    if let Some(dir) = job.list_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&job.list_path, out)
}

/// What the console says once a report is in: where the batch is, and
/// whether anything in it exists nowhere else.
pub fn console(peer: &PeerId, side: Side, r: &HeldReport, list: Option<&Path>) {
    let whose = match side {
        Side::Holding => format!("held from {}", peer.short()),
        Side::Deleting => format!("held by {}", peer.short()),
    };
    println!();
    println!("  HELD          {whose}: {} files", human_count(r.total));
    let place = if r.common.is_empty() {
        "the folder root".to_string()
    } else {
        r.common.clone()
    };
    let whole = match side {
        Side::Holding if r.common_live == r.total => " — the whole of it".to_string(),
        Side::Holding => format!(
            " — {} of its {} files",
            human_count(r.total),
            human_count(r.common_live)
        ),
        Side::Deleting if r.common_live == 0 => " — gone from here entirely".to_string(),
        Side::Deleting => String::new(),
    };
    println!("                in {place}{whole}");
    // Where the whole batch went, when it is one directory; with several, each
    // has its own answer, and one about the root would overstate it.
    let one_group = r.groups.len() <= 1;
    if one_group && let Some(to) = &r.common_moved_to {
        println!(
            "                its copies are in {}",
            if to.is_empty() { "the folder root" } else { to }
        );
    }
    if !one_group {
        for g in r.groups.iter().take(8) {
            let name = if g.dir.is_empty() {
                "the folder root"
            } else {
                &g.dir
            };
            let to = match &g.moved_to {
                Some(t) if t.is_empty() => " -> copies in the folder root".to_string(),
                Some(t) => format!(" -> copies in {t}"),
                None => String::new(),
            };
            println!("                  {name}: {}{to}", human_count(g.files));
        }
    }
    // A tombstone keeps no size, so the deleting side has none to report.
    let only_bytes = match side {
        Side::Holding => format!(" ({})", human_bytes(r.only_bytes)),
        Side::Deleting => String::new(),
    };
    println!(
        "                {} have the same bytes elsewhere in the folder, {} are the only copy{only_bytes}, {} empty, {} not comparable",
        human_count(r.copied),
        human_count(r.only),
        human_count(r.empty),
        human_count(r.unknown),
    );
    if r.examined < r.total {
        println!(
            "                (a sample of {} of {} was examined)",
            human_count(r.examined),
            human_count(r.total)
        );
    }
    if let Some(p) = list {
        println!("                full list: {}", p.display());
    }
    println!();
}
