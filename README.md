**English** · [Русский](README.ru.md) · [Deutsch](README.de.md)

# syncapp

Two-way file sync between Windows and macOS over the local network. No cloud, no
server, no account — two machines that have been introduced to each other once
and talk directly after that.

Built for corpora that make other tools give up. It runs every day on a folder
of roughly **two million files and 115 GB**, between a Windows desktop and a
MacBook on ordinary Wi-Fi. The largest controlled run brought 1 778 539 files and
85.27 GiB to byte-identical agreement on both sides, verified by sampled
SHA-256.

Status: working and in daily use. 290 tests.

```
cargo build --release
```

## Five minutes to a synced pair

Introduce the machines. One waits, the other asks; both sides confirm, and the
trust is written down so it never has to happen again.

```bash
syncapp pair
```

```bash
syncapp pair --with <the id the other machine printed>
```

Then run a daemon on each, pointing at the folder that machine keeps and giving
both ends the same `--folder-id`:

```bash
syncapp daemon --folder D:\work --folder-id 1
```

```bash
syncapp daemon --folder ~/work --folder-id 1
```

The folder id is what makes `D:\work` here and `~/work` there the same folder.
Paths differ between machines; the id does not.

Each daemon prints a panel address — `http://127.0.0.1:8384` by default — and
that is where you watch it work.

## The panel

Localhost only, one page, refreshed every second. It shows what the daemon
knows: how many files are indexed, which peers are reachable, what is moving and
how fast, whole-folder progress rather than progress through the current wave,
and a tail of what happened.

Six things there can act:

- **Sync** — checks there is a peer to talk to, then asks for one sync. When
  the transfer finishes, the daemon re-runs the Check comparison and the button
  reports that verdict — "done" is measured, not assumed. Needed when the
  daemons run `--listen-only` (see below).
- **A peer's address** — type `192.168.1.5` when discovery cannot find the other
  machine. The port is filled in for you; a typed one wins. An address given by
  hand outranks discovery, until it stops answering while the same device
  announces a new host number on the same subnet and port: DHCP moved it, and
  the daemon follows.
- **Check** — compares the two folders outright: both sides sum a 256-bit
  fingerprint over every path and content hash, and they match exactly when the
  folders hold the same files. Moves nothing. A count agrees by coincidence;
  this does not. When they differ, «find where» walks the tree with the same
  summary — one exchange per level, every subfolder of the level at once — and
  names the subfolders the difference is in, and at the bottom the files
  themselves, with each one's size on both machines.
- **A subfolder** — pick one with the folder button and both buttons work on
  that alone. A folder something writes to all day never reports agreement, and
  the question a person has is usually about the part they were just working in.
- **The conflict count** — click it to see which files conflicted and where the
  copy that lost is sitting. A conflict is settled once. The same two versions
  meeting again on the next sync is never a person, and the panel says so in
  red, with the path: a defect to report, not a reason to sync again.
- **Held deletions** — a batch the guard refused shows as a banner on the
  machine whose files they are, with what it holds: which directories, whether
  all of each, and whether every file's bytes also exist elsewhere in the
  folder. A folder that was moved or renamed looks to the guard like a mass
  deletion of its old paths; the report shows every byte alive under the new
  names, and where the folder went. Files with no copy anywhere come first,
  being the ones worth a look. The full list opens in a window and is written
  to a text file beside the index. The button lets through exactly the list
  that was shown. The other machine's panel says the batch was held and why,
  and which of its deletions they were — with the same report: which were
  moves, and which were deleted for good.

The write routes are guarded by a token generated per run and baked into the
page the daemon itself serves, so the buttons work with no ceremony and a
request from anywhere else gets a 403. Nothing on the panel can reconfigure a
folder, and the one thing that can remove a file — letting a held deletion
through — removes only what the other machine already deleted, only when a
person at this machine says so, and only into `.syncapp/trash`. A request whose
Host header is not a loopback name gets a 403, or another site could point its
own name at 127.0.0.1 and read the page, token and all.

The panel's own labels are in Russian; the names above are what the buttons do.
Everything else — code, comments, documentation — is in English.

## Always on, or on a button

By default a daemon syncs whenever it notices a change. That is not always what
you want from a laptop.

`--listen-only` keeps the useful half of a resident daemon and drops the rest:
the index stays warm, the folder is still watched, and whatever a peer opens is
answered in full — but it never opens a conversation itself. Nothing crosses the
wire until someone asks. Local changes are still indexed; they wait.

`--once` is the other half. It indexes, reconciles, transfers, and exits when
both folders agree and the link has been quiet for a few seconds. Exit code 0
means they converged.

Run both machines `--listen-only` at login and sync from the panel button, and
you have sync that happens when you say so. A conversation needs a listener, and
that is what the resident daemon is for.

## What it does about the hard parts

**Newer is decided by history, not by clock.** Wall clocks on two machines do
not agree, and a synchroniser that trusts them silently picks the wrong file.
Each file carries a version vector: A is newer than B only when it has seen
everything B has and more. When neither has, they are concurrent — two people
edited without knowing about each other — and no amount of clock reading turns
that into an ordering.

**A conflict never enters the folder.** The winner is chosen by content hash:
arbitrary, but identical on every machine, which is the property that matters —
a rule based on modification time has three machines picking three different
winners. The copy that lost goes to `.syncapp/conflicts`, outside the synced
tree, and nothing about it propagates. Writing `file.sync-conflict-2026.txt`
next to the original would sync too, and then every device has a conflict copy
and the copies conflict with each other. Only the side that lost records
anything, and it adopts the winner's history: a sync cut off half-way leaves
the conflict for the next one to settle, rather than a history that makes the
losing edit look merely old.

**The disk is asked before anything is decided.** The index is only as fresh
as the last read of the change feed — up to a minute on a busy Mac — and every
decision weighs the peer's version against what the index says this side
holds. A file edited in that gap looked like the old version, the peer's copy
won on history, and the edit was overwritten with no copy kept. Now the disk is
asked first: a stat, and a hash only if the stat moved. An edit the index has
not seen yet is recorded exactly as the change feed would record it, and the
decision is a real one, conflict and quarantine included. The side sending a
file does the same, so the history that travels with the bytes describes those
bytes; and a large file whose blocks take minutes to arrive is checked again
before it replaces anything.

**Machine-generated caches stay machine-local.** A `.pyc` inside `__pycache__`
is written by Python from the source beside it, with the source's mtime baked
into its header — two machines never hold the same bytes for long, and syncing
them can never converge, because the next run of the code rewrites what the
sync just delivered. So they are not indexed, not offered, not fetched; each
machine keeps its own. Found as the only divergence between two folders of 1.9
million files, resynced daily to no effect.

**Deletions propagate, and are guarded.** A deleted file leaves a tombstone, so
"this peer deleted it" is distinguishable from "this peer has not received it
yet". Before applying any of them the guard looks at everything the peer wants
deleted in this sync and asks whether it looks like a folder being emptied
rather than files being deleted — over 10 000 files, or over half the folder —
and refuses the lot, loudly, on the panel of the machine whose files would go.
The other machine is told too: its panel says how many deletions were held and
why, rather than only that the folders still differ. A held batch is approved
with one button under that banner — exactly the files that were on the screen,
from that peer only, spent by the session that applies them — with no restart.
Should the other machine have started asking for something else in the
meantime, the approval does not apply and the guard judges the new batch on its
own: an approval used to be a count, and a batch of other files of the same
size went through on an answer given about the first. Whatever is applied goes
to `.syncapp/trash` first, and stays there thirty days or ten gigabytes,
whichever runs out first.

**A path from a peer decides nothing.** Every path that arrives over the wire
is checked before anything is read, written or deleted: `..`, an absolute
path, a drive letter, a backslash on Windows and the engine's own `.syncapp`
are refused, and blocks are served only for files the index holds. Pairing
trusts a device with a folder, not with the machine the folder is on.

**Killing it loses nothing.** Every write is durable before it is recorded, the
watcher's position is saved only after the changes it covers are in the index,
and a session is disposable: everything it knows is derived from the two
indexes, so an interrupted one leaves no state to repair. Reconnect, start a
fresh one, and it re-derives exactly what is still missing. Partially
transferred files are kept and resumed rather than restarted. The crash suite
runs every crash point in a workload, twice — whole writes and torn sectors —
against one property: *the index never claims what it cannot prove.*

There is a shutdown handler, and it is courtesy rather than correctness: on a
notice from the system it closes the connection so the peer learns now instead
of waiting out a timeout, and writes a last line to the log so "shut down or
fell over" is answerable. Nothing depends on it running. A path that were
*required* to run is a path whose absence is a data-loss bug, which is what
having none was protecting against.

**It does not flatten the link.** Reconciling 1.7 million paths produces
hundreds of frames and hundreds of megabytes; sending them all at once left no
room for anything else, and the peer's dial could not complete inside its own
timeout. Reconciliation now leaves in a window, and each frame arriving from the
peer releases one more — a peer that is answering is a peer that has room.

## Under it

- **Index** — redb, one per folder, outside the folder. BLAKE3 content hashes,
  version vectors, tombstones.
- **Change feed** — the USN journal on Windows, FSEvents on macOS, both
  warm-started from a saved position so a restart replays rather than rescans. A
  lost position forces a full scan and says so. A directory that is renamed or
  moved is walked whole at once — the files inside it produce no events of
  their own — and its old place leaves the index.
- **Transport** — QUIC (quinn), one connection per peer, each message on its own
  unidirectional stream. Closed by default: only paired devices may connect.
- **Discovery** — mDNS, treated as a convenience. Access points block multicast,
  VPN adapters break it, and DHCP moves addresses; `--addr` and the panel's
  address field are the answer, and both outrank discovery.
- **Transfers** — small files are bundled, large ones split into blocks and
  block maps so only what differs crosses, staged in a partial file that
  survives an interruption. Blocks are asked for in a 64 MiB window across the
  session, so a file of any size costs either side a window of memory rather
  than the file.

## Flags worth knowing

| Flag | What it is for |
|---|---|
| `--folder-id <n>` | Same id on both machines. Folders are named by id, not path. |
| `--listen-only` | Answer, never call. The resident half of sync-on-a-button. |
| `--once` | Sync once and exit. The other half. |
| `--send-only` | Serve this folder and never write to it. For a source folder whose owner must be able to trust that syncing cannot change it. |
| `--addr <id>=<ip:port>` | Where a peer is, when discovery cannot say. |
| `--force-deletions` | Apply whatever the guard holds, for this run only and without asking. The button under the panel's banner is the usual way; this is for a machine with no browser. |
| `--ui-port <n>` | Panel port. Falls back to a free one, so two daemons on one machine both get a panel. |

`syncapp <command> --help` has the rest, and says why rather than only what.

## Tests

```bash
cargo test
```

258 of them, and the interesting ones are not unit tests. The convergence
test runs thousands of seeded cases of random work on two peers — creations,
edits, partial edits of large files, deletions, renames of files and
directories, copies, touches, sizes drawn around the boundaries that change the
code path — with indexes that catch up by scan, by change feed or not at all,
and syncs that run to the end, are cut off part-way, or run while files are
still changing. Then it checks what matters: both folders are identical, and
every version somebody wrote and nobody replaced is in the folder or in a
conflict copy. It found six ways to lose an edit or a file that no scenario
anyone had written exercised. `SimNet` runs the protocol under reordering,
duplication and partition; `SimFs` runs the applier against a filesystem that
models crash semantics honestly; the semantics suite drives two real peers
through real files and asserts that whichever version loses is still on disk
somewhere afterwards.

A file's content hash, a block's hash and a deletion are three types rather
than one array of 32 bytes. Two of the bugs the live pair found came from
passing one where another was meant, and neither compiles now.

Several tests exist because a change made them fail. The comment above such a
test says what it cost to find, which is the part worth keeping.

## Layout

```
crates/core/           the engine: index, scanner, reconciliation, sessions,
                       transfers, versions, safety, transport, watchers
crates/cli/            the binary: pair, daemon, panel
crates/cli/examples/   read-only tools for asking an index questions: one path's
                       version vector, a prefix's entries, per-directory counts
                       for finding where two indexes disagree
```

Why each decision is what it is lives next to the decision, in the module that
owns it, usually with the measurement that fixed it. There is no separate design
document to fall out of date.

## Deployment files

Autostart entries, desktop buttons and address lists are per-machine: they carry
real paths, device ids and LAN addresses, and are useless anywhere else, so they
are not in the repository. They are small — a Startup shortcut or a launchd
agent that runs `syncapp daemon --listen-only`, and a button beside it.

Have that button **ask the resident daemon**: `POST /sync` to its panel, with
the token read out of the page it serves. The obvious alternative — a second
daemon running `--once` — has to stand the resident one down first, because
redb allows a single writer, and killing a daemon mid-receive is not free. A
receive is durable-first: the bytes are in place before the index records their
hash, so a daemon killed between the two leaves the file new on disk and old in
the index, and the next start reads the peer's content as local work and invents
an edit nobody made. Reconciliation cannot see it — it compares `(path, hash)`,
and the bytes agree — so it waits, and surfaces as a conflict settled by the
larger hash, which is recency-blind. Asking the panel needs no kill at all.

## Licence

MIT or Apache-2.0, at your option.
