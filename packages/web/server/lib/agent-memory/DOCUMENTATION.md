# Agent memory

## Ownership

This module owns the agent memory store (`runtime.ts`), the `openchamber_memory`
tool's actions (`actions.ts`), the panel's routes (`routes.ts`), which store a
folder belongs to (`project-resolution.ts`), and dreaming (`dreaming.ts`), the
pass that tidies the store on its own. What a session is told about memory is
`../session-knowledge`; the panel is `packages/ui/src/components/session/project-context`.

It also owns the shared domain (`shared-store.js`): memory a space reads and
writes through an environment source its user attached. What that source is and
how its operations reach it is `../spaces`, not this module.

What the agent chooses to remember, in three domains:

| Domain | Store | Boundary |
|---|---|---|
| global | `<OPENCHAMBER_DATA_DIR>/memory.json` | one user, every project |
| project | `<OPENCHAMBER_DATA_DIR>/projects/<project-id>/memory.json` | one project, every worktree |
| shared | the folder named by `OPENCHAMBER_SPACE_SHARED_MEMORY_DIR` | only a space whose environment source declares it |

The panel, tool, HTTP routes and session index read the same runtime. No domain is
derived from a model-supplied path or project id.

## Invariants

`importEntry` inserts, replaces, or removes a known ID under the memory
scope's write lock. It checks the incoming revision inside the lock, keeps
imported timestamps, and uses the ordinary atomic document writer. It refuses
an insert into a full scope. `readSyncEntries` signals incomplete entries so
sync cannot infer deletions from sanitization. The post-write subscription
carries a user hint for HTTP edits and undo; agent and sync writes carry no
hint.

- An unreadable feature setting keeps both actions and routes closed, because
  failure to read consent cannot expose a store the user may have disabled.
- A store that cannot be read is a failure, never an empty store (`read`).
- A missing file is authoritative empty. An existing document must be an object
  with an `entries` array before individual entries are sanitized. Invalid
  documents fail reads and mutations without changing the stored bytes.
- Entry sanitization remains tolerant of legacy fields and versions. Valid empty
  arrays remain readable.
- A restatement of a stored memory replaces it rather than sitting beside it, so
  the store cannot fill with variants of one fact that later disagree.
- `createdAt` and `updatedAt` are the record of change: the panel derives "new"
  and "changed" against when the user last looked, so the store carries no
  review state of its own.
- A title holds at most 60 characters and a body at most 2000. A title is capped
  because every session carries every title, so their combined length is the
  standing cost of memory; a body is capped because the store is not a document
  archive.
- Project memory holds at most 200 entries, global memory at most 60. A wrong
  project fact costs one project and is noticed quickly; a wrong global fact
  quietly shapes every session in every project and has no code the user can
  check it against.
- Every read re-runs the threat patterns on an entry's text. The `flagged` bit
  in the file is not trusted, so an entry written before a pattern existed, or
  edited on disk since, is judged now.
- A missing or unreadable `memory-dream.json`, and a field in it the schema
  cannot read, read as never dreamed. The state only decides when the next pass
  is due and offers an undo, so it costs one early pass, never memory.
- A failed scope leaves healthy scopes available, in ordinary reads and in
  dreaming alike: a pass skips a project store it cannot read and leaves an
  unreadable global store out, logs why, and never writes to either, so a
  repaired store dreams again on a later look.
- Every write to a scope, a dreaming record and an undo included, runs under
  that scope's lock, so an undo never interleaves with a pass being recorded.
- A dreaming pass never creates entries and never asks: it rewrites by
  `memoryId` and deletes.
- Undo takes back only what the last pass changed: an entry it deleted comes
  back, an entry it rewrote gets its old text unless it changed since. Entries
  created, edited or deleted after the pass stay as they are. A write made while
  the pass ran cannot be told from the pass's own and is undone with it.
- A pass's session carries `metadata.hidden: true` and is deleted when the pass
  ends, so no client or server-side consumer ever sees it.
- A missing store is authoritative empty; a malformed store is a failure, never
  an empty store. A failed domain does not hide a healthy one.
- `global` and `project` keep the version-1 single-document format and its
  process-local writer lock.
- Shared memory is one file per entry plus a tombstone file per deletion. A
  directory lock serialises writers across processes and containers.
- Inside a space every shared change is also recorded as an operation with a
  stable id and the revision it was based on (`operations/`). The host replays
  them against the source (`integrateOperations`); a replay of an id the entry
  remembers changes nothing, so a sync after a crash is idempotent. Conflicted
  operations are kept in `conflicts/`.
- The shared mode is `off`, `read` or `write`: the container's variable,
  overridden by a `.mode` file the host writes. `off` reads as unavailable, never
  as empty. `memory.list` carries `sharedSync`: the mode, the state (`synced`,
  `pending`, `read_only`, `offline`, `needs_auth`, `conflicted`, `off`) and the
  counts, so an agent never takes a local change for a shared one.
- Every shared entry has a stable id and a revision. An update or delete names
  the revision it read; a stale revision is `memory_conflict`, not last-writer
  wins. Wall-clock timestamps order display only.
- Titles, bodies, types, capacities and threat scans apply in every domain.
  Automatic session context carries titles only, never bodies.
- `scope: shared` exists only while the space carries a shared store.
  `scope: both` keeps its pre-shared meaning: private global and project only.
  An omitted list/read scope searches every available domain.
- Read-only shared memory can be read but not mutated. The check is in the
  store boundary, not only in UI visibility.
- Host global and project memory is never imported or mounted into a space by
  this module. A shared domain is a separate source the user attached.

### Why memory follows app-data symlinks

The user controls the app-data directory and can place memory and dream
state elsewhere. Saves replace the resolved target and keep its mode;
adoption fills a dangling destination dream-state link as well. Global and
project memory still have separate limits. A global edit to a file that
holds more than 60 valid entries is refused so it cannot discard entries
that only project memory can see.

Dream state names the resolved memory file it describes. Undo and writes
refuse a foreign record, even when the dream-state path is shared. If the
memory path moves while a regular local dream-state file still names the old
target, dreaming uses a separate state file keyed by the new resolved path.
It leaves the old history and undo intact for when that target returns. If
the conflicting state is itself a symlink, the scheduler skips the target
without starting a model session. The pass checks its binding before
prompting and again before recording. A change during the pass cannot put
its history or undo on the replacement store. Memory tool mutations in a
dream session use the verified store for that session. They recheck it at
commit and refuse a scope outside the pass or a changed binding. A refused
pass is marked failed; its committed updates and deletions are recorded on
the original store and can be undone there. Manual edits resolve the
current store as usual. An older
record without a binding can still show its last run from its original file,
but cannot restore entries. Adoption rebinds a verified record to the
destination memory file and preserves a destination symlink.

### Why boundary types retain unchecked fields

`contracts.ts` owns stored entries, scope targets and the input guards. Its loose
record schema describes object membership only; each field remains unchecked
until the consumer narrows it. Settings and memory write fields likewise remain
unknown until their existing checks run. `recordDream` parses the record but
only checks whether snapshots and after-lists are arrays, so its result retains
unknown array elements. `readDreamState` validates the after-list and sanitizes
the snapshot before exposing entries.

Text guards remain at file, tool and directory boundaries, including the public
threat-pattern helpers called from JavaScript. UUID generation retains its
runtime capability check so an unavailable `crypto.randomUUID` keeps the
existing fallback. Internal string clamping and optional injected callbacks
rely on their typed contracts.

### Why routes validate request fields before calling the store

Routes use the shared HTTP contracts, whose query and body fields remain
unchecked. The memory text and type guards preserve the accepted request values;
an absent patch field stays absent. Scope resolution returns either a target or
an error, so a rejected scope cannot reach the store.

## Dreaming

The server looks a few minutes after it starts and every hour after, so a
desktop app opened and closed through the day still dreams. A scope is due a day
after its last pass, once it holds ten or more entries created or changed since
then, or its titles no longer fit the index sessions get (`measureMemoryIndex`
in `../session-knowledge/runtime.js`). A pass waits while any session runs.
One pass covers one project, the one dreamed longest ago first, and the global
store too when that is due; the global store alone runs in the active project.

The pass is a session in the project's folder, with the model from
`agentMemoryDreamingModel` (else the session defaults), `metadata.hidden: true`
and `metadata.openchamber.kind = 'memory-dream'`, by which a leftover is found. Its permission ruleset denies everything, then allows
reading (not `.env` files), `git log`/`git show`, skills, the model and Code Mode:
session rules are read after the agent's, so no `ask` in the project's config
can wait for a person who is not there. It gets every entry with its id, the
index budget and the rules, and acts through the memory tool. The runtime polls
`/api/session/active` rather than OpenCode's wait route, which outlives Bun's
five-minute fetch timeout while a slow model thinks; every request has its own
timeout, and the pass as a whole 30 minutes. A turn that ended on a provider
error (the newest idle record failed) is a failed pass, never "nothing to tidy".
The pass ends when its turn was seen running and is no longer, or when it was
never seen running thirty seconds after the prompt. Session defaults left on
OpenCode's Auto sentinel are not a model the server can send, so the session is
created without one and OpenCode picks its own default; `POST /api/session`
answers `{ data: session }`, and the parser also accepts a bare session.

When it ends, the runtime diffs the store against the snapshot it took and
records the pass in `memory-dream.json` beside the scope's `memory.json`: the
record, `lastRunAt`, and, when anything changed, the snapshot and the id and
`updatedAt` of every entry the pass left, which is how undo tells the pass's
writes from later ones. Then it deletes the session and announces the change to
open panels. The agent's last line, `DREAM {"project": P, "global": G}`, splits
each scope's deleted count into merged and removed, and its `toDocs` lists the
project entries that belong in the project's agent docs, kept in the record for
the panel to offer moving. The pass leaves those entries as they are: it never
writes to the repository. A failed pass is tried again after six hours, and it
is recorded too, so what it changed before failing can be undone. A finished
pass schedules the next look a minute later, so other due projects do not wait
for the hourly check.

### Why topical merges wait for an overflow

Every pass merges entries that say the same thing. Entries that only share a
topic are merged into one only while the index leaves titles out: a merged
entry's title names a topic, and a session picks what to read by its title, so
merging fitting entries trades specific titles for nothing.

### Why a hidden session and not a model call

The pass has to check entries against the code and the agent docs, which takes
the agent's own tools. A tool-less call would see only the entries and could
not tell a recipe the skills already hold from one they lack.

### Why hidden by a metadata flag, filtered on the server

`metadata.hidden: true` is a plain flag any session can carry, a plugin's too.
Most events carry only a session id, so a client could not filter them by
metadata; the server learns the hidden ids instead
(`../opencode/hidden-sessions.js`): from a record's metadata in `session.created`
and `session.updated`, from every session list the proxy serves, and from the
list it reads when it connects to OpenCode. It drops their events in the hub
(`../event-stream/global-hub.js`) and the directory bridge, and leaves them out of
the proxy's `/api/session` and `/api/session/active` and the control tool's
`session.list`. The sidebar, In work, notifications, Jev hints and extension
events all read through those, so no consumer needs a check of its own. A
learned id stays for the life of the process, so the events trailing a deleted
session stay hidden too. A session left by a server that stopped mid-pass is
deleted on the first look that reaches OpenCode, dreaming on or off.

### Why undo keeps later writes

A pass is recorded when it ends, and the agent or the user may save or correct
entries before anyone looks at the panel. Restoring the snapshot alone would
undo that work too.

### Why shared entries are files rather than a second memory.json

A source can be written by several OpenChamber installations and spaces.
Whole-file read-modify-write with process-local locks loses updates. Per-entry
files let unrelated ids merge, and revisions plus tombstones give conflict and
deletion semantics without trusting clocks or a single JSON rewrite.

### Why the shared lock is a directory

The same folder may be seen by independent server processes and containers.
`mkdir` is an atomic claim on the supported filesystems, and a stale lock is
removed by age. A process-local promise lock remains correct for the private
single-file stores.

### Why updates require a revision

An agent may hold a title and body from an earlier turn while a teammate changed
the entry. Accepting the write without the revision would silently erase one
side. A conflict tells the agent to read again; the UI route answers 409.
