/** Applies a planned environment source into a space and syncs its shared memory with the source. */

import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import path from 'node:path';

import {
  createSharedMemoryStore,
  integrateOperations,
  normalizeEntry,
  normalizeOperation,
  normalizeTombstone,
  SHARED_MEMORY_LIMITS,
  writeSharedMemoryState,
} from '../agent-memory/shared-store.js';
import { findThreatPattern } from '../agent-memory/threat-patterns.js';
import { asNonEmptyString, isPresent, isRecord } from '../shared/guards.js';
import { SpaceError, spaceErrorProperty } from './errors.js';
import { tail } from './exec-http.js';
import { ENVIRONMENT_MOUNT_PATH, IMAGE_NODE, spaceWorkPath } from './layout.js';
import { cloneRoot, credentialArgs, gitFailure, hashFiles, mcpServersOfPlan, readFolder, readManifest, readMemory } from './environment-plan.js';
import {
  LINKED_NAMES, SPACE_CONFIG_HOME, SOURCE_GIT_ENV, isInside, isReportedMemoryState, memoryPathOf, prefixOf,
} from './environment-types.js';
import type { SharedMemoryConflict, SharedMemoryEntry, SharedMemoryIntegration, SharedMemoryOperation, SharedMemoryTombstone } from '../agent-memory/shared-store.js';
import type { CommandOptions, SpaceExec } from './command-contracts.js';
import type { EnvironmentSource, MemoryState, OmittedItem, SourceFile, WithHostGit } from './environment-types.js';
import type { SourcePlan, SourceQueue } from './environment-plan.js';
import type { SpaceRecord } from './space-records.js';

const environmentPaths = (spaceId: string) => ({
  environmentRoot: `${spaceWorkPath(spaceId)}/.shared/environment`,
  memoryRoot: `${spaceWorkPath(spaceId)}/.shared/memory`,
  configHome: SPACE_CONFIG_HOME,
});


// Writes the next snapshot beside the current one and swaps them, so a failure before the swap
// leaves the previous revision in place. Links in OpenCode's global folder point into it; a file or
// folder the space made there itself is left alone and reported.
const APPLY_PROGRAM = `
const fs = require('node:fs'), path = require('node:path');
const [base, configHome, memoryRoot] = process.argv.slice(1);
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { input += chunk; });
process.stdin.on('end', () => {
  const p = JSON.parse(input);
  const next = base + '.next', previous = base + '.previous';
  fs.rmSync(next, { recursive: true, force: true });
  fs.mkdirSync(next, { recursive: true, mode: 0o755 });
  for (const f of p.files) {
    const file = path.join(next, f.path);
    if (!file.startsWith(next + '/')) throw new Error('path outside the snapshot');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, Buffer.from(f.data, 'base64'), { mode: (f.mode & 0o755) | 0o400 });
  }
  for (const v of p.view) {
    const file = path.join(next, v.path);
    if (!file.startsWith(next + '/') || !v.target.startsWith(p.mountRoot + '/')) throw new Error('path outside the view');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.symlinkSync(v.target, file);
  }
  fs.rmSync(previous, { recursive: true, force: true });
  if (fs.existsSync(base)) fs.renameSync(base, previous);
  try { fs.renameSync(next, base); } catch (error) { if (fs.existsSync(previous)) fs.renameSync(previous, base); throw error; }
  fs.rmSync(previous, { recursive: true, force: true });
  fs.mkdirSync(configHome, { recursive: true });
  const kept = [];
  for (const name of p.names) {
    const link = path.join(configHome, name);
    let stats = null;
    try { stats = fs.lstatSync(link); } catch {}
    if (stats && stats.isSymbolicLink() && fs.readlinkSync(link).startsWith(base + '/')) fs.unlinkSync(link);
    else if (stats) { kept.push(name); continue; }
    const target = path.join(base, p.configRoot, name);
    if (p.links.includes(name) && fs.existsSync(target)) fs.symlinkSync(target, link);
  }
  if (p.memory) {
    fs.mkdirSync(path.join(memoryRoot, 'entries'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(memoryRoot, 'tombstones'), { recursive: true, mode: 0o700 });
    if (p.memory.seed) {
      for (const dir of ['entries', 'tombstones']) for (const name of fs.readdirSync(path.join(memoryRoot, dir))) fs.rmSync(path.join(memoryRoot, dir, name), { force: true });
      for (const e of p.memory.state.entries) fs.writeFileSync(path.join(memoryRoot, 'entries', e.id + '.json'), JSON.stringify(e, null, 2) + '\\n', { mode: 0o600 });
      for (const e of p.memory.state.tombstones) fs.writeFileSync(path.join(memoryRoot, 'tombstones', e.id + '.json'), JSON.stringify(e, null, 2) + '\\n', { mode: 0o600 });
      fs.writeFileSync(path.join(memoryRoot, '.status.json'), JSON.stringify(p.memory.status) + '\\n', { mode: 0o600 });
    }
    fs.writeFileSync(path.join(memoryRoot, '.mode'), p.memory.mode + '\\n', { mode: 0o600 });
  }
  process.stdout.write(JSON.stringify({ kept }));
});
`;

// Unlinks what points into the snapshot and turns shared memory off. The copied files stay: a
// detach never erases data the space already has.
const DETACH_PROGRAM = `
const fs = require('node:fs'), path = require('node:path');
const [base, configHome, memoryRoot] = process.argv.slice(1);
for (const name of ${JSON.stringify(LINKED_NAMES)}) {
  const link = path.join(configHome, name);
  try { if (fs.lstatSync(link).isSymbolicLink() && fs.readlinkSync(link).startsWith(base + '/')) fs.unlinkSync(link); } catch {}
}
if (fs.existsSync(memoryRoot)) fs.writeFileSync(path.join(memoryRoot, '.mode'), 'off\\n', { mode: 0o600 });
`;

const READ_MEMORY_PROGRAM = `
const fs = require('node:fs'), path = require('node:path');
const root = process.argv[1];
const read = (dir) => { try { return fs.readdirSync(dir).filter((n) => n.endsWith('.json')).sort().map((n) => { try { return JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8')); } catch { return null; } }); } catch (e) { if (e.code === 'ENOENT') return []; throw e; } };
const status = (() => { try { return JSON.parse(fs.readFileSync(path.join(root, '.status.json'), 'utf8')); } catch { return null; } })();
process.stdout.write(JSON.stringify({ entries: read(path.join(root, 'entries')), tombstones: read(path.join(root, 'tombstones')), operations: read(path.join(root, 'operations')), conflicts: read(path.join(root, 'conflicts')).length, status }));
`;

// Takes the store's own lock, writes the state the source now has, drops the operations that are in
// it, keeps conflicted ones aside, and replays on top any operation that arrived during the sync.
const WRITE_MEMORY_PROGRAM = `
const fs = require('node:fs'), path = require('node:path');
const root = process.argv[1];
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { input += chunk; });
process.stdin.on('end', async () => {
  const p = JSON.parse(input);
  const lock = path.join(root, '.lock');
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const started = Date.now();
  for (;;) {
    try { fs.mkdirSync(lock); break; } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const stats = (() => { try { return fs.statSync(lock); } catch { return null; } })();
      if (stats && Date.now() - stats.mtimeMs > 30000) { fs.rmSync(lock, { recursive: true, force: true }); continue; }
      if (Date.now() - started > 10000) throw new Error('Shared memory is busy inside the space');
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }
  try {
    const dirs = { entries: path.join(root, 'entries'), tombstones: path.join(root, 'tombstones'), operations: path.join(root, 'operations'), conflicts: path.join(root, 'conflicts') };
    for (const dir of Object.values(dirs)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const write = (file, value) => { const temporary = file + '.' + process.pid + '.tmp'; fs.writeFileSync(temporary, JSON.stringify(value, null, 2) + '\\n', { mode: 0o600 }); fs.renameSync(temporary, file); };
    if (p.state) {
      for (const dir of [dirs.entries, dirs.tombstones]) for (const name of fs.readdirSync(dir)) fs.rmSync(path.join(dir, name), { force: true });
      for (const e of p.state.entries) write(path.join(dirs.entries, e.id + '.json'), e);
      for (const e of p.state.tombstones) write(path.join(dirs.tombstones, e.id + '.json'), e);
    }
    const settled = new Set(p.settled), conflicted = new Map(p.conflicts.map((c) => [c.operationId, c]));
    for (const name of fs.readdirSync(dirs.operations).sort()) {
      const file = path.join(dirs.operations, name);
      let op = null;
      try { op = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { fs.rmSync(file, { force: true }); continue; }
      if (settled.has(op.id)) { fs.rmSync(file, { force: true }); continue; }
      if (conflicted.has(op.id)) { write(path.join(dirs.conflicts, op.id + '.json'), { ...op, conflict: conflicted.get(op.id) }); fs.rmSync(file, { force: true }); continue; }
      if (!p.state || !op || typeof op.memoryId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(op.memoryId)) continue;
      const entryFile = path.join(dirs.entries, op.memoryId + '.json');
      const current = (() => { try { return JSON.parse(fs.readFileSync(entryFile, 'utf8')); } catch { return null; } })();
      const revision = current ? current.revision : 0;
      if (revision !== op.base) continue;
      if (op.kind === 'put' && op.entry) write(entryFile, { ...op.entry, id: op.memoryId, revision: op.base + 1 });
      if (op.kind === 'delete' && current) { fs.rmSync(entryFile, { force: true }); write(path.join(dirs.tombstones, op.memoryId + '.json'), { version: 2, id: op.memoryId, deletedAt: op.at || Date.now(), revision: op.base + 1, operations: [op.id] }); }
    }
    write(path.join(root, '.status.json'), p.status);
    if (p.mode) fs.writeFileSync(path.join(root, '.mode'), p.mode + '\\n', { mode: 0o600 });
  } finally {
    fs.rmSync(lock, { recursive: true, force: true });
  }
});
`;

const execOrFail = async (exec: SpaceExec, spaceId: string, argv: string[], options: CommandOptions, code: string, what: string) => {
  const result = await exec(spaceId, argv, options);
  if (result.code !== 0) throw new SpaceError(code, `${what}: ${tail(result.stderr) || `exit code ${result.code}`}`);
  return result;
};

type AppliedEnvironment = Omit<NonNullable<SpaceRecord['environmentStatus']>, 'state'>;

/**
 * Materialises the approved tree. The first application seeds shared memory
 * from the source; a later asset refresh leaves the space's memory alone. For
 * a mounted folder nothing is copied: the snapshot is a view of links into the
 * read-only mount, one per selected file, so an unselected file in the folder
 * is never part of OpenCode's discovery.
 */
export const applyEnvironmentSource = async ({ spaceId, source, plan, exec, seedMemory, now = () => new Date() }: {
  spaceId: string;
  source: EnvironmentSource;
  plan: SourcePlan;
  exec: SpaceExec;
  seedMemory: boolean;
  now?: () => Date;
}): Promise<AppliedEnvironment> => {
  if (source.memory !== 'off' && !plan.manifest.memory) {
    throw new SpaceError('invalid_environment_source', 'This source asks for shared memory but its manifest names no memory path.');
  }
  if (source.memory !== 'off' && plan.memory.format === 'v1' && source.memory === 'write') {
    // A version 1 file is imported once, reviewed, before anything writes to it.
    throw new SpaceError('environment_memory_needs_import', 'This source holds version 1 memory. Import it first; until then it can be attached read-only or not at all.');
  }
  const paths = environmentPaths(spaceId);
  const { configRoot } = plan.assets;
  const mounted = source.delivery === 'mount';
  const unchanged = mounted ? new Set(plan.assets.unchangedFiles) : new Set<SourceFile>();
  const fileToSend = (file: SourceFile) => ({ path: file.path, data: file.data.toString('base64'), mode: file.mode });
  const payload = {
    // Expanded instructions, frontmatter-free rules and the generated guide are data, not source files.
    files: plan.assets.files.filter((file) => !unchanged.has(file)).map(fileToSend),
    view: mounted ? plan.assets.unchangedFiles.map((file) => ({ path: file.path, target: `${ENVIRONMENT_MOUNT_PATH}/${file.path}` })) : [],
    mountRoot: ENVIRONMENT_MOUNT_PATH,
    configRoot,
    names: LINKED_NAMES,
    links: LINKED_NAMES.filter((name) => plan.assets.files.some((file) => isInside(`${prefixOf(configRoot)}${name}`, file.path))),
    memory: source.memory === 'off' && !seedMemory ? { mode: 'off', seed: false } : {
      mode: source.memory,
      seed: seedMemory,
      state: { entries: plan.memory.entries, tombstones: plan.memory.tombstones },
      status: { state: source.memory === 'read' ? 'read_only' : 'synced', at: now().toISOString(), revision: plan.revision, conflicts: [] },
    },
  };
  const result = await execOrFail(exec, spaceId, [IMAGE_NODE, '-e', APPLY_PROGRAM, paths.environmentRoot, paths.configHome, paths.memoryRoot], {
    stdin: JSON.stringify(payload),
    timeoutMs: 120_000,
    maxOutputBytes: 1024 * 1024,
  }, 'space_setup_failed', 'Could not apply the environment source');
  let kept: unknown[] = [];
  try {
    const answer: unknown = JSON.parse(result.stdout);
    kept = isRecord(answer) && Array.isArray(answer.kept) ? answer.kept : [];
  } catch {
    kept = [];
  }
  const omitted: OmittedItem[] = [...plan.assets.omitted, ...kept
    .filter((name): name is string => asNonEmptyString(name) !== null)
    .map((name) => ({ path: name, reason: 'space_file_kept' }))];
  return {
    kind: source.kind,
    location: plan.location,
    ref: source.ref,
    memory: source.memory,
    delivery: source.delivery,
    revision: plan.revision,
    commit: plan.commit ?? null,
    included: plan.assets.files.length,
    omitted,
    assets: plan.assets.assets,
    instructions: plan.assets.instructions.map((relative) => path.posix.join(paths.environmentRoot, configRoot, relative)),
    config: plan.assets.config,
    mcpServers: mcpServersOfPlan(plan),
    appliedAt: now().toISOString(),
  };
};

export const detachEnvironmentSource = async ({ spaceId, exec }: { spaceId: string; exec: SpaceExec }) => {
  const paths = environmentPaths(spaceId);
  await execOrFail(exec, spaceId, [IMAGE_NODE, '-e', DETACH_PROGRAM, paths.environmentRoot, paths.configHome, paths.memoryRoot], { timeoutMs: 60_000 }, 'space_setup_failed', 'Could not detach the environment source');
};

interface SpaceMemory {
  entries: SharedMemoryEntry[];
  tombstones: SharedMemoryTombstone[];
  operations: SharedMemoryOperation[];
  conflicts: number;
  reported: Record<string, unknown> | null;
}

const readSpaceMemory = async ({ spaceId, exec }: { spaceId: string; exec: SpaceExec }): Promise<SpaceMemory> => {
  const output = await execOrFail(exec, spaceId, [IMAGE_NODE, '-e', READ_MEMORY_PROGRAM, environmentPaths(spaceId).memoryRoot], {
    timeoutMs: 60_000,
    maxOutputBytes: 16 * 1024 * 1024,
  }, 'environment_memory_unavailable', 'Could not read shared memory from the space');
  let parsed: Record<string, unknown>;
  try {
    const answer: unknown = JSON.parse(output.stdout);
    parsed = isRecord(answer) ? answer : {};
  } catch {
    throw new SpaceError('environment_memory_unavailable', 'Shared memory inside the space answered in an unknown shape.');
  }
  const list = (value: unknown, limit: number): unknown[] => (Array.isArray(value) ? value.slice(0, limit) : []);
  return {
    entries: list(parsed.entries, SHARED_MEMORY_LIMITS.entries).map(normalizeEntry).filter(isPresent),
    tombstones: list(parsed.tombstones, SHARED_MEMORY_LIMITS.tombstones).map(normalizeTombstone).filter(isPresent),
    // What the agent wrote is data: an operation that is not one, or names a field the contract does not have, is dropped.
    operations: list(parsed.operations, SHARED_MEMORY_LIMITS.operations).map(normalizeOperation).filter(isPresent),
    conflicts: typeof parsed.conflicts === 'number' && Number.isSafeInteger(parsed.conflicts) && parsed.conflicts >= 0 ? parsed.conflicts : 0,
    reported: isRecord(parsed.status) ? parsed.status : null,
  };
};

/**
 * What waits in a space's shared memory now: the pending operations and the conflicts kept aside.
 * Read from the space, so a deletion can warn about changes the source does not have yet. The
 * state the space reports is shown as the space's, and only a name the host knows passes.
 */
export const readSpaceMemoryStatus = async ({ spaceId, exec }: { spaceId: string; exec: SpaceExec }) => {
  const space = await readSpaceMemory({ spaceId, exec });
  const reportedState = space.reported?.state;
  const reported = isReportedMemoryState(reportedState) ? reportedState : null;
  // The conflicts of the latest sync: `conflicts/` keeps every set-aside change for a person to
  // read, and a later sync that went through is no longer in conflict.
  const conflicts = Array.isArray(space.reported?.conflicts) ? space.reported.conflicts.length : 0;
  let state = reported ?? 'pending';
  if (conflicts > 0) state = 'conflicted';
  else if (space.operations.length > 0 && reported !== 'offline' && reported !== 'needs_auth') state = 'pending';
  return {
    state,
    pending: space.operations.length,
    conflicts,
    setAside: space.conflicts,
    entries: space.entries.length,
    at: asNonEmptyString(space.reported?.at),
  };
};

const writeSpaceMemory = ({ spaceId, exec, payload }: { spaceId: string; exec: SpaceExec; payload: unknown }) => execOrFail(exec, spaceId, [IMAGE_NODE, '-e', WRITE_MEMORY_PROGRAM, environmentPaths(spaceId).memoryRoot], {
  stdin: JSON.stringify(payload),
  timeoutMs: 60_000,
  maxOutputBytes: 1024 * 1024,
}, 'environment_memory_unavailable', 'Could not write shared memory into the space');

const statePaths = (memoryPath: string) => [`${memoryPath}/entries`, `${memoryPath}/tombstones`];

interface IntegratedMemory extends SharedMemoryIntegration {
  revision: string;
  published: boolean;
}
interface IntegrateOptions {
  source: EnvironmentSource;
  operations: SharedMemoryOperation[];
  withHostGit: WithHostGit;
  snapshotIdentity: Record<string, string>;
  now: () => number;
  allowLegacy?: boolean;
}

/** The folder adapter: the source's own store lock, then a revision-checked replay. */
const integrateFolder = async ({ source, operations, now, allowLegacy = false }: IntegrateOptions): Promise<IntegratedMemory> => {
  let root: string;
  try {
    root = await fsPromises.realpath(source.location);
  } catch {
    throw new SpaceError('environment_source_unavailable', `${source.location} is not a folder this host can read.`, { reason: 'offline' });
  }
  const manifest = readManifest(await readFolder({ root }));
  const memoryRoot = path.join(root, memoryPathOf(manifest));
  const store = createSharedMemoryStore({ root: memoryRoot });
  return store.withLock(async () => {
    const files = await readFolder({ root });
    const current = readMemory(files, readManifest(files));
    if (current.format === 'v1' && operations.length > 0 && !allowLegacy) throw new SpaceError('environment_memory_needs_import', 'This source holds version 1 memory. Import it first.');
    const result: SharedMemoryIntegration = integrateOperations(current, operations, { now, allowFlagged: allowLegacy });
    const changed = result.touched.length > 0;
    if (changed) await writeSharedMemoryState(memoryRoot, result);
    return { ...result, revision: hashFiles(await readFolder({ root })), published: changed };
  });
};

/**
 * The Git adapter: clone the fixed branch, replay, write only the memory
 * subtree, commit with a fixed identity and no hooks, and push that branch
 * without force. A push that lost a race is integrated again from a new clone;
 * no remote, ref, path or commit comes from the space.
 */
const integrateGit = async ({ source, operations, withHostGit, snapshotIdentity, now, allowLegacy = false }: IntegrateOptions): Promise<IntegratedMemory> => {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const outcome = await withHostGit<IntegratedMemory | { retry: true }>('environment_memory_unavailable', async (g, directory) => {
      const credentials = await credentialArgs(g, directory);
      await cloneRoot({ g, directory, source, credentials });
      const root = path.join(directory, 'source');
      const files = await readFolder({ root });
      const manifest = readManifest(files);
      const memoryPath = memoryPathOf(manifest);
      const current = readMemory(files, manifest);
      if (current.format === 'v1' && operations.length > 0 && !allowLegacy) throw new SpaceError('environment_memory_needs_import', 'This source holds version 1 memory. Import it first.');
      const result: SharedMemoryIntegration = integrateOperations(current, operations, { now, allowFlagged: allowLegacy });
      const head = (await g.output(root, ['rev-parse', 'HEAD'], { env: SOURCE_GIT_ENV })).trim();
      if (result.touched.length === 0) return { ...result, revision: head, published: false };
      const branch = await g.run(root, ['symbolic-ref', '--quiet', '--short', 'HEAD'], { env: SOURCE_GIT_ENV });
      if (branch.code !== 0) throw new SpaceError('environment_memory_read_only', 'A tag or a commit can be read, but shared memory can only be written to a branch.');
      await writeSharedMemoryState(path.join(root, memoryPath), result);
      await g.output(root, ['add', '--all', '--', ...statePaths(memoryPath)], { env: SOURCE_GIT_ENV });
      const staged = (await g.output(root, ['diff', '--cached', '--name-only', '-z'], { env: SOURCE_GIT_ENV })).split('\0').filter(Boolean);
      // The commit holds memory files and nothing else, whatever the write above did.
      if (staged.some((file) => !statePaths(memoryPath).some((allowed) => file.startsWith(`${allowed}/`)))) {
        throw new SpaceError('environment_memory_unavailable', 'A shared memory publish would have changed files outside the memory folder; nothing was published.');
      }
      if (staged.length === 0) return { ...result, revision: head, published: false };
      const commit = await g.run(root, ['commit', '--no-verify', '--no-gpg-sign', '-m', 'Update shared agent memory'], {
        env: { ...SOURCE_GIT_ENV, ...snapshotIdentity },
        timeoutMs: 120_000,
      });
      if (commit.code !== 0) throw new SpaceError('environment_memory_unavailable', `Could not commit shared memory: ${tail(commit.stderr) || `exit code ${commit.code}`}`);
      const target = `refs/heads/${branch.stdout.trim()}`;
      const push = await g.run(root, [...credentials, 'push', '--porcelain', '--no-verify', 'origin', `HEAD:${target}`], { timeoutMs: 5 * 60_000, env: SOURCE_GIT_ENV });
      if (push.code !== 0) {
        const text = `${push.stderr}\n${push.stdout}`;
        if (/rejected|non-fast-forward|fetch first|stale info/i.test(text)) return { retry: true };
        throw gitFailure('environment_memory_unavailable', 'Shared memory was not published', push);
      }
      return { ...result, revision: (await g.output(root, ['rev-parse', 'HEAD'], { env: SOURCE_GIT_ENV })).trim(), published: true };
    });
    if ('retry' in outcome) continue;
    return outcome;
  }
  throw new SpaceError('environment_memory_unavailable', 'The source kept changing while shared memory was published; try again.', { reason: 'pending' });
};

const integrate = (options: IntegrateOptions) => (options.source.kind === 'folder' ? integrateFolder(options) : integrateGit(options));

interface SyncMemoryResult {
  state: MemoryState;
  at: string;
  pending: number;
  published: boolean;
  conflicts: SharedMemoryConflict[];
  revision?: string;
  settled?: number;
  message?: string;
}
interface SyncMemoryOptions {
  spaceId: string;
  source: EnvironmentSource;
  exec: SpaceExec;
  withHostGit: WithHostGit;
  queue: SourceQueue;
  snapshotIdentity?: Record<string, string>;
  now?: () => Date;
}

/**
 * One sync of a space's shared memory with its source. In write mode the
 * operations the space recorded are replayed against the source; in read mode
 * nothing is published. Either way the space then holds the source's state,
 * with any change still pending replayed on top. Assets are never touched.
 *
 * A source that cannot be reached is reported as offline with the pending
 * count, never as an empty success.
 */
export const syncEnvironmentMemory = async ({ spaceId, source, exec, withHostGit, queue, snapshotIdentity = {}, now = () => new Date() }: SyncMemoryOptions): Promise<SyncMemoryResult> => {
  if (source.memory === 'off') throw new SpaceError('environment_memory_off', 'This space has no shared memory.');
  const space = await readSpaceMemory({ spaceId, exec });
  // The host's record decides the mode, not the space: a `.mode` file it rewrote changes nothing here.
  const operations = source.memory === 'write' ? space.operations : [];
  let result: IntegratedMemory;
  try {
    result = await queue(source, () => integrate({ source, operations, withHostGit, snapshotIdentity, now: () => now().getTime() }));
  } catch (error) {
    const details = spaceErrorProperty(error, 'details');
    const reason = isRecord(details) ? details.reason : undefined;
    if (error instanceof SpaceError && (reason === 'offline' || reason === 'needs_auth' || reason === 'unavailable' || reason === 'pending')) {
      const offlineState: SyncMemoryResult['state'] = reason === 'needs_auth' ? 'needs_auth' : 'offline';
      const status = { state: offlineState, at: now().toISOString(), message: error.message, conflicts: [] };
      await writeSpaceMemory({ spaceId, exec, payload: { state: null, settled: [], conflicts: [], status } }).catch(() => {});
      return { ...status, pending: space.operations.length, published: false };
    }
    throw error;
  }
  const state: MemoryState = result.conflicts.length > 0 ? 'conflicted' : source.memory === 'read' ? 'read_only' : 'synced';
  const status = { state, at: now().toISOString(), revision: result.revision, conflicts: result.conflicts };
  await writeSpaceMemory({
    spaceId,
    exec,
    payload: {
      state: { entries: result.entries, tombstones: result.tombstones },
      settled: result.settled,
      conflicts: result.conflicts,
      status,
      mode: source.memory,
    },
  });
  return {
    ...status,
    pending: source.memory === 'write' ? 0 : space.operations.length,
    published: result.published,
    settled: result.settled.length,
  };
};

const importOperationId = (entry: Pick<SharedMemoryEntry, 'id'>) => `import${crypto.createHash('sha256').update(entry.id).digest('hex').slice(0, 24)}`;

interface ImportLegacyOptions {
  source: EnvironmentSource;
  inspect: (source: EnvironmentSource) => Promise<SourcePlan>;
  withHostGit: WithHostGit;
  queue: SourceQueue;
  snapshotIdentity?: Record<string, string>;
  confirm: boolean;
  memoryIds?: string[] | null;
  now?: () => Date;
}

/**
 * The reviewed one-time import of a version 1 `memory.json`. Without `confirm`
 * it answers what would be imported, with the entries the threat scan flags;
 * with it, those entries become version 2 files beside it. The operation ids
 * come from the entry ids, so running the import twice imports once.
 */
export const importLegacyMemory = async ({ source, inspect, withHostGit, queue, snapshotIdentity = {}, confirm, memoryIds = null, now = () => new Date() }: ImportLegacyOptions) => {
  const plan = await inspect(source);
  if (!plan.manifest.memory) throw new SpaceError('invalid_environment_source', 'This source names no memory path.');
  const candidates = plan.memory.legacy.map((entry) => ({ ...entry, flagged: findThreatPattern(`${entry.title}\n${entry.body}`) !== null }));
  if (!confirm) return { entries: candidates.map(({ id, title, body, type, flagged }) => ({ id, title, body, type, flagged })), imported: 0 };
  const chosen = candidates.filter((entry) => (memoryIds === null ? !entry.flagged : memoryIds.includes(entry.id)));
  const operations = chosen.map((entry, index) => normalizeOperation({
    version: 1,
    id: importOperationId(entry),
    sequence: index,
    kind: 'put',
    memoryId: entry.id,
    base: 0,
    entry,
    at: now().getTime(),
  })).filter(isPresent);
  // The import writes the first version 2 files, so the version 1 guard of a normal sync does not apply.
  const result = await queue(source, () => integrate({
    source: { ...source, memory: 'write' },
    operations,
    withHostGit,
    snapshotIdentity,
    now: () => now().getTime(),
    allowLegacy: true,
  }));
  return { imported: result.settled.length, conflicts: result.conflicts, revision: result.revision };
};
