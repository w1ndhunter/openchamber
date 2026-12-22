/** Reads a shared environment source and plans which of its assets travel into a space. */

import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import path from 'node:path';

import { parse as parseJsonc } from 'jsonc-parser';
import { z } from 'zod';

import {
  SHARED_MEMORY_LIMITS,
  normalizeEntry,
  normalizeTombstone,
} from '../agent-memory/shared-store.js';
import { findThreatPattern } from '../agent-memory/threat-patterns.js';
import { isPresent, isRecord } from '../shared/guards.js';
import { SpaceError } from './errors.js';
import { tail } from './exec-http.js';
import {
  AGENT_AUTHORITY, ASSET_NAMES, COMMAND_SHELL_BLOCK, ITEM_NAME, MAX_ASSET_BYTES, MAX_ASSET_FILES, MAX_BYTES, MAX_DEPTH, MAX_FILES,
  PREFERENCE_KEYS, SAFE_NAME, SCRIPT_EXTENSION, SOURCE_GIT_ENV, SOURCE_ROOT, SUBSTITUTION, configRootOf, environmentSourceSchema,
  frontmatterOf, isInside, manifestSchema, memoryPathOf, prefixOf, requireRelativePath,
} from './environment-types.js';
import type { ParseError } from 'jsonc-parser';
import type { CommandResult } from './command-contracts.js';
import type { HostGit } from './code-transfer.js';
import type { SharedMemoryEntry, SharedMemoryTombstone } from '../agent-memory/shared-store.js';
import type { EnvironmentOptIns, EnvironmentSource, GitReason, Manifest, OmittedItem, SourceFile, WithHostGit } from './environment-types.js';


export const hashFiles = (files: SourceFile[]) => {
  const hash = crypto.createHash('sha256');
  for (const file of [...files].sort((left, right) => left.path.localeCompare(right.path))) {
    hash.update(file.path);
    hash.update('\0');
    hash.update(file.data);
    hash.update('\0');
  }
  return hash.digest('hex');
};

/**
 * Reads a folder as a bounded, symlink-free tree. A symlink, device, socket or
 * FIFO is refused: the source may come from a shared repository and must not
 * make the host read somewhere else. Two names that differ only in case are
 * refused as well, because a case-insensitive disk in a space or on another
 * host would keep only one of them.
 */
export const readFolder = async ({ root }: { root: string }): Promise<SourceFile[]> => {
  const files: SourceFile[] = [];
  const seen = new Set<string>();
  let bytes = 0;
  const walk = async (directory: string, prefix: string, depth: number): Promise<void> => {
    if (depth > MAX_DEPTH) throw new SpaceError('environment_source_too_large', `The environment source is deeper than ${MAX_DEPTH} folders.`);
    const entries = await fsPromises.readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === '.git' && prefix === '') continue;
      if (!SAFE_NAME.test(entry.name) || entry.name === '.' || entry.name === '..') {
        throw new SpaceError('environment_source_unsafe', `The environment source holds a name this host does not copy: ${JSON.stringify(`${prefix}/${entry.name}`)}`);
      }
      const relative = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      const folded = relative.toLowerCase();
      if (seen.has(folded)) throw new SpaceError('environment_source_unsafe', `The environment source holds two paths that differ only in case: ${relative}`);
      seen.add(folded);
      const absolute = path.join(directory, entry.name);
      const stats = await fsPromises.lstat(absolute);
      if (stats.isSymbolicLink()) throw new SpaceError('environment_source_unsafe', `The environment source contains a symbolic link: ${relative}`);
      if (stats.isDirectory()) {
        await walk(absolute, relative, depth + 1);
      } else if (stats.isFile()) {
        bytes += stats.size;
        if (files.length >= MAX_FILES) throw new SpaceError('environment_source_too_large', `The environment source has more than ${MAX_FILES} files.`);
        if (bytes > MAX_BYTES) throw new SpaceError('environment_source_too_large', `The environment source is larger than ${MAX_BYTES} bytes.`);
        files.push({ path: relative, data: await fsPromises.readFile(absolute), mode: stats.mode & 0o777 });
      } else {
        throw new SpaceError('environment_source_unsafe', `The environment source contains a special file: ${relative}`);
      }
    }
  };
  await walk(root, '', 0);
  return files;
};

/** Why a git call failed, in the words of the status: the network, a login, or the source itself. */
const classifyGitFailure = (stderr: string | null | undefined): GitReason => {
  const text = String(stderr ?? '');
  if (/authentication|permission denied|could not read (?:username|password)|terminal prompts disabled|\b40[13]\b|access denied|publickey/i.test(text)) return 'needs_auth';
  if (/could not resolve|unable to access|connection (?:refused|timed out|reset)|network is unreachable|operation timed out|no route to host/i.test(text)) return 'offline';
  return 'unavailable';
};

export const gitFailure = (code: string, what: string, result: CommandResult) => {
  const reason = classifyGitFailure(result.stderr);
  return new SpaceError(code, `${what}: ${tail(result.stderr) || `exit code ${result.code}`}`, { reason });
};

/**
 * The user's own credential helpers, passed on explicitly. The rest of their git config stays out,
 * because a filter or hook it names would run on the source's checkout; a credential helper is
 * theirs and runs for any fetch they make. Credentials never leave the host.
 */
// How a user reaches their repositories: credential helpers, proxies, certificates, an SSH command
// and URL rewrites. Read from their system and global config, in git's own order, so an empty
// helper that resets the list keeps doing so. Nothing here reads the source's own config.
const TRANSPORT_KEYS = '^(credential\\..*helper|credential\\.usehttppath|http\\..*proxy|https?\\.proxy|http\\..*sslcainfo|http\\..*sslcapath|http\\.sslbackend|core\\.sshcommand|url\\..*\\.(insteadof|pushinsteadof))$';

export const credentialArgs = async (g: HostGit, directory: string) => {
  // `directory` is our temporary folder, not a repository, so only system and global config answer.
  const result = await g.run(directory, ['config', '--null', '--get-regexp', TRANSPORT_KEYS], { timeoutMs: 10_000 });
  if (result.code !== 0) return [];
  return result.stdout.split('\0').filter(Boolean).flatMap((pair: string) => {
    const split = pair.indexOf('\n');
    const key = split === -1 ? pair : pair.slice(0, split);
    const value = split === -1 ? '' : pair.slice(split + 1);
    return ['-c', `${key}=${value}`];
  });
};

export const cloneRoot = async ({ g, directory, source, credentials }: { g: HostGit; directory: string; source: EnvironmentSource; credentials: string[] }) => {
  const options = [...credentials, 'clone', '--depth', '1', '--no-tags', '--single-branch', '--no-recurse-submodules'];
  if (source.ref !== '') options.push('--branch', source.ref);
  options.push('--', source.location, path.join(directory, 'source'));
  const result = await g.run(directory, options, { timeoutMs: 5 * 60_000, maxOutputBytes: 8 * 1024 * 1024, env: SOURCE_GIT_ENV });
  if (result.code !== 0) throw gitFailure('environment_source_unavailable', 'Could not read the environment repository', result);
};

export const readManifest = (files: SourceFile[]): Manifest => {
  const file = files.find((candidate) => candidate.path === '.openchamber/environment.json');
  if (!file) return manifestSchema.parse({ version: 1 });
  let raw;
  try {
    raw = JSON.parse(file.data.toString('utf8'));
  } catch {
    throw new SpaceError('invalid_environment_source', 'The environment manifest is not valid JSON.');
  }
  const parsed = manifestSchema.safeParse(raw);
  if (!parsed.success) throw new SpaceError('invalid_environment_source', 'The environment manifest is not a version this OpenChamber knows, or it names something a manifest cannot.');
  const manifest = parsed.data;
  const configRoot = configRootOf(manifest);
  if (isInside('.openchamber', configRoot)) throw new SpaceError('invalid_environment_source', 'The config root cannot be inside .openchamber.');
  if (manifest.memory) {
    const memoryPath = requireRelativePath(manifest.memory.path, 'The memory path');
    // Shared memory is written back to the source. A path that overlaps the assets would let a
    // hostile manifest turn a memory publish into a rewrite of the instructions beside it. At the
    // top level every path is inside the config root, so it is the assets it must stay out of.
    const assets = ASSET_NAMES.map((name) => `${prefixOf(configRoot)}${name}`);
    const declared = [...manifest.instructions, ...manifest.references, ...manifest.rules]
      .map((entry) => `${prefixOf(configRoot)}${requireRelativePath(entry, 'A declared asset')}`);
    const overlaps = configRoot === SOURCE_ROOT
      ? [...assets, ...declared].some((asset) => isInside(asset, memoryPath))
      : isInside(configRoot, memoryPath) || isInside(memoryPath, configRoot);
    // A declared file below the memory root could also be replaced by a memory publish.
    if (overlaps || declared.some((asset) => isInside(memoryPath, asset)) || isInside('.openchamber', memoryPath)) {
      throw new SpaceError('invalid_environment_source', 'The shared memory path must stay apart from the assets and .openchamber.');
    }
  }
  return manifest;
};

const parseJsonFile = (file: SourceFile, label: string) => {
  try {
    return JSON.parse(file.data.toString('utf8'));
  } catch {
    throw new SpaceError('invalid_environment_source', `${label} is not valid JSON: ${file.path}`);
  }
};

interface SourceMemory {
  format: 'none' | 'v1' | 'v2';
  entries: SharedMemoryEntry[];
  tombstones: SharedMemoryTombstone[];
  legacy: SharedMemoryEntry[];
}

/**
 * The memory a source holds. Version 2 is one file per entry and tombstone. A
 * version 1 file, a single `memory.json`, is offered for a reviewed one-time
 * import and never written; it is not shared memory until the user imports it.
 */
export const readMemory = (files: SourceFile[], manifest: Manifest): SourceMemory => {
  if (!manifest.memory) return { format: 'none', entries: [], tombstones: [], legacy: [] };
  const root = memoryPathOf(manifest);
  const entries: SharedMemoryEntry[] = [];
  const tombstones: SharedMemoryTombstone[] = [];
  for (const file of files) {
    if (!file.path.endsWith('.json')) continue;
    if (file.path.startsWith(`${root}/entries/`)) {
      const entry = normalizeEntry(parseJsonFile(file, 'A shared memory entry'));
      if (entry) entries.push(entry);
    } else if (file.path.startsWith(`${root}/tombstones/`)) {
      const tombstone = normalizeTombstone(parseJsonFile(file, 'A shared memory tombstone'));
      if (tombstone) tombstones.push(tombstone);
    }
  }
  const legacyFile = files.find((candidate) => candidate.path === `${root}/memory.json`);
  const hasV2 = entries.length > 0 || tombstones.length > 0 || files.some((file) => file.path.startsWith(`${root}/entries/`) || file.path.startsWith(`${root}/tombstones/`));
  const legacyRaw: unknown = legacyFile ? parseJsonFile(legacyFile, 'The version 1 memory file') : null;
  const legacyValues = isRecord(legacyRaw) && Array.isArray(legacyRaw.entries) ? legacyRaw.entries : [];
  const legacy = legacyValues.map(normalizeEntry).filter(isPresent).slice(0, SHARED_MEMORY_LIMITS.entries);
  const deleted = new Set(tombstones.map((entry) => entry.id));
  return {
    format: hasV2 || !legacyFile ? 'v2' : 'v1',
    entries: entries.filter((entry) => !deleted.has(entry.id)).slice(0, SHARED_MEMORY_LIMITS.entries),
    tombstones,
    legacy,
  };
};

const skillRootOf = (relative: string): string | null => {
  const parts = relative.split('/');
  if (parts[0] !== 'skills' || parts.length < 2) return null;
  return parts.length === 2 ? relative : `skills/${parts[1] ?? ''}`;
};

const skillIdOf = (root: string) => root.slice('skills/'.length).replace(/\.md$/, '');

const isPassiveFile = (file: SourceFile) => !SCRIPT_EXTENSION.test(file.path) && (file.mode & 0o111) === 0;

const containsSubstitution = (value: unknown) => JSON.stringify(value ?? null).match(SUBSTITUTION) !== null;

/** The source's `opencode.jsonc`, parsed without comments, or null for none. */
const readSourceConfig = (files: SourceFile[], prefix: string, omitted: OmittedItem[]): Record<string, unknown> | null => {
  const file = files.find((candidate) => candidate.path === `${prefix}opencode.jsonc`)
    ?? files.find((candidate) => candidate.path === `${prefix}opencode.json`);
  if (!file) return null;
  const errors: ParseError[] = [];
  const value = parseJsonc(file.data.toString('utf8'), errors, { allowTrailingComma: true });
  if (errors.length > 0 || !isRecord(value)) {
    omitted.push({ path: file.path.slice(prefix.length), reason: 'config_unreadable' });
    return null;
  }
  return value;
};

const SCOPED_RULE_GUIDE = '.openchamber/scoped-rules.md';
const DISCOVERED_ASSET_NAMES = new Set(['AGENTS.md', 'agents', 'commands', 'skills', 'plugins', '.openchamber', 'opencode.jsonc', 'opencode.json']);

/** Expand the `@topic.md` lines used by instruction files that OpenCode itself does not import. */
const withInstructionImports = (file: SourceFile, byPath: Map<string, SourceFile>, prefix: string, memoryPath: string | null): SourceFile => {
  const expand = (current: SourceFile, seen: Set<string>): string => {
    if (seen.size > MAX_DEPTH) throw new SpaceError('environment_source_too_large', `The instruction imports are deeper than ${MAX_DEPTH} files.`);
    const text = current.data.toString('utf8').replace(/^@([^\s@]+\.md)[\t ]*$/gm, (_match: string, importPath: string) => {
      const relative = current.path.slice(prefix.length);
      const imported = path.posix.normalize(path.posix.join(path.posix.dirname(relative), importPath));
      const target = byPath.get(`${prefix}${imported}`);
      if (imported === '..' || imported.startsWith('../') || !target || !isPassiveFile(target)
        || (memoryPath !== null && isInside(memoryPath, target.path))) {
        throw new SpaceError('invalid_environment_source', `The instruction import cannot be delivered: ${current.path} -> ${importPath}`);
      }
      if (seen.has(target.path)) throw new SpaceError('invalid_environment_source', `The instruction imports form a cycle at ${target.path}.`);
      return expand(target, new Set([...seen, target.path]));
    });
    if (Buffer.byteLength(text) > MAX_ASSET_BYTES) throw new SpaceError('environment_source_too_large', 'The expanded instructions are too large.');
    return text;
  };
  const original = file.data.toString('utf8');
  const expanded = expand(file, new Set([file.path]));
  return expanded === original ? file : { ...file, data: Buffer.from(expanded) };
};

/** The `paths` globs of a rule, or null for one that is always active. */
const rulePathsOf = (text: string): string[] | null => {
  const frontmatter = frontmatterOf(text);
  const block = /^paths:[\t ]*\r?\n((?:[\t ]*-[\t ]+.*(?:\r?\n|$))+)/m.exec(frontmatter);
  const inline = /^paths:[\t ]*\[([^\]\r\n]*)\]/m.exec(frontmatter);
  const value = block?.[1] ?? inline?.[1] ?? /^paths:[\t ]+([^\r\n]+)[\t ]*$/m.exec(frontmatter)?.[1];
  if (!block && !inline && (value?.trim().startsWith('>') || value?.trim().startsWith('|') || value?.trim().startsWith('{'))) {
    throw new SpaceError('invalid_environment_source', 'A rule has a paths scope this source cannot read.');
  }
  if (value !== undefined) {
    const globs = (block ? value.match(/[\t ]*-[\t ]+(.*)/g) ?? [] : inline ? value.split(',') : [value])
      .map((entry) => entry.replace(/^[\t ]*-[\t ]+/, '').trim().replace(/^(?:"(.*)"|'(.*)')$/, '$1$2'))
      .filter(Boolean);
    if (globs.length > 0) return globs;
  }
  const declared = /^paths[\t ]*:/m.test(frontmatter);
  if (declared && value !== undefined) throw new SpaceError('invalid_environment_source', 'A rule has a paths scope this source cannot read.');
  return null;
};

/**
 * An MCP entry with nothing that could carry a credential: headers, OAuth and a remote server's
 * environment stay behind. Zod drops every key it does not name, which is the point.
 *
 * A local server's environment is the one exception, because a local server runs inside the space
 * and reads nothing else: each value must name a variable of the host's, `{env:NAME}`, which the
 * host resolves when it writes the space's configuration. Those values are readable by the agent,
 * so the dialog says so before the server is ticked.
 */
const HOST_VARIABLE = /^\{env:([A-Za-z_][A-Za-z0-9_]{0,255})\}$/;
const hostVariableNames = (environment: unknown): string[] => {
  if (!isRecord(environment)) return [];
  return Object.values(environment)
    .map((value) => (typeof value === 'string' ? HOST_VARIABLE.exec(value)?.[1] : undefined))
    .filter(isPresent);
};
const mcpCommon = { enabled: z.boolean().optional(), timeout: z.number().int().positive().optional() };
const mcpServerSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('local'),
    command: z.array(z.string()).min(1),
    environment: z.record(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,255}$/), z.string()).optional(),
    ...mcpCommon,
  }),
  z.object({ type: z.literal('remote'), url: z.string().regex(/^https?:\/\//i), ...mcpCommon }),
]);

type SanitizedMcpServer = z.infer<typeof mcpServerSchema>;
type McpWithoutEnvironment = Omit<Extract<SanitizedMcpServer, { type: 'local' }>, 'environment'> | Extract<SanitizedMcpServer, { type: 'remote' }>;

const sanitizeMcpServer = (value: unknown): SanitizedMcpServer | null => {
  const parsed = mcpServerSchema.safeParse(value);
  if (!parsed.success) return null;
  // The environment is written as `{env:NAME}` on purpose: the host resolves it when it writes the
  // space's configuration. A literal value there is a secret committed to a repository, and any
  // other substitution anywhere names something the source cannot have, so both stay behind.
  const server = parsed.data;
  const rest: McpWithoutEnvironment = server.type === 'local' ? { type: 'local', command: server.command } : server;
  if (server.type === 'local' && rest.type === 'local') {
    if (server.enabled !== undefined) rest.enabled = server.enabled;
    if (server.timeout !== undefined) rest.timeout = server.timeout;
  }
  if (containsSubstitution(rest)) return null;
  const hostEnvironment: Record<string, string> = {};
  for (const [key, text] of Object.entries(server.type === 'local' ? server.environment ?? {} : {})) {
    if (HOST_VARIABLE.test(text)) hostEnvironment[key] = text;
  }
  return Object.keys(hostEnvironment).length > 0 && server.type === 'local' ? { ...server, environment: hostEnvironment } : rest;
};

/**
 * Which files standard activation may use, what was left out and why, and the
 * items a user could tick. Nothing here is decided by the source: an item it
 * names is an offer, and only the user's tick in `optIns` takes it.
 */
interface EnvironmentOffers {
  agents: string[];
  mcp: string[];
  plugins: string[];
  commands: string[];
  skills: string[];
  formatter: boolean;
  skillSources: string[];
}
interface OfferedMcpServer {
  name: string;
  type: 'local' | 'remote';
  url?: string;
}
type EnvironmentAssets = {
  agents: string[];
  commands: string[];
  skills: string[];
  instructions: string[];
  references: number;
  plugins: string[];
  mcp: string[];
  mcpEnv: Record<string, string[]>;
  mcpServers: OfferedMcpServer[];
  agentsFile: boolean;
  preferences: string[];
};
type EnvironmentConfig = {
  mcp?: { servers: Record<string, SanitizedMcpServer> };
  formatter?: unknown;
  skills?: string[];
  [key: string]: unknown;
};
interface SelectedAssets {
  configRoot: string;
  files: SourceFile[];
  unchangedFiles: SourceFile[];
  instructions: string[];
  config: EnvironmentConfig;
  omitted: OmittedItem[];
  offers: EnvironmentOffers;
  assets: EnvironmentAssets;
}

const selectAssets = (files: SourceFile[], manifest: Manifest, optIns: EnvironmentOptIns): SelectedAssets => {
  const configRoot = configRootOf(manifest);
  const prefix = prefixOf(configRoot);
  const omitted: OmittedItem[] = [];
  const chosen = new Map<string, SourceFile>();
  const byPath = new Map(files.map((file) => [file.path, file]));
  const memoryPath = manifest.memory ? `${prefix}${memoryPathOf(manifest)}` : null;
  const offers: EnvironmentOffers = { agents: [], mcp: [], plugins: [], commands: [], skills: [], formatter: false, skillSources: [] };
  const assets: EnvironmentAssets = { agents: [], commands: [], skills: [], instructions: [], references: 0, plugins: [], mcp: [], mcpEnv: {}, mcpServers: [], agentsFile: false, preferences: [] };
  const choose = (file: SourceFile) => chosen.set(file.path, file);
  const skillRoots = new Set<string>();
  const pluginRoots = new Set<string>();
  for (const file of files) {
    if (!file.path.startsWith(prefix)) continue;
    const relative = file.path.slice(prefix.length);
    const parts = relative.split('/');
    const [top] = parts;
    if (relative === 'AGENTS.md') {
      choose(withInstructionImports(file, byPath, prefix, memoryPath));
      assets.agentsFile = true;
    } else if (top === 'instructions' || top === 'references') {
      if (isPassiveFile(file)) {
        choose(file);
        if (top === 'references') assets.references += 1;
      } else {
        omitted.push({ path: relative, reason: 'executable_file' });
      }
    } else if (top === 'agents') {
      if (parts.length === 2 && relative.endsWith('.md')) {
        const name = (parts[1] ?? '').replace(/\.md$/, '');
        // An agent that sets its own permissions or tools would replace the space's permission
        // default for whoever picks it: an offer, not a passive file.
        if (AGENT_AUTHORITY.test(frontmatterOf(file.data.toString('utf8')))) {
          offers.agents.push(name);
          if (!optIns.agents.includes(name)) {
            omitted.push({ path: relative, reason: 'agent_permissions' });
            continue;
          }
        }
        choose(file);
        assets.agents.push(name);
      }
    } else if (top === 'commands') {
      if (parts.length !== 2 || !relative.endsWith('.md')) continue;
      const name = (parts[1] ?? '').replace(/\.md$/, '');
      if (COMMAND_SHELL_BLOCK.test(file.data.toString('utf8'))) {
        offers.commands.push(name);
        if (!optIns.commands.includes(name)) {
          omitted.push({ path: relative, reason: 'shell_block' });
          continue;
        }
      }
      choose(file);
      assets.commands.push(name);
    } else if (top === 'skills') {
      const root = skillRootOf(relative);
      if (root) skillRoots.add(root);
    } else if (top === 'plugins' && parts.length >= 2) {
      pluginRoots.add(parts[1] ?? '');
    }
  }
  // A skill is whole: its references and templates stay together, or the whole skill stays out.
  for (const root of skillRoots) {
    const id = skillIdOf(root);
    const full = `${prefix}${root}`;
    const members = files.filter((file) => file.path === full || file.path.startsWith(`${full}/`));
    if (!root.endsWith('.md') && !members.some((file) => file.path === `${full}/SKILL.md`)) continue;
    if (!members.every(isPassiveFile)) {
      offers.skills.push(id);
      if (!optIns.skills.includes(id)) {
        omitted.push({ path: root, reason: 'script_skill' });
        continue;
      }
    }
    members.forEach(choose);
    assets.skills.push(id);
  }
  // A plugin runs inside the space when OpenCode starts; it travels only when ticked.
  for (const root of pluginRoots) {
    const name = root.replace(/\.[^.]+$/, '');
    if (!ITEM_NAME.test(name)) continue;
    offers.plugins.push(name);
    if (!optIns.plugins.includes(name)) {
      omitted.push({ path: `plugins/${root}`, reason: 'plugin' });
      continue;
    }
    const full = `${prefix}plugins/${root}`;
    files.filter((file) => file.path === full || file.path.startsWith(`${full}/`)).forEach(choose);
    assets.plugins.push(name);
  }

  const pathOf = (file: SourceFile) => file.path.slice(prefix.length);
  // Declared paths can live beside the conventional asset folders. Only passive files travel.
  const declaredFiles = (kind: 'instructions' | 'references' | 'rules', suffixes: string[] | null = null): SourceFile[] => {
    const matches: SourceFile[] = [];
    for (const entry of manifest[kind]) {
      const declared = requireRelativePath(entry, `A declared ${kind} path`);
      const selected = files.filter((file) => file.path.startsWith(prefix) && isInside(declared, pathOf(file))
        && isPassiveFile(file) && (suffixes === null || suffixes.some((suffix) => file.path.endsWith(suffix))));
      // Declarations are references and instructions. Putting them under a discovery-linked filename
      // would smuggle an unticked shell command, powerful agent, plugin or script skill back in.
      if (selected.some((file) => DISCOVERED_ASSET_NAMES.has(pathOf(file).split('/')[0] ?? ''))) {
        throw new SpaceError('invalid_environment_source', `Declared ${kind} paths must stay outside the standard command, agent, skill, plugin and config assets.`);
      }
      if (selected.length === 0) omitted.push({ path: declared, reason: kind === 'instructions' ? 'instruction_missing' : `${kind}_missing` });
      for (const file of selected) if (!matches.includes(file)) matches.push(file);
    }
    return matches;
  };
  for (const file of declaredFiles('references')) {
    if (!chosen.has(file.path)) assets.references += 1;
    choose(file);
  }
  const instructions: string[] = [];
  for (const file of declaredFiles('instructions', ['.md'])) {
    choose(withInstructionImports(file, byPath, prefix, memoryPath));
    instructions.push(pathOf(file));
  }
  const scopedRules: { path: string; globs: string[] }[] = [];
  for (const file of declaredFiles('rules', ['.md'])) {
    const text = file.data.toString('utf8');
    const globs = rulePathsOf(text);
    if (globs === null) {
      choose({ ...file, data: Buffer.from(text.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '')) });
      instructions.push(pathOf(file));
    } else {
      if (!chosen.has(file.path)) assets.references += 1;
      choose(file);
      scopedRules.push({ path: pathOf(file), globs });
    }
  }
  if (scopedRules.length > 0) {
    if (byPath.has(`${prefix}${SCOPED_RULE_GUIDE}`)) throw new SpaceError('invalid_environment_source', `The source cannot replace the generated rule guide: ${SCOPED_RULE_GUIDE}`);
    const pointers = scopedRules.map((rule) => `- Before reading or editing files matching \`${rule.globs.join('`, `')}\`: read \`${rule.path}\` relative to the folder above \`.openchamber\`.\n`);
    choose({ path: `${prefix}${SCOPED_RULE_GUIDE}`, mode: 0o644, data: Buffer.from(`# Path-scoped rules\n\n${pointers.join('')}`) });
    instructions.push(SCOPED_RULE_GUIDE);
  }
  const chosenFiles = [...chosen.values()];
  if (chosenFiles.length > MAX_ASSET_FILES || chosenFiles.reduce((sum, file) => sum + file.data.length, 0) > MAX_ASSET_BYTES) {
    throw new SpaceError('environment_source_too_large', `The selected assets are more than ${MAX_ASSET_FILES} files or ${MAX_ASSET_BYTES} bytes.`);
  }
  assets.instructions = instructions;

  // The source's own config: preferences on the allowlist, ticked items, and nothing else.
  const config: EnvironmentConfig = {};
  const sourceConfig = readSourceConfig(files, prefix, omitted);
  if (sourceConfig) {
    for (const [key, value] of Object.entries(sourceConfig)) {
      if (key === '$schema') continue;
      if (PREFERENCE_KEYS.includes(key)) {
        if (containsSubstitution(value)) {
          omitted.push({ path: `opencode.jsonc#${key}`, reason: 'credential_reference' });
        } else {
          config[key] = value;
          assets.preferences.push(key);
        }
        continue;
      }
      if (key === 'mcp' && isRecord(value) && isRecord(value.servers)) {
        for (const [name, server] of Object.entries(value.servers)) {
          if (!ITEM_NAME.test(name)) continue;
          offers.mcp.push(name);
          // What the dialog needs to show before anything is ticked: where a remote server talks
          // to, so a key knows its url, and which variables a local one reads from this computer.
          const record = isRecord(server) ? server : {};
          const offered: OfferedMcpServer = { name, type: record.type === 'local' ? 'local' : 'remote' };
          const url = String(record.url ?? '');
          if (offered.type === 'remote' && url !== '') offered.url = url;
          assets.mcpServers.push(offered);
          // Only a local server reads its own environment; a remote one's is not delivered.
          const variables = offered.type === 'local' ? hostVariableNames(record.environment) : [];
          if (variables.length > 0) assets.mcpEnv[name] = variables;
          if (!optIns.mcp.includes(name)) {
            omitted.push({ path: `opencode.jsonc#mcp.${name}`, reason: 'mcp' });
            continue;
          }
          const sanitized = sanitizeMcpServer(server);
          if (!sanitized) {
            omitted.push({ path: `opencode.jsonc#mcp.${name}`, reason: 'credential_reference' });
            continue;
          }
          config.mcp ??= { servers: {} };
          config.mcp.servers[name] = sanitized;
          assets.mcp.push(name);
        }
        continue;
      }
      if (key === 'formatter') {
        offers.formatter = true;
        if (!optIns.formatter) omitted.push({ path: 'opencode.jsonc#formatter', reason: 'formatter' });
        else if (containsSubstitution(value)) omitted.push({ path: 'opencode.jsonc#formatter', reason: 'credential_reference' });
        else config.formatter = value;
        continue;
      }
      if (key === 'skills' && Array.isArray(value)) {
        for (const entry of value) {
          const source = z.string().url().regex(/^https:\/\//i).safeParse(entry);
          if (!source.success) {
            omitted.push({ path: 'opencode.jsonc#skills', reason: 'skill_path' });
            continue;
          }
          offers.skillSources.push(source.data);
          if (optIns.skillSources.includes(source.data)) {
            config.skills ??= [];
            config.skills.push(source.data);
          } else {
            omitted.push({ path: `opencode.jsonc#skills:${source.data}`, reason: 'remote_catalog' });
          }
        }
        continue;
      }
      omitted.push({ path: `opencode.jsonc#${key}`, reason: 'config_not_inherited' });
    }
  }
  // A tick for an item the source does not offer is a refusal: the user ticked something that is not there.
  for (const kind of ['agents', 'mcp', 'plugins', 'commands', 'skills', 'skillSources'] as const) {
    const missing = optIns[kind].filter((name) => !offers[kind].includes(name));
    if (missing.length > 0) throw new SpaceError('invalid_environment_source', `The source does not offer ${kind} ${missing.join(', ')}.`);
  }
  return {
    configRoot,
    files: chosenFiles,
    unchangedFiles: chosenFiles.filter((file) => files.includes(file)),
    instructions,
    config,
    omitted,
    offers,
    assets,
  };
};

const sourceKey = (source: EnvironmentSource) => `${source.kind}\0${source.location}\0${source.ref}`;

/**
 * Work on one source, one at a time per source on this host: two spaces that
 * sync to the same repository integrate one after the other, never in parallel.
 */
export const createSourceQueue = () => {
  const tails = new Map<string, Promise<unknown>>();
  return <Result>(source: EnvironmentSource, work: () => Promise<Result>): Promise<Result> => {
    const key = sourceKey(source);
    const previous = tails.get(key) ?? Promise.resolve();
    const run: Promise<Result> = previous.catch(() => {}).then(work);
    const settled = run.catch(() => {});
    tails.set(key, settled);
    void settled.then(() => { if (tails.get(key) === settled) tails.delete(key); });
    return run;
  };
};
export type SourceQueue = ReturnType<typeof createSourceQueue>;

/** The plan for one source: what would travel, and its stable revision. */
export interface SourcePlan {
  manifest: Manifest;
  contentRevision: string;
  memory: SourceMemory;
  assets: SelectedAssets;
  revision: string;
  commit?: string;
  location: string;
}

export const inspectEnvironmentSource = async ({ source, withHostGit }: { source: EnvironmentSource; withHostGit?: WithHostGit | undefined }): Promise<SourcePlan> => {
  const parsed = environmentSourceSchema.parse(source);
  const readAt = async (root: string) => {
    const files = await readFolder({ root });
    const manifest = readManifest(files);
    // The revision of the assets: a memory sync writes to the source and must not read as a new revision.
    const memoryPath = manifest.memory ? requireRelativePath(manifest.memory.path, 'The memory path') : null;
    return {
      manifest,
      contentRevision: hashFiles(memoryPath === null ? files : files.filter((file) => !isInside(memoryPath, file.path))),
      memory: readMemory(files, manifest),
      assets: selectAssets(files, manifest, parsed.optIns),
    };
  };
  if (parsed.kind === 'folder') {
    let root;
    try {
      root = await fsPromises.realpath(parsed.location);
      const stats = await fsPromises.stat(root);
      if (!stats.isDirectory()) throw new Error('not a directory');
    } catch {
      throw new SpaceError('environment_source_unavailable', `${parsed.location} is not a folder this host can read.`, { reason: 'needs_setup' });
    }
    const plan = await readAt(root);
    return { ...plan, revision: plan.contentRevision, location: root };
  }
  if (!withHostGit) throw new SpaceError('environment_source_unavailable', 'Git is not available for the environment source.', { reason: 'needs_setup' });
  return withHostGit('environment_source_unavailable', async (g, directory) => {
    const credentials = await credentialArgs(g, directory);
    await cloneRoot({ g, directory, source: parsed, credentials });
    const root = path.join(directory, 'source');
    const commit = (await g.output(root, ['rev-parse', 'HEAD'], { env: SOURCE_GIT_ENV })).trim();
    const plan = await readAt(root);
    return { ...plan, revision: plan.contentRevision, commit, location: parsed.location };
  });
};

/** The MCP servers a plan carries, with the url a key's grant is for: no file contents, no secret. */
export const mcpServersOfPlan = (plan: SourcePlan): OfferedMcpServer[] => Object.entries(plan.assets.config.mcp?.servers ?? {}).map(([name, server]) => ({
  name,
  type: server.type,
  ...(server.type === 'remote' ? { url: server.url } : {}),
}));

/** What the dialog shows before a space is made: identity, assets, offers and memory, no file contents. */
export const describePlan = (plan: SourcePlan) => ({
  location: plan.location,
  revision: plan.revision,
  commit: plan.commit ?? null,
  assets: plan.assets.assets,
  offers: plan.assets.offers,
  // Per local MCP server, the host variables its environment will read: the dialog warns that
  // the agent inside can read them too.
  mcpEnv: plan.assets.assets.mcpEnv ?? {},
  mcpServers: plan.assets.assets.mcpServers ?? [],
  omitted: plan.assets.omitted,
  memory: {
    declared: plan.manifest.memory !== null,
    format: plan.memory.format,
    entries: plan.memory.entries.length,
    legacy: plan.memory.legacy.length,
    flagged: plan.memory.entries.filter((entry) => findThreatPattern(`${entry.title}\n${entry.body}`)).length,
  },
});

