/** Shared environment source: schemas, constants and the manifest types shared by inspection and memory sync. */

import os from 'node:os';
import path from 'node:path';

import { z } from 'zod';

import { SpaceError } from './errors.js';
import { SPACE_HOME } from './layout.js';
import type { HostGit } from './code-transfer.js';

// The whole tree, memory included, and the part that travels as assets.
export const MAX_FILES = 16_000;
export const MAX_BYTES = 48 * 1024 * 1024;
export const MAX_ASSET_FILES = 2_000;
export const MAX_ASSET_BYTES = 8 * 1024 * 1024;
export const MAX_DEPTH = 20;
export const COMMAND_SHELL_BLOCK = /!\s*`/;
// Frontmatter keys of an agent file that grant it something.
export const AGENT_AUTHORITY = /^["']?(?:permission|permissions|tools)["']?\s*:/m;
export const frontmatterOf = (text: string) => /^---\r?\n([\s\S]*?)\r?\n---/.exec(text)?.[1] ?? '';
export const SCRIPT_EXTENSION = /\.(?:sh|bash|zsh|fish|ps1|bat|cmd|js|cjs|mjs|ts|tsx|jsx|py|rb|pl|php|go|rs|java|jar|bin|exe|so|dylib|dll|wasm)$/i;
export const SAFE_NAME = /^[A-Za-z0-9._@+-][A-Za-z0-9._ @+-]{0,127}$/;
export const ITEM_NAME = /^[A-Za-z0-9._-]{1,128}$/;
// Config text that OpenCode would expand from the environment or a file. A shared source has no
// business naming either: that is how a preference would turn into a credential.
export const SUBSTITUTION = /\{(?:env|file):/i;
// The links in OpenCode's global config folder that point into the snapshot.
export const LINKED_NAMES = Object.freeze(['AGENTS.md', 'agents', 'commands', 'skills', 'plugins']);
// The preferences a source may set without a tick: none of them reaches a program, a network or a credential.
export const PREFERENCE_KEYS = Object.freeze(['model', 'default_agent', 'username', 'snapshots', 'compaction', 'watcher', 'tool_output', 'media']);
export const SPACE_CONFIG_HOME = `${SPACE_HOME}/.config/opencode`;

// The source repository is untrusted. No user or system filter configuration may run while its
// tree is checked out; a repository can name any filter that its reader happens to have.
export const SOURCE_GIT_ENV = Object.freeze({
  GIT_CONFIG_GLOBAL: os.devNull,
  GIT_CONFIG_SYSTEM: os.devNull,
  GIT_ATTR_NOSYSTEM: '1',
  GIT_TERMINAL_PROMPT: '0',
  // A source URL is data. `ext::` and `fd::` run a command on this host, so only transports a
  // person would recognize as fetching a repository are allowed.
  GIT_ALLOW_PROTOCOL: 'https:http:ssh:git:file',
  GIT_PROTOCOL_FROM_USER: '0',
});

const itemList = z.array(z.string().trim().regex(ITEM_NAME)).max(200).default([]);
const hasControlCharacter = (value: string) => [...value].some((character) => character.charCodeAt(0) < 0x20 || character.charCodeAt(0) === 0x7f);

/** What the user ticked beyond the standard set, item by item. */
export const environmentOptInsSchema = z.object({
  agents: itemList,
  mcp: itemList,
  plugins: itemList,
  commands: itemList,
  skills: itemList,
  formatter: z.boolean().default(false),
  skillSources: z.array(z.string().trim().url().max(2048)).max(50).default([]),
}).strict();

export const environmentSourceSchema = z.object({
  kind: z.enum(['git', 'folder']),
  location: z.string().trim().min(1).max(4096),
  ref: z.string().trim().max(256).default(''),
  memory: z.enum(['off', 'read', 'write']).default('off'),
  // `mount` is a read-only bind of a folder on the Docker host, for passive assets only.
  delivery: z.enum(['snapshot', 'mount']).default('snapshot'),
  // SAFETY: Zod 4 returns a default as-is, so an absent opt-in map has always stayed an empty object.
  optIns: environmentOptInsSchema.default({} as z.output<typeof environmentOptInsSchema>),
}).strict().superRefine((source, context) => {
  if (hasControlCharacter(source.location) || hasControlCharacter(source.ref)) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'An environment source cannot hold control characters.' });
    return;
  }
  if (source.kind === 'folder' && !path.isAbsolute(source.location)) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'A folder environment source needs an absolute path.' });
  }
  if (source.kind === 'git' && source.delivery === 'mount') {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'Only a folder can be mounted.' });
  }
  if (source.ref.startsWith('-')) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'A branch or tag cannot start with a dash.' });
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(source.location)) {
    try {
      const url = new URL(source.location);
      if (url.username || url.password) {
        context.addIssue({ code: z.ZodIssueCode.custom, message: 'A repository URL cannot carry a username or password.' });
      }
    } catch {
      context.addIssue({ code: z.ZodIssueCode.custom, message: 'The repository URL is not valid.' });
    }
  }
});

// The source's top level: its own AGENTS.md, commands/ and skills/ are the assets, as a team's
// config repository already lays them out.
export const SOURCE_ROOT = '.';
// What selection may take from a config root. A memory path inside one of them would let a memory
// publish rewrite an asset.
export const ASSET_NAMES = Object.freeze(['AGENTS.md', 'agents', 'commands', 'skills', 'plugins', 'instructions', 'references', 'opencode.jsonc', 'opencode.json']);

export type EnvironmentSource = z.infer<typeof environmentSourceSchema>;
export type EnvironmentOptIns = z.infer<typeof environmentOptInsSchema>;

/** A file of the source tree, as the host read it. */
export interface SourceFile {
  path: string;
  data: Buffer;
  mode: number;
}
export interface OmittedItem {
  path: string;
  reason: string;
}
export type GitReason = 'needs_auth' | 'offline' | 'unavailable';
export type MemoryState = 'synced' | 'pending' | 'read_only' | 'offline' | 'needs_auth' | 'conflicted';
export type WithHostGit = <Result>(failureCode: string, work: (g: HostGit, directory: string) => Promise<Result>) => Promise<Result>;

const REPORTED_MEMORY_STATES = ['synced', 'read_only', 'offline', 'needs_auth', 'conflicted'] as const;
export const isReportedMemoryState = (value: unknown): value is Exclude<MemoryState, 'pending'> => REPORTED_MEMORY_STATES.some((state) => state === value);

const declaredPaths = z.array(z.string().trim().min(1).max(512)).max(200).default([]);

export const manifestSchema = z.object({
  version: z.literal(1),
  configRoot: z.string().trim().min(1).max(512).default(SOURCE_ROOT),
  instructions: declaredPaths,
  references: declaredPaths,
  rules: declaredPaths,
  memory: z.object({
    path: z.string().trim().min(1).max(512).default('memory'),
    format: z.enum(['openchamber-memory-v1', 'openchamber-memory-v2']).default('openchamber-memory-v2'),
  }).strict().nullable().default(null),
}).strict();

export type Manifest = z.infer<typeof manifestSchema>;

export const posix = (value: string) => String(value).replaceAll('\\', '/').replace(/^\.\//, '').replace(/\/+$/, '');

/** A relative path that cannot leave the source. */
export const requireRelativePath = (value: string, label: string) => {
  const normalized = posix(value);
  if (normalized === '' || normalized.startsWith('/') || normalized.split('/').some((part) => part === '' || part === '.' || part === '..')) {
    throw new SpaceError('invalid_environment_source', `${label} must be a relative path inside the source.`);
  }
  return normalized;
};

export const isInside = (root: string, relative: string) => relative === root || relative.startsWith(`${root}/`);

/** The config root: the source's top level (`.`) or a relative folder inside it. */
export const configRootOf = (manifest: Manifest) => {
  const value = posix(manifest.configRoot);
  return value === '' || value === SOURCE_ROOT ? SOURCE_ROOT : requireRelativePath(value, 'The config root');
};

/** What a file path inside the config root starts with: nothing for the top level. */
export const prefixOf = (configRoot: string) => (configRoot === SOURCE_ROOT ? '' : `${configRoot}/`);

/** The source's declared memory path; asking for memory without one is a refusal, not a default. */
export const memoryPathOf = (manifest: Manifest) => {
  if (!manifest.memory) throw new SpaceError('invalid_environment_source', 'This source asks for shared memory but its manifest names no memory path.');
  return requireRelativePath(manifest.memory.path, 'The memory path');
};
