
import { z } from 'zod';

import { runtimeFetch } from '@/lib/runtime-fetch';

const SPACES_ROUTE = '/api/openchamber/spaces';

const spaceIdSchema = z.string().regex(/^[0-9a-f]{12}$/);
export const spaceTaskTitleSchema = z.object({ title: z.string().min(1).max(120), by: z.enum(['user', 'agent']) });
export type SpaceTaskTitle = z.infer<typeof spaceTaskTitleSchema>;

const failureSchema = z.object({
  code: z.string(),
  message: z.string(),
});

export type SpaceFailure = z.infer<typeof failureSchema>;

const reportedPathsSchema = z.object({ count: z.number().int().min(0), paths: z.array(z.string()) });

export type SpaceReportedPaths = z.infer<typeof reportedPathsSchema>;

const failureDetailsSchema = z.object({
  path: z.string().optional(),
  other: z.string().nullable().optional(),
  branch: z.string().optional(),
  stillThere: reportedPathsSchema.optional(),
  ignoredInTheWay: reportedPathsSchema.optional(),
  filteredInTheWay: reportedPathsSchema.optional(),
  tooLarge: z.array(z.string()).optional(),
  failed: z.number().int().min(0).optional(),
});

export type SpaceFailureDetails = z.infer<typeof failureDetailsSchema>;

export class SpacesRequestError extends Error {
  readonly code: string;
  readonly status: number;
  readonly details: SpaceFailureDetails;

  constructor(code: string, message: string, status: number, details: SpaceFailureDetails = {}) {
    super(message);
    this.name = 'SpacesRequestError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

const switchSpaceSchema = z.object({ id: spaceIdSchema, name: z.string(), state: z.string() });

const switchStateSchema = z.discriminatedUnion('enabled', [
  z.object({ enabled: z.literal(false) }),
  z.object({ enabled: z.literal(true), spaces: z.array(switchSpaceSchema).nullable(), failure: failureSchema.optional() }),
]);

type SpacesSwitchState =
  | { enabled: false }
  | { enabled: true; spaces: z.infer<typeof switchSpaceSchema>[] }
  | { enabled: true; spaces: null; failure: SpaceFailure };

const stillRunningSchema = z.object({ id: spaceIdSchema, name: z.string(), code: z.string(), message: z.string() });

const switchChangeSchema = z.object({
  enabled: z.boolean(),
  stopped: z.array(z.object({ id: spaceIdSchema, name: z.string() })),
  stillRunning: z.array(stillRunningSchema),
  unknown: failureSchema.optional(),
});

export type SpacesSwitchChange = z.infer<typeof switchChangeSchema>;

// `writes: 'ask'` holds each write for an approval; `'allow'` lets it out. A host that predates
// the choice answers without it, and that reads as asking, which is the safer side.
const networkSchema = z.object({
  mode: z.enum(['allowlist', 'open']),
  domains: z.array(z.string()),
  writes: z.enum(['ask', 'allow']).default('ask'),
  writesScope: z.enum(['path', 'host']).default('path'),
});

export type SpaceNetwork = z.infer<typeof networkSchema>;
export type SpaceWriteScope = SpaceNetwork['writesScope'];

/** The integrations a user ticked beyond the standard passive set, item by item. */
const environmentOptInsSchema = z.object({
  agents: z.array(z.string()).default([]),
  mcp: z.array(z.string()).default([]),
  plugins: z.array(z.string()).default([]),
  commands: z.array(z.string()).default([]),
  skills: z.array(z.string()).default([]),
  formatter: z.boolean().default(false),
  skillSources: z.array(z.string()).default([]),
});

export type SpaceEnvironmentOptIns = z.infer<typeof environmentOptInsSchema>;

/** A shared folder or Git repository of passive OpenCode assets and optional shared memory. */
const environmentSourceSchema = z.object({
  kind: z.enum(['git', 'folder']),
  location: z.string().min(1),
  ref: z.string().default(''),
  memory: z.enum(['off', 'read', 'write']).default('off'),
  delivery: z.enum(['snapshot', 'mount']).default('snapshot'),
  optIns: environmentOptInsSchema.default({ agents: [], mcp: [], plugins: [], commands: [], skills: [], formatter: false, skillSources: [] }),
});

export type SpaceEnvironmentSource = z.infer<typeof environmentSourceSchema>;
export type SpaceEnvironmentSourceRequest = z.input<typeof environmentSourceSchema>;

const environmentAssetsSchema = z.object({
  agents: z.array(z.string()).default([]),
  commands: z.array(z.string()).default([]),
  skills: z.array(z.string()).default([]),
  instructions: z.array(z.string()).default([]),
  references: z.number().int().min(0).default(0),
  plugins: z.array(z.string()).default([]),
  mcp: z.array(z.string()).default([]),
  agentsFile: z.boolean().default(false),
  preferences: z.array(z.string()).default([]),
});


const environmentFailureSchema = z.object({
  code: z.string(),
  message: z.string(),
  reason: z.string().nullable().default(null),
  at: z.string(),
});

const memoryStatusSchema = z.object({
  state: z.enum(['synced', 'pending', 'read_only', 'offline', 'needs_auth', 'conflicted']),
  at: z.string(),
  pending: z.number().int().min(0),
  conflicts: z.number().int().min(0),
  revision: z.string().nullable().default(null),
});

const environmentStatusSchema = z.object({
  state: z.enum(['ready', 'blocked', 'off']).default('ready'),
  kind: z.enum(['git', 'folder']),
  location: z.string(),
  ref: z.string().default(''),
  memory: z.enum(['off', 'read', 'write']),
  delivery: z.enum(['snapshot', 'mount']).default('snapshot'),
  revision: z.string().optional(),
  commit: z.string().nullable().optional(),
  included: z.number().int().min(0),
  omitted: z.array(z.object({ path: z.string(), reason: z.string() })).default([]),
  assets: environmentAssetsSchema.optional(),
  // The servers the space applied, so the access dialog can offer a key without asking the source again.
  mcpServers: z.array(z.object({ name: z.string(), type: z.enum(['local', 'remote']), url: z.string().optional() })).default([]),
  instructions: z.array(z.string()).default([]),
  appliedAt: z.string(),
  lastFailure: environmentFailureSchema.optional(),
  memoryStatus: memoryStatusSchema.optional(),
  detachedAt: z.string().optional(),
  mountRemains: z.boolean().optional(),
  pendingChange: z.object({ memory: z.enum(['off', 'read', 'write']) }).optional(),
});

export type SpaceEnvironmentStatus = z.infer<typeof environmentStatusSchema>;

/** What a source would bring, before a space has it: no file contents. */
const environmentPlanSchema = z.object({
  location: z.string(),
  revision: z.string(),
  commit: z.string().nullable().default(null),
  assets: environmentAssetsSchema,
  offers: environmentOptInsSchema,
  // Per local MCP server, the host variables its environment reads: the agent inside can read
  // them too, and the dialog says so before the server is ticked.
  mcpEnv: z.record(z.string(), z.array(z.string())).default({}),
  // A ticked server is local or remote; a remote one names the url a key's grant is for.
  mcpServers: z.array(z.object({ name: z.string(), type: z.enum(['local', 'remote']), url: z.string().optional() })).default([]),
  omitted: z.array(z.object({ path: z.string(), reason: z.string() })).default([]),
  memory: z.object({
    declared: z.boolean(),
    format: z.enum(['none', 'v1', 'v2']),
    entries: z.number().int().min(0),
    legacy: z.number().int().min(0),
    flagged: z.number().int().min(0),
  }),
});

export type SpaceEnvironmentPlan = z.infer<typeof environmentPlanSchema>;

const syncConflictSchema = z.object({
  operationId: z.string(),
  memoryId: z.string(),
  kind: z.string(),
  reason: z.string(),
  base: z.number(),
  sourceRevision: z.number(),
});

const memorySyncSchema = z.object({
  state: z.enum(['synced', 'read_only', 'offline', 'needs_auth', 'conflicted']),
  at: z.string(),
  pending: z.number().int().min(0),
  published: z.boolean(),
  conflicts: z.array(syncConflictSchema).default([]),
  message: z.string().optional(),
});


const liveMemorySchema = z.union([
  z.object({ available: z.literal(true), state: z.string(), pending: z.number().int().min(0), conflicts: z.number().int().min(0), entries: z.number().int().min(0), at: z.string().nullable() }),
  z.object({ available: z.literal(false), reason: z.enum(['off', 'stopped']), last: memoryStatusSchema.nullable().optional() }),
]);

export type SpaceLiveMemory = z.infer<typeof liveMemorySchema>;

// A method the user approved for one destination: GET, HEAD and OPTIONS need none, and the rest
// of the methods are not approvable at all.
const writeAccessSchema = z.object({
  host: z.string(),
  methods: z.array(z.enum(['DELETE', 'PATCH', 'POST', 'PUT'])),
  // Without a path the rule is host-wide; with one it is exactly this request path.
  path: z.string().optional(),
});

type SpaceWriteAccess = z.infer<typeof writeAccessSchema>;
export type SpaceWriteMethod = SpaceWriteAccess['methods'][number];

const grantSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('model'),
    id: z.string(),
    provider: z.string(),
    upstream: z.string(),
    source: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('typed') }),
      z.object({ kind: z.literal('env'), name: z.string() }),
      z.object({ kind: z.literal('stored'), integration: z.string() }),
    ]),
    url: z.string(),
  }),
  z.object({ kind: z.literal('login'), id: z.string(), provider: z.string(), method: z.string(), url: z.string() }),
  z.object({ kind: z.literal('custom'), id: z.string(), provider: z.string(), url: z.string() }),
  z.object({ kind: z.literal('domain'), id: z.string(), upstream: z.string(), url: z.string() }),
  // An MCP server of the shared environment whose calls go through the window, since 2026-11-11:
  // the id is the server's name in the source and the url its window.
  z.object({
    kind: z.literal('mcp'),
    id: z.string(),
    upstream: z.string(),
    header: z.string(),
    source: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('typed') }),
      z.object({ kind: z.literal('env'), name: z.string() }),
    ]),
    url: z.string(),
  }),
  // Basic authentication the network filter adds for one exact host. The secret is never in this shape.
  z.object({
    kind: z.literal('http'),
    id: z.string(),
    host: z.string(),
    username: z.string(),
    source: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('typed') }),
      z.object({ kind: z.literal('env'), name: z.string() }),
    ]),
    url: z.string(),
  }),
]);

export type SpaceGrant = z.infer<typeof grantSchema>;

export const providerGrantOf = (grants: readonly SpaceGrant[], providerId: string): Extract<SpaceGrant, { kind: 'model' | 'login' | 'custom' }> | undefined =>
  grants.find((grant): grant is Extract<SpaceGrant, { kind: 'model' | 'login' | 'custom' }> => (grant.kind === 'model' || grant.kind === 'login' || grant.kind === 'custom') && grant.provider === providerId);

/** The MCP servers of a space's environment that have a key, by server name. */
export const mcpGrantOf = (grants: readonly SpaceGrant[]): Map<string, Extract<SpaceGrant, { kind: 'mcp' }>> =>
  new Map(grants.filter((grant): grant is Extract<SpaceGrant, { kind: 'mcp' }> => grant.kind === 'mcp').map((grant) => [grant.id, grant]));

/** The key of one MCP server, for the dialog that gives or replaces it. */
export const mcpGrantRequestOf = (server: { name: string; url: string }, ids: { header: string; source: 'typed' | 'env'; value: string; envName: string }) => ({
  kind: 'mcp' as const,
  id: server.name,
  upstream: server.url,
  header: ids.header.trim().toLowerCase(),
  secret: ids.source === 'env' ? { kind: 'env' as const, name: ids.envName.trim() } : { kind: 'typed' as const, value: ids.value.trim() },
});

/** The protected hosts of a space, by host name. */
export const httpGrantOf = (grants: readonly SpaceGrant[]): Map<string, Extract<SpaceGrant, { kind: 'http' }>> =>
  new Map(grants.filter((grant): grant is Extract<SpaceGrant, { kind: 'http' }> => grant.kind === 'http').map((grant) => [grant.host, grant]));

/** Basic authentication for one exact host, from the dialog's fields. */
export const httpGrantRequestOf = (host: string, username: string, secret: { source: 'typed' | 'env'; value: string; envName: string }): Extract<GrantRequest, { kind: 'http' }> => ({
  kind: 'http',
  host: host.trim().toLowerCase(),
  username: username.trim(),
  secret: secret.source === 'env' ? { kind: 'env', name: secret.envName.trim() } : { kind: 'typed', value: secret.value },
});

/** The steps of a creation, in order, as `openchamber:space-progress` announces them. */
// `downloading_image` and `preparing_tools` come inside `creating`, only when the place does that slow
// part now, and `creating` follows them again.
const SPACE_CREATION_STEPS = ['checking_place', 'creating', 'downloading_image', 'preparing_tools', 'setting_network', 'bringing_code', 'preparing_environment', 'giving_access', 'ready'] as const;

export type SpaceCreationStep = (typeof SPACE_CREATION_STEPS)[number];

const spaceCreationStepSchema = z.enum(SPACE_CREATION_STEPS);

export const openchamberSpaceProgressSchema = z.object({
  type: z.literal('openchamber:space-progress'),
  properties: z.object({
    spaceId: z.string().regex(/^[0-9a-f]{12}$/),
    step: z.union([spaceCreationStepSchema, z.literal('failed'), z.literal('removed')]),
    directory: z.string().min(1).optional(),
    failure: z.object({ code: z.string(), message: z.string() }).nullable(),
  }),
});

export type SpaceProgress = z.infer<typeof openchamberSpaceProgressSchema>['properties'];

export const openchamberSpaceTaskTitleSchema = z.object({
  type: z.literal('openchamber:space-task-title.updated'),
  properties: z.object({ spaceId: z.string().regex(/^[0-9a-f]{12}$/), taskTitle: spaceTaskTitleSchema.nullable() }),
});

export const openchamberSpaceSetupSchema = z.object({
  type: z.literal('openchamber:space-setup'),
  properties: z.object({ spaceId: z.string().regex(/^[0-9a-f]{12}$/) }),
});

// A write inside a space is waiting for the user. The host forwards what the gatekeeper holds;
// `expiresAt` is when it will be refused without an answer, so a prompt can close itself.
export const openchamberSpaceApprovalSchema = z.object({
  type: z.literal('openchamber:space-approval'),
  properties: z.object({
    spaceId: z.string().regex(/^[0-9a-f]{12}$/),
    requestId: z.number().int().positive(),
    host: z.string(),
    port: z.number(),
    method: z.string(),
    // The destination and the path the space wrote, so the prompt can show what is being approved.
    url: z.string().optional(),
    // The exact path an "always" answer can cover; a gatekeeper before path rules has none.
    path: z.string().optional(),
    expiresAt: z.string(),
  }),
});

export type SpaceApprovalRequest = z.infer<typeof openchamberSpaceApprovalSchema>['properties'];

const setupSchema = z.discriminatedUnion('state', [
  z.object({ state: z.literal('queued'), total: z.number().int().min(1) }),
  z.object({ state: z.literal('running'), index: z.number().int().min(0), total: z.number().int().min(1), command: z.string() }),
  z.object({ state: z.literal('done'), total: z.number().int().min(1) }),
  z.object({ state: z.literal('failed'), index: z.number().int().min(0), total: z.number().int().min(1), command: z.string(), exitCode: z.number().int().nullable(), timedOut: z.boolean(), startedAt: z.string().nullable().default(null), finishedAt: z.string().nullable().default(null) }),
  z.object({ state: z.literal('interrupted'), total: z.number().int().min(1) }),
]);

const spaceEntrySchema = z.object({
  id: spaceIdSchema,
  name: z.string(),
  taskTitle: spaceTaskTitleSchema.nullish(),
  placeId: z.string(),
  machine: z.string().nullable().default(null),
  projectDirectory: z.string().nullable(),
  directory: z.string().nullable(),
  projectFolder: z.object({ path: z.string().nullable(), found: z.boolean().nullable() }).default({ path: null, found: null }),
  state: z.enum(['preparing', 'running', 'exited', 'missing', 'failed', 'unreachable']),
  stoppedIdle: z.boolean().default(false),
  step: z.union([spaceCreationStepSchema, z.literal('failed')]).nullable(),
  failure: failureSchema.nullable(),
  network: networkSchema.nullable(),
  // The methods the user approved, per destination, said again to the gatekeeper at every start.
  writeAccess: z.array(writeAccessSchema).default([]),
  // The methods the user denied there: refused without a prompt until cleared.
  deniedWrites: z.array(writeAccessSchema).default([]),
  environment: environmentSourceSchema.nullish(),
  environmentStatus: environmentStatusSchema.nullish(),
  grants: z.array(grantSchema),
  access: z.enum(['granted', 'needs_access', 'unknown']).nullable(),
  needsAccess: z.array(z.string()),
  accessFailures: z.array(z.object({ provider: z.string(), code: z.string(), message: z.string() })).default([]),
  damage: z.enum(['repairable', 'gatekeeper_gone']).nullable().default(null),
  setup: setupSchema.nullable().default(null),
});

export type SpaceEntry = z.infer<typeof spaceEntrySchema>;

const DOCKER_SETUP_ACTIONS = ['install_all', 'install_cli', 'start_colima', 'start_desktop'] as const;
export type DockerSetupAction = typeof DOCKER_SETUP_ACTIONS[number];

const DOCKER_REMEDIES = [...DOCKER_SETUP_ACTIONS, 'get_brew', 'linux_install', 'linux_start', 'permission', 'windows_install', 'windows_start'] as const;
export type DockerRemedy = typeof DOCKER_REMEDIES[number];

const dockerSetupJobSchema = z.object({
  action: z.enum(DOCKER_SETUP_ACTIONS),
  running: z.boolean(),
  failure: failureSchema.extend({ output: z.string().default('') }).nullable(),
});

export type DockerSetupJob = z.infer<typeof dockerSetupJobSchema>;

const dockerSetupSchema = z.object({
  remedy: z.enum(DOCKER_REMEDIES).nullable().catch(null),
  job: dockerSetupJobSchema.nullable(),
  memory: z.object({ bytes: z.number().min(0), engine: z.enum(['colima', 'docker_desktop', 'other']).catch('other'), low: z.boolean() }).nullable(),
}).nullable().default(null);

const placeSchema = z.union([
  z.object({ id: z.string(), machine: z.string().nullable().default(null), available: z.literal(true), hostIsolation: z.boolean(), version: z.string().default(''), setup: dockerSetupSchema }),
  z.object({ id: z.string(), machine: z.string().nullable().default(null), available: z.literal(false), code: z.string(), message: z.string(), setup: dockerSetupSchema }),
]);

export type SpacePlace = z.infer<typeof placeSchema>;

export const SSH_PLACE_ID = 'docker-ssh';

export type SpaceStart = 'clean' | 'uncommitted';

export type CreateSpaceRequest = {
  projectDirectory: string;
  name: string;
  placeId: string;
  start: SpaceStart;
  network: SpaceNetwork;
  setupCommands: string[];
  /** A shared folder or Git repository of passive agent assets and optional shared memory. */
  environment?: SpaceEnvironmentSourceRequest | null;
  /** The model access chosen in the dialog; the host gives it before the space is ready. */
  grants: Extract<GrantRequest, { kind: 'model' | 'login' | 'custom' | 'mcp' | 'http' }>[];
};

export type GrantRequest =
  | { kind: 'model'; provider: string; upstream?: string; secret: { kind: 'typed'; value: string } | { kind: 'env'; name: string } | { kind: 'stored' } }
  | { kind: 'login'; provider: string }
  | { kind: 'custom'; provider: string }
  | { kind: 'domain'; upstream: string }
  // An MCP server of the space's shared environment: the url the source declared, the header its
  // key goes in, and where the key comes from. A remote server is then reached through the window.
  | { kind: 'mcp'; id: string; upstream: string; header: string; secret: { kind: 'typed'; value: string } | { kind: 'env'; name: string } }
  // Basic authentication added by the network filter for one exact host.
  | { kind: 'http'; host: string; username: string; secret: { kind: 'typed'; value: string } | { kind: 'env'; name: string } };

const hostLoginSchema = z.object({
  provider: z.string(),
  method: z.string(),
  expires: z.string().nullable(),
  state: z.enum(['usable', 'expired', 'unsupported']),
});

export type SpaceHostLogin = z.infer<typeof hostLoginSchema>;

const customProviderSchema = z.object({
  id: z.string(),
  name: z.string(),
  package: z.string(),
  baseURL: z.string().nullable(),
  loopback: z.boolean(),
  models: z.array(z.string()),
  hasKey: z.boolean(),
  supported: z.boolean(),
});

export type SpaceCustomProvider = z.infer<typeof customProviderSchema>;

const catalogProviderSchema = z.object({
  id: z.string(),
  name: z.string(),
  supported: z.boolean(),
  storedKey: z.boolean(),
  storedLogin: z.boolean().catch(false),
});

export type SpaceCatalogProvider = z.infer<typeof catalogProviderSchema>;

const errorBodySchema = z.object({ code: z.string(), message: z.string(), details: failureDetailsSchema.nullable().optional().catch(null) });

const request = async <T>(path: string, schema: z.ZodType<T>, init: RequestInit = {}): Promise<T> => {
  const response = await runtimeFetch(path, {
    ...init,
    headers: init.body === undefined ? init.headers : { 'Content-Type': 'application/json', ...init.headers },
  });
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const error = errorBodySchema.safeParse(body);
    throw error.success
      ? new SpacesRequestError(error.data.code, error.data.message, response.status, error.data.details ?? {})
      : new SpacesRequestError('space_request_failed', `The server answered ${response.status}.`, response.status);
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) throw new SpacesRequestError('space_answer_malformed', 'The server answered in a shape this version does not know.', response.status);
  return parsed.data;
};

const toSwitchState = (answer: z.infer<typeof switchStateSchema>): SpacesSwitchState => {
  if (!answer.enabled) return { enabled: false };
  if (answer.spaces !== null) return { enabled: true, spaces: answer.spaces };
  return { enabled: true, spaces: null, failure: answer.failure ?? { code: 'space_journey_failed', message: '' } };
};

export const readSpacesSwitch = async (signal?: AbortSignal): Promise<SpacesSwitchState> =>
  toSwitchState(await request(`${SPACES_ROUTE}/switch`, switchStateSchema, { signal }));

export const setSpacesSwitch = (enabled: boolean): Promise<SpacesSwitchChange> =>
  request(`${SPACES_ROUTE}/switch`, switchChangeSchema, { method: 'PUT', body: JSON.stringify({ enabled }) });

export const listSpacePlaces = async (signal?: AbortSignal): Promise<SpacePlace[]> =>
  (await request(`${SPACES_ROUTE}/places`, z.object({ places: z.array(placeSchema) }), { signal })).places;

export const setSpaceMachine = async (machine: string): Promise<SpacePlace | null> =>
  (await request(`${SPACES_ROUTE}/machine`, z.object({ place: placeSchema.nullable() }), { method: 'PUT', body: JSON.stringify({ machine }) })).place;

const spaceDiskSchema = z.object({
  imageBytes: z.number().min(0).nullable(),
  imagePulling: z.boolean().default(false),
  imageFailure: failureSchema.nullable().default(null),
  toolsBytes: z.number().min(0),
  spacesBytes: z.number().min(0),
  bytesBySpace: z.record(z.string(), z.number().min(0)).default({}),
  freeBytes: z.number().min(0),
  freesImage: z.boolean(),
});

export type SpaceDisk = z.infer<typeof spaceDiskSchema>;

const spaceCleanUpSchema = z.object({
  freedBytes: z.number().min(0),
  kept: z.array(z.object({ kind: z.string(), reason: z.enum(['in_use', 'failed']) })),
  disk: spaceDiskSchema,
});

export type SpaceCleanUp = z.infer<typeof spaceCleanUpSchema>;

export const readSpaceDisk = (placeId: string, signal?: AbortSignal): Promise<SpaceDisk> =>
  request(`${SPACES_ROUTE}/places/${encodeURIComponent(placeId)}/disk`, spaceDiskSchema, { signal });

export const cleanUpSpaceDisk = (placeId: string): Promise<SpaceCleanUp> =>
  request(`${SPACES_ROUTE}/places/${encodeURIComponent(placeId)}/clean-up`, spaceCleanUpSchema, { method: 'POST' });

export const readDockerSetupJob = async (signal?: AbortSignal): Promise<DockerSetupJob | null> =>
  (await request(`${SPACES_ROUTE}/places/local/setup`, z.object({ job: dockerSetupJobSchema.nullable() }), { signal })).job;

export const startDockerSetup = async (action: DockerSetupAction): Promise<DockerSetupJob | null> =>
  (await request(`${SPACES_ROUTE}/places/local/setup`, z.object({ job: dockerSetupJobSchema.nullable() }), { method: 'POST', body: JSON.stringify({ action }) })).job;

export const pullSpaceImage = (placeId: string): Promise<SpaceDisk> =>
  request(`${SPACES_ROUTE}/places/${encodeURIComponent(placeId)}/image`, spaceDiskSchema, { method: 'POST' });

export const listSpaces = async (signal?: AbortSignal): Promise<SpaceEntry[]> =>
  (await request(SPACES_ROUTE, z.object({ spaces: z.array(spaceEntrySchema) }), { signal })).spaces;

export const createSpace = (body: CreateSpaceRequest): Promise<SpaceEntry> =>
  request(SPACES_ROUTE, spaceEntrySchema, { method: 'POST', body: JSON.stringify(body) });

const environmentAnswerSchema = z.object({ environment: environmentSourceSchema.nullable(), status: environmentStatusSchema });

/** What a source would bring into a new space; nothing is copied. A source that cannot be read throws. */
export const checkEnvironmentSource = async (source: SpaceEnvironmentSourceRequest, signal?: AbortSignal): Promise<SpaceEnvironmentPlan> =>
  (await request(`${SPACES_ROUTE}/environment/check`, z.object({ plan: environmentPlanSchema }), { method: 'POST', body: JSON.stringify(source), signal })).plan;

/** Applies the recorded shared environment source again, at its current revision; assets only. */
export const refreshSpaceEnvironment = (spaceId: string) =>
  request(`${SPACES_ROUTE}/${spaceId}/environment/refresh`, environmentAnswerSchema, { method: 'POST' });

/** Whether the source moved since the space took it. A source that cannot be read answers `failure`. */
export const checkSpaceEnvironment = (spaceId: string) =>
  request(`${SPACES_ROUTE}/${spaceId}/environment/check`, z.object({
    plan: environmentPlanSchema.nullable(),
    current: z.string().nullable(),
    changed: z.boolean(),
    failure: environmentFailureSchema.nullable().default(null),
  }));

/** A change of the memory mode, the branch or the ticked items, applied now. */
export const configureSpaceEnvironment = (spaceId: string, change: { memory?: 'off' | 'read' | 'write'; ref?: string; optIns?: SpaceEnvironmentOptIns }) =>
  request(`${SPACES_ROUTE}/${spaceId}/environment`, environmentAnswerSchema, { method: 'POST', body: JSON.stringify(change) });

/** Takes the source out of the space's OpenCode; what was copied stays in the space. */
export const detachSpaceEnvironment = (spaceId: string, body: { discardPending: boolean }) =>
  request(`${SPACES_ROUTE}/${spaceId}/environment/detach`, environmentAnswerSchema, { method: 'POST', body: JSON.stringify(body) });

/** Replays the space's memory changes at the source and brings the source's state back. */
export const syncSpaceEnvironmentMemory = (spaceId: string): Promise<z.infer<typeof memorySyncSchema>> =>
  request(`${SPACES_ROUTE}/${spaceId}/environment/memory/sync`, memorySyncSchema, { method: 'POST' });

/** What the space's shared memory holds that the source does not have yet, read now. */
export const readSpaceEnvironmentMemory = (spaceId: string, signal?: AbortSignal): Promise<SpaceLiveMemory> =>
  request(`${SPACES_ROUTE}/${spaceId}/environment/memory`, liveMemorySchema, { signal });

const legacyEntrySchema = z.object({ id: z.string(), title: z.string(), body: z.string(), type: z.string(), flagged: z.boolean() });

/** The reviewed import of a version 1 memory file: without `confirm` a preview with the threat scan. */
export const importSpaceEnvironmentMemory = (spaceId: string, body: { confirm: boolean; memoryIds?: string[] | null }) =>
  request(`${SPACES_ROUTE}/${spaceId}/environment/memory/import`, z.object({
    entries: z.array(legacyEntrySchema).optional(),
    imported: z.number().int().min(0),
    conflicts: z.array(syncConflictSchema).optional(),
  }), { method: 'POST', body: JSON.stringify(body) });

/** The host's browser logins a space can be given, by provider; a host that cannot be asked throws. */
export const readSpaceHostLogins = async (signal?: AbortSignal): Promise<SpaceHostLogin[]> =>
  (await request(`${SPACES_ROUTE}/logins`, z.object({ logins: z.array(hostLoginSchema) }), { signal })).logins;

export const readSpaceCustomProviders = async (projectDirectory: string, signal?: AbortSignal): Promise<SpaceCustomProvider[]> =>
  (await request(`${SPACES_ROUTE}/custom-providers?directory=${encodeURIComponent(projectDirectory)}`, z.object({ providers: z.array(customProviderSchema) }), { signal })).providers;

export const readSpaceCatalogProviders = async (projectDirectory: string, signal?: AbortSignal): Promise<SpaceCatalogProvider[]> =>
  (await request(`${SPACES_ROUTE}/catalog-providers?directory=${encodeURIComponent(projectDirectory)}`, z.object({ providers: z.array(catalogProviderSchema) }), { signal })).providers;

export const grantSpaceAccess = async (spaceId: string, body: GrantRequest): Promise<SpaceGrant> =>
  (await request(`${SPACES_ROUTE}/${spaceId}/grants`, z.object({ grant: grantSchema }), { method: 'POST', body: JSON.stringify(body) })).grant;

export const openSpaceDomain = async (spaceId: string, domain: string): Promise<SpaceNetwork> =>
  (await request(`${SPACES_ROUTE}/${spaceId}/network/domains`, z.object({ network: networkSchema }), { method: 'POST', body: JSON.stringify({ domain }) })).network;

/** A write rule as the host reads it: the path only for a rule of one path. */
const writeRuleBody = (host: string, methods: readonly SpaceWriteMethod[], path?: string): string => {
  return JSON.stringify(path === undefined ? { host, methods } : { host, methods, path });
};

/**
 * Approves one or more methods for one destination, live; answers every approval the space holds
 * now. The gatekeeper refuses the method until this call, and the record keeps it for the next start.
 */
export const approveSpaceWrites = async (spaceId: string, host: string, methods: readonly SpaceWriteMethod[], path?: string): Promise<SpaceWriteAccess[]> =>
  (await request(`${SPACES_ROUTE}/${spaceId}/writes`, z.object({ writeAccess: z.array(writeAccessSchema) }), { method: 'POST', body: writeRuleBody(host, methods, path) })).writeAccess;

/** Changes what an open space does with writes, or the scope later "always" answers save. */
export const changeSpaceNetwork = async (spaceId: string, change: { writes?: SpaceNetwork['writes']; writesScope?: SpaceWriteScope }): Promise<SpaceNetwork> =>
  (await request(`${SPACES_ROUTE}/${spaceId}/network`, z.object({ network: networkSchema }), { method: 'POST', body: JSON.stringify(change) })).network;

/**
 * Takes back approvals for a destination, live: the listed methods, or every method for it with
 * an empty list. The next write asks again; the record keeps the change for the next start.
 */
export const revokeSpaceWrites = async (spaceId: string, host: string, methods: readonly SpaceWriteMethod[], path?: string): Promise<SpaceWriteAccess[]> =>
  (await request(`${SPACES_ROUTE}/${spaceId}/writes`, z.object({ writeAccess: z.array(writeAccessSchema) }), { method: 'DELETE', body: writeRuleBody(host, methods, path) })).writeAccess;

/** Denies methods for a destination, clears them with an empty list, or replaces its list. */
export const denySpaceWrites = async (spaceId: string, host: string, methods: readonly SpaceWriteMethod[], path?: string): Promise<SpaceWriteAccess[]> =>
  (await request(`${SPACES_ROUTE}/${spaceId}/denials`, z.object({ deniedWrites: z.array(writeAccessSchema) }), { method: 'POST', body: writeRuleBody(host, methods, path) })).deniedWrites;

/**
 * The answer for a write that is waiting in the gatekeeper: `allowed` sends it on, anything else
 * refuses it; `remember` makes the answer stand for that destination and method. The host picks
 * the scope from its record and says it back with any answer but an approval of one write.
 * A standing approval names the write the prompt `shown`, so it never approves another write that
 * holds the same id. `settled` is false when the wait was already gone, which is not a failure.
 */
export const decideSpaceApproval = async (
  spaceId: string,
  requestId: number,
  allowed: boolean,
  remember: boolean,
  shown?: { host: string; method: string; path?: string },
): Promise<{ settled: boolean; scope?: SpaceWriteScope }> =>
  request(`${SPACES_ROUTE}/${spaceId}/approvals`, z.object({ settled: z.boolean(), scope: z.enum(['path', 'host']).optional() }), { method: 'POST', body: JSON.stringify({ requestId, allowed, remember, shown }) });

/**
 * Says the chat's turn is over, so a "Deny once" answer stops standing: the agent's next turn asks
 * again. The space's standing answers and anything waiting stay as they are.
 */
export const endSpaceTurn = async (spaceId: string): Promise<void> => {
  await request(`${SPACES_ROUTE}/${spaceId}/turn-end`, z.object({ ended: z.boolean() }), { method: 'POST' });
};

// One attempt the gatekeeper recorded: never a path, a body or a secret. `host` is what the agent
// asked for, so it is data to show, never to act on without the user.
const journalRecordSchema = z.object({
  at: z.string(),
  listener: z.string(),
  host: z.string(),
  port: z.number(),
  // The method of a decrypted request; empty for a CONNECT decision and for a host before it.
  method: z.string().default(''),
  decision: z.string(),
});

export type SpaceJournalRecord = z.infer<typeof journalRecordSchema>;

const journalSchema = z.object({ records: z.array(journalRecordSchema), dropped: z.number(), since: z.string() });

export type SpaceJournal = z.infer<typeof journalSchema>;

export const readSpaceJournal = (spaceId: string, signal?: AbortSignal): Promise<SpaceJournal> =>
  request(`${SPACES_ROUTE}/${spaceId}/journal`, journalSchema, { signal });

const savedChatsSchema = z.object({ saved: z.number().int().min(0) });

const removalSchema = z.object({
  id: spaceIdSchema,
  removed: z.boolean(),
  failures: z.array(failureSchema),
  chats: savedChatsSchema.nullable().default(null),
});

type SpaceRemoval = z.infer<typeof removalSchema>;

export const startSpace = (spaceId: string): Promise<SpaceEntry> =>
  request(`${SPACES_ROUTE}/${spaceId}/start`, spaceEntrySchema, { method: 'POST' });

export const setSpaceTaskTitle = async (spaceId: string, title: string): Promise<void> => {
  await request(`${SPACES_ROUTE}/${spaceId}/task-title`, z.object({ applied: z.boolean(), taskTitle: spaceTaskTitleSchema.nullable() }), { method: 'PUT', body: JSON.stringify({ title }) });
};

export const stopSpace = (spaceId: string): Promise<SpaceEntry> =>
  request(`${SPACES_ROUTE}/${spaceId}/stop`, spaceEntrySchema, { method: 'POST' });

export const restartSpace = (spaceId: string): Promise<SpaceEntry> =>
  request(`${SPACES_ROUTE}/${spaceId}/restart`, spaceEntrySchema, { method: 'POST' });

export const restartSpaceOpenCode = (spaceId: string): Promise<SpaceEntry> =>
  request(`${SPACES_ROUTE}/${spaceId}/restart-opencode`, spaceEntrySchema, { method: 'POST' });

export const SPACE_IDLE_STOP_MIN_HOURS = 1;
export const SPACE_IDLE_STOP_MAX_HOURS = 168;

const idleStopSchema = z.object({
  enabled: z.boolean(),
  hours: z.number().int().min(SPACE_IDLE_STOP_MIN_HOURS).max(SPACE_IDLE_STOP_MAX_HOURS),
});

export type SpaceIdleStop = z.infer<typeof idleStopSchema>;

export const readSpaceIdleStop = (signal?: AbortSignal): Promise<SpaceIdleStop> =>
  request(`${SPACES_ROUTE}/idle-stop`, idleStopSchema, { signal });

export const setSpaceIdleStop = (setting: SpaceIdleStop): Promise<SpaceIdleStop> =>
  request(`${SPACES_ROUTE}/idle-stop`, idleStopSchema, { method: 'PUT', body: JSON.stringify(setting) });

export const runSpaceSetup = (spaceId: string, commands: readonly string[]): Promise<SpaceEntry> =>
  request(`${SPACES_ROUTE}/${spaceId}/setup`, spaceEntrySchema, { method: 'POST', body: JSON.stringify({ commands }) });

const setupOutputSchema = z.object({ setup: setupSchema.nullable(), output: z.string().nullable() });

export type SpaceSetupOutput = z.infer<typeof setupOutputSchema>;

export const readSpaceSetup = (spaceId: string, signal?: AbortSignal): Promise<SpaceSetupOutput> =>
  request(`${SPACES_ROUTE}/${spaceId}/setup`, setupOutputSchema, { signal });

export const removeSpace = (spaceId: string, { deleteUnsavedChats = false }: { deleteUnsavedChats?: boolean } = {}): Promise<SpaceRemoval> =>
  request(`${SPACES_ROUTE}/${spaceId}${deleteUnsavedChats ? '?unsavedChats=delete' : ''}`, removalSchema, { method: 'DELETE' });

const archiveSchema = z.object({ spaceId: spaceIdSchema, name: z.string(), directory: z.string() });

export type SpaceArchive = z.infer<typeof archiveSchema>;

export const listSpaceArchives = async (signal?: AbortSignal): Promise<SpaceArchive[]> =>
  (await request(`${SPACES_ROUTE}/archives`, z.object({ archives: z.array(archiveSchema) }), { signal })).archives;

const applyPreviewSchema = z.object({
  changedPaths: z.number().int().min(0),
  changedBytes: z.number().min(0),
  nestedRepositories: reportedPathsSchema,
  unmerged: reportedPathsSchema,
  changesRoute: z.enum(['open', 'closed']),
  lastApplied: z.string().nullable(),
  newPaths: z.number().int().min(0).nullable(),
  newPathsUndecided: z.boolean().default(false),
});

export type SpaceApplyPreview = z.infer<typeof applyPreviewSchema>;

export type SpaceApplyRequest =
  | { as: 'branch'; branch: string; removeAfterwards: boolean }
  | { as: 'changes'; removeAfterwards: boolean };

const appliedSchema = z.union([
  z.object({ status: z.literal('applied'), branch: z.string() }),
  z.object({ status: z.literal('applied'), appliedPaths: z.number().int().min(0) }),
  z.object({ status: z.literal('nothing_to_apply') }),
]);

const applyOutcomeSchema = z.object({
  applied: appliedSchema,
  removal: removalSchema.nullable(),
  kept: failureSchema.nullable().default(null),
});

export type SpaceApplyOutcome = z.infer<typeof applyOutcomeSchema>;

export const previewSpaceApply = (spaceId: string, signal?: AbortSignal): Promise<SpaceApplyPreview> =>
  request(`${SPACES_ROUTE}/${spaceId}/apply`, applyPreviewSchema, { signal });

export const applySpaceWork = (spaceId: string, body: SpaceApplyRequest): Promise<SpaceApplyOutcome> =>
  request(`${SPACES_ROUTE}/${spaceId}/apply`, applyOutcomeSchema, { method: 'POST', body: JSON.stringify(body) });
