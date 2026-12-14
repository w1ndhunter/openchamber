
import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import path from 'node:path';

import type { z } from 'zod';

import { SpaceError, spaceErrorProperty } from './errors.js';
import { environmentSourceSchema } from './environment-source.js';
import { isEnvironmentMountPath } from './layout.js';
import { transferErrorProperty, transferValue } from './code-transfer.js';
import { DEFAULT_IDLE_STOP, idleStopSchema } from './idle-stop.js';
import {
  CREATE_REFUSALS, applyRequestSchema, approvalDecisionSchema, createRequestSchema, deniedWritesRequestSchema,
  environmentChangeSchema, grantRequestSchema, memoryImportSchema, networkWritesRequestSchema,
  openDomainRequestSchema, setupRequestSchema, writeAccessRequestSchema,
} from './journey-requests.js';
import { headerOfProvider, windowUpstreamOf } from './host-providers.js';
import { createModelGrants, isProviderKnownByName, isSecretString } from './model-grants.js';
import { permissionDefaultOf } from './space-permission-default.js';
import { ROLE_GATEKEEPER, createSpaceId, hashProjectDirectory, spaceResourceName } from './labels.js';
import { listedSpaceDirectory, spaceProjectPath, spaceWindowUrl } from './layout.js';
import { LOGIN_PROVIDERS, buildStartConfig, loginEndOf, loginEnded, loginGrantOf } from './space-opencode.js';
import {
  WRITABLE_METHODS, domainSchema, grantHeaderSchema, grantIdSchema, grantSchema, networkSchema,
  providerIdSchema, secretSourceSchema, upstreamSchema, writeAccessSchema, writePathSchema,
} from './space-records.js';
import { createSpaceToken } from './space-server.js';
import { createSpaceSetup } from './space-setup.js';
import type { StoredLogin } from '../opencode/auth.js';
import type { creationGrantsSchema } from './journey-requests.js';
import type { createSpaceManager } from './manager.js';
import type { createDockerPlace } from './places/docker.js';
import type { createPlaceRegistry } from './places/registry.js';
import type { createEnvironmentService } from './environment-service.js';
import type { createGatekeeperChannel, GatekeeperGrant, WriteRule } from './gatekeeper-channel.js';
import type { createCodeIn } from './code-in.js';
import type { createCodeOut } from './code-out.js';
import type { SpaceRecord, createSpaceRecords } from './space-records.js';
import type { createSpaceOpenCode } from './space-opencode.js';
import type { createSpaceServerChannel } from './space-server.js';
import type { createHostProviders } from './host-providers.js';
import type { createHostCatalog } from './host-catalog.js';
import type { SpaceGrant as Grant, SpaceNetwork as Network } from './space-records.js';

type LoginGrant = Extract<Grant, { kind: 'login' }>;
type IdleStop = z.infer<typeof idleStopSchema>;
type PermissionDefault = ReturnType<typeof permissionDefaultOf>;
type SpaceManager = ReturnType<typeof createSpaceManager>;
type ListedSpace = Awaited<ReturnType<SpaceManager['listAllSpaces']>>['spaces'][number];
type CustomDefinition = NonNullable<Awaited<ReturnType<ReturnType<typeof createHostProviders>['read']>>>;
type PlaceCheck = Awaited<ReturnType<ReturnType<typeof createDockerPlace>['check']>>;
const placeAnsweredAvailable = (check: PlaceCheck): check is Extract<PlaceCheck, { hostIsolation: boolean }> => check.available;
const grantProvider = (grant: Grant) => 'provider' in grant ? grant.provider : undefined;

export interface JourneyFailure {
  code: unknown;
  message: unknown;
  details: unknown;
  cleanup?: JourneyFailure[];
}

interface PendingSpace {
  id: string;
  name: string;
  placeId: string | undefined;
  projectDirectory: string;
  directory: string;
  created: string;
  state: string;
  step: string;
  failure: JourneyFailure | null;
  network: Network;
  setupTotal: number;
  identityCopied?: { name: boolean; email: boolean };
  environment: SpaceRecord['environment'];
  environmentStatus: SpaceRecord['environmentStatus'];
}

export interface SpaceJourneyOptions<HostSecret, ArchivedChats> {
  manager: SpaceManager;
  places: ReturnType<typeof createPlaceRegistry<ReturnType<typeof createDockerPlace>>>;
  gatekeeper: ReturnType<typeof createGatekeeperChannel>;
  codeIn: ReturnType<typeof createCodeIn>;
  codeOut: ReturnType<typeof createCodeOut>;
  environment: ReturnType<typeof createEnvironmentService>;
  records: ReturnType<typeof createSpaceRecords>;
  spaceOpenCode: ReturnType<typeof createSpaceOpenCode>;
  serverInside: ReturnType<typeof createSpaceServerChannel>;
  restartOpenCodeInside: (spaceId: string) => Promise<void>;
  listProjectDirectories: () => Promise<string[]>;
  archiveChats?: ((request: { spaceId: string; name: ListedSpace['name']; projectDirectory: string | null; running: boolean; allowUnsaved: boolean }) => Promise<ArchivedChats>) | null;
  readHostSecret?: (name: string) => HostSecret | undefined;
  readHostLogin?: (provider: string) => Promise<StoredLogin | null>;
  loginWindowOf?: typeof loginGrantOf | undefined;
  hostProviders?: ReturnType<typeof createHostProviders>;
  hostCatalog?: ReturnType<typeof createHostCatalog>;
  readIdleStop?: (() => Promise<IdleStop>) | undefined;
  saveIdleStop?: ((setting: IdleStop) => Promise<void | object>) | undefined;
  readPermissionDefault?: (() => Promise<PermissionDefault>) | undefined;
  folderExists?: (directory: string) => Promise<boolean>;
  resolveDirectory?: typeof path.resolve;
  announce?: (spaceId: string, payload: { type: string; properties: object }) => void;
  onSpacesChanged?: () => void;
  logger?: Pick<Console, 'warn'> & Partial<Pick<Console, 'info'>>;
  now?: () => Date;
}

const errorSummary = <Cause>(error: Cause) => spaceErrorProperty(error, 'code') ?? spaceErrorProperty(error, 'message') ?? error;

const withUpperDrive = (directory: string) => directory.replace(/^[a-z]:/, (drive) => drive.toUpperCase());


/** A failure as the record keeps it: the code and the sentence, never a stack. */
// The reasons a source failure names for the user to act on; any other is none.
const FAILURE_REASONS = ['offline', 'needs_auth', 'needs_setup', 'unavailable', 'pending'];
const environmentFailureOf = (error: unknown) => ({
  code: error instanceof SpaceError ? error.code : 'environment_source_failed',
  message: String(spaceErrorProperty(error, 'message') ?? error ?? '').slice(0, 2_000),
  reason: (() => {
    const details = error instanceof SpaceError ? error.details : null;
    const reason = details && typeof details === 'object' ? (details as { reason?: unknown }).reason : null;
    return typeof reason === 'string' && FAILURE_REASONS.includes(reason) ? reason : null;
  })(),
  at: new Date().toISOString(),
});

/** The status of a source that did not arrive, with the reason the user can act on. */
type EnvironmentSource = NonNullable<SpaceRecord['environment']>;
type EnvironmentStatus = NonNullable<SpaceRecord['environmentStatus']>;

const blockedStatus = (source: EnvironmentSource, error: unknown): EnvironmentStatus => {
  const status: EnvironmentStatus = {
    state: 'blocked',
    kind: source.kind,
    location: source.location,
    ref: source.ref,
    memory: source.memory,
    delivery: source.delivery,
    included: 0,
    omitted: [],
    instructions: [],
    config: {},
    mcpServers: [],
    appliedAt: new Date().toISOString(),
  };
  if (error) status.lastFailure = environmentFailureOf(error);
  return status;
};

/** What the provider configuration beside the project takes from an applied source, or null. */
const environmentConfigOf = (status: EnvironmentStatus | null) => {
  if (!status || status.state !== 'ready') return null;
  return { instructions: status.instructions ?? [], config: status.config ?? {} };
};

const sameWriteEntries = (left: WriteRule[], right: WriteRule[]) => JSON.stringify(left) === JSON.stringify(right);

/**
 * `entries` without the listed methods for `host`, in the same order. A destination left with no
 * method leaves the list: an empty entry is not a rule, and both lists need at least one method.
 */
const withoutMethods = (entries: WriteRule[], host: string, methods: string[], path: string | null = null): WriteRule[] => {
  const next: WriteRule[] = [];
  for (const entry of entries) {
    if (entry.host !== host || (entry.path ?? null) !== path) {
      next.push({ ...entry, methods: [...entry.methods] });
      continue;
    }
    const kept = methods.length === 0 ? [] : entry.methods.filter((method) => !methods.includes(method));
    if (kept.length > 0) next.push({ ...entry, methods: kept });
  }
  return next;
};

const REPAIR_BUSY_ATTEMPTS = 40;
const REPAIR_BUSY_PAUSE_MS = 250;
const pause = (milliseconds: number) => new Promise<void>((resolve) => { setTimeout(resolve, milliseconds); });

const failureOf = <Cause>(error: Cause): JourneyFailure => ({
  code: error instanceof SpaceError ? error.code : 'space_journey_failed',
  message: spaceErrorProperty(error, 'message') ?? String(error),
  details: error instanceof SpaceError ? error.details ?? null : null,
});

interface SpaceRemoval {
  removed: boolean;
  refsRemoved: boolean | null;
  failures: JourneyFailure[];
}
interface RestoredGrants {
  restored: string[];
  needsAccess: string[];
}

export function createSpaceJourney<HostSecret, ArchivedChats>({
  manager,
  places,
  gatekeeper,
  codeIn,
  codeOut,
  environment,
  records,
  spaceOpenCode,
  serverInside,
  restartOpenCodeInside,
  listProjectDirectories,
  archiveChats = null,
  readHostSecret = () => undefined,
  readHostLogin = async () => null,
  loginWindowOf = loginGrantOf,
  hostProviders = { read: async () => null, list: async () => [] },
  hostCatalog = { read: async () => null, list: async () => [], readStoredKey: async () => null, hasStoredLogin: async () => false },
  readIdleStop = async () => ({ ...DEFAULT_IDLE_STOP }),
  saveIdleStop = async () => {},
  readPermissionDefault = async () => permissionDefaultOf(null),
  folderExists = async (directory) => (await fsPromises.stat(directory).catch(() => null))?.isDirectory() === true,
  resolveDirectory = path.resolve,
  announce = () => {},
  onSpacesChanged = () => {},
  logger = console,
  now = () => new Date(),
}: SpaceJourneyOptions<HostSecret, ArchivedChats>) {
  const modelGrants = createModelGrants({ hostCatalog, readHostSecret });
  const pending = new Map<string, PendingSpace>();
  const creationAccessFailures = new Map<string, (JourneyFailure & { provider: string })[]>();
  const busy = new Set<string>();
  let closing = false;
  // Every write of the user's settings into a space, the idle stop and the default permission mode,
  // a change's and a start's, one after the other, so a space never ends up with an older one.
  let settingsTurn: Promise<unknown> = Promise.resolve();
  // Stops of a gatekeeper left beside a stopped space, under way, by space id; a start waits for one.
  const strayStops = new Map<string, Promise<void>>();
  // The host's watches for writes waiting on the user, by space id; a stop or a remove ends one.
  const approvalWatches = new Map<string, { stopped: boolean }>();
  // Login rows being written again after a start, by space id; a grant waits for one, see "Grants".
  const rowRepairs = new Map<string, Promise<void>>();
  const setup = createSpaceSetup({
    exec: manager.exec,
    records,
    announce: (spaceId) => announce(spaceId, { type: 'openchamber:space-setup', properties: { spaceId, timestamp: now().getTime() } }),
    logger,
    now,
  });

  const requirePlace = (placeId: string | undefined) => {
    const place = places.get(placeId);
    if (!place) throw new SpaceError('place_not_found', `There is no place ${placeId}`);
    return place;
  };

  /**
   * The folder to mount, as the Docker host will see it. Only the local place: on another machine
   * the path would name a folder there that this host never inspected, so the mount is refused
   * rather than reinterpreted. A snapshot travels to any place.
   */
  const requireMountablePlace = (placeId: string | undefined, location: string) => {
    if (requirePlace(placeId).machine) {
      throw new SpaceError('environment_mount_unavailable', 'A folder can be mounted only into a space on this computer. On another machine, use a snapshot of it.');
    }
    if (!isEnvironmentMountPath(location)) {
      throw new SpaceError('environment_mount_unavailable', 'This folder\'s path cannot be mounted: it holds a comma, a quote, an equals sign or a backslash. Use a snapshot of it.');
    }
    return location;
  };
  let unavailablePlaces = '';
  const listAll = async () => {
    const listed = await manager.listAllSpaces();
    const names = listed.unavailable.map((entry) => entry.placeId).sort().join(',');
    if (names !== unavailablePlaces) {
      for (const { placeId, failure } of listed.unavailable) logger.warn?.(`[spaces] place ${placeId} cannot be asked, its spaces are listed from the records: ${errorSummary(failure)}`);
      if (names === '') logger.info?.('[spaces] every place answers again');
      unavailablePlaces = names;
    }
    return listed;
  };

  const exclusive = async <Result>(spaceId: string, work: () => Promise<Result>) => {
    if (busy.has(spaceId)) throw new SpaceError('space_busy', 'Another action on this space is still running. Wait for it to finish.');
    busy.add(spaceId);
    try {
      return await work();
    } finally {
      busy.delete(spaceId);
    }
  };

  const requireNotPending = (spaceId: string) => {
    const waiting = pending.get(spaceId);
    if (!waiting) return;
    if (waiting.state === 'failed') throw new SpaceError('space_creation_failed', 'Making this space failed. Dismiss it, then create a new one.');
    throw new SpaceError('space_preparing', 'This space is still being made.');
  };

  const registeredProjects = async () => {
    const directories = await listProjectDirectories();
    return new Map(directories.map((directory) => [hashProjectDirectory(directory), directory]));
  };

  const requireRegisteredProject = async (directory: string) => {
    const resolved = withUpperDrive(resolveDirectory(directory));
    const registered = (await listProjectDirectories()).find((candidate) => withUpperDrive(candidate) === resolved);
    if (registered === undefined) throw new SpaceError(...CREATE_REFUSALS.projectDirectory);
    return registered;
  };

  const progress = (entry: PendingSpace, step: string, failure: JourneyFailure | null = null) => {
    entry.step = step;
    entry.state = step === 'failed' ? 'failed' : step === 'ready' ? 'running' : 'preparing';
    entry.failure = failure;
    announce(entry.id, { type: 'openchamber:space-progress', properties: { spaceId: entry.id, step, directory: entry.directory, failure, timestamp: now().getTime() } });
  };

  const removeEverything = async (spaceId: string, repository: string | null) => {
    creationAccessFailures.delete(spaceId);
    const outcome: SpaceRemoval = { removed: false, refsRemoved: null, failures: [] };
    let forgetRecord = true;
    try {
      await manager.removeSpace({ spaceId });
      outcome.removed = true;
    } catch (error) {
      outcome.failures.push(failureOf(error));
      forgetRecord = error instanceof SpaceError && error.code === 'place_not_found';
    }
    if (repository) {
      try {
        await codeIn.removeSpaceRefs({ repository, spaceId });
        outcome.refsRemoved = true;
      } catch (error) {
        outcome.refsRemoved = false;
        if (error instanceof SpaceError && error.code === 'project_folder_missing') {
          logger.warn?.(`[spaces] the service refs of space ${spaceId} stay in its project folder, which is no longer at its path`);
        } else {
          outcome.failures.push(failureOf(error));
        }
      }
    }
    if (forgetRecord) records.remove(spaceId);
    return outcome;
  };

  const writeIdleStop = async (spaceId: string, setting: IdleStop) => {
    try {
      await serverInside.writeIdleStop(spaceId, setting);
    } catch (error) {
      logger.warn?.(`[spaces] space ${spaceId} keeps its idle stop setting: ${errorSummary(error)}`);
    }
  };

  const writePermissionDefault = async (spaceId: string, setting: PermissionDefault) => {
    try {
      await serverInside.writePermissionDefault(spaceId, setting);
    } catch (error) {
      logger.warn?.(`[spaces] space ${spaceId} keeps its default permission mode: ${errorSummary(error)}`);
    }
  };

  const deliverSettings = (spaceId: string) => {
    const delivery = settingsTurn.then(async () => {
      await writeIdleStop(spaceId, await readIdleStop());
      await writePermissionDefault(spaceId, await readPermissionDefault());
      await deliverUserTaskTitle(spaceId);
    });
    settingsTurn = delivery.catch(() => {});
    return delivery.catch((error) => {
      logger.warn?.(`[spaces] space ${spaceId} keeps its settings: ${error?.code ?? error?.message ?? error}`);
    });
  };

  const deliverUserTaskTitle = async (spaceId: string) => {
    const taskTitle = records.read(spaceId).record?.taskTitle;
    try {
      await serverInside.writeUserTaskTitle(spaceId, { title: taskTitle?.by === 'user' ? taskTitle.title : '' });
    } catch (error) {
      logger.warn?.(`[spaces] space ${spaceId} keeps its copy of the user task title: ${errorSummary(error)}`);
    }
  };

  const sendHistoryInBackground = ({ repository, spaceId, spacePath, base }: { repository: string; spaceId: string; spacePath: string; base: string }) => {
    codeIn.sendHistory({ repository, spaceId, spacePath, base })
      .then((result: { status: 'sent' | 'already_complete' | 'host_shallow' }) => { records.update(spaceId, { history: result.status }); })
      .catch(<Cause>(error: Cause) => {
        logger.warn?.(`[spaces] the history of space ${spaceId} did not arrive: ${spaceErrorProperty(spaceErrorProperty(error, 'details'), 'cause') ?? spaceErrorProperty(error, 'code') ?? spaceErrorProperty(error, 'message')}`);
        records.update(spaceId, { history: 'failed' });
      });
  };

  const prepare = async (entry: PendingSpace, { placeId, projectDirectory, name, start, network, setupCommands, grants, environment: source }: Omit<z.infer<typeof createRequestSchema>, 'placeId'> & { placeId: string | undefined }) => {
    let created = false;
    try {
      progress(entry, 'checking_place');
      const check = await requirePlace(placeId).check();
      if (!placeAnsweredAvailable(check)) throw new SpaceError(check.code, check.message);
      if (network.mode === 'allowlist' && check.hostIsolation !== true) {
        throw new SpaceError('place_cannot_restrict_network', 'This place cannot keep a space away from the machine it runs on, so an allowlist would not hold. Use a newer Docker engine, or choose the open network with that in mind.');
      }
      // Read before a container exists: a bad manifest, link or size is refused without a rollback.
      let environmentMount = null;
      if (source !== null) {
        const plan = await environment.inspect(source);
        if (source.delivery === 'mount') environmentMount = requireMountablePlace(placeId, plan.location);
      }
      progress(entry, 'creating');
      const startConfig = buildStartConfig([...(await customDefinitionsOf(grants, projectDirectory)).keys()]);
      await manager.createSpace({
        id: entry.id,
        placeId,
        projectDirectory,
        name,
        onStep: (step) => progress(entry, step),
        startConfig,
        // Set for every space with a source, so a later change of the mode needs no new container.
        sharedMemoryMode: source === null ? null : source.memory,
        environmentMount,
      });
      created = true;
      // With the place, the name and the time, so the space is still listed while its place cannot be asked.
      records.write(entry.id, {
        placeId,
        name: entry.name,
        created: entry.created,
        network,
        repository: projectDirectory,
        writeAccess: [],
        deniedWrites: [],
        environment: source,
      });
      progress(entry, 'setting_network');
      await gatekeeper.setNetwork(entry.id, network);
      progress(entry, 'bringing_code');
      const arrived = await codeIn.bringCodeIn({ repository: projectDirectory, spaceId: entry.id, mode: start });
      records.update(entry.id, { spacePath: arrived.spacePath, projectPath: arrived.projectPath, base: arrived.base });
      entry.directory = arrived.projectPath;
      entry.identityCopied = arrived.identityCopied;
      if (source !== null) {
        progress(entry, 'preparing_environment');
        // A source that fails here leaves a working space without it, and says so: the code,
        // the grants and the setup are not undone for the shared assets.
        let status: EnvironmentStatus;
        try {
          status = { ...(await environment.apply(entry.id, source, { seedMemory: true })), state: 'ready' };
        } catch (error) {
          status = blockedStatus(source, error);
        }
        records.update(entry.id, { environmentStatus: status, environmentMount });
        entry.environmentStatus = status;
        if (status.state === 'ready') await rewriteProviderConfig(entry.id, [], projectDirectory, status);
      }
      await deliverSettings(entry.id);
      if (grants.length > 0) {
        progress(entry, 'giving_access');
        const failures = [];
        for (const asked of grants) {
          try {
            await giveGrant(entry.id, asked);
          } catch (error) {
            // An MCP server or a protected site names itself instead of a provider: the row says which one failed.
            const failedName = asked.kind === 'http' ? asked.host : 'provider' in asked ? asked.provider : asked.id;
            failures.push({ provider: failedName, ...failureOf(error) });
          }
        }
        if (failures.length > 0) creationAccessFailures.set(entry.id, failures);
      }
      pending.delete(entry.id);
      progress(entry, 'ready');
      // A write the space is already waiting on gets its prompt from here on.
      watchApprovals(entry.id);
      onSpacesChanged();
      if (setupCommands.length > 0) setup.start(entry.id, { projectPath: arrived.spacePath, commands: setupCommands });
      sendHistoryInBackground({ repository: projectDirectory, spaceId: entry.id, spacePath: arrived.spacePath, base: arrived.base });
    } catch (error) {
      const failure = failureOf(error);
      if (created) {
        const cleanup = await removeEverything(entry.id, projectDirectory);
        if (cleanup.failures.length > 0) failure.cleanup = cleanup.failures;
      }
      logger.warn?.(`[spaces] creating space ${entry.id} failed at ${entry.step}: ${failure.code}`);
      progress(entry, 'failed', failure);
    }
  };

  const createSpace = async <Request>(request: Request) => {
    if (closing) throw new SpaceError('isolated_spaces_off', 'Isolated spaces are being turned off.');
    const parsed = createRequestSchema.safeParse(request ?? {});
    if (!parsed.success) {
      const [code, message] = CREATE_REFUSALS[parsed.error.issues[0]?.path?.[0] ?? 'undefined'] ?? CREATE_REFUSALS.network;
      throw new SpaceError(code, message);
    }
    const { name, start, network, setupCommands, grants, environment: source } = parsed.data;
    const placeId = parsed.data.placeId ?? places.list()[0]?.id;
    requirePlace(placeId);
    const projectDirectory = await requireRegisteredProject(parsed.data.projectDirectory);
    const id = createSpaceId();
    const entry: PendingSpace = {
      id,
      name,
      placeId,
      projectDirectory,
      directory: spaceProjectPath(id, projectDirectory),
      created: now().toISOString(),
      state: 'preparing',
      step: 'checking_place',
      failure: null,
      network,
      setupTotal: setupCommands.length,
      environment: source,
      environmentStatus: null,
    };
    pending.set(entry.id, entry);
    void prepare(entry, { placeId, projectDirectory, name, start, network, setupCommands, grants, environment: source });
    return describePending(entry);
  };

  const describeGrant = (grant: Grant) => ({
    ...grant,
    url: grant.kind === 'http' ? `https://${grant.host}/` : spaceWindowUrl(grant.id),
  });

  /** Whether a grant has an entry in OpenCode's configuration inside: a provider's key or login, or an MCP server at the window. */
  const configuresProvider = (grant: Grant) => grant.kind === 'model' || grant.kind === 'login' || grant.kind === 'custom' || grant.kind === 'mcp';

  const customWindowOf = (definition: CustomDefinition | null) => {
    if (!definition) return null;
    const upstream = definition.baseURL === null ? null : windowUpstreamOf(definition.baseURL);
    const header = headerOfProvider(definition);
    if (upstream === null || header === null) return null;
    const window: { upstream: string; header: string | null; secret: string | null; headers?: CustomDefinition['headers'] } = definition.key === null ? { upstream, header: null, secret: null } : { upstream, header, secret: definition.key };
    if (Object.keys(definition.headers).length > 0) window.headers = definition.headers;
    return window;
  };

  const customDefinitionsOf = async (grants: ReadonlyArray<{ kind: string; provider?: string }>, repository: string | null) => {
    const definitions = new Map<string, Omit<CustomDefinition, 'key'>>();
    for (const grant of grants) {
      if (grant.kind !== 'custom' || grant.provider === undefined) continue;
      const definition = await hostProviders.read(grant.provider, repository).catch(() => null);
      if (!definition) {
        logger.warn?.(`[spaces] the custom provider ${grant.provider} is not in the host's configuration now; the space is not told about it`);
        continue;
      }
      const { key: _key, ...rest } = definition;
      definitions.set(grant.provider, rest);
    }
    return definitions;
  };

  const deliverGrant = async (spaceId: string, grant: Grant, login: StoredLogin | null = null, repository: string | null = null) => {
    let secret: string | null = null;
    let upstream = grant.kind === 'login' || grant.kind === 'custom' || grant.kind === 'http' ? null : grant.upstream;
    let header: string | null = grant.kind === 'model' || grant.kind === 'mcp' ? grant.header : null;
    let headers: CustomDefinition['headers'] | undefined;
    // A typed secret is in the gatekeeper's memory and nowhere else, so only one that names a host
    // variable can be said again: the same rule as a model key.
    if (grant.kind === 'model' || grant.kind === 'mcp' || grant.kind === 'http') {
      if (grant.source.kind === 'typed') return false;
      const modelSecret = await modelGrants.secretOf(grant.source);
      if (!isSecretString(modelSecret) || modelSecret === '') return false;
      secret = modelSecret;
      headers = grant.kind === 'model' ? ((await modelGrants.catalogHeadersFor(grant, repository)) ?? undefined) : undefined;
    }
    if (grant.kind === 'http') {
      if (secret === null) return false;
      try {
        await gatekeeper.addHttpGrant(spaceId, { id: grant.id, host: grant.host, username: grant.username, secret });
        return true;
      } catch (error) {
        logger.warn?.(`[spaces] the protected host ${grant.host} of space ${spaceId} could not be said again: ${errorSummary(error)}`);
        return false;
      }
    }
    if (grant.kind === 'login') {
      const window = login ? loginWindowOf(grant.provider, login) : null;
      if (!window) return false;
      ({ upstream, header, secret } = window);
    }
    if (grant.kind === 'custom') {
      const window = customWindowOf(await hostProviders.read(grant.provider, repository).catch(() => null));
      if (!window) return false;
      ({ upstream, header, secret, headers } = window);
    }
    try {
      const said: GatekeeperGrant = { id: grant.id, upstream, header, secret };
      if (headers) said.headers = headers;
      await gatekeeper.addGrant(spaceId, said);
      return true;
    } catch (error) {
      logger.warn?.(`[spaces] the grant ${grant.id} of space ${spaceId} could not be said again: ${errorSummary(error)}`);
      return false;
    }
  };

  /**
   * OpenCode's configuration inside, written again from the record at a start: it survives a
   * stop in the home volume, but a write that failed at the grant is repaired only here. It
   * cooperates and enforces nothing, so a failure is logged and the start goes on.
   */
  const rewriteProviderConfig = async (spaceId: string, grants: Grant[], repository: string | null, environmentStatus = records.read(spaceId).record?.environmentStatus ?? null, { always = false }: { always?: boolean } = {}) => {
    const shared = environmentConfigOf(environmentStatus);
    // `always` for a detach: the file must lose what the source put there even with no provider in it.
    if (!always && !grants.some((grant) => configuresProvider(grant)) && shared === null) return;
    try {
      const catalog = await modelGrants.catalogDefinitionsOf(grants, repository);
      await spaceOpenCode.writeProviderConfig(spaceId, grants, await customDefinitionsOf(grants, repository), catalog, shared ?? undefined);
    } catch (error) {
      logger.warn?.(`[spaces] the provider configuration of space ${spaceId} was not written again: ${errorSummary(error)}`);
    }
  };

  const usableHostLogin = async (grant: LoginGrant) => {
    const login = await readHostLogin(grant.provider).catch(() => null);
    if (!login || login.methodID !== grant.method || loginEnded(grant.provider, login, now().getTime())) return null;
    return login;
  };

  const restoreGrants = async (spaceId: string, grants: Grant[], repository: string | null) => {
    const restored: string[] = [];
    const needsAccess: string[] = [];
    for (const grant of grants) {
      const login = grant.kind === 'login' ? await usableHostLogin(grant) : null;
      (await deliverGrant(spaceId, grant, login, repository) ? restored : needsAccess).push(grant.id);
    }
    return { restored, needsAccess };
  };

  const repairLoginRowInBackground = (spaceId: string) => {
    void (async () => {
      await serverInside.waitUntilReady(spaceId);
      for (let attempt = 0; busy.has(spaceId); attempt += 1) {
        if (attempt >= REPAIR_BUSY_ATTEMPTS) {
          logger.info?.(`[spaces] the login row of space ${spaceId} was left to the action under way`);
          return;
        }
        await pause(REPAIR_BUSY_PAUSE_MS);
      }
      const writing = (async () => {
        const { record } = records.read(spaceId);
        if (!record) return;
        const written = new Set<string>();
        for (const grant of record.grants) {
          if (grant.kind !== 'login') continue;
          const login = await usableHostLogin(grant);
          if (!login) continue;
          await spaceOpenCode.writeLogin(spaceId, grant.provider, login);
          written.add(grant.provider);
        }
        for (const provider of LOGIN_PROVIDERS) if (!written.has(transferValue(provider))) await spaceOpenCode.removeLogin(spaceId, provider);
      })();
      rowRepairs.set(spaceId, writing);
      try {
        await writing;
      } finally {
        if (rowRepairs.get(spaceId) === writing) rowRepairs.delete(spaceId);
      }
    })().catch((error) => {
      logger.warn?.(`[spaces] the login row of space ${spaceId} was not written again: ${error?.code ?? error?.message ?? error}`);
    });
  };
  const readHostLogins = async () => {
    const logins = [];
    for (const provider of LOGIN_PROVIDERS) {
      const login = await readHostLogin(transferValue(provider));
      if (!login) continue;
      const end = loginEndOf(provider, login);
      const state = !loginWindowOf(provider, login) ? 'unsupported' : loginEnded(provider, login, now().getTime()) ? 'expired' : 'usable';
      logins.push({ provider, method: login.methodID, expires: end === null ? null : new Date(end).toISOString(), state });
    }
    return { logins };
  };

  const readHostCustomProviders = async (directory: string | null) => {
    const providers = (await hostProviders.list(directory)).filter((provider) => !isProviderKnownByName(provider.id) && !LOGIN_PROVIDERS.includes(provider.id));
    return { providers };
  };

  const afterRowRepair = (spaceId: string) => (rowRepairs.get(spaceId) ?? Promise.resolve()).catch(() => {});

  const sayLogin = async (spaceId: string, grant: LoginGrant, login: StoredLogin) => {
    if (busy.has(spaceId)) return null;
    return deliverGrant(spaceId, grant, login);
  };

  const restoreLostGrants = async () => {
    let spaces;
    try {
      ({ spaces } = await listAll());
    } catch (error) {
      logger.warn?.(`[spaces] could not list the spaces to say their grants again: ${errorSummary(error)}`);
      return;
    }
    for (const space of spaces) {
      if (space.state !== 'running' || busy.has(space.id)) continue;
      const record = records.read(space.id).record;
      // A record the host could not read says nothing, least of all "the user approved nothing".
      if (record === null) continue;
      let policy;
      try {
        policy = await gatekeeper.readPolicy(space.id);
      } catch (error) {
        logger.warn?.(`[spaces] the gatekeeper of space ${space.id} did not say what it holds: ${errorSummary(error)}`);
        continue;
      }
      // The method approvals and denials are said again too: a host that died between the start
      // and the `setWrites` leaves a gatekeeper that allows no write the user already approved,
      // and one that asks again for a destination the user already refused.
      const summary = (list: WriteRule[]) => list.map((entry) => `${entry.host}:${entry.path ?? ''}:${[...entry.methods].sort().join(',')}`).sort().join('|');
      const sayRules = async (field: 'writeAccess' | 'deniedWrites', held: WriteRule[]) => {
        const wanted = record?.[field] ?? [];
        if (summary(held) === summary(wanted)) return;
        try {
          await exclusive(space.id, () => (field === 'writeAccess'
            ? gatekeeper.setWrites(space.id, wanted)
            : gatekeeper.setDenials(space.id, wanted)));
          logger.info?.(`[spaces] said the ${field === 'writeAccess' ? 'approved' : 'denied'} methods of space ${space.id} again`);
        } catch (error) {
          logger.warn?.(`[spaces] the ${field === 'writeAccess' ? 'approved' : 'denied'} methods of space ${space.id} were not said again: ${errorSummary(error)}`);
        }
      };
      await sayRules('writeAccess', policy.writes);
      await sayRules('deniedWrites', policy.denials);
      const grants = (record?.grants ?? []).filter((grant) => grant.kind !== 'model' || grant.source.kind !== 'typed');
      if (grants.length === 0) continue;
      const held = new Set([...policy.grants, ...(policy.httpGrants ?? [])]);
      const lost = grants.filter((grant) => !held.has(grant.id));
      if (lost.length === 0) continue;
      try {
        const { restored } = await exclusive(space.id, () => restoreGrants(space.id, lost, transferValue(record, 'repository').repository));
        if (restored.length > 0) logger.info?.(`[spaces] said the grants ${restored.join(', ')} of space ${space.id} again`);
      } catch (error) {
        logger.warn?.(`[spaces] the grants of space ${space.id} were not said again: ${errorSummary(error)}`);
      }
    }
    onSpacesChanged();
  };

  const readAccess = async (space: ListedSpace, grants: Grant[]) => {
    if (space.state !== 'running' || grants.length === 0 || busy.has(space.id)) return { access: null, needsAccess: [] };
    try {
      const policy = await gatekeeper.readPolicy(space.id);
      const held = new Set([...policy.grants, ...(policy.httpGrants ?? [])]);
      const needsAccess = grants.filter((grant) => !held.has(grant.id)).map((grant) => grant.id);
      return { access: needsAccess.length === 0 ? 'granted' : 'needs_access', needsAccess };
    } catch (error) {
      logger.warn?.(`[spaces] the gatekeeper of space ${space.id} did not say what it holds: ${errorSummary(error)}`);
      return { access: 'unknown', needsAccess: [] };
    }
  };

  const readDamage = async (space: ListedSpace) => {
    if (!space.damaged) return null;
    const missing: readonly string[] = space.missing;
    if (!missing.includes(spaceResourceName(space.id, ROLE_GATEKEEPER))) return 'repairable';
    try {
      const violations = await manager.verify(space.id);
      return violations.some((violation) => violation.check === 'gatekeeper_missing') ? 'gatekeeper_gone' : 'repairable';
    } catch (error) {
      if (error instanceof SpaceError && error.code === 'gatekeeper_missing') return 'gatekeeper_gone';
      logger.warn?.(`[spaces] space ${space.id} could not be verified: ${errorSummary(error)}`);
      return 'repairable';
    }
  };

  const describePending = (entry: PendingSpace) => ({
    id: entry.id,
    name: entry.name,
    taskTitle: records.read(entry.id).record?.taskTitle ?? null,
    placeId: entry.placeId,
    machine: places.get(entry.placeId)?.machine ?? null,
    projectDirectory: entry.projectDirectory,
    directory: entry.directory,
    projectFolder: { path: entry.projectDirectory, found: null },
    created: entry.created,
    state: entry.state,
    stoppedIdle: false,
    step: entry.step,
    failure: entry.failure,
    network: entry.network,
    history: 'pending',
    setup: entry.setupTotal > 0 ? { state: 'queued', total: entry.setupTotal } : null,
    grants: [],
    writeAccess: [],
    deniedWrites: [],
    environment: records.read(entry.id).record?.environment ?? null,
    environmentStatus: entry.environmentStatus ?? records.read(entry.id).record?.environmentStatus ?? null,
    accessFailures: [],
    access: null,
    needsAccess: [],
    damaged: false,
    damage: null,
    missing: [],
    orphans: [],
  });

  const listSpaces = async ({ access = false } = {}) => {
    const [{ spaces, unavailable }, projects] = await Promise.all([listAll(), registeredProjects()]);
    const placeFailureOf = (placeId: string) => failureOf(unavailable.find((entry) => entry.placeId === placeId)?.failure);
    const listed = await Promise.all(spaces.map(async (space) => {
      const projectDirectory = projects.get(space.project) ?? null;
      const { record } = records.read(space.id);
      const grants = record?.grants ?? [];
      const projectPath = record?.repository ?? projectDirectory;
      const codeNeverArrived = space.state !== 'unreachable' && record !== null && record.spacePath === null;
      return {
        id: space.id,
        name: space.name,
        taskTitle: record?.taskTitle ?? null,
        placeId: space.placeId,
        machine: places.get(space.placeId)?.machine ?? null,
        projectDirectory,
        directory: listedSpaceDirectory(space.id, projectDirectory, record),
        projectFolder: { path: projectPath, found: projectPath === null ? null : await folderExists(projectPath) },
        created: space.created,
        state: codeNeverArrived ? 'failed' : space.state,
        stoppedIdle: space.stoppedIdle === true,
        step: codeNeverArrived ? 'failed' : null,
        failure: codeNeverArrived
          ? { code: 'space_code_never_arrived', message: 'OpenChamber closed before the code arrived. Delete the space and create it again.', details: null }
          : space.state === 'unreachable' ? placeFailureOf(space.placeId) : null,
        network: record?.network ?? null,
        writeAccess: record?.writeAccess ?? [],
        deniedWrites: record?.deniedWrites ?? [],
        environment: record?.environment ?? null,
        environmentStatus: record?.environmentStatus ?? null,
        history: record?.history ?? 'unknown',
        setup: setup.describe(space.id, record),
        grants: grants.map(describeGrant),
        accessFailures: creationAccessFailures.get(space.id) ?? [],
        ...(access ? await readAccess(space, grants) : { access: null, needsAccess: [] }),
        damaged: space.damaged,
        damage: await readDamage(space),
        missing: space.missing,
        orphans: space.orphans,
      };
    }));
    for (const space of spaces) {
      if (space.state === 'exited' && space.gatekeeperRunning === true && !pending.has(space.id)) stopStrayGatekeeper(space.id);
    }
    // A list can be older than its own per-space work: a space stopped meanwhile must not have a
    // watch started against a gatekeeper that is gone. The host's follow starts them.
    syncApprovalWatches(spaces, { start: false });
    const waiting = new Map(Array.from(pending.values(), (entry) => [entry.id, describePending(entry)]));
    const merged = listed.map((space) => waiting.get(space.id) ?? space);
    const known = new Set(listed.map((space) => space.id));
    return [...merged, ...Array.from(waiting.values()).filter((entry) => !known.has(entry.id))];
  };

  const stopStrayGatekeeper = (spaceId: string) => {
    if (busy.has(spaceId) || strayStops.has(spaceId)) return;
    const stopping = manager.stopSpace({ spaceId })
      .catch((error) => {
        logger.warn?.(`[spaces] the gatekeeper beside stopped space ${spaceId} still runs: ${error?.code ?? error?.message ?? error}`);
      })
      .finally(() => { strayStops.delete(spaceId); });
    strayStops.set(spaceId, stopping);
  };

  const requireListed = async (spaceId: string) => {
    const space = (await listSpaces()).find((entry) => entry.id === spaceId);
    if (!space) throw new SpaceError('space_not_found', `There is no space ${spaceId}`);
    return space;
  };

  const setTaskTitle = async <Title>(spaceId: string, title: Title) => {
    const space = await requireListed(spaceId);
    const result = records.setTaskTitle(spaceId, { title, by: 'user' });
    announce(spaceId, { type: 'openchamber:space-task-title.updated', properties: { spaceId, taskTitle: result.taskTitle } });
    if (space.state === 'running') {
      const delivery = settingsTurn.then(() => deliverUserTaskTitle(spaceId));
      settingsTurn = delivery.catch(() => {});
      await delivery;
    }
    return result;
  };

  /** Ends every watch: the switch going off, or a host replaced as the Docker machine changes. */
  const stopApprovalWatches = () => {
    for (const spaceId of Array.from(approvalWatches.keys())) stopApprovalWatch(spaceId);
  };

  /**
   * Ends the watches and refuses every later one. The host is gone, so a list or a follow that was
   * already in flight when it closed must not make a watch on the journey it no longer drives.
   */
  const close = () => {
    closing = true;
    stopApprovalWatches();
  };

  /** Ends the watch for a space's waiting writes; a stop, a remove or a restart ends one. */
  const stopApprovalWatch = (spaceId: string) => {
    const watch = approvalWatches.get(spaceId);
    if (!watch) return;
    approvalWatches.delete(spaceId);
    watch.stopped = true;
  };

  /**
   * Watches the gatekeeper for writes waiting on the user, for as long as the space runs. A write
   * the user has not approved waits in the gatekeeper, so this is what makes a prompt appear
   * without the user asking for the journal. The ids restart with the gatekeeper's process, so a
   * watch begins at zero and a wait from before it is announced again.
   */
  const watchApprovals = (spaceId: string) => {
    // A start that was under way when the switch went off must not make a watch either.
    if (closing) return;
    stopApprovalWatch(spaceId);
    const watch: { stopped: boolean } = { stopped: false };
    approvalWatches.set(spaceId, watch);
    const loop = async () => {
      let since = 0;
      while (!watch.stopped) {
        try {
          const answer = await gatekeeper.waitForApprovals(spaceId, { since });
          since = answer.since;
          for (const waiting of answer.requests) {
            if (watch.stopped) return;
            const properties: Record<string, unknown> = {
              spaceId,
              requestId: waiting.id,
              host: waiting.host,
              port: waiting.port,
              method: waiting.method,
              url: waiting.url,
              expiresAt: waiting.expiresAt,
            };
            // A gatekeeper from before path rules has no path to name.
            if (waiting.path) properties.path = waiting.path;
            announce(spaceId, { type: 'openchamber:space-approval', properties });
          }
        } catch {
          if (watch.stopped) return;
          // A gatekeeper that is gone or restarting is not an error of the space: the next look
          // finds it or the space stops. Logged once per attempt would be noise, so it is not.
          await pause(1_000);
        }
      }
    };
    loop().catch(() => {});
  };

  /**
   * Makes the watches match the spaces: one for every running space that has none, and none for a
   * space that is stopped, gone or unreachable. Called by the host's 15 s follow, so a space that
   * idle-stopped or crashed while no client was looking stops its failing poll without a request,
   * and a start that failed after the container came up gets its prompts back at the next tick.
   */
  const syncApprovalWatches = (spaces: ReadonlyArray<{ id: string; state: string }>, { start = true }: { start?: boolean } = {}) => {
    // While the switch is being turned off the watches were stopped on purpose; a list or a follow
    // that runs during the stop must not make them again.
    if (closing) return;
    const running = new Set(spaces.filter((space) => space.state === 'running').map((space) => space.id));
    for (const spaceId of Array.from(approvalWatches.keys())) {
      if (!running.has(spaceId)) stopApprovalWatch(spaceId);
    }
    if (!start) return;
    for (const spaceId of running) {
      if (!approvalWatches.has(spaceId) && !busy.has(spaceId)) watchApprovals(spaceId);
    }
  };

  /** Watches every running space, for a host that starts while spaces already run. */
  const watchApprovalsOfRunningSpaces = async () => {
    let spaces;
    try {
      ({ spaces } = await listAll());
    } catch (error) {
      logger.warn?.(`[spaces] could not list the spaces to watch their waiting writes: ${errorSummary(error)}`);
      return;
    }
    for (const space of spaces) {
      if (space.state === 'running') watchApprovals(space.id);
    }
  };

  /**
   * The user's answer for one write that is waiting: allowed sends it on, anything else refuses
   * it. A wait that is already gone is not an error: it answers `settled: false`, because the
   * prompt arrived after the gatekeeper's limit. The answer also says the `scope` the record holds,
   * the one a standing or turn answer was given for, so the app settles the prompts it covers from
   * the host's choice rather than its own copy. Any answer but an approval of one write takes the
   * space's turn: it is a read-modify-write of the record, and answering it half way would leave an
   * answer the user made unremembered, so a space that is busy refuses it before anything moves. An
   * approval of one write changes no record and goes out at once, so a running apply never holds
   * it past the limit.
   */
  const decideWriteApproval = async (spaceId: string, request: unknown) => {
    requireNotPending(spaceId);
    const parsed = approvalDecisionSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_approval', 'An answer names the waiting write and whether it is allowed.');
    const { requestId, allowed } = parsed.data;
    const remember = allowed ? parsed.data.remember === true : parsed.data.remember !== false;
    const requireWaiting = async () => {
      const space = await requireListed(spaceId);
      if (space.state !== 'running') throw new SpaceError('space_not_running', 'A write waits for the user only in a running space.');
    };
    if (allowed && !remember) {
      await requireWaiting();
      return gatekeeper.decideApproval(spaceId, { id: requestId, allowed, remember });
    }
    return exclusive(spaceId, async () => {
      await requireWaiting();
      const current = records.read(spaceId);
      if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so the write answer could not be remembered.');
      const scope = current.record.network.writesScope ?? 'path';
      if (allowed) {
        if (parsed.data.shown === undefined) throw new SpaceError('invalid_approval', 'A standing approval names the write the prompt showed.');
        return { ...(await approveWaitingWrite(spaceId, requestId, parsed.data.shown, scope)), scope };
      }
      if (remember && scope === 'path') await requirePathRules(spaceId);
      const answer = await gatekeeper.decideApproval(spaceId, { id: requestId, allowed, remember, scope });
      // A remembered denial stands for that destination: the gatekeeper holds it from now on, and
      // the record keeps it for the next start. Read back rather than guessed here, so the
      // destination is the one the gatekeeper actually refused and the host never names it.
      if (remember) await rememberDenials(spaceId);
      else await keepRecordedDenials(spaceId);
      return { ...answer, scope };
    });
  };

  /**
   * "Always allow" from the prompt: the destination, method and path as the gatekeeper holds the
   * wait, saved for the record's scope. The approval itself sends this write and every other one it
   * covers. A wait that is gone, or that is not the write the prompt showed, saves nothing, as any
   * late answer. A path-scoped answer for a wait with no rule path (a gatekeeper from before paths,
   * or a path too long to keep) is refused rather than widened to the host.
   */
  const approveWaitingWrite = async (spaceId: string, requestId: number, shown: { host: string; method: string; path?: string | undefined }, scope: 'path' | 'host') => {
    const waiting = await gatekeeper.readWaitingWrite(spaceId, requestId);
    const same = waiting !== null && waiting.host === shown.host && waiting.method === shown.method && waiting.path === shown.path;
    if (!same) return { settled: false };
    if (scope === 'path' && waiting.path === undefined) {
      throw new SpaceError('space_gatekeeper_too_old', 'This space cannot remember answers for this path. Restart the space, or answer for this write only.');
    }
    const rule: WriteRule = { host: waiting.host, methods: [waiting.method] };
    if (scope === 'path') rule.path = waiting.path;
    await approveWritesUnlocked(spaceId, rule);
    return { settled: true };
  };

  /**
   * A gatekeeper older than path rules would treat `{ host, path, methods }` as host-wide. Never
   * take that silently: a path-scoped answer is refused until the space is restarted.
   */
  const requirePathRules = async (spaceId: string) => {
    const policy = await gatekeeper.readPolicy(spaceId);
    if (policy.pathRules !== true) {
      throw new SpaceError('space_gatekeeper_too_old', 'This space cannot remember answers for one path yet. Restart the space, then answer again.');
    }
  };

  /**
   * What the gatekeeper refuses without asking, written into the record and said back to it, so
   * the other writes still waiting for that destination and method are refused now as well rather
   * than left on screen until their time runs out. A failure only logs.
   */
  const rememberDenials = async (spaceId: string) => {
    try {
      const policy = await gatekeeper.readPolicy(spaceId);
      const denials = writeAccessSchema.parse(policy.denials);
      await gatekeeper.setDenials(spaceId, denials);
      if (records.update(spaceId, { deniedWrites: denials }).status !== 'ok') {
        logger.warn?.(`[spaces] the denied methods of space ${spaceId} could not be remembered, so they close at the next start`);
      }
    } catch (error) {
      logger.warn?.(`[spaces] the denied methods of space ${spaceId} were not read back: ${errorSummary(error)}`);
    }
  };

  /**
   * After a refusal of one write only: a gatekeeper started before that answer existed remembers
   * every refusal, so its denials are set back to the record's whenever they differ. A failure only
   * logs; the extra denial then lasts until the space's next start, which says the record again.
   */
  const keepRecordedDenials = async (spaceId: string) => {
    try {
      const current = records.read(spaceId);
      if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'the record cannot be read');
      const policy = await gatekeeper.readPolicy(spaceId);
      const denials = writeAccessSchema.parse(policy.denials);
      if (!sameWriteEntries(denials, current.record.deniedWrites)) await gatekeeper.setDenials(spaceId, current.record.deniedWrites);
    } catch (error) {
      logger.warn?.(`[spaces] a write of space ${spaceId} was denied once, and the gatekeeper may keep refusing it until the next start: ${errorSummary(error)}`);
    }
  };

  /**
   * The chat's turn is over. A "deny once" answer stood only for that turn, so the space's
   * gatekeeper now asks again; nothing is remembered and nothing waiting changes. A stopped space
   * has no gatekeeper to tell, and a failure only logs: the refusal then lasts until the next
   * start, which is no worse than the standing answers the record holds.
   */
  const endSpaceTurn = async (spaceId: string) => {
    const space = await requireListed(spaceId);
    if (space.state === 'running') {
      try {
        await gatekeeper.endTurn(spaceId);
      } catch (error) {
        logger.warn?.(`[spaces] the turn of space ${spaceId} ended, and its gatekeeper was not told: ${errorSummary(error)}`);
      }
    }
    return { ended: true };
  };

  /**
   * Starts a stopped space. Its gatekeeper comes up allowing nothing, so the network the user
   * chose is said again from the record; without a readable record the space stays closed, and
   * the answer says so with `networkRestored` false.
   */

  const startUnlocked = async (spaceId: string) => {
    if (closing) throw new SpaceError('isolated_spaces_off', 'Isolated spaces are being turned off.');
    requireNotPending(spaceId);
    await strayStops.get(spaceId);
    await manager.startSpace({ spaceId });
    const { record } = records.read(spaceId);
    let networkRestored = false;
    let grants: RestoredGrants = { restored: [], needsAccess: [] };
    if (record) {
      await gatekeeper.setNetwork(spaceId, record.network);
      // An approved method is said again too; an empty list is what a fresh gatekeeper already is.
      if ((record.writeAccess ?? []).length > 0) await gatekeeper.setWrites(spaceId, record.writeAccess);
      if ((record.deniedWrites ?? []).length > 0) await gatekeeper.setDenials(spaceId, record.deniedWrites);
      networkRestored = true;
      grants = await restoreGrants(spaceId, record.grants, record.repository);
      await applyPendingEnvironment(spaceId, record);
      await rewriteProviderConfig(spaceId, record.grants, record.repository);
      if (record.grants.some((grant) => grant.kind === 'model' || grant.kind === 'login')) repairLoginRowInBackground(spaceId);
      if ((record.history === 'pending' || record.history === 'failed') && record.repository && record.spacePath && record.base) {
        sendHistoryInBackground({ repository: record.repository, spaceId, spacePath: record.spacePath, base: record.base });
      }
    }
    await deliverSettings(spaceId);
    watchApprovals(spaceId);
    onSpacesChanged();
    return { ...(await requireListed(spaceId)), networkRestored, grantsRestored: grants.restored, needsAccess: grants.needsAccess };
  };
  const startSpace = (spaceId: string) => exclusive(spaceId, () => startUnlocked(spaceId));

  const restartSpace = (spaceId: string) => exclusive(spaceId, async () => {
    if (closing) throw new SpaceError('isolated_spaces_off', 'Isolated spaces are being turned off.');
    requireNotPending(spaceId);
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'This space is stopped. Start it instead.');
    try {
      await serverInside.writeToken(spaceId, createSpaceToken());
    } catch (error) {
      logger.warn?.(`[spaces] the server inside space ${spaceId} keeps its token: ${errorSummary(error)}`);
    }
    await manager.stopSpace({ spaceId });
    stopApprovalWatch(spaceId);
    return startUnlocked(spaceId);
  });

  const restartOpenCode = (spaceId: string) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'OpenCode runs inside a running space. Start the space.');
    await restartOpenCodeInside(spaceId);
    await deliverUserTaskTitle(spaceId);
    onSpacesChanged();
    return requireListed(spaceId);
  });

  const giveGrant = async (spaceId: string, asked: z.infer<typeof grantRequestSchema>) => {
    const current = records.read(spaceId);
    if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so a grant could not be remembered. Remove the space and create it again.');
    let grant: Grant;
    let window: { upstream: string; header: string | null; secret: string | null; headers?: CustomDefinition['headers'] } | null;
    let httpSecret: string | null = null;
    let login: StoredLogin | null = null;
    if (asked.kind === 'custom') {
      const definition = await hostProviders.read(asked.provider, current.record.repository);
      if (!definition) throw new SpaceError('provider_not_found', `${asked.provider} is not a provider of your own in Settings. Add it there, then grant.`);
      if (headerOfProvider(definition) === null) throw new SpaceError('provider_not_supported', `${definition.name} cannot be given through the network filter yet: its SDK, or a model's own SDK, reads a key in a way the network filter does not know.`);
      window = customWindowOf(definition);
      if (!window) throw new SpaceError('provider_not_supported', `${definition.name} has no http(s) address in Settings.`);
      grant = { kind: 'custom', id: asked.provider, provider: asked.provider };
    } else if (asked.kind === 'model') {
      ({ grant, window } = await modelGrants.modelGrantOf(asked, current.record.repository));
    } else if (asked.kind === 'login') {
      login = await readHostLogin(asked.provider);
      if (!login) throw new SpaceError('login_not_found', `OpenChamber is not signed in to ${asked.provider} on this computer. Sign in first, or give a key instead.`);
      window = loginWindowOf(asked.provider, login);
      if (!window) throw new SpaceError('login_not_supported', `The ${asked.provider} login on this computer was made in a way the network filter does not know (${login.methodID}).`);
      if (loginEnded(asked.provider, login, now().getTime())) throw new SpaceError('login_expired', `The ${asked.provider} login on this computer has run out and could not be renewed. Sign in to ${asked.provider} again, then grant.`);
      grant = { kind: 'login', id: asked.provider, provider: asked.provider, method: login.methodID };
    } else if (asked.kind === 'mcp') {
      const mcpSecret = asked.secret;
      const source = mcpSecret.kind === 'typed' ? { kind: 'typed' as const } : { kind: 'env' as const, name: mcpSecret.name };
      const secret = mcpSecret.kind === 'typed' ? mcpSecret.value : readHostSecret(mcpSecret.name);
      if (!isSecretString(secret) || secret === '') {
        throw new SpaceError('secret_source_missing', `The environment variable ${mcpSecret.kind === 'env' ? mcpSecret.name : 'named for this server'} is not set for OpenChamber, so there is no key to give.`);
      }
      window = { upstream: asked.upstream, header: asked.header, secret };
      grant = { kind: 'mcp', id: asked.id, upstream: asked.upstream, header: asked.header, source };
    } else if (asked.kind === 'http') {
      const source = asked.secret.kind === 'typed' ? { kind: 'typed' as const } : { kind: 'env' as const, name: asked.secret.name };
      const secret = asked.secret.kind === 'typed' ? asked.secret.value : readHostSecret(asked.secret.name);
      if (!isSecretString(secret) || secret === '') {
        throw new SpaceError('secret_source_missing', `The environment variable ${asked.secret.kind === 'env' ? asked.secret.name : 'named for this site'} is not set for OpenChamber, so there is no key to give.`);
      }
      const host = asked.host.trim().toLowerCase();
      const id = `http-${crypto.createHash('sha256').update(host).digest('hex').slice(0, 16)}`;
      grant = { kind: 'http', id, host, username: asked.username, source };
      window = null;
      httpSecret = secret;
    } else {
      grant = { kind: 'domain', id: `open-${crypto.randomBytes(6).toString('hex')}`, upstream: asked.upstream };
      window = { upstream: grant.upstream, header: null, secret: null };
    }
    const replaced = current.record.grants.find((entry) => entry.id === grant.id);
    // A grant's id is its window path, and a model grant's id is its provider's: a server of the
    // same name would take that provider's window, so it keeps its own or nothing.
    if (grant.kind === 'mcp' && replaced !== undefined && replaced.kind !== 'mcp') {
      throw new SpaceError('grant_id_taken', `A grant of this space already uses the name ${grant.id}. Rename that server in the source, or remove the provider grant it collides with.`);
    }
    // A protected host's id is a hash of its name, so it can collide with a server of the shared
    // environment: refuse rather than drop a grant whose window would go on serving it.
    if (grant.kind === 'http' && replaced !== undefined && replaced.kind !== 'http') {
      throw new SpaceError('grant_id_taken', `A grant of this space already uses the name ${grant.id}. Remove that grant, or ask the source to rename its server.`);
    }
    if (grant.kind !== 'login' && replaced?.kind === 'login') await spaceOpenCode.removeLogin(spaceId, grantProvider(grant));
    // The credential goes out only once nothing can refuse the grant any more: a guard above must
    // never leave the gatekeeper holding a protected host the record does not know.
    if (grant.kind === 'http' && httpSecret !== null) {
      try {
        await gatekeeper.addHttpGrant(spaceId, { id: grant.id, host: grant.host, username: grant.username, secret: httpSecret });
      } catch (error) {
        const details = error instanceof SpaceError ? error.details : null;
        const status = details && typeof details === 'object' ? (details as { status?: unknown }).status : undefined;
        // A gatekeeper started before protected sites answers 404: only a restart writes the new program.
        if (status === 404) {
          throw new SpaceError('space_gatekeeper_too_old', 'This space\'s network filter is from before protected sites. Restart the space, then add the site.');
        }
        throw new SpaceError('gatekeeper_refused', `The network filter refused the protected host: ${errorSummary(error)}`);
      }
    }
    if (window !== null && grant.kind !== 'http') await gatekeeper.addGrant(spaceId, { id: grant.id, ...window });
    const grants = [...current.record.grants.filter((entry) => entry.id !== grant.id), grant];
    if (records.update(spaceId, { grants }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The grant reached the network filter and could not be remembered, so it is gone at the next start. Remove the space and create it again.');
    }
    // A failure here answers the grant with it; the key is in the gatekeeper and the record, and
    // the next start writes the configuration and the row again.
    if (configuresProvider(grant)) {
      await spaceOpenCode.writeProviderConfig(
        spaceId,
        grants,
        await customDefinitionsOf(grants, current.record.repository),
        await modelGrants.catalogDefinitionsOf(grants, current.record.repository),
        environmentConfigOf(current.record.environmentStatus ?? null) ?? undefined,
      );
    }
    if (grant.kind === 'login') await spaceOpenCode.writeLogin(spaceId, grant.provider, login);
    return grant;
  };

  const grantAccess = async <Request>(spaceId: string, request: Request) => {
    await afterRowRepair(spaceId);
    return grantUnlocked(spaceId, request);
  };
  const grantUnlocked = <Request>(spaceId: string, request: Request) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const parsed = grantRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_grant_request', 'A grant is a model key for a provider, typed or named by a host environment variable, the host\'s own login for a provider, a protected web service, or an opened domain.');
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'A grant goes to the gatekeeper of a running space. Start the space, then grant.');
    const grant = await giveGrant(spaceId, parsed.data);
    const failures = (creationAccessFailures.get(spaceId) ?? []).filter((failure) => failure.provider !== (grantProvider(grant) ?? grant.id));
    if (failures.length > 0) creationAccessFailures.set(spaceId, failures);
    else creationAccessFailures.delete(spaceId);
    return { grant: describeGrant(grant) };
  });

  const openDomain = <Request>(spaceId: string, request: Request) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const parsed = openDomainRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_domain', 'A domain is a name such as registry.npmjs.org: letters, digits and hyphens, with a dot.');
    const { domain } = parsed.data;
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'A domain is opened by the gatekeeper of a running space. Start the space, then open it.');
    const current = records.read(spaceId);
    if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so an opened domain could not be remembered. Remove the space and create it again.');
    const { network } = current.record;
    if (network.mode === 'open') throw new SpaceError('network_is_open', 'The network of this space is open, so there is no list to add a domain to.');
    if (network.domains.includes(domain)) return { network };
    const next = networkSchema.safeParse({ ...network, domains: [...network.domains, domain] });
    if (!next.success) throw new SpaceError('too_many_domains', 'This space already has as many opened domains as a list holds.');
    await gatekeeper.setNetwork(spaceId, next.data);
    if (records.update(spaceId, { network: next.data }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The domain is open now and could not be remembered, so it closes at the next start. Remove the space and create it again.');
    }
    return { network: next.data };
  });

  /**
   * The user's choice about writes in an open space: `ask` holds each one, `allow` lets it out.
   * Kept for the next start like the network itself, and said to the gatekeeper while it runs. A
   * space with a list of names has no such choice: its destinations are already the decision, and
   * each method is approved there one by one.
   */
  const changeWritePolicy = (spaceId: string, request: unknown) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const parsed = networkWritesRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_network', 'A write policy is "ask" or "allow".');
    const space = await requireListed(spaceId);
    const current = records.read(spaceId);
    if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so the write policy could not be remembered. Remove the space and create it again.');
    const { network } = current.record;
    const writes = parsed.data.writes ?? network.writes;
    const writesScope = parsed.data.writesScope ?? network.writesScope ?? 'path';
    if (parsed.data.writes !== undefined && network.mode !== 'open') throw new SpaceError('network_not_open', 'Writes are approved one method at a time in a space with a list of names, not all at once.');
    if (writes === network.writes && writesScope === (network.writesScope ?? 'path')) return { network };
    const next = networkSchema.parse({ ...network, writes, writesScope });
    // A stopped space keeps the choice for its next start; only a running gatekeeper is told now.
    if (space.state === 'running') await gatekeeper.setNetwork(spaceId, next);
    if (records.update(spaceId, { network: next }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The write policy is changed now and could not be remembered, so it comes back at the next start. Remove the space and create it again.');
    }
    return { network: next };
  });

  /**
   * Approves one or more methods for one destination, from a blocked attempt in the journal. The
   * user's decision; the name may have come from the journal, which the agent wrote, and the
   * name rule is what keeps it a name. The gatekeeper is told first, then the record, so a record
   * that cannot be written leaves the approval valid only until the next start, which closes it:
   * the same direction as an opened domain.
   */
  const approveWrites = (spaceId: string, request: unknown) => exclusive(spaceId, () => approveWritesUnlocked(spaceId, request));

  const approveWritesUnlocked = async (spaceId: string, request: unknown): Promise<{ writeAccess: WriteRule[] }> => {
    requireNotPending(spaceId);
    const parsed = writeAccessRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_write_access', `An approval names a host and one or more of ${WRITABLE_METHODS.join(', ')}.`);
    const { host, methods, path = null } = parsed.data;
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'A method is approved by the gatekeeper of a running space. Start the space, then approve.');
    if (path !== null) await requirePathRules(spaceId);
    const current = records.read(spaceId);
    if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so an approved method could not be remembered. Remove the space and create it again.');
    const entries = current.record.writeAccess.map((entry) => ({ ...entry, methods: [...entry.methods] }));
    const known = entries.find((entry) => entry.host === host && (entry.path ?? null) === path);
    if (known) {
      for (const method of methods) if (!known.methods.includes(method)) known.methods.push(method);
      known.methods = WRITABLE_METHODS.filter((method) => known.methods.includes(method));
    } else {
      const entry: WriteRule = { host, methods: WRITABLE_METHODS.filter((method) => methods.includes(method)) };
      if (path !== null) entry.path = path;
      entries.push(entry);
    }
    if (entries.length > 200) throw new SpaceError('too_many_write_access', 'This space has as many approved destinations as a record holds.');
    const next = writeAccessSchema.parse(entries);
    // The approval is the user's latest answer for those methods, so a denial of them is lifted:
    // a method is never both allowed and denied, which would leave a Clear that changes nothing.
    const denied = withoutMethods(current.record.deniedWrites, host, methods, path);
    await gatekeeper.setWrites(spaceId, next);
    if (!sameWriteEntries(denied, current.record.deniedWrites)) await gatekeeper.setDenials(spaceId, denied);
    if (records.update(spaceId, { writeAccess: next, deniedWrites: denied }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The method is approved now and could not be remembered, so it closes at the next start. Remove the space and create it again.');
    }
    return { writeAccess: next };
  };

  /**
   * A method the user denies, per destination, live: the gatekeeper refuses it at once from then
   * on, and the record keeps it for every later start. An empty `methods` clears the destination,
   * which is how the access dialog gives the prompt back.
   */
  const denyWrites = (spaceId: string, request: unknown) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const parsed = deniedWritesRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_write_access', `A denial names a host and up to one of ${WRITABLE_METHODS.join(', ')} to clear it.`);
    const { host, methods, path = null } = parsed.data;
    const space = await requireListed(spaceId);
    if (path !== null && space.state === 'running' && methods.length > 0) await requirePathRules(spaceId);
    const current = records.read(spaceId);
    if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so a denial could not be remembered. Remove the space and create it again.');
    const entries = current.record.deniedWrites.filter((entry) => entry.host !== host || (entry.path ?? null) !== path);
    if (methods.length > 0) {
      const entry: WriteRule = { host, methods: WRITABLE_METHODS.filter((method) => methods.includes(method)) };
      if (path !== null) entry.path = path;
      entries.push(entry);
    }
    if (entries.length > 200) throw new SpaceError('too_many_write_access', 'This space has as many denied destinations as a record holds.');
    const next = writeAccessSchema.parse(entries);
    // A stopped space may lose a denial, never gain one: an empty list, or the methods left after
    // one is taken back, only shortens what this host already denies. The gatekeeper needs no new
    // answer here: it is gone, and the next start gets the record.
    const refusedBefore = current.record.deniedWrites.find((entry) => entry.host === host && (entry.path ?? null) === path)?.methods ?? [];
    const takesBack = methods.length === 0 || (refusedBefore.length > 0 && methods.every((method) => refusedBefore.includes(method)));
    if (space.state !== 'running' && !takesBack) throw new SpaceError('space_not_running', 'A method is denied by the gatekeeper of a running space. Start the space, then deny.');
    // The denial is the user's latest answer for those methods: an approval of them is taken
    // back, so the two lists describe one state per method and neither shadows the other. An
    // empty list only clears this destination's denial; its approvals are not that denial's.
    const allowed = methods.length === 0 ? current.record.writeAccess : withoutMethods(current.record.writeAccess, host, methods, path);
    if (space.state === 'running') {
      await gatekeeper.setDenials(spaceId, next);
      if (!sameWriteEntries(allowed, current.record.writeAccess)) await gatekeeper.setWrites(spaceId, allowed);
    }
    if (records.update(spaceId, { deniedWrites: next, writeAccess: allowed }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The method is denied now and could not be remembered, so it closes at the next start. Remove the space and create it again.');
    }
    return { deniedWrites: next };
  });

  /**
   * Takes back approvals: the listed methods for one destination, or every method for it with an
   * empty list. The next write then asks again. Only the approval goes; a standing denial is a
   * separate answer and is left alone, and revoking never creates one.
   */
  const revokeWrites = (spaceId: string, request: unknown) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const parsed = deniedWritesRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_write_access', `A revocation names a host and up to one of ${WRITABLE_METHODS.join(', ')} to take back.`);
    const { host, methods, path = null } = parsed.data;
    const space = await requireListed(spaceId);
    const current = records.read(spaceId);
    if (current.status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so an approval could not be taken back. Remove the space and create it again.');
    const next = writeAccessSchema.parse(withoutMethods(current.record.writeAccess, host, methods, path));
    // Taking an approval back is safe without a running gatekeeper: nothing becomes possible until
    // the next start, and that start reads this record. Giving one still needs the live gatekeeper.
    if (space.state === 'running') await gatekeeper.setWrites(spaceId, next);
    if (records.update(spaceId, { writeAccess: next }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The method is not approved now and could not be remembered, so it comes back at the next start. Remove the space and create it again.');
    }
    return { writeAccess: next };
  });

  /**
   * Runs the project's setup commands again in a running space, from the "⋯" menu or after a run
   * that failed or was interrupted. The client resolves them as for a new space, trust included.
   * Answers the listed entry once the run began; the run goes on in the background.
   */
  const runSetup = (spaceId: string, request: unknown) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const parsed = setupRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError(...CREATE_REFUSALS.setupCommands);
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'The setup commands run inside a running space. Start the space.');
    const { record } = records.read(spaceId);
    if (!record?.spacePath) throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read, so it does not know where the project is inside. Remove the space and create it again.');
    setup.start(spaceId, { projectPath: record.spacePath, commands: parsed.data.commands });
    return requireListed(spaceId);
  });

  const readSetup = async (spaceId: string) => {
    const space = await requireListed(spaceId);
    return { setup: space.setup, output: setup.outputOf(records.read(spaceId).record) };
  };

  const stopSpace = (spaceId: string) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    stopApprovalWatch(spaceId);
    await manager.stopSpace({ spaceId });
    onSpacesChanged();
    return requireListed(spaceId);
  });

  const saveChatsOf = async (space: Awaited<ReturnType<typeof requireListed>>, allowUnsaved: boolean) => {
    if (!archiveChats) return null;
    let running = space.state === 'running';
    let started = false;
    if (!running && space.state === 'exited') {
      try {
        await manager.startSpace({ spaceId: space.id });
        running = true;
        started = true;
      } catch (error) {
        logger.warn?.(`[spaces] space ${space.id} did not start to give its chats: ${errorSummary(error)}`);
      }
    }
    try {
      return await archiveChats({ spaceId: space.id, name: space.name, projectDirectory: space.projectDirectory ?? null, running, allowUnsaved });
    } catch (error) {
      if (started) {
        await manager.stopSpace({ spaceId: space.id }).catch((stopError) => {
          logger.warn?.(`[spaces] space ${space.id} started for its chats is still running: ${stopError?.code ?? stopError?.message ?? stopError}`);
        });
      }
      throw error;
    }
  };

  /**
   * Removes a space and everything the host kept for it: the containers, networks and volumes,
   * the service refs in the user's repository and the record. A failed creation is forgotten here.
   * Its chats go to the archive first (decision 9); when they cannot all be saved the space stays
   * and the answer is `chats_not_saved`, unless `allowUnsaved` says to save what can be and go on.
   */
  const removeAndForget = async (spaceId: string, { allowUnsaved = false }: { allowUnsaved?: boolean } = {}) => {
    stopApprovalWatch(spaceId);
    const waiting = pending.get(spaceId);
    if (waiting) {
      if (waiting.state !== 'failed') throw new SpaceError('space_preparing', 'This space is still being made. Wait for it, then remove it.');
      pending.delete(spaceId);
      const still = (await listAll()).spaces.some((space) => space.id === spaceId);
      if (!still) return { id: spaceId, removed: true, refsRemoved: null, failures: [], chats: null };
      return { id: spaceId, ...(await removeEverything(spaceId, waiting.projectDirectory)), chats: null };
    }
    const space = await requireListed(spaceId);
    const chats = space.state === 'failed' ? null : await saveChatsOf(space, allowUnsaved);
    const { record } = records.read(spaceId);
    const outcome = await removeEverything(spaceId, record?.repository ?? space.projectDirectory);
    onSpacesChanged();
    return { id: spaceId, ...outcome, chats };
  };
  const removeUnlocked = (spaceId: string, options?: { allowUnsaved?: boolean }) => removeAndForget(spaceId, options).then((outcome) => { if (outcome.removed) announce(spaceId, { type: 'openchamber:space-progress', properties: { spaceId, step: 'removed', failure: null, timestamp: now().getTime() } }); return outcome; });
  const removeSpace = (spaceId: string, options?: { allowUnsaved?: boolean }) => exclusive(spaceId, () => removeUnlocked(spaceId, options));

  const stopAllSpaces = async () => {
    const preparing = Array.from(pending.values()).filter((entry) => entry.state === 'preparing');
    if (preparing.length > 0) throw new SpaceError('space_preparing', `${preparing.length === 1 ? 'A space is' : `${preparing.length} spaces are`} still being made. Wait for that to finish first.`, { spaces: preparing.map((entry) => entry.id) });
    closing = true;
    stopApprovalWatches();
    let spaces;
    let unavailable;
    try {
      ({ spaces, unavailable } = await listAll());
    } catch (error) {
      logger.warn?.(`[spaces] turning off without knowing which spaces run: ${errorSummary(error)}`);
      return { stopped: [], stillRunning: [], unknown: failureOf(error) };
    }
    const stopped = [];
    const stillRunning = [];
    for (const space of spaces) {
      if (space.state === 'unreachable') {
        const failure = unavailable.find((entry) => entry.placeId === space.placeId)?.failure;
        stillRunning.push({ id: space.id, name: space.name, ...failureOf(failure) });
        continue;
      }
      if (space.state !== 'running') {
        if (space.gatekeeperRunning === true && !busy.has(space.id)) await manager.stopSpace({ spaceId: space.id }).catch(() => {});
        continue;
      }
      try {
        await manager.stopSpace({ spaceId: space.id });
        stopped.push({ id: space.id, name: space.name });
      } catch (error) {
        stillRunning.push({ id: space.id, name: space.name, ...failureOf(error) });
      }
    }
    return unavailable.length === 0 ? { stopped, stillRunning } : { stopped, stillRunning, unknown: failureOf(transferValue(unavailable[0], 'failure').failure) };
  };

  const readIdleStopSetting = () => readIdleStop();

  const changeIdleStop = <Request>(request: Request) => {
    const parsed = idleStopSchema.safeParse(request ?? {});
    if (!parsed.success) return Promise.reject(new SpaceError('invalid_idle_stop', 'The idle stop is on or off, with a whole number of hours from 1 to 168.'));
    const setting = parsed.data;
    const change = settingsTurn.then(async () => {
      await saveIdleStop(setting);
      await tellRunningSpaces((spaceId) => writeIdleStop(spaceId, setting));
      return setting;
    });
    settingsTurn = change.catch(() => {});
    return change;
  };

  const tellRunningSpaces = async (write: (spaceId: string) => Promise<void>) => {
    const { spaces } = await listAll();
    for (const space of spaces) {
      if (space.state === 'running' && !pending.has(space.id)) await write(space.id);
    }
  };

  const changePermissionDefault = (value: Parameters<typeof permissionDefaultOf>[0]) => {
    const setting = permissionDefaultOf(value);
    const change = settingsTurn.then(() => tellRunningSpaces((spaceId) => writePermissionDefault(spaceId, setting)));
    settingsTurn = change.catch(() => {});
    return change;
  };

  const requireEnvironmentRecord = (spaceId: string): SpaceRecord & { environment: EnvironmentSource } => {
    const { record, status } = records.read(spaceId);
    if (status !== 'ok') throw new SpaceError('space_record_unreadable', 'The host\'s record of this space cannot be read. Remove the space and create it again.');
    if (!record?.environment) throw new SpaceError('environment_source_missing', 'This space has no environment source.');
    return { ...record, environment: record.environment };
  };

  const requireRunning = async (spaceId: string, doing: string) => {
    const space = await requireListed(spaceId);
    if (space.state !== 'running') throw new SpaceError('space_not_running', `The space is stopped. Start it to ${doing}.`);
    return space;
  };

  /**
   * Applies the recorded environment source again, at the source's current revision. Only the
   * assets: the space's shared memory is left alone. A refresh that fails keeps the revision the
   * space has, and the record says when it was tried and why it failed.
   */
  const refreshEnvironment = (spaceId: string) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    await requireRunning(spaceId, 'refresh its environment source');
    const record = requireEnvironmentRecord(spaceId);
    // Memory is seeded only if it never was: a source that was blocked at creation.
    const seedMemory = record.environmentStatus?.state === 'blocked';
    let applied: EnvironmentStatus;
    try {
      applied = { ...(await environment.apply(spaceId, record.environment, { seedMemory, mountedAt: record.environmentMount ?? null })), state: 'ready' };
    } catch (error) {
      const kept = record.environmentStatus ?? blockedStatus(record.environment, error);
      records.update(spaceId, { environmentStatus: { ...kept, lastFailure: environmentFailureOf(error) } });
      throw error;
    }
    if (record.environmentStatus?.memoryStatus) applied.memoryStatus = record.environmentStatus.memoryStatus;
    records.update(spaceId, { environmentStatus: applied });
    await rewriteProviderConfig(spaceId, record.grants, record.repository, applied);
    return { environment: record.environment, status: applied };
  });

  /**
   * Whether the source moved since the space took it, without changing the space: the plan of the
   * current revision beside the revision the space has. A source that cannot be read answers why.
   */
  const checkEnvironment = async (spaceId: string) => {
    requireNotPending(spaceId);
    const record = requireEnvironmentRecord(spaceId);
    const current = record.environmentStatus?.revision ?? null;
    try {
      const plan = await environment.check(record.environment);
      return { plan, current, changed: plan.revision !== current, failure: null };
    } catch (error) {
      return { plan: null, current, changed: false, failure: environmentFailureOf(error) };
    }
  };

  /** The plan of a source before any space has it, for the dialog. Nothing is copied or written. */
  const checkEnvironmentSource = async (request: unknown) => {
    const parsed = environmentSourceSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_environment_source', parsed.error.issues[0]?.message ?? 'A source is a folder or a Git repository, its ref, and what to take from it.');
    return { plan: await environment.check(parsed.data) };
  };

  /**
   * A change of the memory mode, the branch or the ticked items, applied now. The kind, location
   * and delivery stay what the space was made with: another folder or a mount is another space.
   */
  const configureEnvironment = (spaceId: string, request: unknown) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const space = await requireListed(spaceId);
    const record = requireEnvironmentRecord(spaceId);
    const parsed = environmentChangeSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_environment_source', 'A change names the shared memory mode, the branch or tag, or the ticked items.');
    const next = environmentSourceSchema.parse({ ...record.environment, ...parsed.data });
    // A stopped space keeps the change for its next start, where it is applied before the agent works.
    if (space.state !== 'running') {
      // The mode the space runs with now: a second change while stopped keeps the first one's.
      const pendingChange = record.environmentStatus?.pendingChange ?? { memory: record.environment.memory };
      const status = { ...(record.environmentStatus ?? blockedStatus(record.environment, null)), pendingChange };
      if (records.update(spaceId, { environment: next, environmentStatus: status }).status !== 'ok') {
        throw new SpaceError('space_record_unreadable', 'The change could not be remembered. Remove the space and create it again.');
      }
      return { environment: next, status };
    }
    // Turning memory off strands what the source has not received; the user decides that, not a radio.
    if (next.memory === 'off' && record.environment.memory !== 'off') await requireNoPendingMemory(spaceId, record, false);
    const seedMemory = record.environment.memory === 'off' && next.memory !== 'off';
    const applied: EnvironmentStatus = { ...(await environment.apply(spaceId, next, { seedMemory, mountedAt: record.environmentMount ?? null })), state: 'ready' };
    if (!seedMemory && record.environmentStatus?.memoryStatus) applied.memoryStatus = record.environmentStatus.memoryStatus;
    if (records.update(spaceId, { environment: next, environmentStatus: applied }).status !== 'ok') {
      throw new SpaceError('space_record_unreadable', 'The change is applied now and could not be remembered. Remove the space and create it again.');
    }
    await rewriteProviderConfig(spaceId, record.grants, record.repository, applied);
    return { environment: next, status: applied };
  });

  /**
   * Refuses while the space holds memory changes its source does not have, unless the user chose
   * to leave them behind. A space whose memory cannot be read is refused too: unknown is not zero.
   */
  const requireNoPendingMemory = async (spaceId: string, record: SpaceRecord & { environment: EnvironmentSource }, discardPending: boolean) => {
    if (discardPending || record.environment.memory === 'off') return;
    const status = await environment.memoryStatus(spaceId).catch(() => null);
    const waiting = status === null ? null : status.pending + status.conflicts;
    if (waiting === 0) return;
    throw new SpaceError('environment_memory_pending', 'Shared memory has changes the source does not have yet. Sync them first, or leave them behind.', { pending: waiting });
  };

  /**
   * At a start: a change the user made while the space was stopped, and for a mounted folder the
   * selection again, since OpenCode reads that folder live and a file there may have changed. A
   * failure keeps the space starting: the record says why, and the previous view stays in place.
   */
  const applyPendingEnvironment = async (spaceId: string, record: NonNullable<ReturnType<typeof records.read>['record']>) => {
    const pendingChange = record.environmentStatus?.pendingChange;
    if (!record.environment || (!pendingChange && record.environment.delivery !== 'mount')) return;
    const seedMemory = pendingChange?.memory === 'off' && record.environment.memory !== 'off';
    try {
      const applied: EnvironmentStatus = { ...(await environment.apply(spaceId, record.environment, { seedMemory, mountedAt: record.environmentMount ?? null })), state: 'ready' };
      if (!seedMemory && record.environmentStatus?.memoryStatus) applied.memoryStatus = record.environmentStatus.memoryStatus;
      records.update(spaceId, { environmentStatus: applied });
    } catch (error) {
      logger.warn?.(`[spaces] the environment change of space ${spaceId} was not applied at its start: ${errorSummary(error)}`);
      records.update(spaceId, { environmentStatus: { ...(record.environmentStatus ?? blockedStatus(record.environment, error)), lastFailure: environmentFailureOf(error) } });
    }
  };

  /**
   * Takes the source out of the space's OpenCode: its links go and shared memory is turned off.
   * What was copied stays in the space; a detach never erases data. A mounted folder stays mounted,
   * read-only and unused, until the space is made again.
   */
  const detachEnvironment = (spaceId: string, request: { discardPending?: boolean } | null | undefined) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    await requireRunning(spaceId, 'detach its environment source');
    const record = requireEnvironmentRecord(spaceId);
    await requireNoPendingMemory(spaceId, record, request?.discardPending === true);
    await environment.detach(spaceId);
    const status: EnvironmentStatus = {
      ...(record.environmentStatus ?? blockedStatus(record.environment, null)),
      state: 'off',
      detachedAt: new Date().toISOString(),
      mountRemains: record.environment.delivery === 'mount',
    };
    records.update(spaceId, { environment: null, environmentStatus: status });
    await rewriteProviderConfig(spaceId, record.grants, record.repository, null, { always: true });
    return { environment: null, status };
  });

  /**
   * Syncs the space's shared memory with its source: the operations the space recorded are
   * replayed there and published, and the space then holds what the source holds. Conflicts,
   * offline and a missing login are answers, never an empty success. Assets are not touched.
   */
  const syncEnvironmentMemory = (spaceId: string) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    await requireRunning(spaceId, 'sync shared memory');
    const record = requireEnvironmentRecord(spaceId);
    const result = await environment.syncMemory(spaceId, record.environment);
    const memoryStatus = { state: result.state, at: result.at, pending: result.pending, conflicts: result.conflicts.length, revision: result.revision ?? null };
    records.update(spaceId, { environmentStatus: { ...(record.environmentStatus ?? blockedStatus(record.environment, null)), memoryStatus } });
    return result;
  });

  /**
   * What the space's shared memory holds that the source does not have yet, read from the space
   * now. A stopped space or one without shared memory answers so, never with zero pending.
   */
  const readEnvironmentMemory = async (spaceId: string) => {
    requireNotPending(spaceId);
    const record = requireEnvironmentRecord(spaceId);
    if (record.environment.memory === 'off') return { available: false, reason: 'off' };
    const space = await requireListed(spaceId);
    if (space.state !== 'running') return { available: false, reason: 'stopped', last: record.environmentStatus?.memoryStatus ?? null };
    return { available: true, ...(await environment.memoryStatus(spaceId)) };
  };

  /** The reviewed one-time import of a version 1 memory file into the source, as version 2. */
  const importEnvironmentMemory = (spaceId: string, request: unknown) => exclusive(spaceId, async () => {
    requireNotPending(spaceId);
    const record = requireEnvironmentRecord(spaceId);
    const parsed = memoryImportSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_environment_source', 'An import is a preview, or a confirmation with the ids to import.');
    return environment.importMemory(record.environment, parsed.data);
  });

  /** The disk the spaces take on a place, and what a clean-up would free now (journey step 9). */
  const readDisk = async (placeId: string) => requirePlace(placeId).readDisk();

  const cleanUpDisk = async (placeId: string) => {
    const place = requirePlace(placeId);
    if (Array.from(pending.values()).some((entry) => entry.state === 'preparing')) {
      throw new SpaceError('space_preparing', 'A space is being made. Clean up when it is ready.');
    }
    if (place.imagePulling()) {
      throw new SpaceError('image_pulling', 'The image is being downloaded. Clean up when it is done.');
    }
    const { freedBytes, kept, machine } = await place.cleanUpDisk();
    for (const item of kept.filter((entry) => entry.reason === 'failed')) {
      logger.warn?.(`[spaces] clean-up could not remove ${item.kind} ${item.name}: ${item.message}`);
    }
    if (machine.state === 'failed') logger.warn?.(`[spaces] the Colima machine did not trim its disk: ${machine.message}`);
    if (machine.state === 'trimmed') logger.info?.('[spaces] the Colima machine trimmed its disk after a clean-up');
    return { freedBytes, kept: kept.map(({ kind, reason }) => ({ kind, reason })), disk: await place.readDisk() };
  };

  const pullImage = async (placeId: string) => {
    const place = requirePlace(placeId);
    place.pullImage().catch(<Cause>(error: Cause) => { logger.warn?.(`[spaces] the image download failed: ${transferErrorProperty(error, 'code') ?? transferErrorProperty(error, 'message')}`); });
    return place.readDisk();
  };

  const reopen = () => { closing = false; };

  const isIdle = () => busy.size === 0 && Array.from(pending.values()).every((entry) => entry.state !== 'preparing');

  const readJournal = (spaceId: string) => exclusive(spaceId, async () => {
    const space = await requireListed(spaceId);
    if (space.state !== 'running') {
      throw new SpaceError('space_not_running', 'The journal lives in the memory of the space\'s gatekeeper and is gone with a stop. Start the space to record new attempts.');
    }
    return gatekeeper.readJournal(spaceId);
  });

  const requireRepository = async (spaceId: string) => {
    requireNotPending(spaceId);
    const space = await requireListed(spaceId);
    const { record } = records.read(spaceId);
    const repository = record?.repository ?? space.projectDirectory;
    if (!repository) throw new SpaceError('project_not_registered', 'The project this space was made for is no longer registered, so its work has nowhere to go.');
    if (space.state !== 'running') throw new SpaceError('space_not_running', 'The space is stopped. Start it to apply its work.');
    return { space, repository, spacePath: record?.spacePath ?? space.directory };
  };

  const previewApply = (spaceId: string) => exclusive(spaceId, async () => {
    const { repository, spacePath } = await requireRepository(spaceId);
    const brought = await codeOut.bringCodeOut({ repository, spaceId, spacePath });
    const state = await codeOut.describeApplyState({ repository, spaceId });
    return { ...brought, ...state };
  });

  const applySpace = <Request>(spaceId: string, request: Request) => exclusive(spaceId, async () => {
    const parsed = applyRequestSchema.safeParse(request ?? {});
    if (!parsed.success) throw new SpaceError('invalid_apply_request', 'The work is applied as a branch, with its name, or as uncommitted changes.');
    const { as, removeAfterwards } = parsed.data;
    const branch = as === 'branch' ? parsed.data.branch : null;
    const { repository, spacePath } = await requireRepository(spaceId);
    const brought = await codeOut.bringCodeOut({ repository, spaceId, spacePath });
    const applied = as === 'branch'
      ? { status: 'applied', ...(await codeOut.applyAsBranch({ repository, spaceId, branch: transferValue(branch) })) }
      : await codeOut.applyAsChanges({ repository, spaceId });
    let removal = null;
    let kept = null;
    if (removeAfterwards && applied.status === 'applied') {
      try {
        removal = await removeUnlocked(spaceId);
      } catch (error) {
        if (spaceErrorProperty(error, 'code') !== 'chats_not_saved') throw error;
        kept = failureOf(error);
      }
    }
    return { brought, applied, removal, kept };
  });

  return {
    createSpace, listSpaces, setTaskTitle, startSpace, stopSpace, restartSpace, restartOpenCode, removeSpace, stopAllSpaces, reopen, isIdle,
    grantAccess, sayLogin, readHostLogins, readHostCustomProviders, readHostCatalogProviders: modelGrants.listCatalogProviders, openDomain,
    changeWritePolicy, approveWrites, denyWrites, revokeWrites, decideWriteApproval, endSpaceTurn, watchApprovalsOfRunningSpaces, syncApprovalWatches, stopApprovalWatches, close,
    restoreLostGrants, readJournal, previewApply, applySpace, readIdleStopSetting, changeIdleStop, changePermissionDefault, runSetup, readSetup,
    readDisk, cleanUpDisk, pullImage, refreshEnvironment, checkEnvironment, checkEnvironmentSource, configureEnvironment,
    detachEnvironment, syncEnvironmentMemory, readEnvironmentMemory, importEnvironmentMemory };
}
