
import fsPromises from 'node:fs/promises';
import path from 'node:path';

import type { z } from 'zod';

import { SpaceError, spaceErrorProperty } from './errors.js';
import { isEnvironmentMountPath, listedSpaceDirectory, spaceProjectPath } from './layout.js';
import { transferValue } from './code-transfer.js';
import { DEFAULT_IDLE_STOP, idleStopSchema } from './idle-stop.js';
import { CREATE_REFUSALS, applyRequestSchema, createRequestSchema, openDomainRequestSchema, setupRequestSchema } from './journey-requests.js';
import { createJourneyApprovals } from './journey-approvals.js';
import { createJourneyEnvironment } from './journey-environment.js';
import { createJourneyGrants } from './journey-grants.js';
import { createJourneyMaintenance } from './journey-maintenance.js';
import { createJourneyViews } from './journey-views.js';
import { blockedStatus, errorSummary, failureOf, withUpperDrive } from './journey-helpers.js';
import { createModelGrants } from './model-grants.js';
import { permissionDefaultOf } from './space-permission-default.js';
import { createSpaceId, hashProjectDirectory } from './labels.js';
import { buildStartConfig, loginGrantOf } from './space-opencode.js';
import { networkSchema } from './space-records.js';
import { createSpaceToken } from './space-server.js';
import { createSpaceSetup } from './space-setup.js';
import type { StoredLogin } from '../opencode/auth.js';
import type { createSpaceManager } from './manager.js';
import type { createDockerPlace } from './places/docker.js';
import type { createPlaceRegistry } from './places/registry.js';
import type { createEnvironmentService } from './environment-service.js';
import type { createGatekeeperChannel } from './gatekeeper-channel.js';
import type { createCodeIn } from './code-in.js';
import type { createCodeOut } from './code-out.js';
import type { JourneyFailure, EnvironmentStatus, PendingSpace, RestoredGrants, SpaceRemoval } from './journey-helpers.js';
import type { createSpaceRecords } from './space-records.js';
import type { createSpaceOpenCode } from './space-opencode.js';
import type { createSpaceServerChannel } from './space-server.js';
import type { createHostProviders } from './host-providers.js';
import type { createHostCatalog } from './host-catalog.js';

type IdleStop = z.infer<typeof idleStopSchema>;
type PermissionDefault = ReturnType<typeof permissionDefaultOf>;
type SpaceManager = ReturnType<typeof createSpaceManager>;
type ListedSpace = Awaited<ReturnType<SpaceManager['listAllSpaces']>>['spaces'][number];
type PlaceCheck = Awaited<ReturnType<ReturnType<typeof createDockerPlace>['check']>>;
const placeAnsweredAvailable = (check: PlaceCheck): check is Extract<PlaceCheck, { hostIsolation: boolean }> => check.available;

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

export type { JourneyFailure } from './journey-helpers.js';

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
  const setup = createSpaceSetup({
    exec: manager.exec,
    records,
    announce: (spaceId) => announce(spaceId, { type: 'openchamber:space-setup', properties: { spaceId, timestamp: now().getTime() } }),
    logger,
    now,
  });

  const { readDamage, describePending } = createJourneyViews({ manager, places, records, logger });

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
  const {
    describeGrant, customDefinitionsOf, rewriteProviderConfig, restoreGrants, repairLoginRowInBackground,
    readHostLogins, readHostCustomProviders, sayLogin, restoreLostGrants, readAccess, grantAccess, giveGrant,
  } = createJourneyGrants({
    gatekeeper,
    records,
    spaceOpenCode,
    serverInside,
    hostProviders,
    modelGrants,
    readHostSecret,
    readHostLogin,
    loginWindowOf,
    now,
    logger,
    busy,
    creationAccessFailures,
    exclusive,
    requireNotPending,
    requireListed,
    listAll,
    onSpacesChanged,
  });
  const {
    stopApprovalWatches, stopApprovalWatch, watchApprovals, syncApprovalWatches, watchApprovalsOfRunningSpaces,
    decideWriteApproval, endSpaceTurn, changeWritePolicy, approveWrites, denyWrites, revokeWrites,
  } = createJourneyApprovals({
    gatekeeper,
    records,
    exclusive,
    requireNotPending,
    requireListed,
    listAll,
    announce,
    logger,
    busy,
    isClosing: () => closing,
  });
  const {
    refreshEnvironment, checkEnvironment, checkEnvironmentSource, configureEnvironment, applyPendingEnvironment,
    detachEnvironment, syncEnvironmentMemory, readEnvironmentMemory, importEnvironmentMemory,
  } = createJourneyEnvironment({
    environment,
    records,
    exclusive,
    requireNotPending,
    requireListed,
    rewriteProviderConfig,
    logger,
  });
  const { stopAllSpaces, readDisk, cleanUpDisk, pullImage } = createJourneyMaintenance({
    manager,
    pending,
    busy,
    listAll,
    requirePlace,
    logger,
    beginClosing: () => {
      closing = true;
      stopApprovalWatches();
    },
  });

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

  /**
   * Ends the watches and refuses every later one. The host is gone, so a list or a follow that was
   * already in flight when it closed must not make a watch on the journey it no longer drives.
   */
  const close = () => {
    closing = true;
    stopApprovalWatches();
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
