import { SpaceError } from './errors.js';
import { environmentSourceSchema } from './environment-source.js';
import { environmentChangeSchema, memoryImportSchema } from './journey-requests.js';
import { blockedStatus, environmentFailureOf, errorSummary } from './journey-helpers.js';
import type { EnvironmentSource, EnvironmentStatus } from './journey-helpers.js';
import type { createEnvironmentService } from './environment-service.js';
import type { createSpaceRecords, SpaceGrant as Grant, SpaceRecord } from './space-records.js';

interface JourneyEnvironmentOptions {
  environment: ReturnType<typeof createEnvironmentService>;
  records: ReturnType<typeof createSpaceRecords>;
  exclusive: <Result>(spaceId: string, work: () => Promise<Result>) => Promise<Result>;
  requireNotPending: (spaceId: string) => void;
  requireListed: (spaceId: string) => Promise<{ id: string; state: string }>;
  rewriteProviderConfig: (spaceId: string, grants: Grant[], repository: string | null, environmentStatus?: EnvironmentStatus | null, options?: { always?: boolean }) => Promise<void>;
  logger: Pick<Console, 'warn'> & Partial<Pick<Console, 'info'>>;
}

export function createJourneyEnvironment({
  environment,
  records,
  exclusive,
  requireNotPending,
  requireListed,
  rewriteProviderConfig,
  logger,
}: JourneyEnvironmentOptions) {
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

  return {
    refreshEnvironment, checkEnvironment, checkEnvironmentSource, configureEnvironment, applyPendingEnvironment,
    detachEnvironment, syncEnvironmentMemory, readEnvironmentMemory, importEnvironmentMemory,
  };
}
