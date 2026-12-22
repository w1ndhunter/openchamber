import { SpaceError } from './errors.js';
import { errorSummary } from './journey-helpers.js';
import { ROLE_GATEKEEPER, spaceResourceName } from './labels.js';
import type { PendingSpace } from './journey-helpers.js';
import type { createSpaceManager } from './manager.js';
import type { createDockerPlace } from './places/docker.js';
import type { createPlaceRegistry } from './places/registry.js';
import type { createSpaceRecords } from './space-records.js';

type Place = NonNullable<ReturnType<ReturnType<typeof createPlaceRegistry<ReturnType<typeof createDockerPlace>>>['get']>>;

interface JourneyViewsOptions {
  manager: ReturnType<typeof createSpaceManager>;
  places: { get: (placeId: string | undefined) => Place | null };
  records: ReturnType<typeof createSpaceRecords>;
  logger: Pick<Console, 'warn'> & Partial<Pick<Console, 'info'>>;
}

export function createJourneyViews({ manager, places, records, logger }: JourneyViewsOptions) {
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

  const readDamage = async (space: { id: string; damaged: boolean; missing: readonly string[] }) => {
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

  return { readDamage, describePending };
}
