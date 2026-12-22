import { transferErrorProperty, transferValue } from './code-transfer.js';
import { SpaceError } from './errors.js';
import { errorSummary, failureOf } from './journey-helpers.js';
import type { PendingSpace } from './journey-helpers.js';
import type { createSpaceManager } from './manager.js';
import type { createDockerPlace } from './places/docker.js';
import type { createPlaceRegistry } from './places/registry.js';

type Manager = ReturnType<typeof createSpaceManager>;
type Place = NonNullable<ReturnType<ReturnType<typeof createPlaceRegistry<ReturnType<typeof createDockerPlace>>>['get']>>;

interface JourneyMaintenanceOptions {
  manager: Manager;
  pending: ReadonlyMap<string, PendingSpace>;
  busy: ReadonlySet<string>;
  listAll: () => Promise<Awaited<ReturnType<Manager['listAllSpaces']>>>;
  requirePlace: (placeId: string | undefined) => Place;
  logger: Pick<Console, 'warn'> & Partial<Pick<Console, 'info'>>;
  beginClosing: () => void;
}

export function createJourneyMaintenance({
  manager,
  pending,
  busy,
  listAll,
  requirePlace,
  logger,
  beginClosing,
}: JourneyMaintenanceOptions) {
  const stopAllSpaces = async () => {
    const preparing = Array.from(pending.values()).filter((entry) => entry.state === 'preparing');
    if (preparing.length > 0) throw new SpaceError('space_preparing', `${preparing.length === 1 ? 'A space is' : `${preparing.length} spaces are`} still being made. Wait for that to finish first.`, { spaces: preparing.map((entry) => entry.id) });
    beginClosing();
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

  return { stopAllSpaces, readDisk, cleanUpDisk, pullImage };
}
