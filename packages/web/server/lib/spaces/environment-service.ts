/** The host side of a space's shared environment source. */

import os from 'node:os';

import { createTransferSession, SNAPSHOT_IDENTITY } from './code-transfer.js';
import { SpaceError } from './errors.js';
import {
  applyEnvironmentSource,
  createSourceQueue,
  describePlan,
  detachEnvironmentSource,
  importLegacyMemory,
  inspectEnvironmentSource,
  readSpaceMemoryStatus,
  syncEnvironmentMemory,
} from './environment-source.js';
import type { HostGit, RemoveDirectory } from './code-transfer.js';
import type { SpaceExec } from './command-contracts.js';
import type { EnvironmentSource } from './environment-source.js';

interface EnvironmentServiceOptions {
  git: HostGit;
  exec: SpaceExec;
  temporaryDirectory?: string;
  removeDirectory?: RemoveDirectory | undefined;
  now?: () => Date;
}

export const createEnvironmentService = ({ git, exec, temporaryDirectory = os.tmpdir(), removeDirectory, now = () => new Date() }: EnvironmentServiceOptions) => {
  const transfer = createTransferSession({ git, temporaryDirectory, removeDirectory, name: 'environment source' });
  // One queue per host for every source: memory publishes to one repository never interleave.
  const queue = createSourceQueue();
  const inspect = (source: EnvironmentSource) => inspectEnvironmentSource({ source, withHostGit: transfer.withHostGit });
  return {
    inspect,
    /** What the dialog shows: the plan without file contents. */
    check: async (source: EnvironmentSource) => describePlan(await inspect(source)),
    /**
     * Inspects again and applies. An inspection or write that fails leaves the snapshot the space
     * has in place: the next snapshot is swapped in only once it is complete.
     */
    apply: async (spaceId: string, source: EnvironmentSource, { seedMemory = true, mountedAt = null }: { seedMemory?: boolean; mountedAt?: string | null } = {}) => {
      const plan = await inspect(source);
      // The container binds the folder its path named at creation; a path that now resolves elsewhere
      // would have the view checked against one folder and read from another.
      if (source.delivery === 'mount' && mountedAt !== null && plan.location !== mountedAt) {
        throw new SpaceError('environment_mount_unavailable', `${source.location} now resolves to another folder than the one mounted into this space. Make the space again to mount it.`);
      }
      return applyEnvironmentSource({ spaceId, source, plan, exec, seedMemory, now });
    },
    detach: (spaceId: string) => detachEnvironmentSource({ spaceId, exec }),
    memoryStatus: (spaceId: string) => readSpaceMemoryStatus({ spaceId, exec }),
    syncMemory: (spaceId: string, source: EnvironmentSource) => syncEnvironmentMemory({
      spaceId,
      source,
      exec,
      withHostGit: transfer.withHostGit,
      queue,
      snapshotIdentity: SNAPSHOT_IDENTITY,
      now,
    }),
    importMemory: (source: EnvironmentSource, { confirm = false, memoryIds = null }: { confirm?: boolean; memoryIds?: string[] | null } = {}) => importLegacyMemory({
      source,
      inspect,
      withHostGit: transfer.withHostGit,
      queue,
      snapshotIdentity: SNAPSHOT_IDENTITY,
      confirm,
      memoryIds,
      now,
    }),
  };
};
