import { SpaceError, spaceErrorProperty } from './errors.js';
import type { WriteRule } from './gatekeeper-channel.js';
import type { SpaceGrant as Grant, SpaceNetwork as Network, SpaceRecord } from './space-records.js';

export type EnvironmentSource = NonNullable<SpaceRecord['environment']>;
export type EnvironmentStatus = NonNullable<SpaceRecord['environmentStatus']>;

export interface JourneyFailure {
  code: unknown;
  message: unknown;
  details: unknown;
  cleanup?: JourneyFailure[];
}


export interface PendingSpace {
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

export interface SpaceRemoval {
  removed: boolean;
  refsRemoved: boolean | null;
  failures: JourneyFailure[];
}
export interface RestoredGrants {
  restored: string[];
  needsAccess: string[];
}

export const errorSummary = <Cause>(error: Cause) => spaceErrorProperty(error, 'code') ?? spaceErrorProperty(error, 'message') ?? error;

export const withUpperDrive = (directory: string) => directory.replace(/^[a-z]:/, (drive) => drive.toUpperCase());

/** A failure as the record keeps it: the code and the sentence, never a stack. */
// The reasons a source failure names for the user to act on; any other is none.
const FAILURE_REASONS = ['offline', 'needs_auth', 'needs_setup', 'unavailable', 'pending'];
export const environmentFailureOf = (error: unknown) => ({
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
export const blockedStatus = (source: EnvironmentSource, error: unknown): EnvironmentStatus => {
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
export const environmentConfigOf = (status: EnvironmentStatus | null) => {
  if (!status || status.state !== 'ready') return null;
  return { instructions: status.instructions ?? [], config: status.config ?? {} };
};

export const sameWriteEntries = (left: WriteRule[], right: WriteRule[]) => JSON.stringify(left) === JSON.stringify(right);

/**
 * `entries` without the listed methods for `host`, in the same order. A destination left with no
 * method leaves the list: an empty entry is not a rule, and both lists need at least one method.
 */
export const withoutMethods = (entries: WriteRule[], host: string, methods: string[], path: string | null = null): WriteRule[] => {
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

export const REPAIR_BUSY_ATTEMPTS = 40;
export const REPAIR_BUSY_PAUSE_MS = 250;
export const pause = (milliseconds: number) => new Promise<void>((resolve) => { setTimeout(resolve, milliseconds); });

export const failureOf = <Cause>(error: Cause): JourneyFailure => ({
  code: error instanceof SpaceError ? error.code : 'space_journey_failed',
  message: spaceErrorProperty(error, 'message') ?? String(error),
  details: error instanceof SpaceError ? error.details ?? null : null,
});

export const grantProvider = (grant: Grant) => 'provider' in grant ? grant.provider : undefined;
