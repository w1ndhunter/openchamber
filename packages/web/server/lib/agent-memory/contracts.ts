import { z } from 'zod';

const memoryRecordSchema = z.record(z.string(), z.unknown());
export type MemoryRecord = z.infer<typeof memoryRecordSchema>;

export type MemoryScope = 'global' | 'project' | 'shared';

export interface MemoryTarget {
  scope: MemoryScope;
  projectId?: string;
}

export type MemoryType = 'fact' | 'preference' | 'reference';

export interface MemoryEntry {
  id: string;
  title: string;
  body: string;
  type: MemoryType;
  createdAt: number;
  updatedAt: number;
  flagged?: boolean;
  sessionId?: string;
  /** For shared memory: the version a rewrite or a deletion has to name, so two writers cannot overwrite each other. */
  revision?: number;
}

export interface MemoryWriteInput {
  title?: unknown;
  body?: unknown;
  type?: unknown;
  sessionId?: unknown;
  /** For shared memory: the revision the caller read, required to rewrite or delete. */
  expectedRevision?: unknown;
}

export interface MemoryChangedEvent {
  scope: MemoryScope;
  projectId?: string;
}

export interface MemoryDocument {
  version: number;
  entries: MemoryEntry[];
}

/** Where shared memory stands: the mode, the changes waiting for a sync, and the last host report. */
export interface SharedMemoryStatus {
  mode: string;
  state: string;
  pending: number;
  conflicts: number;
  syncedAt: string | null;
}

export const isMemoryText = (value: unknown): value is string => typeof value === 'string';

export const isMemoryType = (value: unknown): value is MemoryType => (
  value === 'fact' || value === 'preference' || value === 'reference'
);

export const isMemoryRecord = (value: unknown): value is MemoryRecord => (
  Boolean(value && typeof value === 'object' && !Array.isArray(value))
);

export const isMemoryTimestamp = (value: unknown): value is number => (
  Number.isFinite(value)
);
