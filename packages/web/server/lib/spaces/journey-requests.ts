
import { z } from 'zod';

import { environmentOptInsSchema, environmentSourceSchema } from './environment-source.js';
import {
  WRITABLE_METHODS, domainSchema, grantHeaderSchema, grantIdSchema, grantSchema, networkSchema,
  providerIdSchema, secretSourceSchema, upstreamSchema, writeAccessSchema, writePathSchema,
} from './space-records.js';
import { setupCommandsSchema } from './space-setup.js';

export const createRequestSchema = z.object({
  placeId: z.string().min(1).optional(),
  projectDirectory: z.string().min(1),
  name: z.string().trim().min(1),
  start: z.enum(['clean', 'uncommitted']).default('uncommitted'),
  network: networkSchema.default({ mode: 'allowlist', domains: [], writes: 'ask', writesScope: 'path' }),
  // The project's worktree setup commands as the client resolved them, the shared ones only when
  // the user trusted them; they run once the code arrived (5d-4).
  setupCommands: setupCommandsSchema.default([]),
  // A shared folder or Git repository of passive OpenCode assets and optional shared memory.
  environment: environmentSourceSchema.nullable().default(null),
  grants: z.lazy(() => creationGrantsSchema).default([]),
});

type CreationRefusal = [string, string];
interface CreationRefusals {
  [field: string]: CreationRefusal | undefined;
  [field: symbol]: CreationRefusal | undefined;
  placeId: CreationRefusal;
  projectDirectory: CreationRefusal;
  name: CreationRefusal;
  start: CreationRefusal;
  network: CreationRefusal;
  setupCommands: CreationRefusal;
  grants: CreationRefusal;
  environment: CreationRefusal;
}
export const CREATE_REFUSALS: CreationRefusals = {
  placeId: ['place_not_found', 'A space is made on one of the configured places.'],
  projectDirectory: ['project_not_registered', 'A space is made for a project this OpenChamber knows. Add the project first, then create the space.'],
  name: ['invalid_space_name', 'A space needs a name.'],
  start: ['invalid_snapshot_mode', 'A space starts from a clean commit or with the uncommitted changes.'],
  network: ['invalid_network', 'The network of a space is allowlist or open, with a list of domain names for the allowlist.'],
  setupCommands: ['invalid_setup_commands', 'The setup commands are a list of at most 100 commands of at most 4000 characters each.'],
  environment: ['invalid_environment_source', 'An environment source is a Git repository or a folder, with an optional read or write shared memory.'],
  grants: ['invalid_grant_request', 'The model access of a new space is a list of model keys, the host\'s own logins and providers of your own.'],
};
export const setupRequestSchema = z.object({ commands: setupCommandsSchema }).strict();
const MAX_SECRET_LENGTH = 8192;
export const grantRequestSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('model'),
    provider: grantSchema.options[0]['shape'].provider,
    upstream: grantSchema.options[0]['shape'].upstream.optional(),
    secret: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('typed'), value: z.string().min(1).max(MAX_SECRET_LENGTH) }).strict(),
      secretSourceSchema.options[0],
      z.object({ kind: z.literal('stored') }).strict(),
    ]),
  }).strict(),
  z.object({ kind: z.literal('domain'), upstream: grantSchema.options[1]['shape'].upstream }).strict(),
  z.object({ kind: z.literal('login'), provider: providerIdSchema }).strict(),
  z.object({ kind: z.literal('custom'), provider: providerIdSchema }).strict(),
  // A secret for an MCP server of the shared environment: the server's name, the url the source
  // declared, the header it goes in, and where the value comes from, as a model key does. A remote
  // server then goes through the window; a local one never gets here, since it runs inside.
  z.object({
    kind: z.literal('mcp'),
    id: grantIdSchema,
    upstream: upstreamSchema,
    header: grantHeaderSchema,
    secret: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('typed'), value: z.string().min(1).max(MAX_SECRET_LENGTH) }).strict(),
      secretSourceSchema.options[0],
    ]),
  }).strict(),
  // Basic authentication for one exact host, added by the corridor. The space never receives the
  // token, and the value of a typed one lives only in this request and the gatekeeper.
  z.object({
    kind: z.literal('http'),
    host: domainSchema,
    // oxlint-disable-next-line no-control-regex -- a Basic username holds no control character or colon
    username: z.string().min(1).max(256).regex(/^[^\u0000-\u001f\u007f:]+$/),
    secret: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('typed'), value: z.string().min(1).max(MAX_SECRET_LENGTH) }).strict(),
      secretSourceSchema.options[0],
    ]),
  }).strict(),
]);
const MAX_CREATION_GRANTS = 16;
export type GrantRequest = z.infer<typeof grantRequestSchema>;
export const creationGrantsSchema = z.array(z.discriminatedUnion('kind', [
  grantRequestSchema.options[0],
  grantRequestSchema.options[2],
  grantRequestSchema.options[3],
  grantRequestSchema.options[4],
  grantRequestSchema.options[5],
])).max(MAX_CREATION_GRANTS);

export const openDomainRequestSchema = z.object({
  domain: z.string().trim().toLowerCase().pipe(domainSchema),
}).strict();

// The choices about writes from the access dialog: whether an open space asks, and what an "always"
// answer remembers in either mode. The mode and the list of names are set where the space is made.
export const networkWritesRequestSchema = z.object({
  writes: z.enum(['ask', 'allow']).optional(),
  writesScope: z.enum(['path', 'host']).optional(),
}).strict().refine((value) => value.writes !== undefined || value.writesScope !== undefined);

// What the access dialog may change about a space's environment source. The kind, the location and
// the delivery are what the space was made with.
export const environmentChangeSchema = z.object({
  memory: z.enum(['off', 'read', 'write']).optional(),
  ref: z.string().trim().max(256).optional(),
  optIns: environmentOptInsSchema.optional(),
}).strict();

// The reviewed import of a version 1 memory file: a preview, or a confirmation of the chosen ids.
export const memoryImportSchema = z.object({
  confirm: z.boolean().default(false),
  memoryIds: z.array(z.string().trim().min(1).max(128)).max(2_000).nullable().default(null),
}).strict();

// A method the user approves for one destination, from a blocked attempt in the journal.
export const writeAccessRequestSchema = z.object({
  host: z.string().trim().toLowerCase().pipe(domainSchema),
  methods: z.array(z.enum(WRITABLE_METHODS)).min(1).max(WRITABLE_METHODS.length),
  path: writePathSchema.optional(),
}).strict();

// A denial, and the empty list that clears one: the dialog takes the host back to asking.
export const deniedWritesRequestSchema = z.object({
  host: z.string().trim().toLowerCase().pipe(domainSchema),
  methods: z.array(z.enum(WRITABLE_METHODS)).max(WRITABLE_METHODS.length),
  path: writePathSchema.optional(),
}).strict();

// The user's answer for one write that is waiting: the id the gatekeeper gave it, whether it goes
// out, and whether the answer stands. A refusal stands unless `remember` is false; an approval only
// when it is true. Nothing else: the destination and the scope come from the gatekeeper and the
// record, never from the app. A standing approval also names the write the prompt showed, so an
// id the gatekeeper gave again after a restart never approves a different write.
export const approvalDecisionSchema = z.object({
  requestId: z.number().int().positive(),
  allowed: z.boolean(),
  remember: z.boolean().optional(),
  shown: z.object({ host: z.string(), method: z.string(), path: z.string().optional() }).strict().optional(),
}).strict().refine((value) => !(value.allowed && value.remember === true) || value.shown !== undefined);

export const applyRequestSchema = z.discriminatedUnion('as', [
  z.object({ as: z.literal('branch'), branch: z.string(), removeAfterwards: z.boolean().default(false) }),
  z.object({ as: z.literal('changes'), removeAfterwards: z.boolean().default(false) }),
]);
