import crypto from 'node:crypto';

import { transferValue } from './code-transfer.js';
import { SpaceError } from './errors.js';
import { headerOfProvider, windowUpstreamOf } from './host-providers.js';
import { spaceWindowUrl } from './layout.js';
import { errorSummary, environmentConfigOf, grantProvider, pause, REPAIR_BUSY_ATTEMPTS, REPAIR_BUSY_PAUSE_MS } from './journey-helpers.js';
import { grantRequestSchema } from './journey-requests.js';
import { isProviderKnownByName, isSecretString } from './model-grants.js';
import { LOGIN_PROVIDERS, loginEndOf, loginEnded, loginGrantOf } from './space-opencode.js';
import type { z } from 'zod';
import type { StoredLogin } from '../opencode/auth.js';
import type { createGatekeeperChannel, GatekeeperGrant, WriteRule } from './gatekeeper-channel.js';
import type { createHostProviders } from './host-providers.js';
import type { createModelGrants } from './model-grants.js';
import type { createSpaceOpenCode } from './space-opencode.js';
import type { createSpaceServerChannel } from './space-server.js';
import type { JourneyFailure } from './journey-helpers.js';
import type { SpaceGrant as Grant, createSpaceRecords } from './space-records.js';

type CustomDefinition = NonNullable<Awaited<ReturnType<ReturnType<typeof createHostProviders>['read']>>>;
type LoginGrant = Extract<Grant, { kind: 'login' }>;

interface JourneyGrantsOptions {
  gatekeeper: ReturnType<typeof createGatekeeperChannel>;
  records: ReturnType<typeof createSpaceRecords>;
  spaceOpenCode: ReturnType<typeof createSpaceOpenCode>;
  serverInside: ReturnType<typeof createSpaceServerChannel>;
  hostProviders: ReturnType<typeof createHostProviders>;
  modelGrants: ReturnType<typeof createModelGrants>;
  readHostSecret: (name: string) => unknown;
  readHostLogin: (provider: string) => Promise<StoredLogin | null>;
  loginWindowOf: typeof loginGrantOf;
  now: () => Date;
  logger: Pick<Console, 'warn'> & Partial<Pick<Console, 'info'>>;
  busy: ReadonlySet<string>;
  creationAccessFailures: Map<string, (JourneyFailure & { provider: string })[]>;
  exclusive: <Result>(spaceId: string, work: () => Promise<Result>) => Promise<Result>;
  requireNotPending: (spaceId: string) => void;
  requireListed: (spaceId: string) => Promise<{ id: string; state: string }>;
  listAll: () => Promise<{ spaces: ReadonlyArray<{ id: string; state: string }> }>;
  onSpacesChanged: () => void;
}

export function createJourneyGrants({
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
}: JourneyGrantsOptions) {
  // Login rows being written again after a start, by space id; a grant waits for one, see "Grants".
  const rowRepairs = new Map<string, Promise<void>>();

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

  const readAccess = async (space: { id: string; state: string }, grants: Grant[]) => {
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

  return {
    describeGrant, customDefinitionsOf, rewriteProviderConfig, restoreGrants, repairLoginRowInBackground,
    readHostLogins, readHostCustomProviders, sayLogin, restoreLostGrants, readAccess, grantAccess, giveGrant,
  };
}
