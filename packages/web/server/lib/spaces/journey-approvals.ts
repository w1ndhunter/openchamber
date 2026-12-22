import { SpaceError } from './errors.js';
import { approvalDecisionSchema, deniedWritesRequestSchema, networkWritesRequestSchema, writeAccessRequestSchema } from './journey-requests.js';
import { errorSummary, pause, sameWriteEntries, withoutMethods } from './journey-helpers.js';
import { WRITABLE_METHODS, networkSchema, writeAccessSchema } from './space-records.js';
import type { createGatekeeperChannel, WriteRule } from './gatekeeper-channel.js';
import type { createSpaceRecords } from './space-records.js';

interface JourneyApprovalsOptions {
  gatekeeper: ReturnType<typeof createGatekeeperChannel>;
  records: ReturnType<typeof createSpaceRecords>;
  exclusive: <Result>(spaceId: string, work: () => Promise<Result>) => Promise<Result>;
  requireNotPending: (spaceId: string) => void;
  requireListed: (spaceId: string) => Promise<{ id: string; state: string }>;
  listAll: () => Promise<{ spaces: ReadonlyArray<{ id: string; state: string }> }>;
  announce: (spaceId: string, payload: { type: string; properties: object }) => void;
  logger: Pick<Console, 'warn'> & Partial<Pick<Console, 'info'>>;
  busy: ReadonlySet<string>;
  isClosing: () => boolean;
}

export function createJourneyApprovals({
  gatekeeper,
  records,
  exclusive,
  requireNotPending,
  requireListed,
  listAll,
  announce,
  logger,
  busy,
  isClosing,
}: JourneyApprovalsOptions) {
  const approvalWatches = new Map<string, { stopped: boolean }>();

  /** Ends every watch: the switch going off, or a host replaced as the Docker machine changes. */
  const stopApprovalWatches = () => {
    for (const spaceId of Array.from(approvalWatches.keys())) stopApprovalWatch(spaceId);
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
    if (isClosing()) return;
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
    if (isClosing()) return;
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

  return {
    stopApprovalWatches, stopApprovalWatch, watchApprovals, syncApprovalWatches, watchApprovalsOfRunningSpaces,
    decideWriteApproval, endSpaceTurn, changeWritePolicy, approveWrites, denyWrites, revokeWrites,
  };
}
