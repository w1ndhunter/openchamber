/**
 * The grant dialog of an isolated space (journey step 4): model keys per provider,
 * the domains the space may reach, the writes the user allowed or denied, and the attempts its
 * gatekeeper refused, each opened from here. Every grant goes through the host at once; nothing
 * is saved at the end. A grant cannot be taken back (decision 4), so opened domains show without
 * a remove button; a write decision can, which returns that method to asking.
 *
 * The journal lives in the gatekeeper's memory only: it holds nothing from before the last start,
 * and the dialog says so, so that an empty list never reads as "the agent tried nothing" when the
 * record is simply gone. It is read when the dialog opens and on "Refresh", never polled.
 *
 * Mounted once by the main layout, opened from the space's group and the session header; never in
 * VS Code (decision 16).
 */

import React from 'react';

import { Icon } from '@/components/icon/Icon';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { MobileOverlayPanel } from '@/components/ui/MobileOverlayPanel';
import { ScrollableOverlay } from '@/components/ui/ScrollableOverlay';
import { useI18n, type I18nKey } from '@/lib/i18n';
import { getCurrentIntlLocale } from '@/lib/i18n/intl';
import { blockedAttemptsOf, isDomainName, isWriteMethod, providerAccessOf, type BlockReason } from '@/lib/spaces/space-access';
import { SPACE_LOGIN_ONLY_PROVIDERS } from '@/lib/spaces/model-access';
import { changeSpaceNetwork, grantSpaceAccess, httpGrantOf, httpGrantRequestOf, providerGrantOf, type SpaceEntry, type SpaceWriteMethod, type SpaceWriteScope } from '@/lib/spaces/spaces-api';
import WriteScopeChoice from './WriteScopeChoice';
import { runSpaceAction, spaceMenuActionsOf } from '@/lib/spaces/space-repair';
import { refreshSpacesJourney, useSpacesStore } from '@/lib/spaces/spaces-store';
import { useUIStore } from '@/stores/useUIStore';
import { ModelKeySource } from './ModelKeySource';
import { emptySpaceHttpAuthDraft, isSpaceHttpAuthDraftComplete, type SpaceHttpAuthDraft } from './spaceHttpAuth';
import { SpaceHttpAuthFields } from './SpaceHttpAuthFields';
import { defaultKeySource, isAccessChoiceComplete, modelGrantOf, usableHostLoginOf, useSpaceHostLogins, useSpaceModelProviders, type HostLoginOffer, type KeySourceChoice, type SpaceModelProviderOption } from './spaceModelKeys';
import { failureOfError, spaceFailureText } from './spaceFailureText';
import { SpaceEnvironmentSection } from './SpaceEnvironmentSection';
import { useApproveSpaceWrites, useClearSpaceDenial, useOpenSpaceDomain, useRevokeSpaceWrites, useSpaceJournal } from './spaceNetwork';

const REASON_TEXT = {
  not_on_list: 'spaces.access.reason.notOnList',
  private_address: 'spaces.access.reason.privateAddress',
  unresolved: 'spaces.access.reason.unresolved',
  address_not_name: 'spaces.access.reason.addressNotName',
  port: 'spaces.access.reason.port',
  always_refused: 'spaces.access.reason.alwaysRefused',
  method: 'spaces.access.reason.method',
  too_many: 'spaces.access.reason.tooMany',
  other: 'spaces.access.reason.other',
} satisfies Record<BlockReason, I18nKey>;

const formatJournalTime = (value: string): string => {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const today = new Date().toDateString() === date.toDateString();
  return new Intl.DateTimeFormat(getCurrentIntlLocale(), today ? { timeStyle: 'short' } : { dateStyle: 'medium', timeStyle: 'short' }).format(date);
};

const Section: React.FC<{ title: string; action?: React.ReactNode; children: React.ReactNode }> = ({ title, action, children }) => (
  <section className="space-y-2">
    <div className="flex items-center justify-between gap-2">
      <h3 className="typography-ui-label font-semibold text-foreground">{title}</h3>
      {action}
    </div>
    {children}
  </section>
);

type ModelRowProps = {
  entry: SpaceEntry;
  provider: SpaceModelProviderOption;
  initiallyOpen: boolean;
  logins: ReadonlyMap<string, HostLoginOffer> | null;
  refreshLogins: () => void;
};

const ModelRow: React.FC<ModelRowProps> = ({ entry, provider, initiallyOpen, logins, refreshLogins }) => {
  const { t } = useI18n();
  const access = providerAccessOf(entry, provider.id);
  const grant = providerGrantOf(entry.grants, provider.id);
  const offer = usableHostLoginOf(logins, provider.id);
  const hostLogin = logins?.get(provider.id) ?? null;
  const loginName = offer?.name ?? hostLogin?.name ?? provider.name;
  const [open, setOpen] = React.useState(initiallyOpen);
  const fallbackSource = defaultKeySource(provider, offer);
  const [choice, setChoice] = React.useState<KeySourceChoice>(() => ({
    source: grant?.kind === 'model' ? grant.source.kind : fallbackSource,
    envName: grant?.kind === 'model' && grant.source.kind === 'env' ? grant.source.name : provider.key?.envName ?? '',
    value: '',
  }));
  const touched = React.useRef(false);
  React.useEffect(() => {
    if (touched.current || !provider.key) return;
    setChoice((current) => ({ ...current, source: grant?.kind === 'model' ? grant.source.kind : fallbackSource }));
  }, [fallbackSource, grant, provider.key]);
  const [giving, setGiving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const give = async () => {
    setGiving(true);
    setError(null);
    try {
      const grant = await grantSpaceAccess(entry.id, modelGrantOf(provider, choice));
      useSpacesStore.getState().noteGrantGiven(entry.id, grant);
      await refreshSpacesJourney().catch(() => undefined);
      setOpen(false);
      setChoice((current) => ({ ...current, value: '' }));
    } catch (failure) {
      if (!(failure instanceof Error)) throw failure;
      const refusal = failureOfError(failure);
      if (refusal.code.startsWith('login_')) refreshLogins();
      setError(spaceFailureText(t, refusal, { name: loginName }));
    } finally {
      setGiving(false);
    }
  };

  const state = (() => {
    if (access === 'granted') {
      if (grant?.kind === 'login') return <span className="text-muted-foreground">{t('spaces.access.model.grantedLogin', { name: loginName })}</span>;
      if (grant?.kind === 'custom') return <span className="text-muted-foreground">{t(provider.custom?.hasKey ? 'spaces.access.model.grantedCustom' : 'spaces.access.model.granted')}</span>;
      if (grant?.kind === 'model' && grant.source.kind === 'env') return <span className="text-muted-foreground">{t('spaces.access.model.grantedFromEnv', { name: grant.source.name })}</span>;
      if (grant?.kind === 'model' && grant.source.kind === 'stored') return <span className="text-muted-foreground">{t('spaces.access.model.grantedStored')}</span>;
      return <span className="text-muted-foreground">{t('spaces.access.model.granted')}</span>;
    }
    if (access === 'needs_again') {
      if (grant?.kind !== 'login') return <span className="text-status-warning">{t('spaces.access.model.needsAgain')}</span>;
      if (hostLogin?.state === 'expired') return <span className="text-status-warning">{t('spaces.access.model.loginExpired', { name: loginName })}</span>;
      if (logins !== null && hostLogin === null) return <span className="text-status-warning">{t('spaces.access.model.loginSignedOut', { name: loginName })}</span>;
      return <span className="text-status-warning">{t('spaces.access.model.loginNeedsAgain', { name: loginName })}</span>;
    }
    return <span className="text-muted-foreground">{t('spaces.access.model.none')}</span>;
  })();

  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2">
        <div className="min-w-0 flex-1">
          <div className="typography-ui-label text-foreground">{provider.name}</div>
          <div className="typography-meta break-words">{state}</div>
        </div>
        {!open ? (
          <Button variant="outline" size="xs" className="shrink-0" onClick={() => setOpen(true)} disabled={entry.state !== 'running' || (!provider.key && !offer && !provider.custom) || Boolean(provider.custom?.blocked)}>
            {access === 'granted' ? t(grant?.kind === 'custom' ? 'spaces.access.model.renewCustom' : grant?.kind === 'login' ? 'spaces.access.model.changeLogin' : 'spaces.access.model.change') : t('spaces.access.model.give')}
          </Button>
        ) : null}
      </div>
      {open || provider.custom?.blocked ? (
        <div className="space-y-2 ps-3">
          <ModelKeySource provider={provider} login={offer} choice={choice} onChange={(change) => { touched.current = true; setChoice((current) => ({ ...current, ...change })); }} machine={entry.machine} />
          {error ? <p className="typography-meta text-status-error">{error}</p> : null}
          {open ? <div className="flex gap-2">
            <Button size="xs" onClick={() => void give()} disabled={giving || (!provider.key && !offer && !provider.custom) || !isAccessChoiceComplete(provider, choice)} className="gap-1.5">
              {giving ? <Icon name="loader-4" className="h-3 w-3 animate-spin" /> : null}
              {t(choice.source === 'login' || provider.custom ? 'spaces.access.model.submitLogin' : 'spaces.access.model.submit')}
            </Button>
            <Button variant="ghost" size="xs" onClick={() => { setOpen(false); setError(null); }} disabled={giving}>{t('spaces.create.cancel')}</Button>
          </div> : null}
        </div>
      ) : null}
    </div>
  );
};

const HttpAuthSection: React.FC<{ entry: SpaceEntry }> = ({ entry }) => {
  const { t } = useI18n();
  const [draft, setDraft] = React.useState<SpaceHttpAuthDraft>(emptySpaceHttpAuthDraft);
  const [giving, setGiving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const granted = httpGrantOf(entry.grants);
  const running = entry.state === 'running';

  const give = async () => {
    setGiving(true);
    setError(null);
    try {
      const grant = await grantSpaceAccess(entry.id, httpGrantRequestOf(draft.host, draft.username, draft));
      useSpacesStore.getState().noteGrantGiven(entry.id, grant);
      await refreshSpacesJourney().catch(() => undefined);
      setDraft(emptySpaceHttpAuthDraft());
    } catch (failure) {
      if (!(failure instanceof Error)) throw failure;
      setError(spaceFailureText(t, failureOfError(failure)));
    } finally {
      setGiving(false);
    }
  };

  return (
    <div className="space-y-2">
      <p className="typography-meta text-muted-foreground">{t('spaces.access.http.intro')}</p>
      {entry.grants.filter((grant) => grant.kind === 'http').map((grant) => {
        const needsAgain = entry.needsAccess.includes(grant.id);
        return (
          <div key={grant.id} className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="font-mono typography-meta text-foreground break-all">{grant.host}</div>
              <div className={needsAgain ? 'typography-micro text-status-warning' : 'typography-micro text-muted-foreground'}>
                {needsAgain
                  ? t('spaces.access.http.needsAgain')
                  : grant.source.kind === 'env'
                    ? t('spaces.access.http.grantedFromEnv', { name: grant.source.name })
                    : t('spaces.access.http.granted')}
              </div>
            </div>
          </div>
        );
      })}
      <div className="space-y-2 border-t border-border-subtle pt-2">
        <SpaceHttpAuthFields value={draft} onChange={(change) => { setDraft((current) => ({ ...current, ...change })); setError(null); }} />
        {error ? <p className="typography-meta text-status-error">{error}</p> : null}
        <Button
          size="xs"
          disabled={!running || giving || !isSpaceHttpAuthDraftComplete(draft)}
          onClick={() => void give()}
          className="gap-1.5"
        >
          {giving ? <Icon name="loader-4" className="h-3 w-3 animate-spin" /> : null}
          {granted.has(draft.host.trim().toLowerCase()) ? t('spaces.access.http.replace') : t('spaces.access.http.add')}
        </Button>
      </div>
    </div>
  );
};

const NetworkSection: React.FC<{ entry: SpaceEntry; domains: ReturnType<typeof useOpenSpaceDomain> }> = ({ entry, domains }) => {
  const { t } = useI18n();
  const [input, setInput] = React.useState('');
  const [invalid, setInvalid] = React.useState(false);
  const submit = async () => {
    const domain = input.trim().toLowerCase();
    if (!isDomainName(domain)) {
      setInvalid(true);
      return;
    }
    if (await domains.open(domain)) setInput('');
  };

  if (entry.network === null) return <p className="typography-meta text-muted-foreground">{t('spaces.access.network.unknown')}</p>;
  if (entry.network.mode === 'open') return <p className="typography-meta text-muted-foreground">{t('spaces.access.network.openMode')}</p>;
  return (
    <div className="space-y-1.5">
      {entry.network.domains.length > 0 ? (
        <div className="flex flex-wrap gap-1">
          {entry.network.domains.map((domain) => (
            <span key={domain} className="inline-flex items-center rounded-md bg-[var(--surface-muted)] px-1.5 py-0.5 font-mono typography-meta text-foreground break-all">{domain}</span>
          ))}
        </div>
      ) : <p className="typography-meta text-muted-foreground">{t('spaces.access.network.none')}</p>}
      <div className="flex max-w-sm items-center gap-2">
        <Input
          value={input}
          onChange={(event) => { setInput(event.target.value); setInvalid(false); }}
          onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); void submit(); } }}
          placeholder={t('spaces.create.network.domainPlaceholder')}
          aria-label={t('spaces.create.network.domainPlaceholder')}
          inputSize="compact"
          className="flex-1"
          disabled={entry.state !== 'running'}
        />
        <Button variant="outline" size="sm" onClick={() => void submit()} disabled={entry.state !== 'running' || input.trim() === '' || domains.opening !== null}>
          {t('spaces.access.openDomain')}
        </Button>
      </div>
      {invalid ? <p className="typography-meta text-status-error">{t('spaces.create.network.domainInvalid')}</p> : null}
      {domains.error && domains.error.domain === input.trim().toLowerCase() ? <p className="typography-meta text-status-error">{domains.error.text}</p> : null}
    </div>
  );
};

/** One method a user decided about: a chip that takes the decision back and returns it to asking. */
const DecisionChip: React.FC<{ method: SpaceWriteMethod; kind: 'allowed' | 'denied'; busy: boolean; disabled: boolean; title: string; onClick: () => void }> = ({ method, kind, busy, disabled, title, onClick }) => (
  <button
    type="button"
    className="oc-tile-inset inline-flex min-h-8 items-center gap-1 rounded-full px-2.5 font-mono typography-micro text-foreground transition-colors hover:bg-interactive-hover focus-visible:bg-interactive-hover disabled:pointer-events-none disabled:opacity-60"
    title={title}
    aria-label={title}
    disabled={disabled}
    onClick={onClick}
  >
    {method}
    <span className="inline-flex size-3 shrink-0 items-center justify-center" aria-hidden="true">
      {busy ? <Icon name="loader-4" className="h-3 w-3 animate-spin" /> : <span className={kind === 'denied' ? 'text-muted-foreground' : undefined}>{kind === 'denied' ? '↺' : '×'}</span>}
    </span>
  </button>
);

/**
 * The user's standing answers about writes, kept in the record and not in the journal, so they
 * stay visible and reversible after a stop, a restart or an eviction. One row per destination:
 * allowed methods go out, denied ones are refused, and taking either back returns it to asking.
 */
const WritesSection: React.FC<{ entry: SpaceEntry; revokes: ReturnType<typeof useRevokeSpaceWrites>; denials: ReturnType<typeof useClearSpaceDenial> }> = ({ entry, revokes, denials }) => {
  const { t } = useI18n();
  const [changingScope, setChangingScope] = React.useState(false);
  const [scopeError, setScopeError] = React.useState<string | null>(null);
  const hosts = [...new Set([...entry.writeAccess, ...entry.deniedWrites].map((rule) => rule.host))].sort();
  const changeScope = async (writesScope: SpaceWriteScope) => {
    setChangingScope(true);
    setScopeError(null);
    try {
      await changeSpaceNetwork(entry.id, { writesScope });
      await refreshSpacesJourney().catch(() => undefined);
    } catch (failure) {
      if (!(failure instanceof Error)) throw failure;
      setScopeError(spaceFailureText(t, failureOfError(failure)));
    } finally {
      setChangingScope(false);
    }
  };
  return (
    <div className="space-y-2">
      {entry.network ? <WriteScopeChoice value={entry.network.writesScope} onChange={(scope) => void changeScope(scope)} disabled={changingScope} /> : null}
      {scopeError ? <p className="typography-meta text-status-error">{scopeError}</p> : null}
      <p className="typography-meta text-muted-foreground">{t('spaces.access.writes.intro')}</p>
      {hosts.length === 0 ? <p className="typography-meta text-muted-foreground">{t('spaces.access.writes.empty')}</p> : (
        <ul className="space-y-2">
          {hosts.map((host) => {
            // A host-wide entry and each exact-path entry are independent answers, in both lists.
            const rows = ['allowed', 'denied'] as const;
            return (
              <li key={host} className="space-y-1">
                <div className="font-mono typography-meta text-foreground break-all">{host}</div>
                {rows.flatMap((kind) => {
                  const list = kind === 'allowed' ? entry.writeAccess : entry.deniedWrites;
                  return list.filter((rule) => rule.host === host).sort((left, right) => (left.path ?? '').localeCompare(right.path ?? '')).map((rule) => {
                    const path = rule.path;
                    const keyOf = (method: string) => `${host}:${path ?? ''}:${method}`;
                    return (
                      <div key={`${kind}:${path ?? ''}`} className="flex flex-wrap items-center gap-1.5">
                        <span className="typography-micro text-muted-foreground">
                          {path ? <span dir="ltr" className="font-mono text-foreground">{path}</span> : t(kind === 'allowed' ? 'spaces.access.blocked.opened' : 'spaces.access.writes.denied')}
                        </span>
                        {rule.methods.map((method) => (
                          <DecisionChip
                            key={`${kind}:${method}`}
                            method={method}
                            kind={kind}
                            busy={kind === 'allowed' ? revokes.revoking === keyOf(method) : denials.clearing === keyOf(method)}
                            disabled={kind === 'allowed' ? revokes.revoking !== null : denials.clearing !== null}
                            title={t(kind === 'allowed' ? 'spaces.access.writes.revokeMethod' : 'spaces.access.writes.clearDenial', { method })}
                            onClick={() => void (kind === 'allowed' ? revokes.revoke(host, method, path) : denials.clear(host, method, rule.methods.filter((kept) => kept !== method), path))}
                          />
                        ))}
                        {(kind === 'allowed' ? revokes.error : denials.error)?.key.startsWith(`${host}:${path ?? ''}:`) ? (
                          <span className="typography-micro text-status-error">{(kind === 'allowed' ? revokes.error : denials.error)?.text}</span>
                        ) : null}
                      </div>
                    );
                  });
                })}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
};

const BlockedSection: React.FC<{ entry: SpaceEntry; journal: ReturnType<typeof useSpaceJournal>; domains: ReturnType<typeof useOpenSpaceDomain>; writes: ReturnType<typeof useApproveSpaceWrites> }> = ({ entry, journal, domains, writes }) => {
  const { t } = useI18n();
  if (entry.state !== 'running') return <p className="typography-meta text-muted-foreground">{t('spaces.access.blocked.stopped')}</p>;
  if (journal.state.kind === 'loading') return <p className="typography-meta text-muted-foreground">{t('spaces.access.blocked.loading')}</p>;
  if (journal.state.kind === 'failed') return <p className="typography-meta text-status-error">{spaceFailureText(t, journal.state.failure)}</p>;

  const { records, dropped, since } = journal.state.journal;
  const attempts = blockedAttemptsOf(records);
  const allowlist = entry.network?.mode === 'allowlist' ? entry.network.domains : null;
  const start = formatJournalTime(since);
  return (
    <div className="space-y-2">
      <p className="typography-meta text-muted-foreground">
        {attempts.length === 0 && dropped === 0 ? t('spaces.access.blocked.empty', { time: start }) : t('spaces.access.blocked.since', { time: start })}
        {dropped === 1 ? ` ${t('spaces.access.blocked.droppedSingle')}` : dropped > 1 ? ` ${t('spaces.access.blocked.droppedPlural', { count: dropped })}` : null}
      </p>
      {attempts.length > 0 ? (
        <ul className="space-y-2">
          {attempts.map((attempt) => {
            const opened = allowlist?.includes(attempt.host) ?? false;
            const canOpen = attempt.reason === 'not_on_list' && allowlist !== null && isDomainName(attempt.host);
            const method = attempt.reason === 'method' && isWriteMethod(attempt.method) ? attempt.method : null;
            const approved = method !== null && entry.writeAccess.some((entryAccess) => entryAccess.host === attempt.host && entryAccess.methods.includes(method));
            const writeKey = method === null ? null : `${attempt.host}:${method}`;
            const last = formatJournalTime(attempt.last);
            return (
              <li key={`${attempt.reason}:${attempt.host}:${attempt.port}:${attempt.method}`} className="flex items-start gap-2">
                <div className="min-w-0 flex-1">
                  {attempt.host === ''
                    ? <div className="typography-meta text-foreground">{t('spaces.access.blocked.unreadableHost')}</div>
                    : <div className="font-mono typography-meta text-foreground break-all">{attempt.reason === 'port' ? `${attempt.host}:${attempt.port}` : attempt.host}</div>}
                  <div className="typography-micro text-muted-foreground">
                    {method ? `${method} · ` : null}
                    {t(REASON_TEXT[attempt.reason], { port: attempt.port })}
                    {' · '}
                    {attempt.count === 1 ? t('spaces.access.blocked.countSingle', { time: last }) : t('spaces.access.blocked.countPlural', { count: attempt.count, time: last })}
                  </div>
                  {domains.error?.domain === attempt.host ? <div className="typography-micro text-status-error">{domains.error.text}</div> : null}
                  {writeKey !== null && writes.error?.key === writeKey ? <div className="typography-micro text-status-error">{writes.error.text}</div> : null}
                </div>
                {canOpen ? (
                  opened
                    ? <span className="shrink-0 typography-micro text-muted-foreground">{t('spaces.access.blocked.opened')}</span>
                    : (
                      <Button variant="outline" size="xs" className="shrink-0 gap-1" disabled={domains.opening !== null} onClick={() => void domains.open(attempt.host)}>
                        {domains.opening === attempt.host ? <Icon name="loader-4" className="h-3 w-3 animate-spin" /> : null}
                        {t('spaces.access.openDomain')}
                      </Button>
                    )
                ) : null}
                {method !== null ? (
                  approved
                    ? <span className="shrink-0 typography-micro text-muted-foreground">{t('spaces.access.blocked.approved')}</span>
                    : (
                      <Button variant="outline" size="xs" className="shrink-0 gap-1" disabled={writes.approving !== null} onClick={() => void writes.approve(attempt.host, method)}>
                        {writes.approving === writeKey ? <Icon name="loader-4" className="h-3 w-3 animate-spin" /> : null}
                        {t('spaces.access.allowMethod', { method })}
                      </Button>
                    )
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
};

const StoppedNotice: React.FC<{ spaceId: string }> = ({ spaceId }) => {
  const { t } = useI18n();
  const action = useSpacesStore((state) => state.actions.get(spaceId));
  const canStart = useSpacesStore((state) => spaceMenuActionsOf(state.journey?.get(spaceId)).includes('start'));
  const starting = action?.kind === 'running';
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between gap-3">
        <p className="typography-meta text-status-warning">{t('spaces.access.notRunning')}</p>
        {canStart ? (
          <Button variant="outline" size="xs" className="shrink-0" disabled={starting} onClick={() => void runSpaceAction(spaceId, 'start')}>
            {starting ? t('spaces.group.busy.start') : t('spaces.actions.start')}
          </Button>
        ) : null}
      </div>
      {action?.kind === 'failed' && action.action === 'start' ? (
        <p className="typography-meta text-status-error">{t('spaces.group.actionFailed.start', { reason: spaceFailureText(t, action.failure) })}</p>
      ) : null}
    </div>
  );
};

const SpaceAccessBody: React.FC<{ entry: SpaceEntry; focusProviderId: string | null }> = ({ entry, focusProviderId }) => {
  const { t } = useI18n();
  const hostLogins = useSpaceHostLogins(true);
  const loginOnly = SPACE_LOGIN_ONLY_PROVIDERS.filter((id) => hostLogins.logins?.has(id) || entry.grants.some((grant) => grant.kind === 'login' && grant.provider === id));
  const providers = useSpaceModelProviders(entry.projectDirectory, loginOnly);
  const running = entry.state === 'running';
  const journal = useSpaceJournal(entry.id, running);
  const domains = useOpenSpaceDomain(entry.id);
  const writes = useApproveSpaceWrites(entry.id);
  const revokes = useRevokeSpaceWrites(entry.id);
  const denials = useClearSpaceDenial(entry.id);
  return (
    <div className="space-y-5 pe-3">
      <p className="typography-meta text-muted-foreground">{t('spaces.access.intro')}</p>
      {!running ? <StoppedNotice spaceId={entry.id} /> : null}
      <Section title={t('spaces.create.environment.label')}>
        <SpaceEnvironmentSection entry={entry} />
      </Section>
      <Section title={t('spaces.access.models.label')}>
        {providers.length === 0 ? <p className="typography-meta text-muted-foreground">{t('spaces.create.access.noneAvailable')}</p> : (
          <div className="space-y-3">
            {providers.map((provider) => (
              <ModelRow key={provider.id} entry={entry} provider={provider} initiallyOpen={running && provider.id === focusProviderId} logins={hostLogins.logins} refreshLogins={hostLogins.refresh} />
            ))}
          </div>
        )}
      </Section>
      <Section title={t('spaces.access.http.label')}>
        <HttpAuthSection entry={entry} />
      </Section>
      <Section title={t('spaces.access.network.label')}>
        <NetworkSection entry={entry} domains={domains} />
      </Section>
      <Section title={t('spaces.access.writes.label')}>
        <WritesSection entry={entry} revokes={revokes} denials={denials} />
      </Section>
      <Section
        title={t('spaces.access.blocked.label')}
        action={running ? (
          <Button variant="ghost" size="xs" className="gap-1" onClick={journal.refresh} disabled={journal.state.kind === 'loading'}>
            <Icon name="refresh" className="h-3 w-3" />
            {t('spaces.access.blocked.refresh')}
          </Button>
        ) : null}
      >
        <BlockedSection entry={entry} journal={journal} domains={domains} writes={writes} />
      </Section>
    </div>
  );
};

export const SpaceAccessDialog: React.FC = () => {
  const { t } = useI18n();
  const isMobile = useUIStore((state) => state.isMobile);
  const target = useSpacesStore((state) => state.accessDialog);
  const entry = useSpacesStore((state) => (target ? state.journey?.get(target.spaceId) : undefined));
  const close = () => useSpacesStore.getState().closeAccessDialog();
  const open = target !== null;
  const [readError, setReadError] = React.useState<string | null>(null);

  const missing = target !== null && entry === undefined;
  React.useEffect(() => {
    if (!missing) return;
    setReadError(null);
    const spaceId = target?.spaceId;
    refreshSpacesJourney().then(
      () => { if (spaceId && !useSpacesStore.getState().journey?.get(spaceId)) setReadError(t('spaces.access.gone')); },
      (error: Error) => setReadError(spaceFailureText(t, failureOfError(error))),
    );
  }, [missing, t, target?.spaceId]);

  const title = entry ? t('spaces.access.title', { name: entry.name }) : t('spaces.group.access.give');
  const body = !target ? null : entry
    ? <SpaceAccessBody key={`${target.spaceId}:${target.providerId ?? ''}`} entry={entry} focusProviderId={target.providerId} />
    : <p className={readError ? 'typography-meta text-status-error' : 'typography-meta text-muted-foreground'}>{readError ?? t('spaces.access.loading')}</p>;
  const footer = (
    <div className="flex w-full justify-end">
      <Button variant="outline" size="sm" onClick={close}>{t('spaces.access.close')}</Button>
    </div>
  );

  if (isMobile) {
    return (
      <MobileOverlayPanel open={open} title={title} onClose={close} footer={footer}>
        <div className="px-3 pb-4 pt-1">{body}</div>
      </MobileOverlayPanel>
    );
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) close(); }}>
      <DialogContent className="flex max-h-[80vh] max-w-lg flex-col">
        <DialogHeader>
          <DialogTitle className="flex min-w-0 items-center gap-2">
            <Icon name="key" className="h-5 w-5 shrink-0" />
            <span className="min-w-0 truncate">{title}</span>
          </DialogTitle>
        </DialogHeader>
        <ScrollableOverlay outerClassName="mt-2 flex-1" disableHorizontal>{body}</ScrollableOverlay>
        <DialogFooter className="mt-1">{footer}</DialogFooter>
      </DialogContent>
    </Dialog>
  );
};
