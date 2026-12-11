/**
 * A Basic credential the network filter adds for one exact host. The value goes to the
 * gatekeeper only: the space sends its own requests without an Authorization header, and the
 * agent can never read the credential. A host variable is re-read at every start; a typed key
 * must be entered again after a restart.
 */

import React from 'react';

import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useI18n } from '@/lib/i18n';
import type { SpaceHttpAuthDraft } from './spaceHttpAuth';

export const SpaceHttpAuthFields: React.FC<{
  value: SpaceHttpAuthDraft;
  onChange: (change: Partial<SpaceHttpAuthDraft>) => void;
}> = ({ value, onChange }) => {
  const { t } = useI18n();
  return (
    <div className="space-y-1.5">
      <Input
        value={value.host}
        onChange={(event) => onChange({ host: event.target.value })}
        placeholder={t('spaces.access.http.hostPlaceholder')}
        aria-label={t('spaces.access.http.hostPlaceholder')}
        className="w-full font-mono"
        spellCheck={false}
      />
      <Input
        value={value.username}
        onChange={(event) => onChange({ username: event.target.value })}
        placeholder={t('spaces.access.http.usernamePlaceholder')}
        aria-label={t('spaces.access.http.usernamePlaceholder')}
        className="w-full"
        autoComplete="username"
        spellCheck={false}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Select<SpaceHttpAuthDraft['source']> value={value.source} onValueChange={(source) => onChange({ source })}>
          <SelectTrigger className="w-fit" aria-label={t('spaces.access.http.source')}>
            <SelectValue>{t(value.source === 'env' ? 'spaces.create.access.fromEnv' : 'spaces.create.access.typed')}</SelectValue>
          </SelectTrigger>
          <SelectContent portalToBody>
            <SelectItem value="env">{t('spaces.create.access.fromEnv')}</SelectItem>
            <SelectItem value="typed">{t('spaces.create.access.typed')}</SelectItem>
          </SelectContent>
        </Select>
        {value.source === 'env' ? (
          <Input
            value={value.envName}
            onChange={(event) => onChange({ envName: event.target.value })}
            aria-label={t('spaces.create.access.fromEnv')}
            className="min-w-40 flex-1 font-mono"
            spellCheck={false}
          />
        ) : (
          <Input
            type="password"
            autoComplete="off"
            value={value.value}
            onChange={(event) => onChange({ value: event.target.value })}
            aria-label={t('spaces.create.access.typed')}
            className="min-w-40 flex-1"
          />
        )}
      </div>
      <p className="typography-meta text-muted-foreground">
        {t(value.source === 'env' ? 'spaces.create.access.envComesBack' : 'spaces.create.access.typedNotKept')}
      </p>
      <p className="typography-meta text-muted-foreground">{t('spaces.access.http.networkNote')}</p>
    </div>
  );
};
