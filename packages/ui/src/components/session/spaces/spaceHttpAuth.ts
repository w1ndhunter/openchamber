/** The fields of a protected site's grant, as the access dialog asks them. */

import { isDomainName } from '@/lib/spaces/space-access';

export type SpaceHttpAuthDraft = {
  host: string;
  username: string;
  source: 'env' | 'typed';
  envName: string;
  value: string;
};

export const emptySpaceHttpAuthDraft = (): SpaceHttpAuthDraft => ({
  host: '',
  username: '',
  source: 'env',
  envName: 'ATLASSIAN_API_TOKEN',
  value: '',
});

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;

export const isSpaceHttpAuthDraftComplete = (draft: SpaceHttpAuthDraft): boolean =>
  isDomainName(draft.host.trim().toLowerCase())
  && draft.username.trim() !== ''
  && !draft.username.includes(':')
  && (draft.source === 'env' ? ENV_NAME.test(draft.envName.trim()) : draft.value.trim() !== '');
