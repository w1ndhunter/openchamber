import { describe, expect, test } from 'bun:test';

import { emptySpaceHttpAuthDraft, isSpaceHttpAuthDraftComplete } from './spaceHttpAuth';

describe('the protected site draft', () => {
  test('needs an exact host, an account without a colon, and a secret', () => {
    const draft = { ...emptySpaceHttpAuthDraft(), host: 'jiradg.atlassian.net', username: 'person@example.com' };
    expect(isSpaceHttpAuthDraftComplete(draft)).toBe(true);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, host: ' jira.example.com ' })).toBe(true);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, host: '192.0.2.1' })).toBe(false);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, host: 'jira.example.com:8443' })).toBe(false);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, username: '' })).toBe(false);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, username: 'a:b' })).toBe(false);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, envName: 'not a name' })).toBe(false);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, source: 'typed', value: '   ' })).toBe(false);
    expect(isSpaceHttpAuthDraftComplete({ ...draft, source: 'typed', value: 'token' })).toBe(true);
  });
});
