import { describe, it, expect } from 'vitest';
import { isCredentialOption, moduleHasCredential } from '../../lib/settingsMeta';

describe('credential options get a masked key box on the Modules page', () => {
  it.each(['api_key', 'dqs_key', 'apikey', 'token', 'client_secret', 'password'])('%s is a credential', (k) => {
    expect(isCredentialOption(k)).toBe(true);
  });
  it.each(['cacheperiod', 'checkaffiliates', 'netblocklookup', 'maxnetblock', 'include_facebook'])('%s is not', (k) => {
    expect(isCredentialOption(k)).toBe(false);
  });
  it('a module with only a dqs_key (Spamhaus) or api_key (ThreatFox) counts as having a credential', () => {
    expect(moduleHasCredential({ dqs_key: '', netblocklookup: true })).toBe(true);
    expect(moduleHasCredential({ api_key: '', checkaffiliates: true })).toBe(true);
    expect(moduleHasCredential({ checkaffiliates: true })).toBe(false);
  });
});

describe('options for services the stack does not run', () => {
  it('are in a group the Settings page does not show', async () => {
    const { GLOBAL_GROUPS, metaForGlobalKey } = await import('../../lib/settingsMeta');
    for (const key of ['_minio_enabled', '_minio_secret_key', '_es_host', '_vector_enabled', '_vector_endpoint']) {
      const group = metaForGlobalKey(key).group;
      expect(group).toBe('unused');
      expect(GLOBAL_GROUPS[group].hideFromSettingsSidebar).toBe(true);
    }
    expect(metaForGlobalKey('_qdrant_host').group).toBe('vector');
  });
});
