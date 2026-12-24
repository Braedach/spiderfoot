import { describe, it, expect } from 'vitest';
import type { Module } from '../../lib/api';
import { isCredentialOption, moduleCredentialStatus, moduleHasCredential, moduleNeedsKey } from '../../lib/settingsMeta';

describe('credential options get a masked key box on the Modules page', () => {
  it.each(['api_key', 'dqs_key', 'apikey', 'token', 'client_secret', 'password'])('%s is a credential', (k) => {
    expect(isCredentialOption(k)).toBe(true);
  });
  it.each(['cacheperiod', 'checkaffiliates', 'netblocklookup', 'maxnetblock', 'include_facebook'])('%s is not', (k) => {
    expect(isCredentialOption(k)).toBe(false);
  });
  it('whether a module has a key, and its status, come from the key options its type declares', () => {
    const typed = (need: 'none' | 'optional' | 'required', options: string[]) =>
      ({ type: { key: { need, options } } }) as unknown as Module;
    expect(moduleHasCredential(typed('optional', ['dqs_key']))).toBe(true);
    expect(moduleHasCredential(typed('none', []))).toBe(false);
    expect(moduleHasCredential(undefined)).toBe(false);
    expect(moduleNeedsKey(typed('required', ['api_key']))).toBe(true);
    expect(moduleNeedsKey(typed('optional', ['dqs_key']))).toBe(false);   // runs without one
    expect(moduleNeedsKey(undefined)).toBe(false);
    const m = typed('required', ['api_key']);
    expect(moduleCredentialStatus({ ...m, opts: { api_key: '', password_like: 'x' } })).toBe('missing');
    expect(moduleCredentialStatus({ ...m, opts: { api_key: 'k' } })).toBe('configured');
    expect(moduleCredentialStatus({ ...typed('none', []), opts: { remote_password: 'x' } })).toBe('none');
  });
});

describe('options for services the stack does not run', () => {
  it('are in a group the Settings page does not show', async () => {
    const { GLOBAL_GROUPS, metaForGlobalKey } = await import('../../lib/settingsMeta');
    for (const key of ['_minio_enabled', '_minio_secret_key', '_es_host', '_vector_enabled', '_vector_endpoint',
      '_embedding_provider', '_reranker_top_k', '_qdrant_host', '_vcorr_enabled']) {
      const group = metaForGlobalKey(key).group;
      expect(group).toBe('unused');
      expect(GLOBAL_GROUPS[group].hideFromSettingsSidebar).toBe(true);
    }
  });
});
