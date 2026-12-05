import { describe, expect, it } from 'vitest';
import type { Module, ModuleTypeInfo } from '../../lib/api';
import { moduleKind, moduleNeedsKey, moduleReach, moduleSource, moduleTraits } from '../../lib/moduleKind';

const TYPE: ModuleTypeInfo = {
  kind: 'Passive', category: 'Search Engines', contacts: ['third_party'], reach: 'public', invasive: false,
  key: { need: 'none', options: [] }, speed: 'normal', network: 'direct', reliability: 'normal', results: 'general',
  service: { name: 'Example', website: 'https://search.example.com/', reach_out: 'one', cost: 'free_with_key' }, tool: null,
};
const mod = (t: Partial<ModuleTypeInfo> | null, m: Partial<Module> = {}): Module =>
  ({ name: 'sfp_x', type: t === null ? null : { ...TYPE, ...t }, ...m });

describe('moduleKind', () => {
  it('is the kind the type declares', () => {
    expect(moduleKind(mod({}))).toBe('passive');
    expect(moduleKind(mod({ kind: 'Active' }))).toBe('active');
    expect(moduleKind(mod({ kind: 'Invasive' }))).toBe('invasive');
    expect(moduleKind(mod({ kind: 'Storage' }))).toBe('storage');
  });
  it('without a type, assumes the module may touch the target', () => {
    expect(moduleKind(mod(null, { group: ['Passive'] }))).toBe('active');
  });
});

describe('moduleTraits, moduleSource and moduleReach', () => {
  it('lists the traits worth showing, in order', () => {
    const m = mod({ key: { need: 'required', options: ['api_key'] }, tool: 'nmap', speed: 'slow', invasive: true });
    expect(moduleTraits(m).map((t) => t.key)).toEqual(['apikey', 'tool', 'slow']);
    expect(moduleNeedsKey(m)).toBe(true);
    expect(moduleNeedsKey(mod({ key: { need: 'optional', options: ['api_key'] } }))).toBe(false);
    expect(moduleTraits(mod({ key: { need: 'optional', options: ['api_key'] } })).map((t) => t.key)).toEqual(['optionalkey']);
  });
  it('reads the tool, the service, its cost and only an http(s) website', () => {
    expect(moduleSource(mod({ tool: 'Nmap' }))).toEqual({
      tool: 'Nmap', website: 'https://search.example.com/', service: 'Example', cost: 'Free with a key', manySites: false,
    });
    expect(moduleSource(mod({ service: { ...TYPE.service!, website: 'javascript:alert(1)' } })).website).toBeUndefined();
    expect(moduleReach(mod({ reach: 'internal' }))).toBe('internal');
  });
});
