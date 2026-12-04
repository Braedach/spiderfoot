import { describe, expect, it } from 'vitest';
import type { Module } from '../../lib/api';
import { moduleKind, moduleNeedsKey, moduleSource, moduleTraits } from '../../lib/moduleKind';

const mod = (m: Partial<Module>): Module => ({ name: 'sfp_x', ...m });

describe('moduleKind', () => {
  it('passive when the module declares the Passive use case', () => {
    expect(moduleKind(mod({ group: ['Footprint', 'Investigate', 'Passive'], labels: ['apikey'] }))).toBe('passive');
  });
  it('active when it is not passive and not invasive', () => {
    expect(moduleKind(mod({ group: ['Footprint', 'Investigate'], labels: ['tool'] }))).toBe('active');
  });
  it('invasive wins over everything else', () => {
    expect(moduleKind(mod({ group: ['Passive'], labels: ['slow', 'invasive'] }))).toBe('invasive');
  });
  it('storage modules are storage', () => {
    expect(moduleKind(mod({ name: 'sfp__stor_db', group: ['Passive'] }))).toBe('storage');
  });
});

describe('moduleTraits and moduleSource', () => {
  it('lists the flags worth showing, in order, and not invasive', () => {
    const m = mod({ labels: ['slow', 'invasive', 'tool', 'apikey'] });
    expect(moduleTraits(m).map((t) => t.key)).toEqual(['apikey', 'tool', 'slow']);
    expect(moduleNeedsKey(m)).toBe(true);
  });
  it('reads the tool name and only an http(s) website from the metadata', () => {
    expect(moduleSource(mod({ meta: { toolDetails: { name: 'Nmap' }, dataSource: { website: 'https://nmap.org/' } } }))).toEqual({
      tool: 'Nmap',
      website: 'https://nmap.org/',
    });
    expect(moduleSource(mod({ meta: { dataSource: { website: 'javascript:alert(1)' } } })).website).toBeUndefined();
  });
});
