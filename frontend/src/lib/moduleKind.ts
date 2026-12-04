// How a module behaves, from the metadata every module declares: its use cases (`group`) and flags (`labels`).
import type { Module } from './api';

export type ModuleKind = 'passive' | 'active' | 'invasive' | 'storage';

export const KIND_TEXT: Record<ModuleKind, { label: string; desc: string }> = {
  passive: {
    label: 'Passive',
    desc: 'Asks third-party sources (search engines, registries, breach and threat feeds) about the target. Never contacts the target itself.',
  },
  active: {
    label: 'Active',
    desc: "Contacts the target directly (DNS lookups to its servers, fetching its web pages, reading its certificates) in the way an ordinary visitor would. The target can see it in its logs.",
  },
  invasive: {
    label: 'Invasive',
    desc: 'Probes the target the way an attacker would (port scans, vulnerability and injection tests). Only run it against systems you are authorised to test.',
  },
  storage: {
    label: 'Storage',
    desc: "Saves a scan's results. It collects nothing and always runs.",
  },
};

export interface ModuleTrait {
  key: string;
  label: string;
  desc: string;
}

const TRAITS: Record<string, Omit<ModuleTrait, 'key'>> = {
  apikey: { label: 'Needs a key', desc: 'Skipped until its API key is saved on the Modules page.' },
  tool: { label: 'External tool', desc: 'Runs a program installed in the scan worker image.' },
  slow: { label: 'Slow', desc: 'Can take a long time on a large target.' },
  tor: { label: 'Uses Tor', desc: 'Reaches .onion sites through sf-tor; needs Tor turned on in Settings.' },
  errorprone: { label: 'Error-prone', desc: 'Its source is often unreliable; expect gaps or failures.' },
  interactive: { label: 'Interactive', desc: 'Needs input while it runs.' },
};

function flagsOf(m: Module): string[] {
  return (m.labels ?? m.flags ?? []).map((f) => f.toLowerCase());
}

export function moduleKind(m: Module): ModuleKind {
  if (m.name.startsWith('sfp__stor')) return 'storage';
  if (flagsOf(m).includes('invasive')) return 'invasive';
  if ((m.group ?? []).includes('Passive')) return 'passive';
  return 'active';
}

/** The flags worth telling a person about, in a fixed order ("invasive" is shown as the kind instead). */
export function moduleTraits(m: Module): ModuleTrait[] {
  const flags = new Set(flagsOf(m));
  return Object.entries(TRAITS)
    .filter(([key]) => flags.has(key))
    .map(([key, t]) => ({ key, ...t }));
}

export function moduleNeedsKey(m: Module): boolean {
  return flagsOf(m).includes('apikey');
}

/** The program an external-tool module runs, and the third-party website a module asks, when its metadata says. */
export function moduleSource(m: Module): { tool?: string; website?: string } {
  const meta = (m.meta ?? {}) as Record<string, unknown>;
  const tool = (meta.toolDetails as { name?: string } | undefined)?.name;
  const website = (meta.dataSource as { website?: string } | undefined)?.website;
  return {
    tool: typeof tool === 'string' && tool ? tool : undefined,
    website: typeof website === 'string' && /^https?:\/\//.test(website) ? website : undefined,
  };
}
