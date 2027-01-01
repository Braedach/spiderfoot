// How a module behaves, from the type every module declares (spiderfoot/module_type.py).
import type { Module, ModuleTypeInfo } from './api';

export type ModuleKind = 'passive' | 'active' | 'invasive' | 'storage';

export const KIND_TEXT: Record<ModuleKind, { label: string; desc: string }> = {
  passive: {
    label: 'Passive',
    desc: "Asks outside sources (search engines, registries, breach and threat feeds) or the scan's own DNS server about the target, or only analyses what the scan already found. Never connects to the target itself.",
  },
  active: {
    label: 'Active',
    desc: 'Connects to the target directly (fetching its web pages, reading its certificates, asking its name servers many guessed names) in the way an ordinary visitor would. The target can see it in its logs.',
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

export const REACH_TEXT: Record<ModuleTypeInfo['reach'], { label: string; desc: string }> = {
  public: { label: 'Public targets', desc: 'Useful for Internet targets: domains, public addresses, people. An internal address tells its source nothing.' },
  internal: { label: 'Internal targets', desc: 'Useful inside a private network; almost never answered from the Internet.' },
  any: { label: 'Any target', desc: 'Useful for public and internal targets alike.' },
};

export const COST_TEXT: Record<NonNullable<ModuleTypeInfo['service']>['cost'], string> = {
  free: 'Free',
  free_with_key: 'Free with a key',
  paid: 'Paid',
};

export interface ModuleTrait {
  key: string;
  label: string;
  desc: string;
}

const TRAITS: Record<string, Omit<ModuleTrait, 'key'>> = {
  apikey: { label: 'Needs a key', desc: 'Skipped until its API key is saved on the Modules page.' },
  optionalkey: { label: 'Key optional', desc: 'Works without a key; a saved key raises its limits.' },
  tool: { label: 'External tool', desc: 'Runs a program installed in the scan worker image.' },
  slow: { label: 'Slow', desc: 'Can take a long time on a large target.' },
  tor: { label: 'Uses Tor', desc: 'Reaches .onion sites through sf-tor; needs Tor turned on in Settings.' },
  errorprone: { label: 'Error-prone', desc: 'Its source is often unreliable; expect gaps or failures.' },
};

export function moduleKind(m: Module): ModuleKind {
  const kind = m.type?.kind;
  return kind ? (kind.toLowerCase() as ModuleKind) : 'active';   // no type: assume it may touch the target
}

/** The traits worth telling a person about, in a fixed order ("invasive" is shown as the kind instead). */
export function moduleTraits(m: Module): ModuleTrait[] {
  const t = m.type;
  if (!t) return [];
  const keys: string[] = [];
  if (t.key.need === 'required') keys.push('apikey');
  if (t.key.need === 'optional') keys.push('optionalkey');
  if (t.tool) keys.push('tool');
  if (t.speed === 'slow') keys.push('slow');
  if (t.network === 'tor') keys.push('tor');
  if (t.reliability === 'unreliable') keys.push('errorprone');
  return keys.map((key) => ({ key, ...TRAITS[key] }));
}

export function moduleNeedsKey(m: Module): boolean {
  return m.type?.key.need === 'required';
}

/** The options that hold a module's key, as its type names them. */
export function moduleKeyOptions(m: Module): string[] {
  return m.type?.key.options ?? [];
}

/** The program an external-tool module runs, the outside service it asks, and what that service costs. */
export function moduleSource(m: Module): { tool?: string; website?: string; service?: string; cost?: string; manySites?: boolean } {
  const t = m.type;
  const meta = (m.meta ?? {}) as Record<string, unknown>;
  const website = t?.service?.website ?? (meta.dataSource as { website?: string } | undefined)?.website;
  return {
    tool: t?.tool || undefined,
    website: typeof website === 'string' && /^https?:\/\//.test(website) ? website : undefined,
    service: t?.service?.name,
    cost: t?.service ? COST_TEXT[t.service.cost] : undefined,
    manySites: t?.service?.reach_out === 'many',
  };
}

/** The steps to get a module's key. A step may have sub-items, one per line after its first. */
export function moduleKeySteps(m: Module): string[] {
  const steps = (m.meta?.dataSource as { apiKeyInstructions?: string | string[] } | undefined)?.apiKeyInstructions;
  return (Array.isArray(steps) ? steps : [steps]).filter((s): s is string => typeof s === 'string' && s.trim() !== '');
}

export interface KeyRecommendation {
  /** scans: gave results in test scans that other modules did not; source: judged by what the service offers. */
  basis: 'scans' | 'source';
  reason: string;
  plan: string;
}

export const BASIS_TEXT: Record<KeyRecommendation['basis'], string> = {
  scans: 'Proved useful in test scans',
  source: 'Recommended for what the source offers',
};

/** Why this module is worth getting a key for, or undefined when it is not on the recommended list. */
export function moduleRecommendation(m: Module): KeyRecommendation | undefined {
  return (m.meta?.dataSource as { keyRecommendation?: KeyRecommendation } | undefined)?.keyRecommendation;
}

export function moduleReach(m: Module): ModuleTypeInfo['reach'] | undefined {
  return m.type?.reach;
}

/** Who may use a module's service, when not everyone may. */
export function moduleRequirements(m: Module): string | undefined {
  const text = (m.meta as { requirements?: unknown } | undefined)?.requirements;
  return typeof text === 'string' && text ? text : undefined;
}
