// System Health panel helpers: component names for people, and which core services need addressing.
import type { HealthComponent } from './api';

const COMPONENT_LABELS: Record<string, string> = {
  sf_dns: 'DNS (sf-dns)',
  postgresql: 'PostgreSQL',
  redis: 'Redis',
  celery: 'Celery workers',
  qdrant: 'Qdrant',
  tor: 'Tor',
};

/** One word for a component's status, the same for every component (Tor included): healthy, degraded, down or n/a. */
export function componentStatusLabel(status: string | undefined): string {
  if (status === 'up') return 'healthy';
  if (status === 'degraded' || status === 'down') return status;
  return 'n/a';
}

/** Latency as the panel shows it: whole milliseconds from 10 ms up, two decimals below. */
export function formatLatency(ms: number): string {
  return ms >= 10 ? `${Math.round(ms)}ms` : `${ms.toFixed(2)}ms`;
}

export function componentLabel(name: string): string {
  const label = COMPONENT_LABELS[name] ?? name.replace(/_/g, ' ');
  return label.charAt(0).toUpperCase() + label.slice(1);
}

/** Core components that are down or degraded, worst first. */
export function coreProblems(
  components: Record<string, HealthComponent> | undefined,
  core: string[] | undefined,
): [string, HealthComponent][] {
  if (!components) return [];
  const isCore = (name: string, comp: HealthComponent) => Boolean(comp.core) || (core ?? []).includes(name);
  return (Object.entries(components) as [string, HealthComponent][])
    .filter(([name, comp]) => isCore(name, comp) && (comp.status === 'down' || comp.status === 'degraded'))
    .sort(([, a], [, b]) => Number(a.status !== 'down') - Number(b.status !== 'down'));
}
