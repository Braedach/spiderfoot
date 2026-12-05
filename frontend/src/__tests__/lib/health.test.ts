import { describe, expect, it } from 'vitest';
import { componentLabel, componentStatusLabel, coreProblems, formatLatency } from '../../lib/health';

describe('System Health helpers', () => {
  it('uses the same status words for every component, Tor included', () => {
    expect(componentStatusLabel('up')).toBe('healthy');
    expect(componentStatusLabel('degraded')).toBe('degraded');
    expect(componentStatusLabel('down')).toBe('down');
    expect(componentStatusLabel('unknown')).toBe('n/a');
    expect(componentStatusLabel(undefined)).toBe('n/a');
  });

  it('shows latency briefly so the column stays narrow', () => {
    expect(formatLatency(0.88)).toBe('0.88ms');
    expect(formatLatency(9.12)).toBe('9.12ms');
    expect(formatLatency(12.13)).toBe('12ms');
    expect(formatLatency(1120.11)).toBe('1120ms');
  });

  it('names components for people', () => {
    expect(componentLabel('sf_dns')).toBe('DNS (sf-dns)');
    expect(componentLabel('report_storage')).toBe('Report storage');
  });

  it('lists only core services that are down or degraded, down first', () => {
    const components = {
      sf_dns: { status: 'degraded', core: true, message: 'DNS server unreachable' },
      postgresql: { status: 'down', message: 'refused' },
      redis: { status: 'up', core: true },
      tor: { status: 'down' },
    };
    const names = coreProblems(components, ['postgresql', 'redis', 'sf_dns']).map(([n]) => n);
    expect(names).toEqual(['postgresql', 'sf_dns']);
  });

  it('is empty when every core service is healthy', () => {
    expect(coreProblems({ redis: { status: 'up', core: true } }, ['redis'])).toEqual([]);
    expect(coreProblems(undefined, undefined)).toEqual([]);
  });
});
