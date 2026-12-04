import { describe, expect, it } from 'vitest';
import { componentLabel, coreProblems } from '../../lib/health';

describe('System Health helpers', () => {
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
