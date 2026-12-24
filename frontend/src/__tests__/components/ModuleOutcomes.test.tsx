import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const modules = vi.hoisted(() => vi.fn());
vi.mock('../../lib/api', () => ({ scanApi: { modules } }));

import ModuleOutcomes from '../../components/scan/ModuleOutcomes';

const item = (module: string, reason?: string, more = {}) => ({
  module, name: module, source: `Source ${module}`, state: reason ? 'stopped' : 'ran', reason,
  reason_title: reason === 'quota' ? 'Quota used up' : reason ? 'No key set' : '', reason_meaning: reason ? 'why' : '', ...more,
});

function show(list: unknown[], isRunning = false) {
  modules.mockResolvedValue({ modules: list, total: list.length, not_fully_checked: 0 });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><ModuleOutcomes scanId="S1" isRunning={isRunning} /></QueryClientProvider>);
}

describe('ModuleOutcomes', () => {
  beforeEach(() => modules.mockReset());

  it('names a source whose quota ran out and when it resets, open, before modules without a key, folded', async () => {
    const { container } = show([item('a', 'key-missing'), item('b', 'quota', { resets_at: '2027-01-01T12:00:00+00:00' }), item('c')]);
    expect(await screen.findByText(/Quota used up \(1\)/)).toBeTruthy();
    expect(screen.getByText(/quota resets .*2027/)).toBeTruthy();
    expect(screen.getByText(/1 of 3 modules finished their work/)).toBeTruthy();
    const groups = [...container.querySelectorAll('details')];
    expect(groups.map((g) => g.open)).toEqual([true, false]);
  });

  it('says so when the provider gave no reset time', async () => {
    show([item('b', 'quota')]);
    expect(await screen.findByText(/did not say when the quota resets/)).toBeTruthy();
  });

  it('shows nothing for a scan made before this was recorded', async () => {
    const { container } = show([]);
    await vi.waitFor(() => expect(modules).toHaveBeenCalled());
    expect(container.textContent).toBe('');
  });
});
