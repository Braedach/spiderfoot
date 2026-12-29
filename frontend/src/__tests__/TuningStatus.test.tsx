import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, it, expect, vi, beforeEach } from 'vitest';

const { status } = vi.hoisted(() => ({ status: vi.fn() }));

vi.mock('../lib/api', async (orig) => {
  const actual = await orig<typeof import('../lib/api')>();
  return { ...actual, tuningApi: { status: (...a: unknown[]) => status(...a) } };
});

import { TuningStatus } from '../components/TuningStatus';

const show = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <TuningStatus />
  </QueryClientProvider>,
);
const empty = { available: true, worker: null, tools_running: 0, lowered: [], recent: [] };

beforeEach(() => status.mockReset());

describe('TuningStatus', () => {
  it('says that the figures come with the first tool', async () => {
    status.mockResolvedValue(empty);
    show();
    expect(await screen.findByText(/once a scan has run/)).toBeTruthy();
  });

  it('shows the worker, lowered ceilings and slowdowns', async () => {
    status.mockResolvedValue({
      ...empty,
      worker: { cores: 6, memory_limit: 6 * 1024 ** 3, memory_free: null, tools_at_once: 6, automatic: true, at: 1 },
      tools_running: 2,
      lowered: [{ address: '192.0.2.1', ceiling: 50 }],
      recent: [{ at: 1, text: '192.0.2.1 refused requests: its ceiling went to 50 a second.' }],
    });
    show();
    expect(await screen.findByText('6.0 GB')).toBeTruthy();
    expect(screen.getByText(/6 \(automatic\)/)).toBeTruthy();
    expect(screen.getByText(/192\.0\.2\.1 \(50 a second\)/)).toBeTruthy();
    expect(screen.getByText(/refused requests/)).toBeTruthy();
  });
});
