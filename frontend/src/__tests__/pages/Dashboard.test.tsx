/**
 * Smoke tests for Dashboard page.
 */
import { render, screen, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    scanApi: {
      list: vi.fn().mockResolvedValue({ scans: [], total: 0 }),
      search: vi.fn().mockResolvedValue({ results: [] }),
      correlationsSummary: vi.fn().mockResolvedValue({ total: 0, by_type: {} }),
    },
    healthApi: {
      dashboard: vi.fn().mockResolvedValue({ components: [], overall: 'healthy' }),
    },
  };
});

import Dashboard from '../../pages/Dashboard';
import { healthApi } from '../../lib/api';

function createWrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe('Dashboard', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders the page header', async () => {
    render(<Dashboard />, { wrapper: createWrapper() });
    expect(screen.getByText('Dashboard')).toBeTruthy();
  });

  it('shows empty state when no scans exist', async () => {
    render(<Dashboard />, { wrapper: createWrapper() });
    await waitFor(() => {
      expect(screen.getByText(/No scans yet/i)).toBeTruthy();
    });
  });

  it('says which core service needs attention, and what to do', async () => {
    vi.mocked(healthApi.dashboard).mockResolvedValueOnce({
      status: 'down',
      uptime_seconds: 60,
      core: ['postgresql', 'sf_dns'],
      components: {
        postgresql: { status: 'up', core: true },
        sf_dns: { status: 'down', core: true, message: 'sf-dns does not answer at 10.89.253.53: no scan can start.' },
        tor: { status: 'down', message: 'not core' },
      },
    });
    render(<Dashboard />, { wrapper: createWrapper() });
    const box = await screen.findByTestId('health-attention');
    expect(box.textContent).toContain('DNS (sf-dns): down');
    expect(box.textContent).toContain('no scan can start');
    expect(box.textContent).not.toContain('Tor');
  });

  it('shows no attention box when the core services are healthy', async () => {
    vi.mocked(healthApi.dashboard).mockResolvedValueOnce({
      status: 'up', uptime_seconds: 60, core: ['redis'], components: { redis: { status: 'up', core: true } },
    });
    render(<Dashboard />, { wrapper: createWrapper() });
    await screen.findByText('Redis');
    expect(screen.queryByTestId('health-attention')).toBeNull();
  });
});
