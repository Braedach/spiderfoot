/**
 * Smoke tests for Modules page.
 */
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    dataApi: {
      modules: vi.fn().mockResolvedValue([]),
      moduleCategories: vi.fn().mockResolvedValue([]),
    },
  };
});

import Modules from '../../pages/Modules';

function createWrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe('Modules', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders the page header', async () => {
    render(<Modules />, { wrapper: createWrapper() });
    expect(screen.getByText('Modules')).toBeTruthy();
  });

  it('shows empty state when no modules found', async () => {
    render(<Modules />, { wrapper: createWrapper() });
    await waitFor(() => {
      expect(screen.getByText(/No modules found/i)).toBeTruthy();
    });
  });
});

describe('Modules: API Key Exists', () => {
  const mods = [
    { name: 'sfp_abusech', descr: 'abuse', opts: { api_key: 'SET' },
      type: { category: 'Reputation Systems', key: { need: 'required', options: ['api_key'] } } },
    { name: 'sfp_hunter', descr: 'hunter', opts: { api_key: '' },
      type: { category: 'Reputation Systems', key: { need: 'required', options: ['api_key'] } } },
    { name: 'sfp_dnsresolve', descr: 'dns', opts: { cacheperiod: 18 }, type: { category: 'DNS', key: { need: 'none', options: [] } } },
  ];

  it('shows a badge, a count and a filter for modules whose key is set', async () => {
    const { dataApi } = await import('../../lib/api');
    (dataApi.modules as ReturnType<typeof vi.fn>).mockResolvedValue({ items: mods });
    render(<Modules />, { wrapper: createWrapper() });
    await waitFor(() => expect(screen.getAllByTestId('key-exists-badge')).toHaveLength(1));
    expect(screen.getAllByText('API Key Exists').length).toBeGreaterThanOrEqual(2);   // tile, filter and badge
    fireEvent.click(screen.getByRole('button', { name: 'API Key Exists' }));
    await waitFor(() => expect(screen.queryByText('hunter')).toBeNull());
    expect(screen.getByText('abusech')).toBeTruthy();
    expect(screen.queryByText('dnsresolve')).toBeNull();
  });
});
