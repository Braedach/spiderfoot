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

describe('Modules: Need an API Key counts only required keys', () => {
  const mods = [
    { name: 'sfp_hunter', descr: 'Hunter lookups', opts: { api_key: '' },
      type: { category: 'Reputation Systems', key: { need: 'required', options: ['api_key'] } } },
    { name: 'sfp_netlas', descr: 'Netlas lookups', opts: { api_key: '' },
      type: { category: 'Reputation Systems', key: { need: 'optional', options: ['api_key'] } } },
  ];

  it('leaves a module with an optional key out of the count and both key filters', async () => {
    const { dataApi } = await import('../../lib/api');
    (dataApi.modules as ReturnType<typeof vi.fn>).mockResolvedValue({ items: mods });
    render(<Modules />, { wrapper: createWrapper() });
    await waitFor(() => expect(screen.getByText('netlas')).toBeTruthy());
    const tile = screen.getByText('Need an API Key').parentElement!;
    expect(tile.textContent).toContain('1');
    expect(tile.textContent).not.toContain('2');
    for (const label of ['Needs API Key', 'Key Missing']) {
      fireEvent.click(screen.getByRole('button', { name: label }));
      await waitFor(() => expect(screen.queryByText('netlas')).toBeNull());
      expect(screen.getByText('hunter')).toBeTruthy();
    }
  });
});

describe('Modules: Recommended', () => {
  const key = { need: 'required', options: ['api_key'] };
  const mods = [
    { name: 'sfp_shodan', descr: 'Shodan lookups', opts: { api_key: '' }, type: { category: 'Search Engines', key },
      meta: { dataSource: { keyRecommendation: { basis: 'scans', reason: 'Finds open ports.', plan: 'Free account.' } } } },
    { name: 'sfp_censys', descr: 'Censys lookups', opts: { api_key: '' }, type: { category: 'Search Engines', key },
      meta: { dataSource: { keyRecommendation: { basis: 'source', reason: 'Another scan.', plan: 'Free: 100 a month.' } } } },
    { name: 'sfp_onyphe', descr: 'Onyphe lookups', opts: { api_key: '' }, type: { category: 'Search Engines', key },
      meta: { dataSource: {} } },
  ];

  it('lists only the recommended modules, with the reason, the cost and what it rests on', async () => {
    const { dataApi } = await import('../../lib/api');
    (dataApi.modules as ReturnType<typeof vi.fn>).mockResolvedValue({ items: mods });
    render(<Modules />, { wrapper: createWrapper() });
    await waitFor(() => expect(screen.getAllByTestId('recommended-badge')).toHaveLength(2));
    expect(screen.queryByText('Finds open ports.')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Recommended' }));
    await waitFor(() => expect(screen.queryByText('onyphe')).toBeNull());
    expect(screen.getByText('Finds open ports.')).toBeTruthy();
    expect(screen.getByText(/Free account\./)).toBeTruthy();
    expect(screen.getByText('Proved useful in test scans.')).toBeTruthy();
    expect(screen.getByText('Recommended for what the source offers.')).toBeTruthy();
  });
});

describe('Modules: Disabled', () => {
  const mods = [
    { name: 'sfp_openbugbounty', descr: 'bounties', enabled: false, meta: { requirements: 'For CERTs and law enforcement.' },
      type: { category: 'Leaks', reach: 'public', key: { need: 'none', options: [] } } },
    { name: 'sfp_dnsresolve', descr: 'dns', enabled: true, type: { category: 'DNS', key: { need: 'none', options: [] } } },
  ];

  it('filters to the disabled modules, which say who may use them and can be enabled', async () => {
    const { dataApi } = await import('../../lib/api');
    (dataApi.modules as ReturnType<typeof vi.fn>).mockResolvedValue({ items: mods });
    render(<Modules />, { wrapper: createWrapper() });
    await waitFor(() => expect(screen.getByText('dnsresolve')).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: 'Disabled' }));
    await waitFor(() => expect(screen.queryByText('dnsresolve')).toBeNull());
    fireEvent.click(screen.getByText('openbugbounty'));
    await waitFor(() => expect(screen.getByTestId('requirements').textContent).toContain('law enforcement'));
    expect(screen.getByRole('button', { name: 'Enable' })).toBeTruthy();
  });
});
