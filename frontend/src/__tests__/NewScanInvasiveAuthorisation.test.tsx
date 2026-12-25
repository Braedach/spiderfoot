/**
 * New Scan: any scan that would run an invasive module asks for the authorisation confirmation, whichever tab chose the
 * modules (here: By Search Type, a domain search whose profile includes nmap).
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const { create, mod, info } = vi.hoisted(() => ({
  create: vi.fn().mockResolvedValue({ id: 'ABC123' }),
  mod: (name: string, invasive: boolean) => ({ name, type: { invasive, reliability: 'normal' } }),
  info: (name: string, modules: string[]) => ({
    name, display_name: name, description: '', category: 'reconnaissance', module_count: modules.length, modules,
    tags: [], max_threads: 0, timeout_minutes: 0, requires_authorisation: false,
  }),
}));

let domainModules = ['sfp_dnsresolve', 'sfp_nmap'];

vi.mock('../lib/api', async (orig) => {
  const actual = await orig<typeof import('../lib/api')>();
  return {
    ...actual,
    dataApi: {
      ...actual.dataApi,
      modules: vi.fn().mockResolvedValue({ items: [mod('sfp_dnsresolve', false), mod('sfp_nmap', true)], total: 2 }),
      entityTypes: vi.fn().mockResolvedValue([]),
      reachableModules: vi.fn().mockResolvedValue({ target_type: 'INTERNET_NAME', reachable: null, left_out: null }),
    },
    targetApi: { ...actual.targetApi, online: vi.fn().mockResolvedValue(null) },
    scanApi: {
      ...actual.scanApi,
      profiles: vi.fn().mockResolvedValue({ profiles: [], total: 0 }),
      searchTypes: vi.fn().mockImplementation(() => Promise.resolve({
        search_types: [{ key: 'domain', label: 'Domain', profile: 'full-footprint', example: 'example.com',
          target_types: ['INTERNET_NAME'], profile_info: info('full-footprint', domainModules) }],
        total: 1,
      })),
      create: (...args: unknown[]) => create(...args),
    },
  };
});

import NewScanPage from '../pages/NewScan';

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><MemoryRouter><NewScanPage /></MemoryRouter></QueryClientProvider>);
}

const targetInput = () => screen.getByPlaceholderText(/Enter domain, IP, email, phone, name, or ASN/i) as HTMLInputElement;
const launch = () => screen.getByText('Launch Scan').closest('button') as HTMLButtonElement;

beforeEach(() => { create.mockClear(); domainModules = ['sfp_dnsresolve', 'sfp_nmap']; });

describe('invasive modules need the confirmation on every tab', () => {
  it('asks on a domain search that runs nmap, and sends the confirmation once ticked', async () => {
    renderPage();
    fireEvent.change(targetInput(), { target: { value: 'example.com' } });
    const box = await screen.findByTestId('authorised-to-test');
    expect(box.textContent).toContain('nmap');
    expect(launch().disabled).toBe(true);
    fireEvent.click(screen.getByRole('checkbox'));
    await waitFor(() => expect(launch().disabled).toBe(false));
    fireEvent.click(launch());
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0]).toMatchObject({ profile: 'full-footprint', authorised_to_test: true });
  });

  it('says for an Internal scan only that private, possibly shared addresses are tested too', async () => {
    renderPage();
    fireEvent.change(targetInput(), { target: { value: 'example.com' } });
    expect((await screen.findByTestId('authorised-to-test')).textContent).not.toContain('private addresses');
    fireEvent.click(screen.getByRole('radio', { name: 'Internal' }));
    await waitFor(() => expect(screen.getByTestId('authorised-to-test').textContent)
      .toMatch(/to test\. This Internal scan also tests the private addresses .* other sites may share/));
  });

  it('does not ask when the search runs no invasive module', async () => {
    domainModules = ['sfp_dnsresolve'];
    renderPage();
    fireEvent.change(targetInput(), { target: { value: 'example.com' } });
    await screen.findByText(/Domain search/);
    expect(screen.queryByTestId('authorised-to-test')).toBeNull();
    expect(launch().disabled).toBe(false);
  });
});
