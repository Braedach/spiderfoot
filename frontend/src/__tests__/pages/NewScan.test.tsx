/**
 * Smoke tests for NewScan page.
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    dataApi: {
      modules: vi.fn().mockResolvedValue([]),
      entityTypes: vi.fn().mockResolvedValue([]),
    },
    targetApi: { online: vi.fn().mockResolvedValue({ status: 'resolves' }) },
    scanApi: {
      create: vi.fn().mockResolvedValue({ id: 'new-1' }),
      profiles: vi.fn().mockResolvedValue([]),
    },
  };
});

import NewScan from '../../pages/NewScan';

function createWrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe('NewScan', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders the page header', async () => {
    render(<NewScan />, { wrapper: createWrapper() });
    expect(screen.getByText('New Scan')).toBeTruthy();
  });

  it('renders the target input', async () => {
    render(<NewScan />, { wrapper: createWrapper() });
    expect(screen.getByPlaceholderText(/target|domain|IP/i)).toBeTruthy();
  });

  it('for a passive search only looks the name up (no contact) and says so', async () => {
    const { targetApi } = await import('../../lib/api');
    render(<NewScan />, { wrapper: createWrapper() });
    fireEvent.change(screen.getByPlaceholderText(/target|domain|IP/i), { target: { value: 'example.com' } });
    const hint = await screen.findByTestId('online-hint', {}, { timeout: 3000 });
    await waitFor(() => expect(hint.textContent).toMatch(/no contact/i));
    expect(targetApi.online).toHaveBeenCalledWith('example.com', false, 'external', expect.anything());
  });

  it('is External by default and checks the target the internal way once Internal is chosen', async () => {
    const { targetApi, scanApi } = await import('../../lib/api');
    render(<NewScan />, { wrapper: createWrapper() });
    const external = screen.getByRole('radio', { name: 'External' });
    expect(external.getAttribute('aria-checked')).toBe('true');
    fireEvent.change(screen.getByPlaceholderText(/target|domain|IP/i), { target: { value: 'nas.example.com' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Internal' }));
    await waitFor(() => expect(targetApi.online).toHaveBeenCalledWith('nas.example.com', false, 'internal', expect.anything()),
      { timeout: 3000 });
    fireEvent.click(screen.getByText('Launch Scan'));
    await waitFor(() => expect(scanApi.create).toHaveBeenCalled());
    expect((scanApi.create as ReturnType<typeof vi.fn>).mock.calls[0][0].scope).toBe('internal');
  });

  it('says so when an external target points at a private address', async () => {
    const { targetApi } = await import('../../lib/api');
    (targetApi.online as ReturnType<typeof vi.fn>).mockResolvedValue({ status: 'private' });
    render(<NewScan />, { wrapper: createWrapper() });
    fireEvent.change(screen.getByPlaceholderText(/target|domain|IP/i), { target: { value: 'nas.example.com' } });
    const hint = await screen.findByTestId('online-hint', {}, { timeout: 3000 });
    await waitFor(() => expect(hint.textContent).toMatch(/choose Internal/i));
    (targetApi.online as ReturnType<typeof vi.fn>).mockResolvedValue({ status: 'resolves' });
  });

  it('shows the offline wording when the server says the host did not answer', async () => {
    const { targetApi } = await import('../../lib/api');
    (targetApi.online as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ status: 'offline' });
    render(<NewScan />, { wrapper: createWrapper() });
    fireEvent.change(screen.getByPlaceholderText(/target|domain|IP/i), { target: { value: 'example.org' } });
    const hint = await screen.findByTestId('online-hint', {}, { timeout: 3000 });
    await waitFor(() => expect(hint.textContent).toMatch(/did not answer/i));
  });

  it('asks nothing for an email address or a network range', async () => {
    const { targetApi } = await import('../../lib/api');
    render(<NewScan />, { wrapper: createWrapper() });
    const input = screen.getByPlaceholderText(/target|domain|IP/i);
    fireEvent.change(input, { target: { value: 'someone@example.com' } });
    await new Promise((r) => setTimeout(r, 900));
    fireEvent.change(input, { target: { value: '203.0.113.0/24' } });
    await new Promise((r) => setTimeout(r, 900));
    expect(targetApi.online).not.toHaveBeenCalled();
    expect(screen.queryByTestId('online-hint')).toBeNull();
  });

  it('says that external tools are not covered by the stealth level, only once a level is chosen', async () => {
    render(<NewScan />, { wrapper: createWrapper() });
    expect(screen.queryByTestId('stealth-scope-note')).toBeNull();
    fireEvent.click(screen.getByText('HIGH'));
    expect((await screen.findByTestId('stealth-scope-note')).textContent).toMatch(/External tools.*do not use this setting/s);
  });
});

describe('NewScan wording that must stay true', () => {
  it('the scope note says the guard is log-only, not that third-party hosts are never probed', async () => {
    render(<NewScan />, { wrapper: createWrapper() });
    expect(await screen.findByText('Scope guard: active modules stay on the target')).toBeInTheDocument();
    expect(screen.queryByText(/never probed/i)).toBeNull();
  });

  it('an IP address is called a valid address, not a name that resolves', async () => {
    const { targetApi } = await import('../../lib/api');
    (targetApi.online as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ status: 'resolves' });
    render(<NewScan />, { wrapper: createWrapper() });
    fireEvent.change(screen.getByPlaceholderText(/target|domain|IP/i), { target: { value: '203.0.113.10' } });
    const hint = await screen.findByTestId('online-hint', {}, { timeout: 3000 });
    await waitFor(() => expect(hint.textContent).toMatch(/valid IP address/i));
    expect(hint.textContent).not.toMatch(/name resolves/i);
  });
});

describe('NewScan: network filtering warning', () => {
  it('warns that IDS/IPS and DNS filtering hide results, with the two example domains', async () => {
    render(<NewScan />, { wrapper: createWrapper() });
    expect(await screen.findByText('Network filtering changes results')).toBeInTheDocument();
    expect(screen.getByText('googletagmanager.com')).toBeInTheDocument();
    expect(screen.getByText('api.ipstack.com')).toBeInTheDocument();
    expect(screen.getByText(/IDS\/IPS, firewall, ad blocker or DNS filter/)).toBeInTheDocument();
  });
});

describe('NewScan: Recommended on the By Module tab', () => {
  it('shows only recommended modules, and Select Shown ticks just those', async () => {
    const { dataApi } = await import('../../lib/api');
    (dataApi.modules as ReturnType<typeof vi.fn>).mockResolvedValue({ items: [
      { name: 'sfp_shodan', type: { key: { need: 'required', options: ['api_key'] } },
        meta: { dataSource: { keyRecommendation: { basis: 'scans', reason: 'r', plan: 'p' } } } },
      { name: 'sfp_dnsresolve', type: { key: { need: 'none', options: [] } } },
    ] });
    render(<NewScan />, { wrapper: createWrapper() });
    fireEvent.click(screen.getByText('By Module'));
    expect(await screen.findByText('dnsresolve')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Recommended' }));
    expect(screen.queryByText('dnsresolve')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Select Shown' }));
    fireEvent.click(screen.getByRole('button', { name: 'Recommended' }));
    const ticked = (screen.getAllByRole('checkbox') as HTMLInputElement[]).filter((c) => c.checked);
    expect(ticked).toHaveLength(1);
    expect(ticked[0].closest('label')!.textContent).toContain('shodan');
  });
});
