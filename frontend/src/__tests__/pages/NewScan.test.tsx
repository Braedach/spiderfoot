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
    expect(targetApi.online).toHaveBeenCalledWith('example.com', false, expect.anything());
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
