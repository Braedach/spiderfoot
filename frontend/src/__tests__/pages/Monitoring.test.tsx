/**
 * Monitoring page: the watched domains, one domain's changes and hosts, and what each role can do.
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    monitorApi: { list: vi.fn(), get: vi.fn(), add: vi.fn(), update: vi.fn(), remove: vi.fn(), check: vi.fn(), changes: vi.fn() },
    notificationApi: { rules: vi.fn() },
  };
});

import MonitoringPage from '../../pages/Monitoring';
import { monitorApi, notificationApi, type DomainChange, type MonitoredDomain } from '../../lib/api';
import { useAuthStore } from '../../lib/auth';

const api = vi.mocked(monitorApi);
const now = Math.floor(Date.now() / 1000);
const DOMAIN: MonitoredDomain = {
  domain: 'example.com', enabled: true, interval_hours: 24, created: now - 9000, last_check: now - 600, next_check: now + 7200,
  checking_since: null, baseline: now - 9000, failures: 0, last_error: '', warning: '', hosts: 2, recent_changes: 1,
};
const MOVED: DomainChange = {
  id: 1, domain: 'example.com', kind: 'moved', hostname: 'vpn.example.com', old: ['192.0.2.1'], new: ['198.51.100.7'], detected: now - 600,
};

function show(path = '/monitoring') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><MonitoringPage /></MemoryRouter></QueryClientProvider>);
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ authRequired: false });
  api.list.mockResolvedValue([DOMAIN]);
  api.changes.mockResolvedValue([MOVED]);
  vi.mocked(notificationApi.rules).mockResolvedValue([]);
});

describe('MonitoringPage', () => {
  it('watches a first domain', async () => {
    api.list.mockResolvedValue([]);
    api.add.mockResolvedValue(DOMAIN);
    show();
    fireEvent.click(await screen.findByRole('button', { name: /Watch a domain/ }));
    fireEvent.change(screen.getByLabelText('Domain'), { target: { value: ' example.com ' } });
    fireEvent.change(screen.getByLabelText('Check'), { target: { value: '168' } });
    fireEvent.click(screen.getByRole('button', { name: 'Watch' }));
    expect(await screen.findByText(/Watching example.com. The first check is running/)).toBeInTheDocument();
    expect(api.add.mock.calls[0][0]).toEqual({ domain: 'example.com', interval_hours: 168 });
  });

  it('lists domains and changes, and offers a message while no rule covers them', async () => {
    show();
    expect(await screen.findByText('Watching')).toBeInTheDocument();
    expect(await screen.findByText('vpn.example.com')).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: /Set up a message/ })).toHaveAttribute('href', '/notifications');
    fireEvent.click(screen.getByRole('button', { name: 'Check example.com now' }));
    await waitFor(() => expect(api.check.mock.calls[0][0]).toBe('example.com'));
  });

  it('shows one domain with why its last check failed, and finds a host', async () => {
    const failing = { ...DOMAIN, failures: 2, last_error: 'DNS did not answer' };
    api.list.mockResolvedValue([failing]);
    api.get.mockResolvedValue({
      ...failing, changes: [MOVED], host_list: [
        { hostname: 'vpn.example.com', addresses: ['198.51.100.7'], up: true, first_seen: 1, last_seen: 2 },
        { hostname: 'mail.example.com', addresses: ['203.0.113.10'], up: false, first_seen: 1, last_seen: 2 },
      ],
    });
    show('/monitoring?domain=example.com');
    expect(await screen.findByRole('alert')).toHaveTextContent('DNS did not answer. 2 checks in a row have failed.');
    expect(await screen.findByText('mail.example.com')).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText('Find a host or address'), { target: { value: '198.51' } });
    await waitFor(() => expect(screen.queryByText('mail.example.com')).toBeNull());
  });

  it('gives a viewer no controls', async () => {
    useAuthStore.setState({ authRequired: true, user: { role: 'viewer' } as never });
    show();
    expect(await screen.findByText('example.com')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Watch a domain|Check|Pause|Stop/ })).toBeNull();
  });
});
