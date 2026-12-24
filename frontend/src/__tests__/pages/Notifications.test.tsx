/**
 * Notifications page: first run, saving a destination without losing its secrets, rules and history.
 */
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  const names = ['kinds', 'feed', 'settings', 'saveSettings', 'destinations', 'addDestination', 'updateDestination', 'deleteDestination',
    'testDestination', 'rules', 'addRule', 'saveRule', 'deleteRule', 'deliveries', 'retryDelivery'];
  return { ...actual, notificationApi: Object.fromEntries(names.map((n) => [n, vi.fn()])) };
});

import NotificationsPage from '../../pages/Notifications';
import { notificationApi, type NotifyDestination, type NotifyRule } from '../../lib/api';
import { useAuthStore } from '../../lib/auth';

const api = vi.mocked(notificationApi);

const HOOK: NotifyDestination = {
  id: 'd1', name: 'Home automation', kind: 'webhook', enabled: true, created: 1, last_ok: null, last_error: null, last_error_at: null,
  values: { private_network: true }, secrets_set: ['url', 'secret'], unreadable: false, points_to: '192.168.1.50',
};
const RULE: NotifyRule = {
  id: 'r1', created: 1, name: 'High risks', enabled: true, events: ['scan.finished', 'scan.failed'], min_risk: 'HIGH', only_new: true,
  targets: ['example.com'], destinations: ['d1'],
};

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><NotificationsPage /></MemoryRouter></QueryClientProvider>);
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ authRequired: false });
  api.kinds.mockResolvedValue({
    kinds: [{
      id: 'webhook', label: 'Webhook', summary: 'JSON to any address', fields: [
        { key: 'url', label: 'URL', type: 'url', secret: true, required: true },
        { key: 'secret', label: 'Signing secret', type: 'password', secret: true },
        { key: 'private_network', label: 'On my own network', type: 'bool' },
      ],
    }, {
      id: 'email', label: 'Email', summary: 'A message to a mailbox', fields: [{ key: 'to', label: 'Send to', type: 'text', required: true }],
    }],
    events: [
      { id: 'scan.finished', label: 'A scan finishes', help: '' }, { id: 'scan.failed', label: 'A scan fails', help: '' },
      { id: 'domain.changed', label: 'A watched domain changes', help: '' },
    ],
  });
  api.settings.mockResolvedValue({ public_url: '', mail_server_set: false });
  api.saveSettings.mockResolvedValue({ public_url: '', mail_server_set: false });
  api.destinations.mockResolvedValue([HOOK]);
  api.rules.mockResolvedValue([RULE]);
  api.testDestination.mockResolvedValue({ ok: true, error: '' });
});

describe('NotificationsPage', () => {
  it('starts with a destination, saves it and sends a test', async () => {
    api.destinations.mockResolvedValue([]);
    api.rules.mockResolvedValue([]);
    api.addDestination.mockResolvedValue({ ...HOOK, name: 'Webhook' });
    api.testDestination.mockResolvedValue({ ok: false, error: 'The connection was refused' });
    show();
    fireEvent.click(await screen.findByRole('button', { name: /Add destination/ }));
    fireEvent.click(screen.getByRole('button', { name: /JSON to any address/ }));
    fireEvent.change(screen.getByLabelText('URL'), { target: { value: 'https://example.com/hook' } });
    fireEvent.click(screen.getByRole('button', { name: /Save and test/ }));
    expect(await screen.findByText(/is saved, but the test message did not arrive: The connection was refused/)).toBeInTheDocument();
    expect(api.addDestination).toHaveBeenCalledWith({ name: 'Webhook', kind: 'webhook', values: { url: 'https://example.com/hook' } });
    expect(api.saveSettings).toHaveBeenCalledWith({ public_url: window.location.origin, only_if_unset: true });
  });

  it('leaves saved secrets out of an edit unless they change', async () => {
    api.updateDestination.mockResolvedValue(HOOK);
    show();
    fireEvent.click(await screen.findByRole('tab', { name: /Destinations/ }));
    fireEvent.click(await screen.findByRole('button', { name: /^Edit$/ }));
    expect(screen.getByLabelText('URL')).toHaveAttribute('placeholder', 'Saved. Type to replace it');
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: /Save and test/ }));
    await waitFor(() => expect(api.updateDestination).toHaveBeenCalledWith('d1', {
      name: 'Home automation', values: { private_network: true, secret: '' },
    }));
  });

  it('says what a rule does, and warns when it sends nothing', async () => {
    api.rules.mockResolvedValue([RULE, { ...RULE, id: 'r2', name: 'Lost', destinations: [] }]);
    show();
    expect(await screen.findAllByText('When a scan finishes with new high risk correlations or a scan fails, for example.com')).toHaveLength(2);
    expect(screen.getByText('Sent to Home automation')).toBeInTheDocument();
    expect(screen.getByText('It has no destination, so it sends nothing')).toBeInTheDocument();
  });

  it('switches a rule off without sending its id or date', async () => {
    api.saveRule.mockResolvedValue(RULE);
    show();
    fireEvent.click(await screen.findByRole('switch', { name: 'Rule High risks' }));
    await waitFor(() => expect(api.saveRule).toHaveBeenCalledOnce());
    const { id: _id, created: _created, ...body } = RULE;
    expect(api.saveRule).toHaveBeenCalledWith('r1', { ...body, enabled: false });
  });

  it('starts a rule from a preset with the only destination ticked', async () => {
    api.rules.mockResolvedValue([]);
    api.addRule.mockResolvedValue(RULE);
    show();
    fireEvent.click(await screen.findByRole('button', { name: /New high risks/ }));
    fireEvent.change(screen.getByLabelText('Only for these targets'), { target: { value: 'example.com, example.org' } });
    fireEvent.click(screen.getByRole('button', { name: /Save rule/ }));
    await waitFor(() => expect(api.addRule).toHaveBeenCalledWith({
      name: 'New high risks', enabled: true, events: ['scan.finished'], min_risk: 'HIGH', only_new: true,
      targets: ['example.com', 'example.org'], destinations: ['d1'],
    }));
  });

  it('shows why a message was not sent and sends it again', async () => {
    api.deliveries.mockResolvedValue({
      total: 1,
      deliveries: [{
        id: 'x1', event_id: 'e1', destination_id: 'd1', destination_name: 'Home automation', destination_kind: 'webhook', status: 'failed',
        attempts: 6, next_attempt: 0, error: 'The server had a problem (500)', created: 1, finished: 2, type: 'scan.failed',
        target: 'example.com', title: 'Scan failed: Weekly', link: '/scans/A1',
      }],
    });
    api.retryDelivery.mockResolvedValue(undefined);
    show();
    fireEvent.click(await screen.findByRole('tab', { name: /History/ }));
    const row = (await screen.findByText('Scan failed: Weekly')).closest('tr')!;
    expect(within(row).getByText('The server had a problem (500)')).toBeInTheDocument();
    fireEvent.click(within(row).getByRole('button', { name: /Send again/ }));
    await waitFor(() => expect(api.retryDelivery.mock.calls[0][0]).toBe('x1'));
  });

  it('asks for the mail server before an email destination', async () => {
    show();
    fireEvent.click(await screen.findByRole('tab', { name: /Destinations/ }));
    fireEvent.click(await screen.findByRole('button', { name: /Add destination/ }));
    fireEvent.click(screen.getByRole('button', { name: /A message to a mailbox/ }));
    expect(await screen.findByRole('link', { name: 'Set it in Settings' })).toHaveAttribute('href', '/settings?tab=mail');
    expect(screen.getByRole('button', { name: /Save and test/ })).toBeDisabled();
  });

  it('leaves private addresses to an administrator', async () => {
    useAuthStore.setState({ authRequired: true, user: { role: 'operator' } as never });
    show();
    fireEvent.click(await screen.findByRole('tab', { name: /Destinations/ }));
    fireEvent.click(await screen.findByRole('button', { name: /^Edit$/ }));
    expect(screen.getByRole('checkbox', { name: /On my own network/ })).toBeDisabled();
  });

  it('is read-only without the permission to change it', async () => {
    useAuthStore.setState({ authRequired: true, user: { role: 'viewer' } as never });
    show();
    expect(await screen.findByRole('switch', { name: 'Rule High risks' })).toBeDisabled();
    expect(screen.queryByRole('button', { name: /Add rule|Edit|Delete/ })).toBeNull();
  });
});
